//! Daemon end-to-end conformance: the real binary in serve mode, a real bound socket,
//! and the real fetch client — the serve/fetch roundtrip and the startup preflight
//! refusal, which the unit tests only exercise in-process.

use sha2::Digest as _;
use std::path::Path;
use std::process::Command;
use std::time::{Duration, Instant};

use crate::common;

/// Kill the daemon on drop (panic paths included) so a failed assertion
/// can't leak a serving process.
struct KillOnDrop(Option<std::process::Child>);

impl Drop for KillOnDrop {
    fn drop(&mut self) {
        if let Some(mut c) = self.0.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

/// Wait for the daemon's socket to accept connections (the file existing
/// is not enough — a dead daemon leaves the socket file behind), bailing
/// early with the daemon's stderr if the process exits first.
fn wait_for_socket(
    daemon: &mut std::process::Child,
    sock: &Path,
    timeout: Duration,
) -> Result<(), String> {
    use std::io::Read as _;
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        // A successful connect means a live listener. The probe is itself
        // served like a fetch (one serialized connection) and dropped.
        if std::os::unix::net::UnixStream::connect(sock).is_ok() {
            return Ok(());
        }
        if let Some(status) = daemon.try_wait().map_err(|e| e.to_string())? {
            let mut stderr = String::new();
            if let Some(mut h) = daemon.stderr.take() {
                let _ = h.read_to_string(&mut stderr);
            }
            return Err(format!("daemon exited before binding ({status}): {stderr}"));
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    Err(format!(
        "daemon did not accept on {} within {timeout:?}",
        sock.display()
    ))
}

#[test]
fn daemon_serves_a_real_fetch_roundtrip() {
    for mask in ["000", "022", "077"] {
        daemon_roundtrip(mask, None, "raw");
    }
}

#[test]
fn daemon_serves_configured_peer_under_any_umask() {
    let out = Command::new("id")
        .arg("-un")
        .env("PATH", common::system_tool_path())
        .output()
        .unwrap();
    assert!(out.status.success());
    let user = String::from_utf8(out.stdout).unwrap();
    for mask in ["000", "022", "077"] {
        daemon_roundtrip(mask, Some(user.trim()), "raw");
    }
}

#[test]
fn daemon_serves_a_pinned_framed_binary_roundtrip() {
    daemon_roundtrip("022", None, "framed");
}

fn fetch_command(sock: &Path, protocol: &str) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_postmaster"));
    command.arg("fetch").arg(sock);
    if protocol == "framed" {
        command
            .args(["--protocol", "framed", "--server-uid"])
            .arg(rustix::process::geteuid().as_raw().to_string());
    }
    command
}

fn daemon_roundtrip(mask: &str, peer_user: Option<&str>, protocol: &str) {
    let d = common::temp_dir::TestDir::new_in("daemon", Path::new("/tmp"));
    let value = if protocol == "framed" {
        "postgres://real\0roundtrip"
    } else {
        "postgres://real-roundtrip"
    };
    let encrypted = common::enc(value);
    let env = common::write_env_file(
        &d,
        ".env.production",
        &[
            format!("DOTENV_PUBLIC_KEY_PRODUCTION=\"{}\"", common::test_pk_hex()),
            format!("DB_URL=\"{}\"", encrypted),
        ],
    );
    let hash = hex::encode(sha2::Sha256::digest(std::fs::read(&env).unwrap()));
    let keys = common::write_keys_file(&d, "PRODUCTION", &[common::TEST_SK_HEX]);
    // Keep the socket path short enough for Darwin's sockaddr_un.
    let sock = d.join("DB_URL.sock");
    let socket_name = sock.to_str().expect("daemon fixture path must be UTF-8");
    let cfg = d.join("daemon.json");
    std::fs::write(
        &cfg,
        serde_json::json!({
            "keys": {"file": keys},
            "credentials": {socket_name: {
                "env_file": env,
                "key": "DB_URL",
                "peer_user": peer_user,
                "protocol": protocol,
                "env_file_sha256": [hash],
            }},
        })
        .to_string(),
    )
    .unwrap();

    // The suite runs as the test user: --bind (no systemd activation
    // here) and --allow-nonroot (the peer ACL's root-only default would
    // refuse our own fetch when no peer_user is configured).
    // The shell sets the child's mask without changing the test process.
    let daemon = Command::new("/bin/sh")
        .args([
            "-c",
            "umask \"$1\"; shift; exec \"$@\"",
            "postmaster-test",
            mask,
            env!("CARGO_BIN_EXE_postmaster"),
        ])
        .args(["--config"])
        .arg(&cfg)
        .args(["--bind", "--allow-nonroot"])
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let mut guard = KillOnDrop(Some(daemon));
    wait_for_socket(guard.0.as_mut().unwrap(), &sock, Duration::from_secs(10)).unwrap();

    // A configured peer needs write access; otherwise the socket is owner-only.
    use std::os::unix::fs::PermissionsExt as _;
    let mode = std::fs::metadata(&sock).unwrap().permissions().mode() & 0o777;
    let expected = if peer_user.is_some() { 0o666 } else { 0o600 };
    assert_eq!(mode, expected, "socket mode under umask {mask}");

    if protocol == "raw" {
        use std::io::Read as _;
        let mut stream = std::os::unix::net::UnixStream::connect(&sock).unwrap();
        let mut bytes = Vec::new();
        stream.read_to_end(&mut bytes).unwrap();
        assert_eq!(bytes, value.as_bytes());
    } else {
        let refused = Command::new(env!("CARGO_BIN_EXE_postmaster"))
            .arg("fetch")
            .arg(&sock)
            .args(["--protocol", "framed", "--server-uid"])
            .arg((rustix::process::geteuid().as_raw() ^ 1).to_string())
            .output()
            .unwrap();
        assert!(!refused.status.success());
        assert!(refused.stdout.is_empty());
        assert!(String::from_utf8_lossy(&refused.stderr).contains("does not match expected uid"));
    }

    let out = fetch_command(&sock, protocol).output().unwrap();
    assert!(
        out.status.success(),
        "fetch stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(out.stdout, value.as_bytes());

    let original = std::fs::read(&env).unwrap();
    for replacement in [
        format!("DB_URL='{}'\n", common::enc("foreign-secret")),
        "DB_URL=${PATH}\n".into(),
    ] {
        std::fs::write(&env, replacement).unwrap();
        let refused = fetch_command(&sock, protocol).output().unwrap();
        assert!(!refused.status.success());
        assert!(refused.stdout.is_empty());
    }
    std::fs::write(&env, original).unwrap();
    let restored = fetch_command(&sock, protocol).output().unwrap();
    assert!(restored.status.success());
    assert_eq!(restored.stdout, value.as_bytes());
}

#[test]
fn daemon_bind_refuses_to_replace_a_regular_file() {
    let dir = common::temp_dir::TestDir::new_in("bind-target", Path::new("/tmp"));
    let keys = common::write_keys_file(&dir, "", &[common::TEST_SK_HEX]);
    let env = common::write_env_file(&dir, ".env", &["LABEL=fixture".into()]);
    let hash = hex::encode(sha2::Sha256::digest(std::fs::read(&env).unwrap()));
    let sock = dir.join("label.sock");
    let name = sock.to_str().expect("daemon fixture path must be UTF-8");
    let config = dir.join("daemon.json");
    std::fs::write(&sock, b"keep this file").unwrap();
    std::fs::write(
        &config,
        serde_json::json!({
            "keys": {"file": keys},
            "credentials": {name: {"key": "LABEL", "env_file": env, "env_file_sha256": [hash]}},
        })
        .to_string(),
    )
    .unwrap();
    let mut command = Command::new(env!("CARGO_BIN_EXE_postmaster"));
    command.args(["--bind", "--config"]).arg(&config);
    let out = common::bounded_output(command);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "{stderr}");
    assert!(
        stderr.contains("refusing to replace a non-socket"),
        "{stderr}"
    );
    assert_eq!(std::fs::read(&sock).unwrap(), b"keep this file");
}

#[test]
fn daemon_refuses_invalid_startup_configuration() {
    let dir = common::temp_dir::TestDir::new_in("daemon-config", Path::new("/tmp"));
    let socket = dir.join("label.sock");
    let name = socket.to_str().expect("daemon fixture path must be UTF-8");
    let config = dir.join("daemon.json");
    let entry = serde_json::json!({"key": "LABEL", "env_file": ".env", "env_file_sha256": []});
    for (keys, credentials, expected) in [
        (
            serde_json::json!({"file": dir.join("unused.keys")}),
            serde_json::json!({}),
            "config maps no credentials",
        ),
        (
            serde_json::json!({"file": "/nix/store/example/keys"}),
            serde_json::json!({name: entry}),
            "refusing plaintext private keys from the world-readable Nix store",
        ),
        (
            serde_json::json!({"credential": "../keys"}),
            serde_json::json!({name: entry}),
            "must be a single relative path component",
        ),
    ] {
        std::fs::write(
            &config,
            serde_json::json!({"keys": keys, "credentials": credentials}).to_string(),
        )
        .unwrap();
        let mut command = Command::new(env!("CARGO_BIN_EXE_postmaster"));
        command.args(["--bind", "--config"]).arg(&config);
        let out = common::bounded_output(command);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            !out.status.success() && stderr.contains(expected),
            "{stderr}"
        );
        assert!(!socket.exists());
    }
}

#[test]
fn daemon_preflight_refuses_an_empty_credential_at_startup() {
    // Zero bytes means refusal on the wire; reject empty values at startup
    // and name the key rather than starting a daemon that cannot serve it.
    let d = common::tmpdir("daemonpre");
    let env = common::write_env_file(&d, ".env", &["EMPTY=".to_string()]);
    let keys = common::write_keys_file(&d, "", &[common::TEST_SK_HEX]);
    let sock = d.join("EMPTY.sock");
    let cfg = d.join("daemon.json");
    std::fs::write(
        &cfg,
        format!(
            r#"{{"keys":{{"file":"{}"}},"credentials":{{"{}":{{"env_file":"{}","key":"EMPTY","env_file_sha256":["7819c04858487b8325a083235e0697f271991cb446086084807fec586dc27427"]}}}}}}"#,
            keys.display(),
            sock.display(),
            env.display()
        ),
    )
    .unwrap();

    // Startup fails before any bind, so output() returns promptly.
    let out = Command::new(env!("CARGO_BIN_EXE_postmaster"))
        .args(["--config"])
        .arg(&cfg)
        .args(["--bind", "--allow-nonroot"])
        .output()
        .unwrap();
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("empty value"), "stderr: {stderr}");
    assert!(
        !sock.exists(),
        "a preflight refusal must happen before any socket is bound"
    );
}
