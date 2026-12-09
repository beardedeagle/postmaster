use std::process::Command;

use crate::common;
use crate::{run_exec, write_config};

#[test]
fn files_mode_writes_0600_pointers_and_passthrough() {
    let d = common::tmpdir("filesmode");
    let secrets_dir = d.join("secrets");
    std::fs::create_dir_all(&secrets_dir).unwrap();
    let val = "file-secret";
    let env = common::write_env_file(
        &d,
        ".env.production",
        &[
            format!("DOTENV_PUBLIC_KEY_PRODUCTION=\"{}\"", common::test_pk_hex()),
            format!("SECRET=\"{}\"", common::enc(val)),
            format!("SECRET_FILE=\"{}\"", common::enc("suffix-secret")),
            "PLAIN_FILE=passthrough-val".to_string(),
        ],
    );
    let keys = common::write_keys_file(&d, "PRODUCTION", &[common::TEST_SK_HEX]);
    let cfg = write_config(
        &d,
        &format!(
            r#"{{"mode":"files","keys":[{{"file":"{}"}}],"env_files":["{}"],"secrets_dir":"{}","passthrough":["PLAIN_FILE"],"overload":true}}"#,
            keys.display(),
            env.display(),
            secrets_dir.display()
        ),
    );
    let sh = format!(
        r#"printf %s "$SECRET_FILE" > '{d}'/secret_file.out && \
         cat "$SECRET_FILE" > '{d}'/secret_contents.out && \
         cat "$SECRET_FILE_FILE" > '{d}'/suffix_contents.out && \
         printf %s "${{SECRET:-UNSET}}" > '{d}'/secret_var.out && \
         printf %s "$PLAIN_FILE" > '{d}'/plain.out && \
         printf %s "${{POSTMASTER_SECRETS_DIR:-UNSET}}" > '{d}'/secretsdir.out && \
         find "$SECRET_FILE" -perm 600 -print | grep -q ."#,
        d = d.display()
    );
    let out = run_exec(&cfg, &sh, &[]);
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        std::fs::read_to_string(d.join("secret_file.out")).unwrap(),
        secrets_dir.join("SECRET").display().to_string()
    );
    assert_eq!(
        std::fs::read(d.join("secret_contents.out")).unwrap(),
        val.as_bytes()
    );
    assert_eq!(
        std::fs::read(d.join("suffix_contents.out")).unwrap(),
        b"suffix-secret"
    );
    assert_eq!(std::fs::read(d.join("secret_var.out")).unwrap(), b"UNSET");
    assert_eq!(
        std::fs::read(d.join("plain.out")).unwrap(),
        b"passthrough-val"
    );
    assert_eq!(
        std::fs::read_to_string(d.join("secretsdir.out")).unwrap(),
        "UNSET"
    );

    // The 0600 check ran inside the service above (the file must be
    // exactly 0600 while it exists). Once the service exits, the sibling
    // monitor removes the plaintext (cleanup on every death path) —
    // run_exec returning implies the monitor has already exited: it
    // inherits postmaster's stdout/stderr pipe ends across the fork and
    // output() only sees EOF after the monitor's cleanup has run.
    assert!(
        !secrets_dir.join("SECRET").exists(),
        "the sibling monitor must remove plaintext files on service death"
    );
}

#[test]
fn file_size_limit_stops_projection_before_plaintext_publication() {
    let dir = common::tmpdir("projection-write-limit");
    let secrets = dir.join("secrets");
    std::fs::create_dir(&secrets).unwrap();
    let keys = common::write_keys_file(&dir, "", &[common::TEST_SK_HEX]);
    let env = common::write_env_file(&dir, ".env", &[format!("SECRET={}", "x".repeat(4096))]);
    let config = write_config(
        &dir,
        &serde_json::json!({
            "mode": "files", "keys": [{"file": keys}], "env_files": [env],
            "secrets_dir": secrets, "overload": true
        })
        .to_string(),
    );

    let mut command = Command::new("/bin/sh");
    command
        .args([
            "-c",
            "ulimit -c 0 && ulimit -f 1 && exec \"$@\"",
            "postmaster-test",
        ])
        .arg(env!("CARGO_BIN_EXE_postmaster"))
        .args(["exec", "--config"])
        .arg(config)
        .args(["--", "/bin/false"]);
    let output = common::bounded_output(command);
    assert_eq!(output.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&output.stderr).contains("file-size limit"));
    let entries: Vec<_> = std::fs::read_dir(&secrets)
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect();
    assert_eq!(entries, [postmaster::secret_files::MANAGED_SENTINEL]);
}

#[test]
fn files_mode_rejects_pointer_passthrough_collisions_with_cleanup() {
    for reverse in [false, true] {
        let d = common::tmpdir("files-env-collision");
        let secrets_dir = d.join("secrets");
        std::fs::create_dir(&secrets_dir).unwrap();
        let mut lines = vec![
            format!("SECRET=\"{}\"", common::enc("pointer-secret")),
            format!("SECRET_FILE=\"{}\"", common::enc("passthrough-secret")),
        ];
        if reverse {
            lines.reverse();
        }
        let env = common::write_env_file(&d, ".env.production", &lines);
        let keys = common::write_keys_file(&d, "PRODUCTION", &[common::TEST_SK_HEX]);
        let cfg = write_config(
            &d,
            &serde_json::json!({
                "mode": "files", "keys": [{"file": keys}], "env_files": [env],
                "secrets_dir": secrets_dir, "passthrough": ["SECRET_FILE"], "overload": true
            })
            .to_string(),
        );
        let script = format!("touch '{}/child-ran'", d.display());
        let output = run_exec(&cfg, &script, &[]);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(!output.status.success(), "reverse={reverse}: {stderr}");
        assert!(
            stderr.contains("SECRET_FILE: duplicate files-mode environment variable"),
            "reverse={reverse}: {stderr}"
        );
        assert!(!stderr.contains("pointer-secret"));
        assert!(!stderr.contains("passthrough-secret"));
        assert!(output.stdout.is_empty());
        assert!(!d.join("child-ran").exists());
        let leftovers: Vec<_> = std::fs::read_dir(&secrets_dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        assert_eq!(
            leftovers,
            [postmaster::secret_files::MANAGED_SENTINEL],
            "reverse={reverse}: plaintext survived failed launch"
        );
    }
}

#[test]
fn credentials_mode_systemd_pointers() {
    let d = common::tmpdir("credsystemd");
    let creds_dir = d.join("creds");
    std::fs::create_dir_all(&creds_dir).unwrap();
    std::fs::write(creds_dir.join("DB_URL"), "abc").unwrap();
    let cfg = write_config(&d, r#"{"mode":"credentials","credential_keys":["DB_URL"]}"#);
    let sh = format!(
        "printf %s \"$DB_URL_FILE\" > '{d}'/dbfile.out && cat \"$DB_URL_FILE\" > '{d}'/dbcontents.out",
        d = d.display()
    );
    let out = run_exec(
        &cfg,
        &sh,
        &[("CREDENTIALS_DIRECTORY", creds_dir.to_str().unwrap())],
    );
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        std::fs::read_to_string(d.join("dbfile.out")).unwrap(),
        creds_dir.join("DB_URL").display().to_string()
    );
    assert_eq!(std::fs::read(d.join("dbcontents.out")).unwrap(), b"abc");

    // Without CREDENTIALS_DIRECTORY, the systemd path has nothing to point
    // at: fail closed. Explicitly remove from child to ensure hermeticity.
    let mut c = Command::new(env!("CARGO_BIN_EXE_postmaster"));
    c.args(["exec", "--config"])
        .arg(&cfg)
        .args(["--", "/bin/sh", "-c", "true"])
        .env_remove("CREDENTIALS_DIRECTORY");
    let out2 = c.output().unwrap();
    assert!(!out2.status.success());
}

#[test]
fn credentials_mode_fetch_loop() {
    let d = common::tmpdir("credfetch");
    let secrets_dir = d.join("secrets");
    std::fs::create_dir_all(&secrets_dir).unwrap();
    let sock = d.join("k.sock");
    let listener = std::os::unix::net::UnixListener::bind(&sock).unwrap();
    let server = std::thread::spawn(move || {
        if let Ok((mut s, _)) = listener.accept() {
            use std::io::Write;
            let _ = s.write_all(b"s3cret");
            let _ = s.shutdown(std::net::Shutdown::Both);
        }
    });
    let cfg = write_config(
        &d,
        &serde_json::json!({
            "mode":"credentials", "credential_keys":["K"], "secrets_dir":secrets_dir,
            "sockets":{"K":{"path":sock, "protocol":"raw", "server_uid":rustix::process::geteuid().as_raw()}}
        }).to_string(),
    );
    let sh = format!(
        "printf %s \"$CREDENTIALS_DIRECTORY\" > '{d}'/creddir.out && cat '{sd}'/K > '{d}'/kcontents.out && find '{sd}/K' -perm 600 -print | grep -q .",
        d = d.display(),
        sd = secrets_dir.display()
    );
    let out = run_exec(&cfg, &sh, &[]);
    if !out.status.success() {
        // Hang guard: a regression that fails before connecting would leave the mock
        // parked in accept() and the join below would hang the whole suite. Nudge the
        // listener with a dummy connection so the thread can finish.
        let _ = std::os::unix::net::UnixStream::connect(&sock);
    }
    server.join().unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        std::fs::read_to_string(d.join("creddir.out")).unwrap(),
        secrets_dir.display().to_string()
    );
    assert_eq!(std::fs::read(d.join("kcontents.out")).unwrap(), b"s3cret");
    // The 0600 check ran inside the service above; after the service
    // exits the sibling monitor removes the plaintext (see the files-mode
    // test for why run_exec returning implies the monitor has exited).
    assert!(
        !secrets_dir.join("K").exists(),
        "the sibling monitor must remove plaintext files on service death"
    );
}

#[test]
fn framed_credentials_reject_incomplete_or_untrusted_responses_before_projection() {
    use std::io::Write as _;
    use std::os::unix::net::{UnixListener, UnixStream};

    const HEADER: &[u8] = b"PMCR\0\0\0\x01";
    let value = b"binary\0credential\n";
    let mut complete = HEADER.to_vec();
    complete.extend_from_slice(&(value.len() as u32).to_be_bytes());
    complete.extend_from_slice(value);
    let mut truncated = complete.clone();
    truncated.pop();
    let uid = rustix::process::geteuid().as_raw();
    for (label, response, expected_uid, success) in [
        ("complete", complete.clone(), uid, true),
        ("truncated", truncated, uid, false),
        ("wrong-uid", complete, uid ^ 1, false),
    ] {
        let dir = common::tmpdir(label);
        let secrets_dir = dir.join("secrets");
        std::fs::create_dir(&secrets_dir).unwrap();
        let socket = dir.join("credential.sock");
        let listener = UnixListener::bind(&socket).unwrap();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let _ = stream.write_all(&response);
        });
        let config = write_config(
            &dir,
            &serde_json::json!({
                "mode":"credentials", "credential_keys":["K"], "secrets_dir":secrets_dir,
                "sockets":{"K":{"path":socket, "protocol":"framed", "server_uid":expected_uid}}
            })
            .to_string(),
        );
        let script = format!("touch '{}/child-ran'; cat \"$K_FILE\"", dir.display());
        let output = run_exec(&config, &script, &[]);
        // Release accept if startup fails before connecting, so a regression cannot hang join.
        let _ = UnixStream::connect(&socket);
        server.join().unwrap();
        assert_eq!(
            output.status.success(),
            success,
            "{label}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(dir.join("child-ran").exists(), success, "{label}");
        if success {
            assert_eq!(output.stdout, value);
        } else {
            assert!(output.stdout.is_empty(), "{label}");
        }
        assert!(
            !secrets_dir.join("K").exists(),
            "{label}: plaintext survived"
        );
    }
}

#[test]
fn files_mode_exec_failure_leaves_only_the_sentinel() {
    // An execvp failure must unwind the plaintext writes — after a failed exec the
    // secrets dir holds ONLY the managed sentinel, never secret files.
    let d = common::tmpdir("files-execfail");
    let secrets_dir = d.join("secrets");
    std::fs::create_dir_all(&secrets_dir).unwrap();
    let env = common::write_env_file(
        &d,
        ".env.production",
        &[
            format!("DOTENV_PUBLIC_KEY_PRODUCTION=\"{}\"", common::test_pk_hex()),
            format!("SECRET=\"{}\"", common::enc("exec-fail-secret")),
        ],
    );
    let keys = common::write_keys_file(&d, "PRODUCTION", &[common::TEST_SK_HEX]);
    let cfg = write_config(
        &d,
        &format!(
            r#"{{"mode":"files","keys":[{{"file":"{}"}}],"env_files":["{}"],"secrets_dir":"{}"}}"#,
            keys.display(),
            env.display(),
            secrets_dir.display()
        ),
    );
    let mut c = Command::new(env!("CARGO_BIN_EXE_postmaster"));
    c.args(["exec", "--config"])
        .arg(&cfg)
        .args(["--", "/nonexistent-pm-binary"])
        .env_remove("SECRET");
    let out = c.output().unwrap();
    assert!(!out.status.success());

    let leftovers: Vec<String> = std::fs::read_dir(&secrets_dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(
        leftovers,
        vec![postmaster::secret_files::MANAGED_SENTINEL.to_string()],
        "only the managed sentinel may survive a failed exec"
    );
}

#[test]
fn files_mode_passthrough_nul_fails_closed_with_cleanup() {
    // A passthrough value containing NUL cannot become an env var — fail closed AND
    // unwind the secret file that was already written for it.
    let d = common::tmpdir("files-ptnul");
    let secrets_dir = d.join("secrets");
    std::fs::create_dir_all(&secrets_dir).unwrap();
    let env = common::write_env_file(
        &d,
        ".env.production",
        &[
            format!("DOTENV_PUBLIC_KEY_PRODUCTION=\"{}\"", common::test_pk_hex()),
            format!("SECRET=\"{}\"", common::enc("before\0after")),
        ],
    );
    let keys = common::write_keys_file(&d, "PRODUCTION", &[common::TEST_SK_HEX]);
    let cfg = write_config(
        &d,
        &format!(
            r#"{{"mode":"files","keys":[{{"file":"{}"}}],"env_files":["{}"],"secrets_dir":"{}","passthrough":["SECRET"]}}"#,
            keys.display(),
            env.display(),
            secrets_dir.display()
        ),
    );
    let out = run_exec(&cfg, "true", &[]);
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("passthrough value contains NUL"),
        "stderr: {stderr}"
    );
    assert!(
        !secrets_dir.join("SECRET").exists(),
        "the written secret file must be unwound on the passthrough-NUL failure"
    );
}

#[test]
fn files_mode_refuses_symlinked_secrets_dir() {
    // A symlinked secrets_dir is a hard error before any plaintext is written — and the
    // link target stays untouched.
    let d = common::tmpdir("files-dirlink");
    let real = d.join("real-secrets");
    std::fs::create_dir_all(&real).unwrap();
    let link = d.join("linked-secrets");
    std::os::unix::fs::symlink(&real, &link).unwrap();
    let env = common::write_env_file(
        &d,
        ".env.production",
        &[
            format!("DOTENV_PUBLIC_KEY_PRODUCTION=\"{}\"", common::test_pk_hex()),
            format!("SECRET=\"{}\"", common::enc("unreachable")),
        ],
    );
    let keys = common::write_keys_file(&d, "PRODUCTION", &[common::TEST_SK_HEX]);
    let cfg = write_config(
        &d,
        &format!(
            r#"{{"mode":"files","keys":[{{"file":"{}"}}],"env_files":["{}"],"secrets_dir":"{}"}}"#,
            keys.display(),
            env.display(),
            link.display()
        ),
    );
    let out = run_exec(&cfg, "true", &[]);
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("symlink"), "stderr: {stderr}");
    assert!(
        std::fs::read_dir(&real).unwrap().next().is_none(),
        "the symlink target must stay untouched"
    );
}
