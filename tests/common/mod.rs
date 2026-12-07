//! Shared test support: builds dotenvx-compatible fixtures OFFLINE using
//! the same `ecies` crate postmaster decrypts with. Wire compatibility
//! with the published dotenvx CLI is pinned separately by the repo's
//! fixture verification (README); these helpers guard OUR semantics.
#![allow(dead_code, clippy::unwrap_used, clippy::panic, missing_docs)]

#[path = "../../src/test_util/aad_fixture.rs"]
pub mod aad_fixture;
#[path = "../../src/test_util/temp_dir.rs"]
pub mod temp_dir;

use std::ffi::OsString;
use std::fs;
use std::io::{self, Read};
use std::os::fd::AsFd;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;

/// Fixed, committed TEST key — never use outside tests.
pub const TEST_SK_HEX: &str = "1111111111111111111111111111111111111111111111111111111111111111";

pub fn test_pk_hex() -> String {
    let sk_bytes = hex::decode(TEST_SK_HEX).unwrap();
    let sk = ecies::SecretKey::parse_slice(&sk_bytes).unwrap();
    let pk = ecies::PublicKey::from_secret_key(&sk);
    hex::encode(pk.serialize_compressed())
}

/// Encrypt a value exactly as `dotenvx set` does: ECIES to the public key,
/// base64, `encrypted:` prefix.
pub fn enc(value: &str) -> String {
    let pk = hex::decode(test_pk_hex()).unwrap();
    let ct = ecies::encrypt(&pk, value.as_bytes()).unwrap();
    format!("encrypted:{}", BASE64.encode(ct))
}

pub fn tmpdir(tag: &str) -> temp_dir::TestDir {
    temp_dir::TestDir::new(tag)
}

/// Collect both pipes under one deadline, even if a descendant holds one open.
pub fn bounded_output(mut command: Command) -> Output {
    let mut child = command
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    match capture_output(&mut child, Instant::now() + Duration::from_secs(5)) {
        Ok(output) => output,
        Err(error) => {
            child.kill().expect("stop child after failed capture");
            let deadline = Instant::now() + Duration::from_secs(1);
            while child.try_wait().expect("reap stopped child").is_none() {
                assert!(
                    Instant::now() < deadline,
                    "{error}; stopped child did not exit"
                );
                std::thread::sleep(Duration::from_millis(5));
            }
            panic!("{error}");
        }
    }
}

pub fn capture_output(child: &mut Child, deadline: Instant) -> io::Result<Output> {
    use rustix::fs::{OFlags, fcntl_getfl, fcntl_setfl};

    fn nonblocking(pipe: impl AsFd) -> io::Result<()> {
        fcntl_setfl(&pipe, fcntl_getfl(&pipe)? | OFlags::NONBLOCK)?;
        Ok(())
    }

    let mut stdout = child.stdout.take();
    let mut stderr = child.stderr.take();
    if let Some(pipe) = &stdout {
        nonblocking(pipe)?;
    }
    if let Some(pipe) = &stderr {
        nonblocking(pipe)?;
    }
    let mut out = Vec::new();
    let mut err = Vec::new();
    while Instant::now() < deadline {
        let read_out = drain(&mut stdout, &mut out)?;
        let read_err = drain(&mut stderr, &mut err)?;
        if let Some(status) = child.try_wait()?
            && stdout.is_none()
            && stderr.is_none()
        {
            return Ok(Output {
                status,
                stdout: out,
                stderr: err,
            });
        }
        if !read_out && !read_err {
            std::thread::sleep(Duration::from_millis(5));
        }
    }
    Err(io::Error::new(
        io::ErrorKind::TimedOut,
        "command output timed out",
    ))
}

fn drain(pipe: &mut Option<impl Read>, collected: &mut Vec<u8>) -> io::Result<bool> {
    let Some(reader) = pipe else {
        return Ok(false);
    };
    let mut buffer = [0; 8192];
    match reader.read(&mut buffer) {
        Ok(0) => *pipe = None,
        Ok(count) if collected.len() + count <= 1024 * 1024 => {
            collected.extend_from_slice(&buffer[..count]);
        }
        Ok(_) => return Err(io::Error::other("command output exceeds its size limit")),
        Err(e)
            if matches!(
                e.kind(),
                io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
            ) =>
        {
            return Ok(false);
        }
        Err(e) => return Err(e),
    }
    Ok(true)
}

/// Prefer system tools while retaining tools from the runner's Nix profile or shell.
pub fn system_tool_path() -> OsString {
    let inherited = std::env::var_os("PATH").unwrap_or_default();
    let system = ["/usr/bin", "/bin", "/run/current-system/sw/bin"];
    std::env::join_paths(
        system
            .into_iter()
            .map(PathBuf::from)
            .chain(std::env::split_paths(&inherited).filter(|path| path.is_absolute())),
    )
    .unwrap()
}

pub fn write_env_file(dir: &Path, name: &str, lines: &[String]) -> PathBuf {
    let p = dir.join(name);
    fs::write(&p, format!("{}\n", lines.join("\n"))).unwrap();
    p
}

/// `.env.keys`-shaped file: env_suffix "" ⇒ DOTENV_PRIVATE_KEY,
/// "PRODUCTION" ⇒ DOTENV_PRIVATE_KEY_PRODUCTION. Values comma-joined
/// (rotation convention).
pub fn write_keys_file(dir: &Path, env_suffix: &str, sk_hexes: &[&str]) -> PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let var = if env_suffix.is_empty() {
        "DOTENV_PRIVATE_KEY".to_string()
    } else {
        format!("DOTENV_PRIVATE_KEY_{env_suffix}")
    };
    let p = dir.join(".env.keys");
    fs::write(&p, format!("{var}=\"{}\"\n", sk_hexes.join(","))).unwrap();
    // Match the owner-only permissions required by KeyRing::load.
    fs::set_permissions(&p, fs::Permissions::from_mode(0o600)).unwrap();
    p
}
