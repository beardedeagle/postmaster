//! Test-only shared utilities (compiled under `#[cfg(test)]` only).

use std::io::{Read as _, Seek as _, SeekFrom};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

pub(crate) mod aad_fixture;
pub(crate) mod pty;
pub(crate) mod temp_dir;

/// Whether `/` is owned by root or the current effective user.
pub(crate) fn root_has_trusted_owner() -> bool {
    use std::os::unix::fs::MetadataExt as _;
    let owner = std::fs::metadata("/").expect("stat filesystem root").uid();
    owner == 0 || owner == rustix::process::geteuid().as_raw()
}

const ENV_CASE: &str = "POSTMASTER_TEST_ENV_CASE";

/// Identify the case selected for the current test subprocess.
pub(crate) fn env_case() -> Option<String> {
    std::env::var(ENV_CASE).ok()
}

/// Run the current test with the specified child environment and a bounded wait.
#[allow(clippy::panic)]
pub(crate) fn run_env_case(case: &str, configure: impl FnOnce(&mut Command)) {
    let thread = std::thread::current();
    let name = thread.name().expect("current test has a name");
    let mut command = Command::new(std::env::current_exe().expect("locate test binary"));
    command
        .env_clear()
        .env(ENV_CASE, case)
        .args(["--exact", name, "--nocapture"])
        .stdin(Stdio::null());
    if let Some(tmpdir) = std::env::var_os("TMPDIR") {
        command.env("TMPDIR", tmpdir);
    }
    configure(&mut command);

    // A file can collect failure details without waiting for a pipe to drain.
    let mut log = tempfile::tempfile().expect("create test subprocess log");
    let mut child = command
        .stdout(log.try_clone().expect("capture test stdout"))
        .stderr(log.try_clone().expect("capture test stderr"))
        .spawn()
        .expect("start test subprocess");
    let status = wait_for_test(&mut child, Duration::from_secs(5)).unwrap_or_else(|| {
        let stopped = child.kill();
        let reaped = wait_for_test(&mut child, Duration::from_secs(1)).is_some();
        panic!("{name} ({case}) timed out (stop: {stopped:?}, reaped: {reaped})");
    });
    if !status.success() {
        log.seek(SeekFrom::Start(0)).expect("rewind test log");
        let mut details = Vec::new();
        log.take(16 * 1024)
            .read_to_end(&mut details)
            .expect("read test log");
        panic!(
            "{name} ({case}) failed: {status}\n{}",
            String::from_utf8_lossy(&details)
        );
    }
}

fn wait_for_test(child: &mut Child, timeout: Duration) -> Option<ExitStatus> {
    let deadline = Instant::now() + timeout;
    loop {
        if let Some(status) = child.try_wait().expect("check test subprocess") {
            return Some(status);
        }
        if Instant::now() >= deadline {
            return None;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
}
