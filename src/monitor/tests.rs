//! Sibling-monitor lifecycle, signal forwarding, cleanup, and heap-wiping tests.
#![allow(clippy::unwrap_used, clippy::panic)]

use super::*;
use std::fs;
use std::io::Read;
use std::os::fd::AsRawFd;
use std::os::unix::process::ExitStatusExt;
use std::path::Path;
use std::process::Command;

use rustix::process::{WaitOptions, waitpid};

use crate::launcher::TerminationGuard;
use crate::secret_files::{cleanup_written, open_secrets_dir};

/// Keep fork callbacks separate from native-library initialization in other tests.
/// Return true when the current test completed in the isolated child process.
fn run_isolated() -> bool {
    let thread = std::thread::current();
    let name = thread.name().unwrap();
    let args = ["--exact", name, "--nocapture"];
    if std::env::args_os()
        .skip(1)
        .eq(args.map(std::ffi::OsString::from))
    {
        return false;
    }
    let output = Command::new(std::env::current_exe().unwrap())
        .args(args)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "isolated {name}: {}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    true
}

fn tdir(tag: &str) -> crate::test_util::temp_dir::TestDir {
    crate::test_util::temp_dir::TestDir::new(tag)
}

fn spawn_sleeping_service() -> std::process::Child {
    // Nix build environments provide sleep on PATH instead of in a system directory.
    let sleep = ["/bin/sleep", "/usr/bin/sleep"]
        .into_iter()
        .find(|path| Path::new(path).is_file())
        .unwrap_or("sleep");
    Command::new(sleep).arg("30").spawn().unwrap()
}

/// Fork a monitor watching `service_pid`, mirroring the production
/// launcher: the calling thread blocks the stop signals first (the
/// child is born with them blocked — no ready-race between fork and
/// the monitor's own block), the fork-child runs the REAL monitor
/// loop with test-scaled timing, the parent restores its mask and
/// returns the monitor's pid.
fn fork_monitor(
    service_pid: Pid,
    dir: Option<&Path>,
    names: Vec<String>,
    grace: Duration,
    poll_interval: Duration,
) -> Pid {
    let guard = TerminationGuard::block();
    let dir_fd = dir.map(|d| open_secrets_dir(d).unwrap());
    let names: Vec<_> = names
        .into_iter()
        .map(|name| CString::new(name).unwrap())
        .collect();
    // SAFETY: fork(2) in the test process. The child executes only
    // run_inner — documented async-signal-safe discipline: no
    // allocation, no stdio locks, raw syscalls only — and then exits
    // via _exit/exit_group, so the multithreaded test harness's
    // malloc locks and output buffers are never touched in the child.
    match unsafe { libc::fork() } {
        -1 => panic!("fork: {}", std::io::Error::last_os_error()),
        0 => {
            // Never returns (`-> !`), so the guard is never dropped
            // and the mask stays blocked for the monitor's life
            // (run_inner re-asserts it regardless).
            run_inner(
                service_pid,
                dir_fd,
                &names,
                grace,
                poll_interval,
                false,
                None,
            );
        }
        child => {
            guard.restore_mask();
            Pid::from_raw(child).unwrap()
        }
    }
}

/// Reap the monitor, asserting it exits 0 within `timeout`. On
/// timeout the monitor is SIGKILLed and reaped so a regression fails
/// the test instead of hanging the suite.
fn wait_monitor_exit(pid: Pid, timeout: Duration) -> i32 {
    let deadline = Instant::now() + timeout;
    loop {
        match waitpid(Some(pid), WaitOptions::NOHANG).unwrap() {
            Some((_, status)) => {
                if let Some(sig) = status.terminating_signal() {
                    panic!("monitor died by signal {sig}");
                }
                return status.exit_status().unwrap_or(-1);
            }
            None => {
                if Instant::now() >= deadline {
                    let _ = kill_process(pid, Signal::KILL);
                    let _ = waitpid(Some(pid), WaitOptions::empty());
                    panic!("monitor did not exit within {timeout:?}");
                }
                std::thread::sleep(Duration::from_millis(5));
            }
        }
    }
}

fn write_dummies(dir: &Path) -> Vec<String> {
    fs::write(dir.join("A"), b"secret-a").unwrap();
    fs::write(dir.join("B"), b"secret-b").unwrap();
    vec!["A".to_string(), "B".to_string()]
}

/// Reaps a forked/spawned pid on drop (SIGKILL first) so a failed
/// assertion can't leak a stray service process — important for the
/// TERM-ignoring service, which would otherwise outlive the test
/// binary indefinitely.
struct ReapOnDrop(Option<Pid>);

impl Drop for ReapOnDrop {
    fn drop(&mut self) {
        if let Some(pid) = self.0 {
            let _ = kill_process(pid, Signal::KILL);
            let _ = waitpid(Some(pid), WaitOptions::empty());
        }
    }
}

/// Fork a "service" that ignores SIGTERM until SIGKILLed: a
/// fork-child that sets TERM to SIG_IGN and pause()s forever. This
/// exercises the grace → SIGKILL escalation deterministically, unlike
/// a shell `trap` — macOS /bin/sh resets TERM for exec'd commands,
/// so the disposition doesn't survive into `sleep` there. The child
/// acknowledges readiness after installing SIG_IGN, before its pid returns.
fn fork_term_ignoring_service() -> Pid {
    let (mut ready_read, ready_write) = std::io::pipe().unwrap();
    // SAFETY: fork(2) in the test process; the child executes only
    // async-signal-safe calls (close, signal, write, pause, _exit) and
    // never returns into the test harness — no allocation, stdio, or locks.
    match unsafe { libc::fork() } {
        -1 => panic!("fork: {}", std::io::Error::last_os_error()),
        0 => unsafe {
            libc::close(ready_read.as_raw_fd());
            // SAFETY: plain single-threaded signal op on this
            // process; SIG_IGN is the documented ignore-disposition
            // constant. pause(2) suspends until a caught signal
            // arrives; TERM is ignored, so only SIGKILL ends the loop.
            if libc::signal(libc::SIGTERM, libc::SIG_IGN) == libc::SIG_ERR
                || libc::write(ready_write.as_raw_fd(), b"R".as_ptr().cast(), 1) != 1
            {
                libc::_exit(1);
            }
            libc::close(ready_write.as_raw_fd());
            loop {
                libc::pause();
            }
        },
        child => {
            let pid = Pid::from_raw(child).unwrap();
            drop(ready_write);
            if let Err(error) = ready_read.read_exact(&mut [0]) {
                drop(ReapOnDrop(Some(pid)));
                panic!("service readiness: {error}");
            }
            pid
        }
    }
}

/// Service death NOT mediated by the monitor (kill -9 / crash
/// stand-in) must still trigger cleanup and monitor exit.
#[test]
fn natural_service_death_triggers_cleanup_and_monitor_exit() {
    if run_isolated() {
        return;
    }
    let dir = tdir("natural");
    let names = write_dummies(&dir);
    let mut service = spawn_sleeping_service();
    let service_pid = Pid::from_child(&service);
    let mut reap = ReapOnDrop(Some(service_pid));
    let monitor = fork_monitor(
        service_pid,
        Some(&dir),
        names,
        Duration::from_millis(50),
        Duration::from_millis(10),
    );

    assert!(dir.join("A").exists());
    kill_process(service_pid, Signal::KILL).unwrap();
    let status = service.wait().unwrap();
    reap.0 = None;
    assert_eq!(status.signal(), Some(libc::SIGKILL));

    assert_eq!(wait_monitor_exit(monitor, Duration::from_secs(5)), 0);
    assert!(
        !dir.join("A").exists() && !dir.join("B").exists(),
        "monitor must remove the plaintext files on service death"
    );
    let _ = fs::remove_dir_all(&dir);
}

/// A stop signal to the monitor is forwarded to the service; death
/// follows within the grace (no SIGKILL escalation needed), then
/// cleanup runs and the monitor exits 0. The monitor is born with
/// the signal blocked, so the TERM pends until its first tick —
/// no settle sleep is needed.
#[test]
fn stop_signal_is_forwarded_then_grace_then_cleanup() {
    if run_isolated() {
        return;
    }
    let dir = tdir("forward");
    let names = write_dummies(&dir);
    let mut service = spawn_sleeping_service();
    let service_pid = Pid::from_child(&service);
    let mut reap = ReapOnDrop(Some(service_pid));
    let monitor = fork_monitor(
        service_pid,
        Some(&dir),
        names,
        Duration::from_millis(500),
        Duration::from_millis(10),
    );

    kill_process(monitor, Signal::TERM).unwrap();

    assert_eq!(wait_monitor_exit(monitor, Duration::from_secs(5)), 0);
    let status = service.wait().unwrap();
    reap.0 = None;
    assert_eq!(
        status.signal(),
        Some(libc::SIGTERM),
        "the service must die by the forwarded TERM, not by an escalated SIGKILL"
    );
    assert!(
        !dir.join("A").exists() && !dir.join("B").exists(),
        "cleanup must run before the monitor exits"
    );
    let _ = fs::remove_dir_all(&dir);
}

/// A service that ignores SIGTERM is SIGKILLed only after the grace
/// elapses; cleanup still runs and the monitor exits 0.
#[test]
fn term_ignoring_service_is_sigkilled_after_grace() {
    if run_isolated() {
        return;
    }
    let dir = tdir("grace");
    let names = write_dummies(&dir);
    let service_pid = fork_term_ignoring_service();
    let mut reap = ReapOnDrop(Some(service_pid));
    let grace = Duration::from_millis(50);
    let monitor = fork_monitor(
        service_pid,
        Some(&dir),
        names,
        grace,
        Duration::from_millis(10),
    );

    let start = Instant::now();
    kill_process(monitor, Signal::TERM).unwrap();

    assert_eq!(wait_monitor_exit(monitor, Duration::from_secs(5)), 0);
    let Some((_, status)) = waitpid(Some(service_pid), WaitOptions::empty()).unwrap() else {
        panic!("blocking waitpid returned no status");
    };
    reap.0 = None;
    assert_eq!(
        status.terminating_signal(),
        Some(libc::SIGKILL),
        "a TERM-ignoring service must be SIGKILLed"
    );
    assert!(
        start.elapsed() >= grace,
        "SIGKILL must not come before the grace elapses"
    );
    assert!(
        !dir.join("A").exists() && !dir.join("B").exists(),
        "cleanup must run after the SIGKILL path"
    );
    let _ = fs::remove_dir_all(&dir);
}

/// The inherited-heap scrub (threat model): both buffers of an env
/// pair must come back fully wiped.
#[test]
fn wipe_pair_scrubs_both_buffers() {
    const NAME: &str = "SECRET_NAME";
    const VALUE: &str = "s3cr3t-value";
    let (k, v) = wipe_pair(NAME.into(), VALUE.into());
    assert_eq!(k, [0; NAME.len()], "name buffer not wiped");
    assert_eq!(v, [0; VALUE.len()], "value buffer not wiped");
}

/// Uniform semantics (design decision 4): the monitor runs even in
/// env mode — no dir fd, an empty name list, cleanup a no-op — and
/// still exits when the service dies.
#[test]
fn env_mode_monitor_with_no_files_exits_on_service_death() {
    if run_isolated() {
        return;
    }
    let mut service = spawn_sleeping_service();
    let service_pid = Pid::from_child(&service);
    let mut reap = ReapOnDrop(Some(service_pid));
    let monitor = fork_monitor(
        service_pid,
        None,
        Vec::new(),
        Duration::from_millis(50),
        Duration::from_millis(10),
    );

    kill_process(service_pid, Signal::TERM).unwrap();
    let status = service.wait().unwrap();
    reap.0 = None;
    assert_eq!(status.signal(), Some(libc::SIGTERM));

    assert_eq!(wait_monitor_exit(monitor, Duration::from_secs(5)), 0);
}

/// A service that is ALREADY dead when the monitor starts (death
/// observed on the first tick) must still trigger cleanup and an
/// immediate monitor exit — the monitor must never hang waiting on a
/// process that died before it began watching.
#[test]
fn pre_dead_service_triggers_immediate_cleanup_and_exit() {
    if run_isolated() {
        return;
    }
    let dir = tdir("predead");
    let names = write_dummies(&dir);
    let mut service = spawn_sleeping_service();
    let service_pid = Pid::from_child(&service);
    // Kill AND reap before the monitor starts: a zombie still answers
    // kill(pid, 0), so the monitor would correctly see "alive". After
    // the reap the pid is gone (ESRCH); reuse inside the test window
    // is negligible.
    kill_process(service_pid, Signal::KILL).unwrap();
    let status = service.wait().unwrap();
    assert_eq!(status.signal(), Some(libc::SIGKILL));

    let monitor = fork_monitor(
        service_pid,
        Some(&dir),
        names,
        Duration::from_millis(50),
        Duration::from_millis(10),
    );

    assert_eq!(wait_monitor_exit(monitor, Duration::from_secs(5)), 0);
    assert!(
        !dir.join("A").exists() && !dir.join("B").exists(),
        "cleanup must run even when the service died before the monitor started"
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn poll_fallback_cleans_after_parent_exit_before_reaping() {
    if run_isolated() {
        return;
    }
    let dir = tdir("poll-zombie");
    let names = write_dummies(&dir);
    let dir_fd = open_secrets_dir(&dir).unwrap();
    let (mut report_read, report_write) = std::io::pipe().unwrap();
    let (ready_read, ready_write) = std::io::pipe().unwrap();
    // SAFETY: both children only use raw fd/signal/process operations and the
    // monitor's allocation-free liveness and cleanup paths, then exit without unwinding.
    let service_raw = unsafe { libc::fork() };
    match service_raw {
        -1 => panic!("fork: {}", std::io::Error::last_os_error()),
        0 => unsafe {
            libc::close(report_read.as_raw_fd());
            let service_pid = rustix::process::getpid();
            match libc::fork() {
                -1 => exit_process(1),
                0 => {
                    libc::close(ready_read.as_raw_fd());
                    let watch = Watch::Poll {
                        parent: Some(service_pid),
                    };
                    if watch.dead(service_pid)
                        || libc::write(ready_write.as_raw_fd(), b"R".as_ptr().cast(), 1) != 1
                    {
                        exit_process(1);
                    }
                    let deadline = Instant::now() + Duration::from_secs(5);
                    while !watch.dead(service_pid) && Instant::now() < deadline {
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    let status = if watch.dead(service_pid)
                        && matches!(Watch::new(service_pid, true), Watch::Dead)
                    {
                        cleanup_written(&dir_fd, &names);
                        b"D"
                    } else {
                        b"F"
                    };
                    libc::write(report_write.as_raw_fd(), status.as_ptr().cast(), 1);
                    exit_process(0);
                }
                _ => {
                    libc::close(ready_write.as_raw_fd());
                    let mut ready = 0_u8;
                    if libc::read(ready_read.as_raw_fd(), (&raw mut ready).cast(), 1) != 1 {
                        exit_process(1);
                    }
                    exit_process(0);
                }
            }
        },
        _ => {}
    }
    let service_pid = Pid::from_raw(service_raw).unwrap();
    let _reap = ReapOnDrop(Some(service_pid));
    drop(report_write);
    drop(ready_read);
    drop(ready_write);
    let mut report = [0];
    report_read.read_exact(&mut report).unwrap();
    assert_eq!(report, *b"D", "poll fallback must observe exit before reap");
    #[cfg(target_os = "linux")]
    assert!(
        test_kill_process(service_pid).is_ok(),
        "service remains an unreaped zombie"
    );
    assert!(!dir.join("A").exists() && !dir.join("B").exists());
}
