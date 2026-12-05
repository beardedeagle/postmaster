//! Sibling launch monitor — a per-service fork-child that forwards stop
//! signals and attempts plaintext cleanup when it observes service exit.
//! Unlink failures are logged. If the monitor exits first, the watchdog
//! reconciles enrolled storage. Standalone launches rely on integration
//! hooks, storage teardown, or pruning on a subsequent launch.
//!
//! The launcher forks the monitor after validation, plaintext writes, and
//! zeroization of the key ring and resolved values, immediately before `execvp`.
//! The parent restores its
//! pre-guard signal mask and execs the service (MainPID unchanged), and
//! the fork-child becomes the monitor. Cleanup uses the
//! pinned secrets-dir fd (inherited across fork; `CLOEXEC` does not fire
//! because the monitor never execs) and the list of written entry names
//! — in env mode both are empty and cleanup is a no-op, but the monitor
//! still runs (uniform semantics: it forwards stops regardless).
//! The monitor scrubs projected env pairs, but retains the original process
//! environment. Environment-supplied private keys can remain there; filtering
//! the application's environment before exec does not erase the monitor's copy.
//!
//! Signal discipline: the four termination signals ({TERM, INT, HUP,
//! QUIT}) stay *blocked for the monitor's whole life* — the mask is
//! inherited from the launcher's `TerminationGuard` across fork and
//! re-asserted at monitor start — and are consumed synchronously via the
//! `sigpending`/`sigwait` family. No signal handlers exist anywhere in
//! the process.
//! SIGPIPE is additionally blocked so a stderr write to a closed pipe
//! cannot kill the monitor mid-supervision.
//!
//! Loop semantics (one tick = `POLL_INTERVAL`):
//! 1. A pending stop signal is dequeued → forward it to the service →
//!    wait up to `GRACE` (250 ms constant — a single global security
//!    policy, deliberately not configurable) for the service to die →
//!    if still alive, `SIGKILL` → wait for death (unbounded: `SIGKILL`
//!    cannot be blocked or ignored; only a D-state hang can delay it, and
//!    abandoning cleanup is worse) → `cleanup_written` → exit.
//! 2. Otherwise, if the service is dead (liveness watch: pidfd + `poll`
//!    on Linux, kqueue `EVFILT_PROC`/`NOTE_EXIT` on macOS, parent-relationship
//!    checks plus `kill(pid, 0)` as fallback) → `cleanup_written` → exit. This covers natural
//!    exit, `kill -9`, and crashes.
//! 3. Otherwise, sleep one tick. Liveness/stop latency adds to cleanup
//!    latency, never to the grace cap.
//!
//! Fork-child discipline (the soundness contract for `launcher.rs`'s
//! `fork`): the production fork parent is single-threaded at fork time,
//! so between fork and exit the monitor performs one bounded exception
//! and otherwise only the async-signal-safe syscall set. The exception:
//! the inherited `extra` env pairs (plaintext in env mode) are scrubbed
//! first — `wipe_pair` zeroizes in place, then drops (destructors and
//! `free()` in the child) — sound only because no other thread exists to
//! hold a malloc lock; under `cargo test` (multithreaded) test children
//! fork with an empty `extra`, so no child ever frees there. Otherwise:
//! no allocation or stdio locks. Supervision uses signal mask/wait ops,
//! `pidfd_open`/`poll`/`kevent`, `getppid`, `kill`/`pidfd_send_signal`, `unlinkat`,
//! `nanosleep`, raw `write(2)` for diagnostics, and `_exit`/`exit_group`.
//! Managed cleanup also takes the inherited lifecycle lock, reads the fixed
//! ownership record, and verifies the pinned storage and entries with
//! descriptor-relative calls before unlinking. The launcher prepares the
//! names and opens the descriptors before forking.
//! Exit never runs destructors, atexit handlers, or stdio flushes
//! (inherited buffers must not flush twice).

use std::os::fd::{AsFd, OwnedFd};
use std::time::{Duration, Instant};

use rustix::io::Errno;
use rustix::process::{Pid, Signal, kill_process, test_kill_process};
use zeroize::Zeroize;

#[cfg(target_os = "linux")]
use rustix::event::{PollFd, PollFlags, poll};
#[cfg(target_os = "linux")]
use rustix::process::{PidfdFlags, pidfd_open, pidfd_send_signal};
#[cfg(target_os = "linux")]
use rustix::runtime_448b8ad740e2a26f::{self as runtime, KernelSigSet};
#[cfg(target_os = "macos")]
use std::os::fd::{AsRawFd, FromRawFd};

use crate::secret_files::cleanup_written;
use crate::watchdog::Managed;

/// Scrub one inherited env pair in place and return the wiped buffers
/// (threat model: monitor inherited heap). The fork-child monitor
/// inherits the launcher's `extra` env array — plaintext values in env
/// mode and in files-mode passthrough — and `free()` alone would leave
/// those bytes in the monitor's mapped pages for its whole life (the
/// monitor never allocates again, so they would never even be reused).
/// `into_vec` takes ownership of the existing `OsString` buffer with no
/// copy, and `zeroize` wipes it in place before the buffers are freed.
pub(crate) fn wipe_pair(k: std::ffi::OsString, v: std::ffi::OsString) -> (Vec<u8>, Vec<u8>) {
    use std::os::unix::ffi::OsStringExt;
    let mut kb = k.into_vec();
    let mut vb = v.into_vec();
    kb.zeroize();
    vb.zeroize();
    (kb, vb)
}

/// The termination signals the monitor consumes synchronously and
/// forwards to the service. Also blocked across the launcher's
/// plaintext-write window (`TerminationGuard`) and inherited by the
/// monitor across fork.
pub(crate) const STOP_SIGNALS: [Signal; 4] = [Signal::TERM, Signal::INT, Signal::HUP, Signal::QUIT];

/// Grace between forwarding a stop signal and `SIGKILL` escalation:
/// 250 ms, a single global security policy (per-service erosion is
/// unacceptable; the per-unit knob is the service manager's own stop
/// timeout). Injectable in tests via `run_inner`.
pub(crate) const GRACE: Duration = Duration::from_millis(250);

/// Liveness/poll tick. Short is fine: this latency adds to cleanup
/// latency, not to the grace cap.
pub(crate) const POLL_INTERVAL: Duration = Duration::from_millis(25);

/// Zero timeout for non-blocking `poll(2)` liveness checks on the pidfd.
#[cfg(target_os = "linux")]
const ZERO_TIMESPEC: rustix::event::Timespec = rustix::event::Timespec {
    tv_sec: 0,
    tv_nsec: 0,
};

/// Monitor entry point with production timing. Never returns: the
/// monitor exits the process (via `_exit`/`exit_group`) after observing
/// service exit and attempting cleanup. `dir_fd`/`names` are the pinned
/// secrets-dir fd and written entry names from the launcher; both are
/// absent in env mode (cleanup is then a no-op, but the monitor still
/// runs). An enrolled projection uses the inherited ownership capability
/// to authorize cleanup after confirming the exact owner has exited.
pub(crate) fn run<Fd: AsFd>(
    service_pid: Pid,
    dir_fd: Option<Fd>,
    names: Vec<String>,
    managed: Option<&Managed>,
) -> ! {
    run_inner(
        service_pid,
        dir_fd,
        names,
        GRACE,
        POLL_INTERVAL,
        true,
        managed,
    )
}

/// The monitor loop, parameterized for deterministic tests.
fn run_inner<Fd: AsFd>(
    service_pid: Pid,
    dir_fd: Option<Fd>,
    names: Vec<String>,
    grace: Duration,
    poll_interval: Duration,
    service_is_parent: bool,
    managed: Option<&Managed>,
) -> ! {
    block_monitor_signals();
    let set = stop_sigset();
    let watch = Watch::new(service_pid, service_is_parent);
    loop {
        if owner_exited(&watch, service_pid, managed.is_some()) {
            cleanup_and_exit(dir_fd.as_ref(), &names, managed);
        }
        if let Some(sig) = take_pending_stop(&set) {
            // Stop semantics (diverges): forward, bounded grace, SIGKILL
            // escalation, then clean and exit.
            signal_service(&watch, service_pid, sig);
            if !wait_for_death(&watch, service_pid, grace, poll_interval, managed.is_some()) {
                monitor_log("postmaster monitor: grace expired; escalating to SIGKILL");
                signal_service(&watch, service_pid, Signal::KILL);
                while !owner_exited(&watch, service_pid, managed.is_some()) {
                    std::thread::sleep(poll_interval);
                }
            }
            cleanup_and_exit(dir_fd.as_ref(), &names, managed);
        }
        std::thread::sleep(poll_interval);
    }
}

fn owner_exited(watch: &Watch, pid: Pid, managed: bool) -> bool {
    if managed {
        // The launcher is this monitor's original parent. Reparenting
        // proves its exit even when installing or polling a watch failed.
        rustix::process::getppid() != Some(pid) || watch.observed_exit(pid)
    } else {
        watch.dead(pid)
    }
}

/// Wait up to `grace` for the service to die. Returns true when death is
/// confirmed within the grace window.
fn wait_for_death(
    watch: &Watch,
    pid: Pid,
    grace: Duration,
    poll_interval: Duration,
    managed: bool,
) -> bool {
    let deadline = Instant::now() + grace;
    loop {
        if owner_exited(watch, pid, managed) {
            return true;
        }
        let now = Instant::now();
        if now >= deadline {
            return false;
        }
        std::thread::sleep(poll_interval.min(deadline - now));
    }
}

/// Unlink the written plaintext files (fd-relative, best-effort — an
/// already-vanished entry is ignored) and exit the monitor. Never
/// returns.
fn cleanup_and_exit<Fd: AsFd>(
    dir_fd: Option<&Fd>,
    names: &[String],
    managed: Option<&Managed>,
) -> ! {
    if let Some(fd) = dir_fd {
        if let Some(managed) = managed {
            managed.monitor_cleanup(fd, names);
        } else {
            cleanup_written(fd, names);
        }
    } else if !names.is_empty() {
        // Unreachable from the launcher (names are only tracked in fd
        // modes); logged so a future caller regression is visible.
        monitor_log("postmaster monitor: entry names without a directory fd; cannot clean");
    }
    exit_process(0)
}

/// Send `sig` to the service. Delivery errors (e.g. `ESRCH` because the
/// service died first) are ignored — the subsequent death wait settles
/// the outcome either way.
#[cfg(target_os = "linux")]
fn signal_service(watch: &Watch, pid: Pid, sig: Signal) {
    // With a pidfd, signal through it: pidfd_send_signal(2) pins the
    // process and cannot hit a recycled PID — the same PID-reuse
    // rationale that makes pidfd the liveness choice.
    if let Watch::Pidfd(fd) = watch {
        let _ = pidfd_send_signal(fd, sig);
    } else {
        let _ = kill_process(pid, sig);
    }
}

/// Send `sig` to the service (see the Linux leg). Darwin has no pidfd,
/// so forwarding is plain kill(2); the bounded PID-reuse exposure on the
/// macOS stop path is documented in the threat model.
#[cfg(target_os = "macos")]
fn signal_service(_watch: &Watch, pid: Pid, sig: Signal) {
    let _ = kill_process(pid, sig);
}

/// Exit the monitor without running destructors, atexit handlers, or
/// stdio flushes — mandatory in a fork-child (inherited buffers and
/// handlers must not run twice; see module docs).
#[cfg(target_os = "linux")]
fn exit_process(code: i32) -> ! {
    // exit_group(2) ≡ _exit(2): a safe rustix wrapper, no libc FFI.
    runtime::exit_group(code)
}

/// Exit the monitor (see the Linux leg).
#[cfg(target_os = "macos")]
fn exit_process(code: i32) -> ! {
    // SAFETY: _exit(2) is async-signal-safe and callable from any
    // context; it runs no handlers and flushes nothing — exactly the
    // fork-child exit semantics required here.
    unsafe { libc::_exit(code) }
}

/// Best-effort diagnostic to stderr that stays inside the fork-child
/// discipline: a raw write(2) — no allocation, no stdio locks (the fork
/// parent may be multithreaded, e.g. under `cargo test`). SIGPIPE is
/// blocked for the monitor's life, so a closed pipe cannot kill us here.
fn monitor_log(msg: &str) {
    let stderr = rustix::stdio::stderr();
    let _ = rustix::io::write(stderr, msg.as_bytes());
    let _ = rustix::io::write(stderr, b"\n");
}

/// The service liveness watch. Event sources (pidfd `POLLIN`, kqueue
/// `NOTE_EXIT`) fire at process exit — zombie- and PID-reuse-proof,
/// which is why they are the choice. The fallback additionally observes
/// reparenting: the service's death changes the monitor's parent before reaping.
#[cfg(target_os = "linux")]
enum Watch {
    /// pidfd(2) opened at monitor start; the fd pins the process.
    Pidfd(OwnedFd),
    /// Parent-relationship and kill(pid, 0) fallback without pidfd_open.
    Poll { parent: Option<Pid> },
    /// The service was already dead when the monitor started.
    Dead,
}

#[cfg(target_os = "linux")]
impl Watch {
    fn new(pid: Pid, service_is_parent: bool) -> Self {
        if service_is_parent && rustix::process::getppid() != Some(pid) {
            return Self::Dead;
        }
        match pidfd_open(pid, PidfdFlags::empty()) {
            Ok(fd) => Self::Pidfd(fd),
            // ESRCH is race-free "definitely gone" — clean up at once.
            Err(Errno::SRCH) => Self::Dead,
            // ENOSYS (old kernel), EMFILE, …: degrade to polling.
            Err(_) => {
                monitor_log(
                    "postmaster monitor: pidfd_open failed; falling back to kill(pid, 0) polling",
                );
                Self::Poll {
                    parent: service_is_parent.then_some(pid),
                }
            }
        }
    }

    fn dead(&self, pid: Pid) -> bool {
        match self {
            Self::Dead => true,
            Self::Poll { parent } => {
                parent.is_some() && rustix::process::getppid() != *parent
                    || matches!(test_kill_process(pid), Err(Errno::SRCH))
            }
            // Legacy supervision treats POLLERR as loss of supervision too.
            Self::Pidfd(fd) => pidfd_events(fd, PollFlags::IN | PollFlags::ERR),
        }
    }

    fn observed_exit(&self, _pid: Pid) -> bool {
        matches!(self, Self::Pidfd(fd) if pidfd_events(fd, PollFlags::IN))
    }
}

#[cfg(target_os = "linux")]
fn pidfd_events(fd: &OwnedFd, flags: PollFlags) -> bool {
    let mut fds = [PollFd::new(fd, PollFlags::IN)];
    poll(&mut fds, Some(&ZERO_TIMESPEC)).is_ok() && fds[0].revents().intersects(flags)
}

/// The service liveness watch (see the Linux leg).
#[cfg(target_os = "macos")]
enum Watch {
    /// kqueue with `EVFILT_PROC`/`NOTE_EXIT` registered for the service.
    Kqueue(OwnedFd),
    /// Parent-relationship and kill(pid, 0) fallback if kqueue fails.
    Poll { parent: Option<Pid> },
    /// The service was already dead when the monitor started.
    Dead,
}

#[cfg(target_os = "macos")]
impl Watch {
    fn new(pid: Pid, service_is_parent: bool) -> Self {
        if service_is_parent && rustix::process::getppid() != Some(pid) {
            return Self::Dead;
        }
        // ESRCH is race-free "definitely gone" — clean up at once.
        if matches!(test_kill_process(pid), Err(Errno::SRCH)) {
            return Self::Dead;
        }
        // SAFETY: kqueue(2) has no preconditions and returns a fresh
        // queue fd on success. The kevent registration passes valid
        // stack pointers and a well-formed changelist built from
        // constants; a NULL timeout with an empty eventlist cannot block.
        unsafe {
            let kq = libc::kqueue();
            if kq == -1 {
                monitor_log(
                    "postmaster monitor: kqueue failed; falling back to kill(pid, 0) polling",
                );
                return Self::Poll {
                    parent: service_is_parent.then_some(pid),
                };
            }
            let change = libc::kevent {
                ident: pid.as_raw_pid() as usize,
                filter: libc::EVFILT_PROC,
                flags: libc::EV_ADD,
                fflags: libc::NOTE_EXIT,
                data: 0,
                udata: std::ptr::null_mut(),
            };
            if libc::kevent(kq, &change, 1, std::ptr::null_mut(), 0, std::ptr::null()) == -1 {
                // With a changelist-only call, a knote error comes back
                // as the kevent errno. ESRCH means the pid lookup failed
                // because the service already exited (xnu drops exited
                // procs from the pid table before they are reaped) —
                // race-free "definitely gone", same as pidfd_open's ESRCH
                // on Linux, so clean up at once rather than degrading to
                // zombie-blind polling.
                let dead = std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH);
                libc::close(kq);
                if dead {
                    return Self::Dead;
                }
                monitor_log(
                    "postmaster monitor: kevent registration failed; falling back to kill(pid, 0) polling",
                );
                return Self::Poll {
                    parent: service_is_parent.then_some(pid),
                };
            }
            // SAFETY: kq is a fresh, valid fd owned by this process;
            // wrapping it in OwnedFd closes it exactly once at drop.
            Self::Kqueue(OwnedFd::from_raw_fd(kq))
        }
    }

    fn dead(&self, pid: Pid) -> bool {
        match self {
            Self::Dead => true,
            Self::Poll { parent } => {
                parent.is_some() && rustix::process::getppid() != *parent
                    || matches!(test_kill_process(pid), Err(Errno::SRCH))
            }
            Self::Kqueue(kq) => {
                // Defense-in-depth net for any exit the knote misses
                // (xnu attach subtleties): ESRCH is race-free "definitely
                // gone". The registration-time case of this race returns
                // Watch::Dead above instead.
                kqueue_exit(kq, None) || matches!(test_kill_process(pid), Err(Errno::SRCH))
            }
        }
    }

    fn observed_exit(&self, pid: Pid) -> bool {
        matches!(self, Self::Kqueue(kq) if kqueue_exit(kq, Some(pid)))
    }
}

#[cfg(target_os = "macos")]
fn kqueue_exit(kq: &OwnedFd, expected: Option<Pid>) -> bool {
    // SAFETY: The owned queue is valid. The event buffer and timeout live
    // through the syscall, and a zero timeout makes the wait non-blocking.
    unsafe {
        let mut event: libc::kevent = std::mem::zeroed();
        let timeout = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        libc::kevent(kq.as_raw_fd(), std::ptr::null(), 0, &mut event, 1, &timeout) > 0
            && expected.is_none_or(|pid| {
                event.ident == pid.as_raw_pid() as usize
                    && event.filter == libc::EVFILT_PROC
                    && event.fflags & libc::NOTE_EXIT != 0
                    && event.flags & libc::EV_ERROR == 0
            })
    }
}

/// Block the stop signals plus `SIGPIPE` for the monitor's lifetime.
/// The four stop signals are normally already blocked by the launcher's
/// `TerminationGuard` and inherited across fork (blocking again is a
/// no-op); re-asserting keeps the monitor correct when the caller did
/// not pre-block (unit tests). `SIGPIPE` is monitor-local so the raw
/// stderr write in `monitor_log` cannot kill the monitor via a closed
/// pipe. A failure is logged and supervision continues: the inherited
/// mask is the common case, and failing to block cannot strand
/// plaintext by itself.
#[cfg(target_os = "linux")]
fn block_monitor_signals() {
    let mut set = KernelSigSet::empty();
    for sig in STOP_SIGNALS {
        set.insert(sig);
    }
    set.insert(Signal::PIPE);
    // SAFETY: single-threaded fork-child; the set holds only standard
    // signals — none reserved by a libc in the process (glibc reserves
    // 32/33, untouched). Blocking these signals for life breaks no other
    // code's assumptions: the monitor consumes the stop set synchronously
    // and never installs handlers.
    if unsafe { runtime::kernel_sigprocmask(runtime::How::BLOCK, Some(&set)) }.is_err() {
        monitor_log("postmaster monitor: failed to block termination signals");
    }
}

/// Block the stop signals plus `SIGPIPE` (see the Linux leg).
#[cfg(target_os = "macos")]
fn block_monitor_signals() {
    // SAFETY: zeroed sigset_t is a valid empty set representation; all
    // pointers are valid stack locals that outlive the calls; the pthread
    // form is correct in single- and multi-threaded processes.
    unsafe {
        let mut set: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut set);
        for sig in STOP_SIGNALS {
            libc::sigaddset(&mut set, sig.as_raw());
        }
        libc::sigaddset(&mut set, libc::SIGPIPE);
        if libc::pthread_sigmask(libc::SIG_BLOCK, &set, std::ptr::null_mut()) != 0 {
            monitor_log("postmaster monitor: failed to block termination signals");
        }
    }
}

/// The set of signals consumed synchronously by the loop.
#[cfg(target_os = "linux")]
fn stop_sigset() -> KernelSigSet {
    let mut set = KernelSigSet::empty();
    for sig in STOP_SIGNALS {
        set.insert(sig);
    }
    set
}

/// The set of signals consumed synchronously by the loop.
#[cfg(target_os = "macos")]
fn stop_sigset() -> libc::sigset_t {
    // SAFETY: zeroed sigset_t is a valid empty set representation;
    // sigemptyset/sigaddset operate on a valid stack local.
    unsafe {
        let mut set: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut set);
        for sig in STOP_SIGNALS {
            libc::sigaddset(&mut set, sig.as_raw());
        }
        set
    }
}

/// Dequeue a pending stop signal without blocking, if one is pending.
/// The signals are blocked for life, so they pend until consumed here —
/// synchronous consumption, no handlers anywhere. (Darwin has no
/// `sigtimedwait`, so both platforms use the portable
/// sigpending-then-sigwait form on the poll tick; the bounded stop
/// latency — one tick — is the latency the design explicitly budgets.)
#[cfg(target_os = "linux")]
fn take_pending_stop(set: &KernelSigSet) -> Option<Signal> {
    if !STOP_SIGNALS
        .iter()
        .any(|s| runtime::kernel_sigpending().contains(*s))
    {
        return None;
    }
    // SAFETY: a signal from the set IS pending (checked above), so
    // sigwait dequeues and returns immediately; the set holds only
    // standard non-reserved signals; single-threaded here.
    unsafe { runtime::kernel_sigwait(set) }.ok()
}

/// Dequeue a pending stop signal without blocking (see the Linux leg).
#[cfg(target_os = "macos")]
fn take_pending_stop(set: &libc::sigset_t) -> Option<Signal> {
    // SAFETY: zeroed sigset_t is valid and sigpending fills it; sigwait
    // is called only when a set member is pending, so it returns
    // immediately; all pointers are valid stack locals.
    unsafe {
        let mut pending: libc::sigset_t = std::mem::zeroed();
        if libc::sigpending(&mut pending) != 0 {
            return None;
        }
        if !STOP_SIGNALS
            .iter()
            .any(|s| libc::sigismember(&pending, s.as_raw()) == 1)
        {
            return None;
        }
        let mut got: libc::c_int = 0;
        if libc::sigwait(set, &mut got) != 0 {
            return None;
        }
        Signal::from_named_raw(got)
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
compile_error!("postmaster's sibling monitor supports Linux and macOS only");

// Keep monitor tests in a child module with access to the private implementation.
#[cfg(test)]
mod tests;
