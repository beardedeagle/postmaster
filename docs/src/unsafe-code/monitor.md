# Sibling launch monitor

A sibling process watches the service until it exits.
It forwards stop signals, escalates to SIGKILL after a 250 ms grace, and
attempts cleanup after exit, a crash, or `kill -9`. It scrubs projected
environment pairs but retains the launcher's original environment.

## Lifecycle

```mermaid
sequenceDiagram
    participant L as Launcher (parent)
    participant W as Watchdog
    participant M as Monitor (fork-child)
    participant S as Service (exec'd parent)

    L->>L: block stop signals
    opt Enrolled projection
        L->>W: register the opened directory
    end
    L->>L: materialize, wipe ring and resolved buffers
    L->>M: fork()
    Note over M: scrub projected pairs, retain original environment, keep mask blocked
    opt Enrolled projection
        L->>W: register and arm the monitor
    end
    L->>S: restore mask, execvp becomes service
    loop poll tick
        M->>S: liveness (pidfd+poll / kqueue NOTE_EXIT)
        M->>M: stop signal pending? (sigpending then sigwait)
    end
    alt stop signal (TERM/INT/HUP/QUIT)
        M->>S: forward the signal
        Note over M,S: bounded grace (250 ms)
        alt service exits within the grace
            M->>M: attempt plaintext cleanup, exit 0
        else grace expires
            M->>S: SIGKILL
            M->>S: wait for exit
            M->>M: attempt plaintext cleanup, exit 0
        end
    else monitor observes service death (exit, crash, kill -9)
        M->>M: attempt plaintext cleanup, exit 0
    end
```

## Location

```text
src/monitor.rs — the monitor loop, liveness watches, signal ops, exit
src/launcher.rs — the fork(2) site and both TerminationGuard legs (macOS + Linux)
Unsafe blocks: fork(2) (libc, both platforms); rustix `runtime`
  kernel_sigprocmask/kernel_sigwait (Linux); libc pthread_sigmask/
  sigpending/sigwait/kqueue/kevent/_exit (macOS);
  OwnedFd::from_raw_fd (macOS kqueue fd)
```

## Purpose

The sibling monitor forwards stop signals and attempts plaintext cleanup
when it observes service exit. The launcher `fork()`s after validation,
plaintext writes, and zeroization of the key ring and resolved buffers,
before `execvp`. The parent restores its
pre-guard signal mask and execs the service (MainPID unchanged); the
fork-child becomes the monitor: it keeps the four termination signals
blocked for life, consumes them synchronously (sigpending/sigwait — no
handlers anywhere), forwards stops to the service, escalates to SIGKILL
after a 250 ms grace (a single global security policy, deliberately not
configurable), watches liveness (pidfd+poll on Linux, kqueue
`EVFILT_PROC`/`NOTE_EXIT` on macOS, parent-relationship checks plus
`kill(pid, 0)` as fallback), and attempts cleanup before exiting.
For an enrolled projection, the monitor verifies its ownership record
under the lifecycle lock before unlinking. The watchdog can reconcile
files the monitor leaves behind. For a standalone projection, integration
hooks, storage teardown, or startup pruning provide cleanup backstops.

The scrub does not erase the monitor's original process environment.
Private keys supplied through environment variables can remain there for
the monitor's lifetime. Use a non-environment key source to avoid that
exposure. See [Private-key environment variables](../architecture/threat-model.md#private-key-environment-variables).

## Why unsafe

- **`fork(2)` has no rustix wrapper** (a deliberate rustix omission), so
  it is a direct libc call on both platforms. On Linux this is the
  direct libc call used by the legacy exec path. Managed launches also
  verify watchdog socket peers as described below. The Linux monitor's
  signal operations still use rustix.
- **Linux signal masking and synchronous consumption** use rustix's
  experimental runtime API (`kernel_sigprocmask`, `kernel_sigwait`,
  `kernel_sigpending`, `exit_group`) — rustix's experimental, doc-hidden
  API for libc-like runtimes. It is the only rustix route to signal masks
  (there is no `rustix::process::sigprocmask`), and taking it avoids libc
  signal FFI on Linux. Cargo.lock pins the exact rustix; an update that
  changes this unstable API fails the build loudly, never silently. The
  documented hazard class (a libc in the process reserves some signals)
  does not apply: the mask set holds only TERM/INT/HUP/QUIT/PIPE, none of
  which any libc reserves (glibc reserves 32/33).
- **Darwin has no raw-syscall ABI** and no `sigtimedwait` at all, so the
  macOS leg uses libc for `pthread_sigmask`, `sigpending`, `sigwait`,
  `kqueue`/`kevent`, and `_exit` — the same libc-signal family already on
  this boundary, plus kqueue. rustix's `runtime` module does not exist
  off Linux (it is `linux_raw_sys`-typed), and rustix's stable API has no
  signal-mask or sigwait wrappers on any platform.
- `OwnedFd::from_raw_fd` wraps the fresh kqueue fd exactly once.
  Monitor and cleanup diagnostics borrow stderr through rustix's safe stdio
  wrapper and write without allocation or stdio locks.

The child scrubs inherited projected environment buffers in place and
retains their allocations until process exit. The launcher prepares
NUL-terminated file names before the fork so cleanup passes those names
directly to descriptor-relative operations.

rustix 1.x provides
`pidfd_open`/`pidfd_send_signal` (Linux-only) and `poll`. If an event watch is
unavailable, the monitor checks that its expected parent is still the service,
alongside `kill(pid, 0)`. Parent changes report service exit before reaping,
including when exit happens before the watch is initialized. An
`ESRCH` from `pidfd_open`, from `kevent` registration, or from
`kill(pid, 0)` is race-free "definitely gone" and short-circuits to
cleanup (on macOS, xnu drops exited procs from the pid table before they
are reaped, so NOTE_EXIT registration on an already-exited service fails
`ESRCH` — handled as death, not as a fallback trigger).

rustix 1.1.6 exports the experimental API as `runtime_448b8ad740e2a26f`.
The launcher and monitor import it as `runtime`.

## Independent watchdog

The managed launcher and watchdog use native peer credentials in
`src/watchdog/wire.rs`. Linux `SO_PEERCRED` reads into a checked
`ucred` so a PID of zero in another namespace is rejected before
constructing a process identity. Darwin uses `getpeereid` and
`LOCAL_PEERPID` with checked lengths and a positive PID. Received
descriptors are owned once and closed on exec.

In `src/watchdog/platform.rs`, Linux `SO_PEERPIDFD` returns a new
descriptor tied to the authenticated process. Darwin uses public libproc
process information, the kernel boot UUID, and a `kqueue` exit watch.
Buffers match the native types, and return codes and lengths are checked
before use. The Darwin filesystem identifier is copied from the
initialized kernel filesystem metadata. A managed monitor reads a bounded
binary ownership record and checks it against its inherited descriptors
without allocating. It never opens another descriptor to the lock inode
while holding that POSIX lock.

Linux `src/watchdog/systemd.rs` adopts the manager-passed descriptors only
after checking the activation PID, count, names, and descriptor state.
Each adopted descriptor has exactly one Rust owner and is closed on
exec. Generation-specific slot names tie restored payload and process
descriptors to the matching ownership record. The receipt barrier uses a
standard-library pipe and waits for systemd to close its copy of the write
end.

The process-watch test forks with an empty child workload. The child uses
only descriptor close, read, and `_exit`, then the parent reaps it and checks
the watch.

## UB vectors and mitigations

| Vector | Description | Mitigation |
|--------|-------------|------------|
| Fork in a threaded process | The child inherits locked allocator or stdio state | The child wipes projected env pairs without freeing them, uses the native calls documented in `monitor.rs` with prepared names, and exits via `_exit`/`exit_group` |
| Invalid `sigset_t` | Uninitialized set passed to sigwait/sigpending | `KernelSigSet::empty()` (rustix) / `zeroed()` + `sigemptyset` (libc) |
| Blocking sigwait hang | `sigwait` blocks until a set member is pending | Called only after `sigpending` shows a member pending — single-threaded, so nothing else can dequeue it first |
| Mask clobber | Restoring a mask never captured | Linux guard stores `None` on block failure (logged); restore then no-ops |
| Mask leak to the service | Service inheriting blocked termination signals | The parent restores the saved mask before `execvp` (explicit call + `Drop` on early-Err paths); the fork-child's guard is never dropped (`monitor::run` diverges, `_exit` runs no destructors), so the monitor keeps the mask for life |
| Wrong-fd ownership | Closing an fd not owned | `from_raw_fd` wraps a fresh `kqueue()` result exactly once; diagnostics use a safe borrowed stderr wrapper |
| PID reuse | Signals/liveness hitting a recycled PID | pidfd pins the process: `poll` fires at exit (zombie-proof) and `pidfd_send_signal` cannot hit a recycled PID. `ESRCH` anywhere is treated as race-free death. Residual: the macOS stop-forward path uses plain `kill(2)` (Darwin has no pidfd) — a bounded exposure, accepted in the threat model |
| Zombie blindness | `kill(pid, 0)` succeeds on zombies | Event watches report exit; the production polling fallback also observes reparenting before the service is reaped |
| Handler unsoundness | Non-reentrant work in signal context | Eliminated by design — there are no signal handlers; consumption is synchronous in the loop |

## Remaining risks

| Risk | Likelihood | Impact |
|------|------------|--------|
| rustix `runtime` API changes in a future rustix | Low (lockfile-pinned; build fails loudly at update time) | Build breakage, not a runtime defect |
| Monitor dies before the service | Monitor failure or external termination | The watchdog reconciles enrolled storage. Standalone cleanup falls to integration hooks, ramdisk teardown, and next-launch pruning |
| Job-control stop (SIGTSTP) of the monitor's process group | Interactive sessions only | The monitor suspends with the service; cleanup waits for continuation — backstops remain |
| Service unkillable in D-state after SIGKILL | Kernel pathology | The monitor's post-SIGKILL death wait is unbounded by design (abandoning cleanup is worse); the manager's own escalation path still applies |
| Polling fallback without an event watch | pidfd or kqueue unavailable | Cleanup follows the parent change at the polling interval; it does not wait for reaping |

## Tests

Each fork-based `monitor::tests` case runs in an isolated test process so
other tests cannot race native-library initialization with fork callbacks.
The tests fork the real monitor loop in a real fork-child against
real service processes (deterministic; grace/poll injectable; no env
mutation): natural `kill -9` death → cleanup + exit; TERM to the monitor
→ forwarded (service dies by TERM, proving no escalation) → cleanup +
exit; a TERM-ignoring forked service (`SIG_IGN` + `pause`) → SIGKILL only
after the grace → cleanup + exit; env-mode (no fd, empty names) → exit on
service death. The TERM-ignoring child acknowledges readiness through a
pipe after installing `SIG_IGN`; it uses only async-signal-safe calls after
fork. The parent waits for that acknowledgement before starting the monitor.
The exec integration suites
(`tests/exec_check.rs`, `tests/exec_conformance/`) exercise the full
fork+exec path and assert the post-exit cleanup contract.
The forced-poll regression keeps the service unreaped and verifies that its
monitor detects reparenting and removes plaintext before reaping.
