# Unsafe code

Postmaster deliberately allows `unsafe` at the lint level (documented in
`[lints.rust]` in `Cargo.toml`) because it is a syscall-boundary daemon:
peer-credential checks, anti-debug hardening, signal-mask deferral, the
sibling launch monitor (fork + pidfd/kqueue liveness), and the systemd
socket-activation contract cannot be expressed in safe Rust. Darwin extended
ACL access uses narrow libc bindings as well.
This section documents every approved site.

## Policy

Every `unsafe` block requires:

1. A SAFETY comment at the site covering every UB vector
2. Minimal scope — the smallest possible unsafe block
3. Safe wrappers first — rustix raw syscalls on Linux;
   libc only where the platform's stable ABI *is* libc (Darwin)
4. Documentation in this section (registry entry + page)
5. Tests exercising the mitigation where the platform allows

## Registry

| Location | Platform | Purpose | Page |
|----------|----------|---------|------|
| `launcher.rs` (TerminationGuard: block/block_input/input_pending/restore_mask/Drop) | macOS, Linux | Defer termination across plaintext writes and no-echo input; restore terminal settings before pending signal delivery | [signal-deferral](./signal-deferral.md) |
| `launcher.rs` (fork(2)) | macOS, Linux | Fork the sibling monitor before exec; rustix has no fork wrapper | [monitor](./monitor.md) |
| `monitor.rs` (signal mask/wait ops, pidfd+poll / kqueue, `_exit`/`exit_group`) | macOS, Linux | Sibling monitor: synchronous stop consumption, liveness watch, cleanup attempt on observed exit | [monitor](./monitor.md) |
| `server/protocol.rs` (`peer_euid`) | macOS | Peer credential check via `getpeereid(2)` | [macos-libc-boundary](./macos-libc-boundary.md) |
| `server/process.rs` (`harden_process`) | macOS, release only | `PT_DENY_ATTACH` anti-debug hardening | [macos-libc-boundary](./macos-libc-boundary.md) |
| `secret_files/acl.rs` | macOS | Inspect directory and key-file ACL grants; clear new private-file ACLs | [macos-libc-boundary](./macos-libc-boundary.md#extended-acls) |
| `test_util/pty.rs` | all, test-only | Create and own pseudo-terminal descriptors for input restoration tests | [signal-deferral](./signal-deferral.md#tests) |
| `server/activation.rs` (socket activation) | Linux | Raw `getsockopt` validation before `UnixListener::from_raw_fd` on inherited listeners | [systemd-fd-ownership](./systemd-fd-ownership.md) |
| `watchdog/wire.rs` | macOS, Linux | Read and validate Unix socket peer credentials | [monitor](./monitor.md#independent-watchdog) |
| `watchdog/platform.rs` | macOS, Linux | Adopt peer pidfds on Linux and verify process, boot, and storage identities on macOS | [monitor](./monitor.md#independent-watchdog) |
| `watchdog/systemd.rs` | Linux | Validate and adopt activation descriptors with close-on-exec | [monitor](./monitor.md#independent-watchdog) |
| `watchdog/platform.rs` (tests) | macOS, Linux, test-only | Observe an actual child incarnation and its exit | [monitor](./monitor.md#independent-watchdog) |
| `keys/source.rs`, `keys/env.rs`, `keys/provisioning/mod.rs` (test modules) | all, test-only | `set_var`/`remove_var` (unsafe on edition 2024) | [test-env-mutation](./test-env-mutation.md) |

Note what is NOT in the inventory: `mlockall`, `setrlimit(Core, 0)`, and
`set_dumpable(NotDumpable)` hardening all use **safe** rustix wrappers.

## Adding Unsafe code

1. **Exhaust safe alternatives** — rustix first; is there a safe way at all?
2. **Justify in the platform note** — why this platform has no safe route
3. **Minimize scope** — smallest possible unsafe block
4. **Mitigate all UB vectors** — each one named in the SAFETY comment
5. **Add to this section** — registry entry + a page following this format
6. **Write tests** — verify the mitigations work (or document why untestable)
7. **Get review** — unsafe requires explicit approval

Postmaster decrypts at launch and wipes its key ring and resolved buffers
before `execvp`. A memory-safety bug can expose those buffers or invalidate
cleanup, so each unsafe boundary needs a specific justification.
