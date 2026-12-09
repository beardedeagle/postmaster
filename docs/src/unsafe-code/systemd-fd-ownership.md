# systemd fd ownership (Linux)

On Linux, systemd passes Postmaster its listening sockets as inherited file
descriptors. The command-line binary marks them close-on-exec before it can
spawn a helper and transfers ownership to the daemon. The daemon keeps one
descriptor per listener.

## Location

```text
src/activation_fds.rs — systemd PID and descriptor range (Linux only)
src/main.rs — mark close-on-exec and adopt the original descriptors
src/server.rs — accept owned descriptors from the executable
src/server/activation.rs — verify inherited listeners and duplicate library inputs
```

## Purpose

The `postmaster-credd.socket` unit opens the sockets and the daemon inherits
them as fds `[3, 3+n)`. The executable transfers those descriptors as
`OwnedFd` values. Library calls to `run` and `acquire_listeners` serve
through close-on-exec copies and leave the original descriptors and flags
under the caller's control.

## Why unsafe

Raw `fcntl` checks that each advertised descriptor is open and sets
close-on-exec. The fresh, single-threaded executable owns the descriptors
inherited across exec, so it can wrap each one once with
`OwnedFd::from_raw_fd`. A library call cannot assume ownership of the
advertised numbers. It uses `F_DUPFD_CLOEXEC` and wraps the fresh descriptors
returned by the kernel. Both paths use the same rustix checks for listening
Unix stream sockets and require a unique filesystem address for every
configured credential.

## UB vectors and mitigations

| Vector | Description | Mitigation |
|--------|-------------|------------|
| Wrong fd | An unrelated fd enters the listener set | `LISTEN_PID` must name this process. Both paths check for listening Unix stream sockets and exact path coverage |
| Double ownership | A caller owns an original fd | Only the executable adopts inherited fds at startup. Library calls own fresh descriptors from `F_DUPFD_CLOEXEC` |
| fd leak to child | An open listener is inherited by a helper | The executable sets close-on-exec at adoption and the entry point checks the flags before preflight. Duplication sets close-on-exec atomically |
| Invalid slot | Copying into a missing slot changes the input set | Copies start after the last advertised inherited number |

## Remaining risks

| Risk | Likelihood | Impact |
|------|------------|--------|
| Missing, extra, or duplicate listener addresses | Low | Startup fails closed. The credential daemon maps listeners by bound address |
| Descriptor limit for library callers | Depends on deployment | Library calls that duplicate inherited descriptors need room for the copies |

## Tests

Linux unit tests check descriptor validation, ownership, and close-on-exec.
The packaged Linux integration test fetches a credential from the
socket-activated daemon and verifies that it holds a single close-on-exec
descriptor for the listener. The macOS bind path creates its own sockets.
