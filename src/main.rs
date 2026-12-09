//! Thin binary entry point.
//!
//! The library crate owns CLI dispatch and secret handling so tests can call
//! those paths directly. See `lib.rs` and the submodule contracts.

#[cfg(target_os = "linux")]
mod activation_fds;
#[cfg(target_os = "linux")]
use std::os::fd::{FromRawFd, OwnedFd};

fn main() -> std::process::ExitCode {
    #[cfg(target_os = "linux")]
    if std::env::var_os("LISTEN_FDS").is_some()
        && let Ok(postmaster::Invocation::Serve(args)) = postmaster::parse_args()
        && !args.bind
    {
        return match adopt_inherited_listeners()
            .and_then(|listeners| postmaster::server::run_activated(&args, listeners))
        {
            Ok(()) => std::process::ExitCode::SUCCESS,
            Err(error) => {
                postmaster::server::log(&error);
                std::process::ExitCode::FAILURE
            }
        };
    }
    postmaster::main()
}

#[cfg(target_os = "linux")]
fn adopt_inherited_listeners() -> Result<Vec<OwnedFd>, String> {
    let mut listeners = Vec::new();
    for fd in activation_fds::inherited_range()? {
        // SAFETY: fcntl accepts raw descriptor numbers and checks validity
        // in the kernel without taking ownership.
        let marked = unsafe {
            let flags = libc::fcntl(fd, libc::F_GETFD);
            flags >= 0 && libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC) == 0
        };
        if !marked {
            return Err(format!(
                "fd {fd}: protect inherited systemd socket: {}",
                std::io::Error::last_os_error(),
            ));
        }
        // SAFETY: only the fresh, single-threaded executable adopts these
        // descriptors. Each fd is open, inherited across exec, and adopted once.
        listeners.push(unsafe { OwnedFd::from_raw_fd(fd) });
    }
    Ok(listeners)
}
