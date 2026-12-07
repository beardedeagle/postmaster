//! Acquire configured listeners and verify inherited systemd sockets before adoption.

#[cfg(target_os = "linux")]
use std::os::fd::{FromRawFd, RawFd};
use std::os::unix::net::UnixListener;
#[cfg(target_os = "linux")]
use std::path::Path;
use std::path::PathBuf;

use super::binding;
use crate::config::Config;

#[cfg(target_os = "linux")]
const SD_LISTEN_FDS_START: RawFd = 3;

#[cfg(target_os = "linux")]
fn sd_listen_fds() -> Result<std::ops::Range<RawFd>, String> {
    let pid_ok = std::env::var("LISTEN_PID")
        .ok()
        .and_then(|v| v.parse::<i32>().ok())
        .and_then(rustix::process::Pid::from_raw)
        .map(|p| p == rustix::process::getpid())
        .unwrap_or(false);
    let n: RawFd = std::env::var("LISTEN_FDS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    if !pid_ok || n <= 0 {
        return Ok(SD_LISTEN_FDS_START..SD_LISTEN_FDS_START);
    }
    let end = SD_LISTEN_FDS_START
        .checked_add(n)
        .ok_or("LISTEN_FDS count overflows")?;
    Ok(SD_LISTEN_FDS_START..end)
}

pub(super) fn prepare_bound_listeners(
    cfg: &Config,
    peer_uids: &std::collections::HashMap<PathBuf, Option<u32>>,
) -> Result<(binding::PendingBind, binding::Listeners), String> {
    binding::prepare_configured(
        cfg.credentials
            .keys()
            .map(|path| (path.as_path(), peer_uids.get(path).copied().flatten()))
            .collect(),
    )
}

/// Bind and listen on all configured credential sockets or adopt activated sockets.
///
/// Each returned listener is paired with its configured path. Call during
/// single-threaded startup, while bind mode may change the umask and cwd.
/// Self-binding commits after every listener is ready and directory custody
/// has been handed off. The daemon also waits for its serving workers before
/// committing.
///
/// # Errors
///
/// Fails if endpoint paths conflict, custody cannot be established, or a
/// listener cannot be bound or adopted. Bind failures before commit trigger
/// rollback and report any recovery that cannot be completed safely.
pub fn acquire_listeners(
    cfg: &Config,
    bind: bool,
    peer_uids: &std::collections::HashMap<PathBuf, Option<u32>>,
) -> Result<Vec<(UnixListener, PathBuf)>, String> {
    if bind {
        let (mut pending, listeners) = prepare_bound_listeners(cfg, peer_uids)?;
        pending.commit()?;
        return Ok(listeners);
    }

    #[cfg(not(target_os = "linux"))]
    {
        Err(
            "socket activation is a systemd contract; on this platform postmaster \
             requires --bind (launchd mode)"
                .into(),
        )
    }

    #[cfg(target_os = "linux")]
    {
        let fds = sd_listen_fds()?;
        if fds.is_empty() {
            return Err("no sockets inherited from systemd (and --bind not given); \
             start via postmaster-credd.socket"
                .into());
        }
        let mut seen: Vec<PathBuf> = Vec::new();
        let mut out = Vec::new();
        for fd in fds {
            validate_inherited_socket(fd)?;
            // SAFETY: the raw getsockopt checks proved fd is an open listening
            // stream socket. Startup is single-threaded, so it cannot close
            // between validation and adoption; systemd transferred its ownership.
            let l = unsafe { UnixListener::from_raw_fd(fd) };
            rustix::io::fcntl_setfd(&l, rustix::io::FdFlags::CLOEXEC)
                .map_err(|e| format!("fd {fd}: FD_CLOEXEC: {e}"))?;
            let path = l
                .local_addr()
                .ok()
                .and_then(|a| a.as_pathname().map(Path::to_path_buf))
                .ok_or_else(|| format!("fd {fd}: inherited socket has no filesystem path"))?;
            if !cfg.credentials.contains_key(&path) {
                // Fail closed: an unmapped socket means config and socket unit
                // have diverged; serving nothing on it would strand a consumer.
                return Err(format!(
                    "{}: inherited socket not present in --config; refusing to start",
                    path.display()
                ));
            }
            seen.push(path.clone());
            out.push((l, path));
        }
        for configured in cfg.credentials.keys() {
            if !seen.contains(configured) {
                return Err(format!(
                    "{}: configured credential has no inherited socket; refusing to start",
                    configured.display()
                ));
            }
        }
        Ok(out)
    }
}

#[cfg(target_os = "linux")]
pub(super) fn validate_inherited_socket(fd: RawFd) -> Result<(), String> {
    for (option, expected) in [
        (libc::SO_DOMAIN, libc::AF_UNIX),
        (libc::SO_TYPE, libc::SOCK_STREAM),
        (libc::SO_ACCEPTCONN, 1),
    ] {
        let mut value: libc::c_int = 0;
        let mut len = size_of_val(&value) as libc::socklen_t;
        // SAFETY: getsockopt accepts an arbitrary raw descriptor and validates it
        // in the kernel; both output pointers reference initialized live storage.
        // No Rust fd owner or borrow is constructed before validity is established.
        let result = unsafe {
            libc::getsockopt(
                fd,
                libc::SOL_SOCKET,
                option,
                std::ptr::from_mut(&mut value).cast(),
                &raw mut len,
            )
        };
        if result != 0 {
            return Err(format!(
                "fd {fd}: inherited socket: {}",
                std::io::Error::last_os_error()
            ));
        }
        if len as usize != size_of_val(&value) || value != expected {
            return Err(format!("fd {fd}: expected a listening Unix stream socket"));
        }
    }
    Ok(())
}
