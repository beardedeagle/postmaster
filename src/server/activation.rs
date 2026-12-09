//! Acquire configured listeners and verify inherited systemd sockets.

#[cfg(target_os = "linux")]
use std::collections::HashSet;
use std::os::fd::OwnedFd;
#[cfg(target_os = "linux")]
use std::os::fd::{AsRawFd, FromRawFd, RawFd};
use std::os::unix::net::UnixListener;
#[cfg(target_os = "linux")]
use std::path::Path;
use std::path::PathBuf;

use super::binding;
use crate::config::Config;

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

/// Bind and listen on all configured credential sockets or duplicate activated sockets.
///
/// Each returned listener is paired with its configured path. Call during
/// single-threaded startup, while bind mode may change the umask and cwd.
/// Self-binding commits after every listener is ready and directory custody
/// has been handed off. The daemon also waits for its serving workers before
/// committing.
/// Activated listeners are close-on-exec copies. This function leaves the
/// original descriptors and their flags to the caller.
///
/// # Errors
///
/// Fails if endpoint paths conflict, custody cannot be established, or a
/// listener cannot be bound or verified. Bind failures before commit trigger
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
    prepare_activated_listeners(cfg, None)
}

#[cfg(not(target_os = "linux"))]
pub(super) fn prepare_activated_listeners(
    _: &Config,
    _: Option<Vec<OwnedFd>>,
) -> Result<binding::Listeners, String> {
    Err(
        "socket activation is a systemd contract; on this platform postmaster \
         requires --bind (launchd mode)"
            .into(),
    )
}

#[cfg(target_os = "linux")]
pub(super) fn prepare_activated_listeners(
    cfg: &Config,
    originals: Option<Vec<OwnedFd>>,
) -> Result<binding::Listeners, String> {
    if let Some(originals) = originals {
        return match_activated_listeners(
            cfg,
            originals.into_iter().map(|fd| Ok((fd.as_raw_fd(), fd))),
        );
    }
    let fds = crate::activation_fds::inherited_range()?;
    let first_copy = fds.end;
    match_activated_listeners(
        cfg,
        fds.map(|fd| duplicate_inherited_fd(fd, first_copy).map(|copy| (fd, copy))),
    )
}

#[cfg(target_os = "linux")]
fn match_activated_listeners(
    cfg: &Config,
    fds: impl Iterator<Item = Result<(RawFd, OwnedFd), String>>,
) -> Result<binding::Listeners, String> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for fd in fds {
        let (number, socket) = fd?;
        let listener = validate_inherited_socket(number, socket)?;
        let path = listener
            .local_addr()
            .ok()
            .and_then(|a| a.as_pathname().map(Path::to_path_buf))
            .ok_or_else(|| format!("fd {number}: inherited socket has no filesystem path"))?;
        if !cfg.credentials.contains_key(&path) {
            // An unmapped socket means the configuration and socket unit disagree.
            return Err(format!(
                "{}: inherited socket not present in --config; refusing to start",
                path.display()
            ));
        }
        if !seen.insert(path.clone()) {
            return Err(format!(
                "{}: duplicate inherited socket path; refusing to start",
                path.display()
            ));
        }
        out.push((listener, path));
    }
    if out.is_empty() {
        return Err("no sockets inherited from systemd (and --bind not given); \
             start via postmaster-credd.socket"
            .into());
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

#[cfg(target_os = "linux")]
pub(super) fn duplicate_inherited_fd(fd: RawFd, first_copy: RawFd) -> Result<OwnedFd, String> {
    // SAFETY: fcntl validates the raw fd and returns a fresh descriptor.
    // Keeping copies above the inherited range leaves any invalid slot vacant.
    let copy = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, first_copy) };
    if copy < 0 {
        return Err(format!(
            "fd {fd}: duplicate inherited socket: {}",
            std::io::Error::last_os_error()
        ));
    }
    // SAFETY: the successful duplication gave this call exclusive ownership.
    Ok(unsafe { OwnedFd::from_raw_fd(copy) })
}

#[cfg(target_os = "linux")]
pub(super) fn validate_inherited_socket(
    fd: RawFd,
    socket: OwnedFd,
) -> Result<UnixListener, String> {
    use rustix::net::{AddressFamily, SocketType, sockopt};

    let validate = || -> rustix::io::Result<bool> {
        Ok(sockopt::socket_domain(&socket)? == AddressFamily::UNIX
            && sockopt::socket_type(&socket)? == SocketType::STREAM
            && sockopt::socket_acceptconn(&socket)?)
    };
    match validate() {
        Ok(true) => Ok(UnixListener::from(socket)),
        Ok(false) => Err(format!("fd {fd}: expected a listening Unix stream socket")),
        Err(e) => Err(format!("fd {fd}: inherited socket: {e}")),
    }
}
