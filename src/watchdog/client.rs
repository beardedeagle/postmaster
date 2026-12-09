//! Launcher-side admission and scoped access to the registered generation.

use std::ffi::CString;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use rustix::io::Errno;

use super::model::{Admission, Phase};
use super::platform::Identity;
use super::store::{Control, ENROLLED, Gate};
use super::{Reply, Request, wire};

const RETRY: Duration = Duration::from_millis(25);
const ADMISSION_TIMEOUT: Duration = Duration::from_secs(3);

/// The launcher and its forked monitor own one registered generation.
pub(crate) struct Managed {
    socket: PathBuf,
    admission: Admission,
    owner: Identity,
    generation: u64,
    control: Control,
}

impl Managed {
    /// Register the opened output directory before resolving or writing plaintext.
    ///
    /// # Errors
    ///
    /// Returns an error if no trusted watchdog grants valid control capabilities.
    pub(crate) fn begin(socket: &Path, digest: [u8; 32], fd: impl AsFd) -> Result<Self, String> {
        let (hello, _) = retry(socket, &Request::Hello { digest }, &[], 0)?;
        let Reply::Hello { epoch, revision } = hello else {
            return Err("watchdog returned an unexpected greeting".into());
        };
        let mut attempt = [0; 16];
        getrandom::fill(&mut attempt).map_err(|e| format!("watchdog attempt identity: {e}"))?;
        let admission = Admission {
            epoch,
            revision,
            attempt,
        };
        let owner = Identity::read(rustix::process::getpid().as_raw_pid().cast_unsigned())?
            .ok_or("watchdog cannot establish launcher identity")?;
        let (reply, fds) = retry(
            socket,
            &Request::Begin { admission, digest },
            &[fd.as_fd()],
            2,
        )?;
        let Reply::Grant { generation } = reply else {
            return Err("watchdog did not grant publication".into());
        };
        let [dir, gate] =
            <[OwnedFd; 2]>::try_from(fds).map_err(|_| "invalid watchdog grant descriptors")?;
        let managed = Self {
            socket: socket.to_path_buf(),
            admission,
            owner,
            generation,
            control: Control::adopt(dir, gate, rustix::process::geteuid().as_raw())?,
        };
        managed.publish(fd, || Ok(()))?;
        Ok(managed)
    }

    /// Hold publication authority only for the caller's filesystem operation.
    ///
    /// # Errors
    ///
    /// Fails if the current generation, phase or storage cannot be verified.
    pub(crate) fn publish<T>(
        &self,
        fd: impl AsFd,
        write: impl FnOnce() -> Result<T, String>,
    ) -> Result<T, String> {
        let gate = self.lock()?;
        if self.verify(&gate, fd).map_err(custody)? != Phase::Preparing {
            return Err("watchdog no longer authorizes publication".into());
        }
        write()
    }

    /// Confirm independent cleanup coverage before replacing the launcher with the application.
    ///
    /// # Errors
    ///
    /// Fails if the watchdog cannot authenticate and arm the registered monitor.
    pub(crate) fn arm(&self, fd: impl AsFd, monitor: u32) -> Result<(), String> {
        let (reply, _) = retry(
            &self.socket,
            &Request::Ready {
                admission: self.admission,
                generation: self.generation,
                monitor,
            },
            &[fd.as_fd()],
            0,
        )?;
        if reply != Reply::Armed {
            return Err("watchdog did not arm this launch".into());
        }
        Ok(())
    }

    /// Clean this generation after an irreversible no-exec decision and notify the watchdog.
    ///
    /// # Errors
    ///
    /// Reports a refused or unavailable abort and errors encountered during local cleanup.
    pub(crate) fn abort(&self, fd: impl AsFd, names: &[String]) -> Result<(), String> {
        let fd = fd.as_fd();
        let local = (|| {
            let gate = self.lock()?;
            if matches!(
                self.verify(&gate, fd).map_err(custody)?,
                Phase::Preparing | Phase::Armed
            ) {
                gate.cleanup_names(fd, names.iter().map(String::as_str))
                    .map_err(custody)?;
            }
            Ok(())
        })();
        let notice = retry(
            &self.socket,
            &Request::Abort {
                admission: self.admission,
                generation: self.generation,
            },
            &[fd],
            0,
        )
        .and_then(|(reply, _)| {
            if reply == Reply::Closed {
                Ok(())
            } else {
                Err("watchdog returned an unexpected abort result".into())
            }
        });
        match (local, notice) {
            (Err(cleanup), Err(abort)) => Err(format!("{cleanup}; {abort}")),
            (Err(e), _) | (_, Err(e)) => Err(e),
            _ => Ok(()),
        }
    }

    /// Attempt generation-scoped cleanup after verified owner death, without allocating.
    pub(crate) fn monitor_cleanup(&self, fd: impl AsFd, names: &[CString]) {
        let fd = fd.as_fd();
        let result = (|| {
            let gate = self.control.lock()?;
            match self.verify(&gate, fd)? {
                Phase::Preparing | Phase::Armed | Phase::ReapDead | Phase::ReapAborted => {
                    gate.cleanup_names(fd, names.iter().map(CString::as_c_str))
                }
                Phase::Idle => Ok(()),
            }
        })();
        if let Err(error) = result
            && error != Errno::STALE
        {
            let _ = rustix::io::write(
                rustix::stdio::stderr(),
                b"postmaster monitor: watchdog cleanup deferred to the independent watchdog\n",
            );
        }
    }

    fn lock(&self) -> Result<Gate<'_>, String> {
        let deadline = Instant::now() + ADMISSION_TIMEOUT;
        loop {
            match self.control.lock() {
                Err(Errno::AGAIN) if Instant::now() < deadline => std::thread::sleep(RETRY),
                result => return result.map_err(custody),
            }
        }
    }

    fn verify(&self, gate: &Gate<'_>, fd: impl AsFd) -> Result<Phase, Errno> {
        let record = gate.read()?;
        let run = record
            .active()
            .filter(|launch| {
                launch.owner == self.owner
                    && launch.generation == self.generation
                    && launch.admission == self.admission
            })
            .ok_or(Errno::STALE)?;
        gate.verify_payload(fd, record, run.storage)?;
        Ok(record.phase)
    }
}

fn custody(error: Errno) -> String {
    format!("watchdog cannot authorize this generation: {error}")
}

/// Reject an enrolled directory when a caller uses the standalone file-management path.
///
/// # Errors
///
/// Fails if an enrollment entry exists or its absence cannot be verified.
pub(crate) fn require_legacy(fd: impl AsFd) -> Result<(), String> {
    match rustix::fs::statat(fd, ENROLLED, rustix::fs::AtFlags::SYMLINK_NOFOLLOW) {
        Err(Errno::NOENT) => Ok(()),
        Ok(_) => {
            Err("watchdog-enrolled secrets directory requires managed cleanup or launch".into())
        }
        Err(e) => Err(format!("watchdog enrollment lookup: {e}")),
    }
}

/// Ask the independent watchdog to reconcile a stopped managed generation.
///
/// # Errors
///
/// Fails when cleanup is unavailable, refused, or blocked by a live owner.
pub(crate) fn request_cleanup(socket: &Path, digest: [u8; 32]) -> Result<(), String> {
    let (reply, _) = retry(socket, &Request::Cleanup { digest }, &[], 0)?;
    if reply != Reply::Closed {
        return Err("watchdog returned an unexpected cleanup result".into());
    }
    Ok(())
}

fn retry(
    socket: &Path,
    request: &Request,
    fds: &[BorrowedFd<'_>],
    expected: usize,
) -> Result<(Reply, Vec<OwnedFd>), String> {
    let deadline = Instant::now() + ADMISSION_TIMEOUT;
    loop {
        match exchange(socket, request, fds) {
            Err(_) if Instant::now() < deadline => std::thread::sleep(RETRY),
            Err(e) => return Err(e),
            Ok((Reply::Rejected { message }, received)) if received.is_empty() => {
                return Err(format!("watchdog: {message}"));
            }
            Ok((Reply::Busy, received)) if received.is_empty() && Instant::now() < deadline => {
                std::thread::sleep(RETRY);
            }
            Ok((Reply::Busy, _)) => return Err("watchdog lifecycle gate is busy".into()),
            Ok((reply, received)) if received.len() == expected => return Ok((reply, received)),
            Ok(_) => return Err("unexpected watchdog reply capabilities".into()),
        }
    }
}

fn exchange(
    socket: &Path,
    request: &Request,
    fds: &[BorrowedFd<'_>],
) -> Result<(Reply, Vec<OwnedFd>), String> {
    use rustix::net::{AddressFamily, SocketAddrUnix, SocketType, connect};
    let path = SocketAddrUnix::new(socket).map_err(|e| format!("watchdog socket path: {e}"))?;
    #[cfg(target_os = "linux")]
    let stream = UnixStream::from(
        rustix::net::socket_with(
            AddressFamily::UNIX,
            SocketType::STREAM,
            rustix::net::SocketFlags::CLOEXEC | rustix::net::SocketFlags::NONBLOCK,
            None,
        )
        .map_err(|e| format!("watchdog socket: {e}"))?,
    );
    #[cfg(target_os = "macos")]
    let stream = {
        let fd = rustix::net::socket(AddressFamily::UNIX, SocketType::STREAM, None)
            .map_err(|e| format!("watchdog socket: {e}"))?;
        rustix::io::fcntl_setfd(&fd, rustix::io::FdFlags::CLOEXEC)
            .map_err(|e| format!("watchdog socket inheritance: {e}"))?;
        let stream = UnixStream::from(fd);
        stream
            .set_nonblocking(true)
            .map_err(|e| format!("watchdog stream: {e}"))?;
        stream
    };
    connect(&stream, &path).map_err(|e| format!("watchdog connect: {e}"))?;
    let (uid, _) = wire::peer(&stream)?;
    if uid != rustix::process::geteuid().as_raw() {
        return Err("unexpected watchdog server UID".into());
    }
    wire::send(&stream, request, fds)?;
    wire::recv(&stream)
}
