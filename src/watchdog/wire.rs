//! One bounded request or reply per direction on a watchdog connection.

use std::io::{Cursor, IoSlice, IoSliceMut};
use std::mem::{MaybeUninit, size_of};
use std::net::Shutdown;
use std::os::fd::{AsRawFd, BorrowedFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::time::{Duration, Instant};

use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::io::Errno;
use rustix::net::{
    RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, ReturnFlags, SendAncillaryBuffer,
    SendAncillaryMessage, SendFlags, recvmsg, sendmsg,
};
use serde::Serialize;
use serde::de::DeserializeOwned;

const MAGIC: &[u8; 8] = b"PMWD\0\0\0\x01";
const HEADER: usize = MAGIC.len() + size_of::<u32>();
const MAX_FRAME: usize = 4096;
const MAX_RIGHTS: usize = 3;
const IO_LIMIT: Duration = Duration::from_secs(2);

/// Send one versioned, length-prefixed JSON frame and finish this direction of the stream.
///
/// # Errors
/// Fails if serialization exceeds the frame limit, too many descriptors are
/// supplied, or the frame cannot be sent and finished within the I/O deadline.
pub(super) fn send<T: Serialize>(
    stream: &UnixStream,
    message: &T,
    fds: &[BorrowedFd<'_>],
) -> Result<(), String> {
    if fds.len() > MAX_RIGHTS {
        return Err("too many watchdog descriptors".into());
    }
    let mut frame = [0; HEADER + MAX_FRAME];
    let mut writer = Cursor::new(&mut frame[HEADER..]);
    serde_json::to_writer(&mut writer, message)
        .map_err(|_| "cannot serialize bounded watchdog frame")?;
    let len = u32::try_from(writer.position()).map_err(|_| "watchdog frame is too large")?;
    frame[..MAGIC.len()].copy_from_slice(MAGIC);
    frame[MAGIC.len()..HEADER].copy_from_slice(&len.to_be_bytes());
    let frame = &frame[..HEADER + len as usize];

    #[cfg(target_os = "macos")]
    rustix::net::sockopt::set_socket_nosigpipe(stream, true)
        .map_err(|e| format!("cannot suppress watchdog SIGPIPE: {e}"))?;
    #[cfg(target_os = "macos")]
    let flags = SendFlags::DONTWAIT;
    #[cfg(target_os = "linux")]
    let flags = SendFlags::DONTWAIT | SendFlags::NOSIGNAL;

    let deadline = Instant::now() + IO_LIMIT;
    let mut offset = 0;
    while offset < frame.len() {
        let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(MAX_RIGHTS))];
        let mut ancillary = SendAncillaryBuffer::new(&mut space);
        // SCM_RIGHTS travels with the first byte, even when sendmsg writes only part of the frame.
        if offset == 0 && !fds.is_empty() && !ancillary.push(SendAncillaryMessage::ScmRights(fds)) {
            return Err("cannot attach watchdog descriptors".into());
        }
        let written = socket_io(stream, PollFlags::OUT, deadline, || {
            sendmsg(
                stream,
                &[IoSlice::new(&frame[offset..])],
                &mut ancillary,
                flags,
            )
        })?;
        if written == 0 {
            return Err("watchdog socket made no write progress".into());
        }
        offset += written;
    }
    stream
        .shutdown(Shutdown::Write)
        .map_err(|e| format!("cannot finish watchdog frame: {e}"))
}

/// Receive one bounded frame and take ownership of its close-on-exec descriptors.
///
/// Use on a fresh stream with only default ancillary reception. On macOS the
/// receiver must be single-threaded because the kernel delivers rights before
/// their close-on-exec flags can be set.
///
/// # Errors
/// Fails on socket errors or timeout, malformed or incomplete frames, trailing
/// data, and excess, unexpected, or truncated ancillary data.
pub(super) fn recv<T: DeserializeOwned>(stream: &UnixStream) -> Result<(T, Vec<OwnedFd>), String> {
    let deadline = Instant::now() + IO_LIMIT;
    let mut fds = Vec::new();
    let mut header = [0; HEADER];
    recv_exact(stream, &mut header, &mut fds, true, deadline)?;
    let Some((magic, length)) = header.split_last_chunk::<{ size_of::<u32>() }>() else {
        return Err("invalid watchdog frame header".into());
    };
    if magic != MAGIC {
        return Err("unknown watchdog protocol version".into());
    }
    let len = u32::from_be_bytes(*length) as usize;
    if len == 0 || len > MAX_FRAME {
        return Err("invalid watchdog frame length".into());
    }
    let mut frame = [0; MAX_FRAME];
    recv_exact(stream, &mut frame[..len], &mut fds, false, deadline)?;
    if recv_chunk(stream, &mut [0], &mut fds, false, deadline)? != 0 {
        return Err("trailing watchdog frame data".into());
    }
    let value = serde_json::from_slice(&frame[..len]).map_err(|_| "invalid watchdog frame")?;
    Ok((value, fds))
}

fn recv_exact(
    stream: &UnixStream,
    bytes: &mut [u8],
    fds: &mut Vec<OwnedFd>,
    mut allow_rights: bool,
    deadline: Instant,
) -> Result<(), String> {
    let mut offset = 0;
    while offset < bytes.len() {
        let n = recv_chunk(stream, &mut bytes[offset..], fds, allow_rights, deadline)?;
        if n == 0 {
            return Err("incomplete watchdog frame".into());
        }
        offset += n;
        allow_rights = false;
    }
    Ok(())
}

fn recv_chunk(
    stream: &UnixStream,
    bytes: &mut [u8],
    fds: &mut Vec<OwnedFd>,
    allow_rights: bool,
    deadline: Instant,
) -> Result<usize, String> {
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(MAX_RIGHTS))];
    let mut ancillary = RecvAncillaryBuffer::new(&mut space);
    let mut iov = [IoSliceMut::new(bytes)];
    #[cfg(target_os = "macos")]
    let flags = RecvFlags::DONTWAIT;
    #[cfg(target_os = "linux")]
    let flags = RecvFlags::DONTWAIT | RecvFlags::CMSG_CLOEXEC;
    let result = socket_io(stream, PollFlags::IN, deadline, || {
        recvmsg(stream, &mut iov, &mut ancillary, flags)
    })?;
    if result
        .flags
        .intersects(ReturnFlags::TRUNC | ReturnFlags::CTRUNC)
    {
        return Err("truncated watchdog socket message".into());
    }
    for message in ancillary.drain() {
        match message {
            RecvAncillaryMessage::ScmRights(rights) if allow_rights && fds.is_empty() => {
                for fd in rights {
                    #[cfg(target_os = "macos")]
                    rustix::io::fcntl_setfd(&fd, rustix::io::FdFlags::CLOEXEC).map_err(|e| {
                        format!("cannot mark watchdog descriptor close-on-exec: {e}")
                    })?;
                    if fds.len() == MAX_RIGHTS {
                        return Err("too many watchdog descriptors".into());
                    }
                    fds.push(fd);
                }
            }
            _ => return Err("unexpected watchdog ancillary data".into()),
        }
    }
    Ok(result.bytes)
}

fn socket_io<T>(
    stream: &UnixStream,
    readiness: PollFlags,
    deadline: Instant,
    mut operation: impl FnMut() -> rustix::io::Result<T>,
) -> Result<T, String> {
    loop {
        if Instant::now() >= deadline {
            return Err("watchdog socket I/O timed out".into());
        }
        match operation() {
            Ok(value) => return Ok(value),
            Err(Errno::INTR) => continue,
            Err(Errno::AGAIN) => (),
            Err(e) => return Err(format!("watchdog socket I/O: {e}")),
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        let timeout = Timespec::try_from(remaining).map_err(|_| "invalid watchdog I/O timeout")?;
        let mut fds = [PollFd::new(stream, readiness)];
        match poll(&mut fds, Some(&timeout)) {
            // Retry the nonblocking operation after readiness, early timeout rounding, or interruption.
            Ok(_) | Err(Errno::INTR) => (),
            Err(e) => return Err(format!("watchdog socket poll: {e}")),
        }
    }
}

/// Return the Unix stream peer's kernel-authenticated effective UID and PID.
///
/// # Errors
/// Fails if the kernel cannot identify the connected peer in our PID namespace.
#[cfg(target_os = "linux")]
pub(super) fn peer(stream: &UnixStream) -> Result<(u32, u32), String> {
    let mut credentials = libc::ucred {
        pid: 0,
        uid: 0,
        gid: 0,
    };
    let expected = size_of::<libc::ucred>() as libc::socklen_t;
    let mut len = expected;
    // SAFETY: the initialized ucred and length match SO_PEERCRED's ABI; the stream
    // keeps the fd live. Use a raw pid_t because a peer outside our namespace can be zero.
    let rc = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&raw mut credentials).cast(),
            &mut len,
        )
    };
    if rc != 0 {
        return Err(format!(
            "watchdog peer credentials: {}",
            std::io::Error::last_os_error()
        ));
    }
    if len != expected || credentials.pid <= 0 {
        return Err("invalid watchdog peer credentials".into());
    }
    Ok((credentials.uid, credentials.pid.cast_unsigned()))
}

/// Return the Unix stream peer's kernel-authenticated effective UID and PID.
///
/// # Errors
/// Fails if the kernel cannot return the connected peer's credentials or PID.
#[cfg(target_os = "macos")]
pub(super) fn peer(stream: &UnixStream) -> Result<(u32, u32), String> {
    let mut uid: libc::uid_t = 0;
    let mut gid: libc::gid_t = 0;
    // SAFETY: getpeereid writes only the two initialized, correctly typed out-parameters.
    if unsafe { libc::getpeereid(stream.as_raw_fd(), &mut uid, &mut gid) } != 0 {
        return Err(format!(
            "watchdog peer credentials: {}",
            std::io::Error::last_os_error()
        ));
    }
    let mut pid: libc::pid_t = 0;
    let expected = size_of::<libc::pid_t>() as libc::socklen_t;
    let mut len = expected;
    // SAFETY: the initialized pid_t and length match LOCAL_PEERPID's ABI; the stream keeps the fd live.
    let rc = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_LOCAL,
            libc::LOCAL_PEERPID,
            (&raw mut pid).cast(),
            &mut len,
        )
    };
    if rc != 0 {
        return Err(format!(
            "watchdog peer PID: {}",
            std::io::Error::last_os_error()
        ));
    }
    if len != expected || pid <= 0 {
        return Err("invalid watchdog peer PID".into());
    }
    Ok((uid, pid.cast_unsigned()))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use std::io::Write as _;
    use std::os::fd::AsFd as _;

    #[test]
    fn exchanges_two_frames_and_preserves_capabilities_and_peer_identity() {
        let (client, daemon) = UnixStream::pair().unwrap();
        let directory = std::fs::File::open(".").unwrap();
        send(&client, &"request", &[directory.as_fd(), directory.as_fd()]).unwrap();
        let (request, fds) = recv::<String>(&daemon).unwrap();
        assert_eq!(request, "request");
        assert_eq!(fds.len(), 2);
        for fd in fds {
            assert!(
                rustix::io::fcntl_getfd(&fd)
                    .unwrap()
                    .contains(rustix::io::FdFlags::CLOEXEC)
            );
            assert_eq!(
                rustix::fs::fstat(&fd).unwrap().st_ino,
                rustix::fs::fstat(&directory).unwrap().st_ino
            );
        }
        assert_eq!(
            peer(&daemon).unwrap(),
            (rustix::process::geteuid().as_raw(), std::process::id())
        );
        send(&daemon, &"reply", &[]).unwrap();
        let (reply, fds) = recv::<String>(&client).unwrap();
        assert_eq!(reply, "reply");
        assert!(fds.is_empty());
    }

    #[test]
    fn rejects_late_capabilities_and_trailing_bytes() {
        let (mut client, daemon) = UnixStream::pair().unwrap();
        let directory = std::fs::File::open(".").unwrap();
        client.write_all(MAGIC).unwrap();
        client.write_all(&4_u32.to_be_bytes()).unwrap();
        let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
        let mut ancillary = SendAncillaryBuffer::new(&mut space);
        let fds = [directory.as_fd()];
        assert!(ancillary.push(SendAncillaryMessage::ScmRights(&fds)));
        assert_eq!(
            sendmsg(
                &client,
                &[IoSlice::new(b"null")],
                &mut ancillary,
                SendFlags::empty()
            )
            .unwrap(),
            4
        );
        client.shutdown(Shutdown::Write).unwrap();
        assert!(recv::<()>(&daemon).unwrap_err().contains("unexpected"));

        let (mut client, daemon) = UnixStream::pair().unwrap();
        client.write_all(MAGIC).unwrap();
        client.write_all(b"\0\0\0\x04nullx").unwrap();
        client.shutdown(Shutdown::Write).unwrap();
        assert!(recv::<()>(&daemon).unwrap_err().contains("trailing"));
    }

    #[test]
    fn rejects_oversized_frame_and_excess_descriptors() {
        let (mut client, daemon) = UnixStream::pair().unwrap();
        let size = u32::try_from(MAX_FRAME + 1).unwrap();
        client.write_all(MAGIC).unwrap();
        client.write_all(&size.to_be_bytes()).unwrap();
        assert!(recv::<()>(&daemon).unwrap_err().contains("length"));

        let (client, daemon) = UnixStream::pair().unwrap();
        let file = std::fs::File::open(".").unwrap();
        let fds = [file.as_fd(); 8];
        let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(8))];
        let mut ancillary = SendAncillaryBuffer::new(&mut space);
        assert!(ancillary.push(SendAncillaryMessage::ScmRights(&fds)));
        sendmsg(
            &client,
            &[IoSlice::new(b"\0\0\0\x04null")],
            &mut ancillary,
            SendFlags::empty(),
        )
        .unwrap();
        client.shutdown(Shutdown::Write).unwrap();
        let error = recv::<()>(&daemon).unwrap_err();
        assert!(error.contains("truncated") || error.contains("too many"));
    }

    #[test]
    fn rejects_unknown_protocol_versions() {
        let (mut client, daemon) = UnixStream::pair().unwrap();
        client.write_all(b"PMWD\0\0\0\x02\0\0\0\x04null").unwrap();
        client.shutdown(Shutdown::Write).unwrap();
        assert!(
            recv::<()>(&daemon)
                .unwrap_err()
                .contains("protocol version")
        );
    }
}
