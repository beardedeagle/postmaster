//! Unix socket credential serving, framing, and fetch deadlines.

use std::io::{Read, Write};
use std::net::Shutdown;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use zeroize::Zeroizing;

use super::credentials::MAX_READ_BYTES;
use super::log;
use crate::adapter::KeyNaming;
use crate::config::{Entry, SocketProtocol};
use crate::keys::{KeyRing, resolve};

/// Shared I/O deadline for socket reads and writes (one constant, so
/// the two directions can't silently diverge).
pub(super) const IO_TIMEOUT: Duration = Duration::from_secs(5);
pub(super) const FRAME_MAGIC: [u8; 8] = *b"PMCR\0\0\0\x01";
pub(super) const FRAME_HEADER_BYTES: usize = FRAME_MAGIC.len() + size_of::<u32>();

/// Serve a single credential entry on a Unix socket, one peer at a time.
/// Accept root or `peer_uid`; skip peer UID verification only when
/// `allow_nonroot` is set and `peer_uid` is absent.
///
/// Connection limiting (documented decision): the
/// loop is serialized — one connection at a time, each accepted stream
/// closed at the end of its iteration, writes use a per-operation timeout —
/// so per-connection FDs/threads never accumulate and pending connects
/// are bounded by the kernel backlog. An admitted peer can occupy the listener
/// with slow connections; no rate limiting is implemented.
pub fn serve(
    listener: UnixListener,
    path: PathBuf,
    entry: Entry,
    peer_uid: Option<u32>,
    ring: Arc<KeyRing>,
    allow_nonroot: bool,
) {
    for conn in listener.incoming() {
        let mut stream = match conn {
            Ok(s) => s,
            Err(e) => {
                log(&format!("{}: accept: {e}", path.display()));
                thread::sleep(Duration::from_millis(100));
                continue;
            }
        };
        // Peer ACL: a configured peer_user is ALWAYS enforced — --allow-nonroot widens
        // root→configured-user, never root→anyone. The flag skips verification only
        // when no peer_user is configured (the dev loop it exists for).
        if !allow_nonroot || peer_uid.is_some() {
            match peer_euid(&stream) {
                Ok(0) => {}
                Ok(uid) if peer_uid == Some(uid) => {}
                Ok(uid) => {
                    log(&format!("{}: denied peer uid {uid}", path.display()));
                    continue;
                }
                Err(e) => {
                    log(&format!("{}: peer credentials: {e}", path.display()));
                    continue;
                }
            }
        }
        let _ = stream.set_write_timeout(Some(IO_TIMEOUT));
        // Fresh resolution per request: rotation-friendly, nothing cached.
        match resolve(&entry, &ring, KeyNaming::Env) {
            Ok(value) => {
                if let Err(e) = write_credential(&mut stream, &value, entry.protocol) {
                    log(&format!("{}: write: {e}", path.display()));
                }
                let _ = stream.shutdown(Shutdown::Both);
            }
            Err(e) => {
                // Preflight makes this near-unreachable (store paths are
                // immutable). Write nothing: the consumer sees an empty
                // credential and must treat that as fatal; we log loudly.
                log(&format!("{}: REFUSING TO SERVE: {e}", path.display()));
                let _ = stream.shutdown(Shutdown::Both);
            }
        }
    }
}

pub(super) fn write_credential(
    stream: &mut impl Write,
    value: &[u8],
    protocol: SocketProtocol,
) -> std::io::Result<()> {
    if protocol == SocketProtocol::Framed {
        if value.is_empty() || value.len() as u64 > MAX_READ_BYTES {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "credential frame payload must contain 1..=16 MiB bytes",
            ));
        }
        let mut header = [0_u8; FRAME_HEADER_BYTES];
        header[..FRAME_MAGIC.len()].copy_from_slice(&FRAME_MAGIC);
        header[FRAME_MAGIC.len()..].copy_from_slice(&(value.len() as u32).to_be_bytes());
        stream.write_all(&header)?;
    }
    stream.write_all(value)
}

/// Fetch raw credential bytes to EOF without checking the server UID.
/// Reject empty responses and payloads over 16 MiB. Raw EOF cannot distinguish
/// a truncated nonempty response from a complete credential.
pub fn fetch_bytes(path: &Path) -> Result<Zeroizing<Vec<u8>>, String> {
    fetch_bytes_with_options(path, SocketProtocol::Raw, None)
}

/// Fetch a credential with the selected protocol and optional listener UID check.
/// Check `expected_uid`, when supplied, before reading any credential bytes.
/// Framed endpoints require an expected UID and reject incomplete responses.
/// Raw EOF cannot detect nonempty truncation. Connect and reads share one
/// five-second deadline; payloads must contain 1 byte through 16 MiB.
pub fn fetch_bytes_with_options(
    path: &Path,
    protocol: SocketProtocol,
    expected_uid: Option<u32>,
) -> Result<Zeroizing<Vec<u8>>, String> {
    if protocol == SocketProtocol::Framed && expected_uid.is_none() {
        return Err("framed fetch requires an expected server uid".into());
    }
    let deadline = Instant::now() + IO_TIMEOUT;
    let mut stream = connect_fetch(path, deadline)?;
    if let Some(expected) = expected_uid {
        let actual = peer_euid(&stream)
            .map_err(|e| format!("{}: server peer credentials: {e}", path.display()))?;
        if actual != expected {
            return Err(format!(
                "{}: server uid {actual} does not match expected uid {expected}",
                path.display()
            ));
        }
    }
    let buf = read_fetch(&mut stream, path, deadline, protocol)?;
    if buf.is_empty() {
        return Err(format!(
            "{}: server sent zero bytes (refused to serve); failing closed",
            path.display()
        ));
    }
    Ok(buf)
}

fn connect_fetch(path: &Path, deadline: Instant) -> Result<UnixStream, String> {
    use rustix::net::{AddressFamily, SocketAddrUnix, SocketType};
    let socket = rustix::net::socket(AddressFamily::UNIX, SocketType::STREAM, None)
        .map_err(|e| format!("{}: socket: {e}", path.display()))?;
    rustix::io::fcntl_setfd(&socket, rustix::io::FdFlags::CLOEXEC)
        .map_err(|e| format!("{}: FD_CLOEXEC: {e}", path.display()))?;
    rustix::fs::fcntl_setfl(&socket, rustix::fs::OFlags::NONBLOCK)
        .map_err(|e| format!("{}: nonblocking socket: {e}", path.display()))?;
    let address = SocketAddrUnix::new(path)
        .map_err(|e| format!("{}: socket address: {e}", path.display()))?;
    loop {
        let remaining = deadline
            .checked_duration_since(Instant::now())
            .ok_or_else(|| format!("{}: credential fetch timed out", path.display()))?;
        match rustix::net::connect(&socket, &address) {
            Ok(()) | Err(rustix::io::Errno::ISCONN) => break,
            Err(
                rustix::io::Errno::AGAIN
                | rustix::io::Errno::INPROGRESS
                | rustix::io::Errno::ALREADY,
            ) => {
                thread::sleep(remaining.min(Duration::from_millis(10)));
            }
            Err(rustix::io::Errno::INTR) => {}
            Err(e) => return Err(format!("{}: connect: {e}", path.display())),
        }
    }
    Ok(UnixStream::from(socket))
}

pub(super) fn read_fetch(
    stream: &mut UnixStream,
    path: &Path,
    deadline: Instant,
    protocol: SocketProtocol,
) -> Result<Zeroizing<Vec<u8>>, String> {
    let expected = if protocol == SocketProtocol::Framed {
        let mut header = [0_u8; FRAME_HEADER_BYTES];
        let mut filled = 0;
        while filled < header.len() {
            let n = read_fetch_chunk(stream, &mut header[filled..], path, deadline)?;
            if n == 0 {
                return Err(format!(
                    "{}: truncated credential frame header",
                    path.display()
                ));
            }
            filled += n;
        }
        if header[..FRAME_MAGIC.len()] != FRAME_MAGIC {
            return Err(format!(
                "{}: invalid credential frame magic/version",
                path.display()
            ));
        }
        let mut encoded_length = [0_u8; size_of::<u32>()];
        encoded_length.copy_from_slice(&header[FRAME_MAGIC.len()..]);
        let length = u32::from_be_bytes(encoded_length) as usize;
        if length == 0 || length as u64 > MAX_READ_BYTES {
            return Err(format!(
                "{}: credential frame payload must contain 1..=16 MiB bytes",
                path.display()
            ));
        }
        Some(length)
    } else {
        None
    };
    let mut buf = Zeroizing::new(Vec::with_capacity(expected.unwrap_or(0)));
    let mut chunk = Zeroizing::new([0_u8; 8192]);
    loop {
        let remaining = expected
            .unwrap_or(MAX_READ_BYTES as usize)
            .saturating_sub(buf.len());
        let n = read_fetch_chunk(
            stream,
            &mut chunk[..(remaining + 1).min(8192)],
            path,
            deadline,
        )?;
        if n == 0 {
            if expected.is_some_and(|length| buf.len() != length) {
                return Err(format!(
                    "{}: truncated credential frame payload",
                    path.display()
                ));
            }
            return Ok(buf);
        }
        if n > remaining {
            let reason = if expected.is_some() {
                "credential frame contains extra bytes".to_string()
            } else {
                format!("exceeds the {MAX_READ_BYTES}-byte size cap")
            };
            return Err(format!("{}: {reason}", path.display()));
        }
        buf.extend_from_slice(&chunk[..n]);
    }
}

fn read_fetch_chunk(
    stream: &mut UnixStream,
    output: &mut [u8],
    path: &Path,
    deadline: Instant,
) -> Result<usize, String> {
    loop {
        let remaining = deadline
            .checked_duration_since(Instant::now())
            .filter(|time| !time.is_zero())
            .ok_or_else(|| format!("{}: credential fetch timed out", path.display()))?;
        let mut ready = [rustix::event::PollFd::new(
            &*stream,
            rustix::event::PollFlags::IN,
        )];
        let timeout = rustix::event::Timespec::try_from(remaining)
            .map_err(|e| format!("{}: read deadline: {e}", path.display()))?;
        match rustix::event::poll(&mut ready, Some(&timeout)) {
            Ok(0) => return Err(format!("{}: credential fetch timed out", path.display())),
            Ok(_) => {}
            Err(rustix::io::Errno::INTR) => continue,
            Err(e) => return Err(format!("{}: read readiness: {e}", path.display())),
        }
        match stream.read(output) {
            Ok(n) => return Ok(n),
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::Interrupted | std::io::ErrorKind::WouldBlock
                ) => {}
            Err(e) => return Err(format!("{}: read: {e}", path.display())),
        }
    }
}

/// Fetch raw bytes under [`fetch_bytes`] rules, then write and flush stdout.
/// Available on Linux and macOS; raw EOF cannot detect nonempty truncation.
pub fn fetch(path: &Path) -> Result<(), String> {
    fetch_with_options(path, SocketProtocol::Raw, None)
}

/// Fetch under [`fetch_bytes_with_options`] rules, then write and flush stdout.
/// Fetch failures produce no output; stdout failures can leave partial output.
pub fn fetch_with_options(
    path: &Path,
    protocol: SocketProtocol,
    expected_uid: Option<u32>,
) -> Result<(), String> {
    let buf = fetch_bytes_with_options(path, protocol, expected_uid)?;
    let mut out = std::io::stdout().lock();
    out.write_all(&buf)
        .and_then(|()| out.flush())
        .map_err(|e| format!("stdout: {e}"))?;
    Ok(())
}

#[cfg(target_os = "linux")]
fn peer_euid(stream: &UnixStream) -> std::io::Result<u32> {
    let cred = rustix::net::sockopt::socket_peercred(stream)?;
    Ok(cred.uid.as_raw())
}

#[cfg(target_os = "macos")]
fn peer_euid(stream: &UnixStream) -> std::io::Result<u32> {
    use std::os::fd::AsRawFd;
    let mut euid: libc::uid_t = 0;
    let mut egid: libc::gid_t = 0;
    // SAFETY: getpeereid only writes the two out-params, which are exactly
    // the types it declares; the fd stays valid for the borrow of `stream`.
    // Darwin's stable kernel ABI is libc — there is no raw-syscall route.
    let rc = unsafe { libc::getpeereid(stream.as_raw_fd(), &mut euid, &mut egid) };
    if rc != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(euid)
}
