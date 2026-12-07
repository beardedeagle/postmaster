//! Serving logic, platform hardening, listener acquisition, and the fetch client.
//!
//! This module contains the bulk of the runtime behavior while keeping
//! main.rs thin.

use std::fs;
use std::io::{Read, Write};
use std::net::Shutdown;
use std::os::fd::OwnedFd;
#[cfg(target_os = "linux")]
use std::os::fd::{FromRawFd, RawFd};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use zeroize::Zeroizing;

#[cfg(target_os = "macos")]
use libc;

use crate::adapter::KeyNaming;
use crate::config::{Args, Config, Entry, KeysSource, SocketProtocol};
use crate::keys::{KeyRing, resolve};

/// Shared I/O deadline for socket reads and writes (one constant, so
/// the two directions can't silently diverge).
const IO_TIMEOUT: Duration = Duration::from_secs(5);
#[cfg(target_os = "linux")]
const SD_LISTEN_FDS_START: RawFd = 3;

// stderr IS the daemon's log transport (journald on Linux, launchd
// StandardErrorPath on darwin) — this is the one sanctioned print site.
/// Log a message to stderr (journald on Linux, launchd on macOS).
#[allow(clippy::print_stderr)]
pub fn log(msg: &str) {
    eprintln!("postmaster: {msg}");
}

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

/// Maximum bytes accepted for a credential fetch payload, bundle JSON, or config
/// read. These payloads are small; the cap keeps a hostile or broken
/// peer from forcing unbounded heap allocation. Oversized payloads fail.
const MAX_READ_BYTES: u64 = 16 * 1024 * 1024;
const FRAME_MAGIC: [u8; 8] = *b"PMCR\0\0\0\x01";
const FRAME_HEADER_BYTES: usize = FRAME_MAGIC.len() + size_of::<u32>();

fn write_credential(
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

/// Read `reader` to EOF with a hard size cap.
/// Fails rather than truncates when the stream exceeds the cap — a
/// truncated secret must never be served as if complete.
pub(crate) fn read_capped<R: Read>(reader: R, path: &Path) -> Result<Zeroizing<Vec<u8>>, String> {
    let mut limited = reader.take(MAX_READ_BYTES + 1);
    let mut buf = Zeroizing::new(Vec::new());
    limited
        .read_to_end(&mut buf)
        .map_err(|e| format!("{}: read: {e}", path.display()))?;
    if buf.len() as u64 > MAX_READ_BYTES {
        return Err(format!(
            "{}: exceeds the {}-byte size cap",
            path.display(),
            MAX_READ_BYTES
        ));
    }
    Ok(buf)
}

/// Open a regular file without blocking on special files, then read within the byte cap.
pub(crate) fn read_regular_capped(
    path: &Path,
    extra_flags: rustix::fs::OFlags,
) -> Result<Zeroizing<Vec<u8>>, String> {
    use rustix::fs::{FileType, Mode, OFlags, fstat, open};
    let fd = open(
        path,
        OFlags::RDONLY | OFlags::NONBLOCK | OFlags::CLOEXEC | extra_flags,
        Mode::empty(),
    )
    .map_err(|e| {
        if extra_flags.contains(OFlags::NOFOLLOW) && e == rustix::io::Errno::LOOP {
            format!(
                "{}: open: {e} (refusing to follow a symlink)",
                path.display()
            )
        } else {
            format!("{}: open: {e}", path.display())
        }
    })?;
    let stat = fstat(&fd).map_err(|e| format!("{}: stat: {e}", path.display()))?;
    if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile {
        return Err(format!("{}: not a regular file", path.display()));
    }
    read_capped(fs::File::from(fd), path)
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

fn read_fetch(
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

/// Attempt to disable dumps and peer tracing and lock memory on Linux.
/// Failures are logged. Dumpability and memory locks reset across exec.
#[cfg(target_os = "linux")]
pub fn harden_process() {
    // No core dumps, no ptrace from non-privileged peers. Best-effort by policy, but a
    // failure is security-relevant — log it.
    if let Err(e) =
        rustix::process::set_dumpable_behavior(rustix::process::DumpableBehavior::NotDumpable)
    {
        log(&format!(
            "hardening: set_dumpable(NotDumpable) failed: {e} — core dumps/ptrace not disabled"
        ));
    }
    // Best effort: keep key material off swap even without the unit-level
    // MemorySwapMax=0 belt (may fail under RLIMIT_MEMLOCK; that's fine —
    // but say so).
    if let Err(e) =
        rustix::mm::mlockall(rustix::mm::MlockAllFlags::CURRENT | rustix::mm::MlockAllFlags::FUTURE)
    {
        log(&format!(
            "hardening: mlockall failed: {e} — decrypted secrets may swap to disk (check RLIMIT_MEMLOCK)"
        ));
    }
}

/// Attempt to disable core dumps and, in release builds, peer tracing on macOS.
/// Failures are logged.
#[cfg(target_os = "macos")]
pub fn harden_process() {
    // Closest analog to PR_SET_DUMPABLE for dumps: no core files, ever. Best-effort by
    // policy, but failures are security-relevant — log them.
    if let Err(e) = rustix::process::setrlimit(
        rustix::process::Resource::Core,
        rustix::process::Rlimit {
            current: Some(0),
            maximum: Some(0),
        },
    ) {
        log(&format!(
            "hardening: setrlimit(Core, 0) failed: {e} — core dumps not disabled"
        ));
    }
    // macOS has no mlockall(2); its swap is encrypted by default, so pages
    // that do swap out are ciphertext at rest. Deny debugger attach in
    // release builds (the ptrace-from-peers half of PR_SET_DUMPABLE).
    #[cfg(not(debug_assertions))]
    {
        // SAFETY: PT_DENY_ATTACH takes no pointer arguments; null addr and
        // zero data are the documented invocation.
        let rc = unsafe { libc::ptrace(libc::PT_DENY_ATTACH, 0, std::ptr::null_mut(), 0) };
        if rc != 0 {
            let err = std::io::Error::last_os_error();
            log(&format!(
                "hardening: PT_DENY_ATTACH failed: {err} — debugger attach not denied"
            ));
        }
    }
}

/// Resolve a user name to a UID using the platform's verified `id` command.
///
/// # Errors
///
/// Returns an error if the name is empty or starts with `-`, the command
/// cannot be verified or run successfully, or its output is not a numeric UID.
pub fn uid_of(name: &str) -> Result<u32, String> {
    if name.is_empty() || name.starts_with('-') {
        return Err(format!("peer_user {name:?}: expected a user name"));
    }
    // Trust boundary: a compromised `id` returning a wrong uid would defeat the socket
    // peer-uid ACL. macOS invokes /usr/bin/id by absolute path under SIP, verified via
    // codesign. Linux never uses PATH resolution — a PATH-resolved `id` would inherit a
    // potentially attacker-controlled PATH; instead the first candidate absolute path
    // that verifies (regular file, root-owned, no group/other write bits — checked by
    // fstat on an O_NOFOLLOW|CLOEXEC fd) is invoked, and if none verifies the lookup
    // fails closed.
    #[cfg(target_os = "macos")]
    let id = {
        crate::keys::verify_external_binary(Path::new("/usr/bin/id"))?;
        PathBuf::from("/usr/bin/id")
    };
    #[cfg(not(target_os = "macos"))]
    let id = verified_id_binary()?;
    let mut command = std::process::Command::new(&id);
    #[cfg(not(target_os = "macos"))]
    {
        use std::os::unix::process::CommandExt as _;
        // A multicall target such as NixOS Coreutils dispatches by argv[0].
        command.arg0("id");
    }
    let out = command
        .args(["-u", "--", name])
        .output()
        .map_err(|e| format!("{}: {e}", id.display()))?;
    if !out.status.success() {
        return Err(format!("peer_user {name:?}: no such user"));
    }
    String::from_utf8_lossy(&out.stdout)
        .trim()
        .parse::<u32>()
        .map_err(|_| format!("peer_user {name:?}: `id -u` output not a uid"))
}

/// First `id(1)` candidate that exists and verifies, or a fail-closed
/// error listing why each was rejected (Linux only — see `uid_of`).
/// Candidates are well-known absolute paths in preference order; the
/// NixOS path covers systems without /usr/bin or /bin.
#[cfg(not(target_os = "macos"))]
fn verified_id_binary() -> Result<PathBuf, String> {
    const CANDIDATES: [&str; 3] = ["/usr/bin/id", "/bin/id", "/run/current-system/sw/bin/id"];
    let mut failures: Vec<String> = Vec::new();
    for path in CANDIDATES {
        match verify_id_candidate(path) {
            Ok(target) => return Ok(target),
            Err(e) => failures.push(e),
        }
    }
    Err(format!(
        "no trustworthy `id` binary found (refusing PATH resolution; tried {}): {}",
        CANDIDATES.join(", "),
        failures.join("; ")
    ))
}

/// Resolve a system alias, verify its protected target by opened fd, and return
/// that target for invocation. The final open uses O_NOFOLLOW|CLOEXEC.
/// The target must be a regular file owned by root with no group/other write
/// bits. Type, owner and mode are checked on the same opened inode.
#[cfg(not(target_os = "macos"))]
fn verify_id_candidate(path: &str) -> Result<PathBuf, String> {
    let target = fs::canonicalize(path).map_err(|e| format!("{path}: resolve: {e}"))?;
    crate::secret_files::validate_directory_path(
        target.parent().ok_or("id requires a parent directory")?,
    )?;
    let fd = rustix::fs::open(
        &target,
        rustix::fs::OFlags::RDONLY | rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::CLOEXEC,
        rustix::fs::Mode::empty(),
    )
    .map_err(|e| format!("{path}: {e}"))?;
    let stat = rustix::fs::fstat(&fd).map_err(|e| format!("{path}: fstat: {e}"))?;
    if !rustix::fs::FileType::from_raw_mode(stat.st_mode).is_file() {
        return Err(format!("{path}: not a regular file"));
    }
    if stat.st_uid != 0 {
        return Err(format!(
            "{path}: owned by uid {} (expected root/0); refusing to trust",
            stat.st_uid
        ));
    }
    if rustix::fs::Mode::from_bits_truncate(stat.st_mode)
        .intersects(rustix::fs::Mode::WGRP | rustix::fs::Mode::WOTH)
    {
        return Err(format!("{path}: group/other writable; refusing to trust"));
    }
    Ok(target)
}

/// Resolve the keys file path from a `KeysSource` configuration.
pub fn keys_path(source: &KeysSource) -> Result<PathBuf, String> {
    match source {
        KeysSource::Credential(name) => {
            // Same discipline as the exec-config credential source: the name must be a
            // single relative path component — otherwise "../../…" would escape
            // $CREDENTIALS_DIRECTORY and read an arbitrary root-readable file as key
            // material.
            crate::exec_config::validate_credential_source_name(name)?;
            let dir = crate::key_source::credential_directory()?.ok_or(
                "keys.credential configured but $CREDENTIALS_DIRECTORY is unset \
                 (is LoadCredential wired on the postmaster unit?)",
            )?;
            Ok(Path::new(&dir).join(name))
        }
        KeysSource::File(p) => {
            if p.starts_with("/nix/store") {
                return Err(format!(
                    "{}: refusing plaintext private keys from the world-readable Nix store",
                    p.display()
                ));
            }
            Ok(p.clone())
        }
    }
}

mod binding {
    use super::{OwnedFd, Path, PathBuf, UnixListener, log};
    use std::collections::{HashMap, HashSet, VecDeque};
    use std::ffi::{OsStr, OsString};
    use std::os::unix::ffi::OsStringExt as _;
    use std::os::unix::net::SocketAddr;

    use rustix::fs::{self as rfs, AtFlags, FileType, Mode, OFlags, RenameFlags, Stat, Uid};
    use rustix::io::Errno;

    /// Set exact creation permissions and restore the prior umask on drop.
    /// Used only during single-threaded socket setup.
    #[derive(Debug)]
    struct UmaskGuard(Mode);

    impl UmaskGuard {
        fn for_mode(mode: Mode) -> Self {
            let mask = !mode & Mode::from_bits_truncate(0o777);
            Self(rustix::process::umask(mask))
        }
    }

    impl Drop for UmaskGuard {
        fn drop(&mut self) {
            rustix::process::umask(self.0);
        }
    }

    const DIRECTORY_FLAGS: OFlags = OFlags::RDONLY
        .union(OFlags::DIRECTORY)
        .union(OFlags::NOFOLLOW)
        .union(OFlags::CLOEXEC);

    pub(super) struct SocketDomain {
        parent: PathBuf,
        traversed: Vec<(PathBuf, Option<Stat>)>,
        uid: u32,
    }

    fn same_inode(a: &Stat, b: &Stat) -> bool {
        a.st_dev == b.st_dev && a.st_ino == b.st_ino
    }

    pub(super) fn socket_dir_stat(
        fd: &OwnedFd,
        path: &Path,
        uid: Option<u32>,
    ) -> Result<Stat, String> {
        let stat = rfs::fstat(fd)
            .map_err(|e| format!("{}: stat socket directory: {e}", path.display()))?;
        if stat.st_uid != 0
            && stat.st_uid != rustix::process::geteuid().as_raw()
            && Some(stat.st_uid) != uid
        {
            return Err(format!(
                "{}: socket ancestor is owned by an untrusted user",
                path.display()
            ));
        }
        if stat.st_mode & 0o022 != 0 && stat.st_mode & 0o1000 == 0 {
            return Err(format!(
                "{}: socket ancestor permits untrusted replacement",
                path.display()
            ));
        }
        crate::secret_files::validate_directory_acl(fd)?;
        Ok(stat)
    }

    /// Use virtual directories during planning so a trusted alias into a missing
    /// subtree resolves the same way before and after directory creation.
    fn walk_socket_parent(
        parent: &Path,
        mut visit: impl FnMut(
            &Path,
            Option<&OwnedFd>,
            &OsStr,
            Option<OwnedFd>,
        ) -> Result<Option<OwnedFd>, String>,
    ) -> Result<(PathBuf, Option<OwnedFd>), String> {
        let root = Path::new("/");
        if !parent.is_absolute() {
            return Err(format!(
                "{}: socket parent must be absolute",
                parent.display()
            ));
        }
        let euid = rustix::process::geteuid().as_raw();
        let fd = rfs::open(root, DIRECTORY_FLAGS, Mode::empty())
            .map_err(|e| format!("/: socket parent: {e}"))?;
        let mut resolved = root.to_path_buf();
        let mut dirs = vec![visit(root, None, root.as_os_str(), Some(fd))?];
        let mut parts: VecDeque<_> = parent
            .components()
            .skip(1)
            .map(|part| part.as_os_str().to_owned())
            .collect();
        let mut links = 0;
        while let Some(part) = parts.pop_front() {
            let current = dirs.last().and_then(Option::as_ref);
            if part == "/" {
                dirs.truncate(1);
                resolved = root.to_path_buf();
                continue;
            }
            if part == "." {
                continue;
            }
            if part == ".." {
                if dirs.len() > 1 {
                    if let (Some(dir), Some(previous)) = (current, dirs[dirs.len() - 2].as_ref()) {
                        let actual = rfs::statat(dir, "..", AtFlags::SYMLINK_NOFOLLOW)
                            .map_err(|e| format!("{}: socket parent: {e}", parent.display()))?;
                        let pinned = rfs::fstat(previous)
                            .map_err(|e| format!("{}: socket parent: {e}", parent.display()))?;
                        if !same_inode(&actual, &pinned) {
                            return Err(format!("{}: socket ancestry changed", parent.display()));
                        }
                    }
                    dirs.pop();
                    resolved.pop();
                }
                continue;
            }
            let opened = if let Some(dir) = current {
                match rfs::openat(dir, &part, DIRECTORY_FLAGS, Mode::empty()) {
                    Ok(fd) => Some(fd),
                    Err(Errno::NOENT) => None,
                    Err(error) => {
                        let link = rfs::statat(dir, &part, AtFlags::SYMLINK_NOFOLLOW)
                            .map_err(|e| format!("{}: socket parent: {e}", parent.display()))?;
                        let owner = rfs::fstat(dir)
                            .map_err(|e| format!("{}: socket parent: {e}", parent.display()))?
                            .st_uid;
                        if !FileType::from_raw_mode(link.st_mode).is_symlink()
                            || parts.is_empty()
                            || (owner != 0 && owner != euid)
                            || (link.st_uid != 0 && link.st_uid != euid)
                        {
                            return Err(format!(
                                "{}: socket parent: {error} (refusing an untrusted symlink)",
                                parent.display()
                            ));
                        }
                        links += 1;
                        if links > 40 {
                            return Err(format!(
                                "{}: too many socket-parent symlinks",
                                parent.display()
                            ));
                        }
                        let target = rfs::readlinkat(dir, &part, Vec::new()).map_err(|e| {
                            format!("{}: socket parent link: {e}", parent.display())
                        })?;
                        let target = PathBuf::from(OsString::from_vec(target.into_bytes()));
                        for component in target.components().rev() {
                            parts.push_front(component.as_os_str().to_owned());
                        }
                        continue;
                    }
                }
            } else {
                None
            };
            resolved.push(&part);
            dirs.push(visit(&resolved, current, &part, opened)?);
        }
        Ok((resolved, dirs.pop().flatten()))
    }

    pub(super) fn socket_domain(
        parent: &Path,
        uid: u32,
        inspect: impl Fn(&OwnedFd, &Path) -> Result<Stat, String>,
    ) -> Result<SocketDomain, String> {
        let mut traversed = Vec::new();
        let (parent, _) = walk_socket_parent(parent, |path, _, _, fd| {
            let stat = fd.as_ref().map(|fd| inspect(fd, path)).transpose()?;
            traversed.push((path.to_path_buf(), stat));
            Ok(fd)
        })?;
        Ok(SocketDomain {
            parent,
            traversed,
            uid,
        })
    }

    pub(super) fn check_socket_domains(domains: &[SocketDomain]) -> Result<(), String> {
        if let Some(first) = domains.first()
            && domains.iter().all(|domain| domain.uid == first.uid)
        {
            return Ok(());
        }
        let identity = |stat: &Stat| (stat.st_dev, stat.st_ino);
        let indexed: Vec<_> = domains
            .iter()
            .map(|domain| {
                let paths: HashSet<_> = domain.traversed.iter().map(|(path, _)| path).collect();
                let inodes: HashSet<_> = domain
                    .traversed
                    .iter()
                    .filter_map(|(_, stat)| stat.as_ref().map(identity))
                    .collect();
                (domain, domain.parent_stat().map(identity), paths, inodes)
            })
            .collect();
        for (i, (domain, parent, paths, inodes)) in indexed.iter().enumerate() {
            for (other, other_parent, other_paths, other_inodes) in &indexed[..i] {
                if domain.uid == other.uid {
                    continue;
                }
                let same =
                    domain.parent == other.parent || parent.is_some() && parent == other_parent;
                let controlled = other.uid != 0
                    && (paths.contains(&other.parent)
                        || other_parent.is_some_and(|inode| inodes.contains(&inode)))
                    || domain.uid != 0
                        && (other_paths.contains(&domain.parent)
                            || parent.is_some_and(|inode| other_inodes.contains(&inode)));
                if same || controlled {
                    return Err(format!(
                        "{} and {}: socket parents have conflicting ownership domains",
                        domain.parent.display(),
                        other.parent.display()
                    ));
                }
            }
        }
        Ok(())
    }

    impl SocketDomain {
        fn parent_stat(&self) -> Option<&Stat> {
            self.traversed
                .iter()
                .rev()
                .find(|(path, _)| *path == self.parent)
                .and_then(|(_, stat)| stat.as_ref())
        }
    }

    fn in_socket_directory<T>(
        dir: &OwnedFd,
        f: impl FnOnce() -> Result<T, String>,
    ) -> Result<T, String> {
        let cwd = crate::secret_files::open_secrets_dir(Path::new("."))
            .map_err(|e| format!("pin current directory: {e}"))?;
        rustix::process::fchdir(dir).map_err(|e| format!("enter socket parent: {e}"))?;
        let result = f();
        let restored = rustix::process::fchdir(&cwd);
        restored.map_err(|e| format!("restore current directory after bind: {e}"))?;
        result
    }

    #[cfg(test)]
    pub(super) fn bind_in_directory(dir: &OwnedFd, name: &OsStr) -> Result<UnixListener, String> {
        in_socket_directory(dir, || {
            UnixListener::bind(Path::new(name)).map_err(|e| e.to_string())
        })
    }

    struct SocketStage {
        dir: OwnedFd,
        name: OsString,
        inode: Stat,
        sockets: OwnedFd,
        anchor: Option<(OwnedFd, PathBuf)>,
    }

    fn make_private_dir(
        parent: &OwnedFd,
        path: &Path,
    ) -> Result<(OsString, OwnedFd, Stat), String> {
        let mut random = [0; 16];
        getrandom::fill(&mut random).map_err(|e| format!("socket staging name: {e}"))?;
        let name = OsString::from(format!(".postmaster-bind-{}", hex::encode(random)));
        let _umask = UmaskGuard::for_mode(Mode::RWXU);
        rfs::mkdirat(parent, &name, Mode::RWXU)
            .map_err(|e| format!("{}: create socket staging directory: {e}", path.display()))?;
        let staging = path.join(&name);
        let opened = (|| -> Result<_, String> {
            let dir = rfs::openat(parent, &name, DIRECTORY_FLAGS, Mode::empty()).map_err(|e| {
                format!("{}: open socket staging directory: {e}", staging.display())
            })?;
            let stat = socket_dir_stat(&dir, &staging, None)?;
            Ok((dir, stat))
        })();
        let (dir, stat) = opened.inspect_err(|_| {
            // Custody of the anchor protects the entry immediately upon mkdir.
            if let Err(e) = rfs::unlinkat(parent, &name, AtFlags::REMOVEDIR) {
                log(&format!(
                    "{}: remove socket staging directory: {e}",
                    staging.display()
                ));
            }
        })?;
        Ok((name, dir, stat))
    }

    struct BindParent {
        dir: OwnedFd,
        path: PathBuf,
        original: Stat,
        // Owner and mode to publish on success. Intermediate custody is temporary.
        target: Option<(Uid, Mode)>,
        changed: bool,
        stage: Option<SocketStage>,
    }

    impl BindParent {
        fn hold(&mut self) -> Result<Stat, String> {
            let effective = rustix::process::geteuid();
            let before = socket_dir_stat(
                &self.dir,
                &self.path,
                self.target
                    .map(|(uid, _)| uid.as_raw())
                    .or(Some(self.original.st_uid)),
            )?;
            if effective.is_root() && before.st_uid != 0 {
                rfs::fchown(&self.dir, Some(effective), None).map_err(|e| {
                    format!("{}: take socket parent custody: {e}", self.path.display())
                })?;
                self.changed = true;
            }
            if effective.is_root() {
                socket_dir_stat(&self.dir, &self.path, None)
            } else {
                Ok(before)
            }
        }

        fn set_custody(&mut self, owner: Uid, mode: Mode) -> Result<(), String> {
            let now = rfs::fstat(&self.dir)
                .map_err(|e| format!("{}: stat socket parent: {e}", self.path.display()))?;
            if Mode::from_raw_mode(now.st_mode) != mode {
                rfs::fchmod(&self.dir, mode)
                    .map_err(|e| format!("{}: set socket parent mode: {e}", self.path.display()))?;
                self.changed = true;
            }
            if now.st_uid != owner.as_raw() {
                rfs::fchown(&self.dir, Some(owner), None).map_err(|e| {
                    format!("{}: set socket parent owner: {e}", self.path.display())
                })?;
                self.changed = true;
                // chown can clear special mode bits on some filesystems.
                if mode.intersects(Mode::SUID | Mode::SGID) {
                    rfs::fchmod(&self.dir, mode).map_err(|e| {
                        format!(
                            "{}: restore socket parent mode bits: {e}",
                            self.path.display()
                        )
                    })?;
                }
            }
            Ok(())
        }

        fn finish(&mut self, commit: bool) -> Result<(), String> {
            if commit && let Some((owner, mode)) = self.target {
                return self.set_custody(owner, mode);
            }
            if self.changed {
                self.set_custody(
                    Uid::from_raw(self.original.st_uid),
                    Mode::from_raw_mode(self.original.st_mode),
                )?;
            }
            Ok(())
        }

        fn published_owner(&self) -> u32 {
            self.target
                .map_or(self.original.st_uid, |(uid, _)| uid.as_raw())
        }

        fn ensure_stage(&mut self) -> Result<(), String> {
            if self.stage.is_none() {
                let (name, dir, inode) = make_private_dir(&self.dir, &self.path)?;
                let _umask = UmaskGuard::for_mode(Mode::RWXU);
                let path = self.path.join(&name);
                let sockets = rfs::mkdirat(&dir, "new", Mode::RWXU)
                    .and_then(|()| rfs::openat(&dir, "new", DIRECTORY_FLAGS, Mode::empty()));
                let sockets = sockets.map_err(|error| {
                    if let Err(error) = rfs::unlinkat(&dir, "new", AtFlags::REMOVEDIR)
                        && error != Errno::NOENT
                    {
                        log(&format!(
                            "{}: remove staged socket directory: {error}",
                            path.display()
                        ));
                    }
                    if let Err(error) =
                        remove_socket_startup_entry(&self.dir, &name, &inode, AtFlags::REMOVEDIR)
                    {
                        log(&format!(
                            "{}: remove socket staging directory: {error}",
                            path.display()
                        ));
                    }
                    format!("{}: prepare staged sockets: {error}", path.display())
                })?;
                self.stage = Some(SocketStage {
                    dir,
                    name,
                    inode,
                    sockets,
                    anchor: None,
                });
            }
            Ok(())
        }

        fn stage_path(&self, stage: &SocketStage) -> PathBuf {
            stage
                .anchor
                .as_ref()
                .map_or(&self.path, |(_, path)| path)
                .join(&stage.name)
        }

        fn remove_stage(&self, published: bool) -> Result<(), String> {
            let Some(stage) = self.stage.as_ref() else {
                return Ok(());
            };
            let path = self.stage_path(stage);
            match rfs::unlinkat(&stage.dir, "new", AtFlags::REMOVEDIR) {
                Ok(()) | Err(Errno::NOENT) => {}
                Err(e) => {
                    return Err(format!(
                        "{}: remove staged socket directory: {e}",
                        path.display()
                    ));
                }
            }
            if published
                && stage.anchor.is_none()
                && self.published_owner() != rustix::process::geteuid().as_raw()
            {
                log(&format!(
                    "{}: retained private socket staging directory",
                    path.display()
                ));
                return Ok(());
            }
            let (dir, anchor_path) = stage
                .anchor
                .as_ref()
                .map_or((&self.dir, &self.path), |(fd, path)| (fd, path));
            socket_dir_stat(dir, anchor_path, None)?;
            remove_socket_startup_entry(dir, &stage.name, &stage.inode, AtFlags::REMOVEDIR)
                .map_err(|e| format!("{}: remove socket staging directory: {e}", path.display()))
        }
    }

    struct CreatedSocketDirectory {
        parent: usize,
        name: OsString,
        inode: Stat,
    }

    struct BindEntry {
        parent: usize,
        name: OsString,
        saved: Option<String>,
        created: Option<Stat>,
    }

    #[derive(Default)]
    pub(super) struct BindStartup {
        parents: Vec<BindParent>,
        directories: Vec<CreatedSocketDirectory>,
        entries: Vec<BindEntry>,
    }

    pub(super) struct PendingBind(Option<BindStartup>);

    impl PendingBind {
        pub(super) fn commit(&mut self) -> Result<(), String> {
            self.commit_with(|directory| directory.finish(true))
        }

        fn commit_with(
            &mut self,
            mut handoff: impl FnMut(&mut BindParent) -> Result<(), String>,
        ) -> Result<(), String> {
            let startup = self
                .0
                .as_mut()
                .ok_or("socket startup has already committed")?;
            startup.prepare_cleanup()?;
            for directory in startup.parents.iter_mut().rev() {
                handoff(directory)?;
            }
            if let Some(startup) = self.0.take() {
                startup.discard_backups();
            }
            Ok(())
        }

        #[cfg(test)]
        pub(super) fn fail_after_first_handoff(&mut self) -> Result<(), String> {
            let mut first = true;
            self.commit_with(|directory| {
                if std::mem::take(&mut first) {
                    directory.finish(true)
                } else {
                    Err("socket directory handoff failed".into())
                }
            })
        }
    }

    impl Drop for PendingBind {
        fn drop(&mut self) {
            if let Some(startup) = &mut self.0 {
                startup.rollback();
            }
        }
    }

    fn socket_entry_at(dir: &OwnedFd, name: &OsStr) -> Result<Option<Stat>, Errno> {
        match rfs::statat(dir, name, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(stat) => Ok(Some(stat)),
            Err(Errno::NOENT) => Ok(None),
            Err(error) => Err(error),
        }
    }

    fn remove_socket_startup_entry(
        dir: &OwnedFd,
        name: &OsStr,
        inode: &Stat,
        flags: AtFlags,
    ) -> Result<(), Errno> {
        match socket_entry_at(dir, name)? {
            Some(named) if same_inode(&named, inode) && named.st_uid == inode.st_uid => {
                rfs::unlinkat(dir, name, flags)
            }
            Some(_) => Err(Errno::BUSY),
            None => Ok(()),
        }
    }

    impl BindStartup {
        fn pin(&mut self, path: &Path, fd: &OwnedFd, uid: Option<u32>) -> Result<usize, String> {
            let original = socket_dir_stat(fd, path, uid)?;
            if let Some(index) = self
                .parents
                .iter()
                .position(|dir| same_inode(&dir.original, &original))
            {
                return Ok(index);
            }
            let dir = fd
                .try_clone()
                .map_err(|e| format!("{}: pin socket parent: {e}", path.display()))?;
            let index = self.parents.len();
            self.parents.push(BindParent {
                dir,
                path: path.to_path_buf(),
                original,
                target: None,
                changed: false,
                stage: None,
            });
            Ok(index)
        }

        pub(super) fn open_parent(
            &mut self,
            path: &Path,
            domain: &SocketDomain,
            uid: Option<u32>,
        ) -> Result<(OwnedFd, SocketDomain), String> {
            let mut planned = domain.traversed.iter();
            let mut traversed = Vec::with_capacity(domain.traversed.len());
            let (resolved, fd) = walk_socket_parent(path, |component, parent, name, fd| {
                let Some((expected_path, expected)) = planned.next() else {
                    return Err(format!("{}: socket ancestry changed", path.display()));
                };
                if expected_path != component {
                    return Err(format!("{}: socket ancestry changed", path.display()));
                }
                if let Some(fd) = fd {
                    let actual = socket_dir_stat(&fd, component, uid)?;
                    let matches = match expected {
                        Some(expected) => same_inode(expected, &actual),
                        None => self
                            .directories
                            .iter()
                            .any(|created| same_inode(&created.inode, &actual)),
                    };
                    if !matches {
                        return Err(format!(
                            "{}: socket directory changed during startup",
                            component.display()
                        ));
                    }
                    if rustix::process::geteuid().is_root() && actual.st_uid != 0 {
                        let index = self.pin(component, &fd, uid)?;
                        self.parents[index].hold()?;
                        let parent = parent.ok_or("socket ancestor has no pinned parent")?;
                        let named = socket_entry_at(parent, name).map_err(|e| {
                            format!("{}: verify socket ancestry: {e}", component.display())
                        })?;
                        if !named.is_some_and(|named| same_inode(&actual, &named)) {
                            return Err(format!(
                                "{}: socket ancestry changed while taking custody",
                                component.display()
                            ));
                        }
                    }
                    traversed.push((component.to_path_buf(), Some(actual)));
                    return Ok(Some(fd));
                }
                if expected.is_some() {
                    return Err(format!(
                        "{}: socket directory disappeared",
                        component.display()
                    ));
                }
                let parent = parent.ok_or("socket directory parent was not opened")?;
                let index = self.pin(component.parent().unwrap_or(Path::new("/")), parent, uid)?;
                self.parents[index].hold()?;
                let anchor = component.parent().ok_or("socket directory has no parent")?;
                let (stage, fd, inode) = make_private_dir(parent, anchor)?;
                if let Err(e) =
                    rfs::renameat_with(parent, &stage, parent, name, RenameFlags::NOREPLACE)
                {
                    if let Err(cleanup) =
                        remove_socket_startup_entry(parent, &stage, &inode, AtFlags::REMOVEDIR)
                    {
                        log(&format!(
                            "{}: remove staged socket directory: {cleanup}",
                            anchor.join(&stage).display()
                        ));
                    }
                    return Err(format!(
                        "{}: create socket parent: {e}",
                        component.display()
                    ));
                }
                self.directories.push(CreatedSocketDirectory {
                    parent: index,
                    name: name.to_owned(),
                    inode,
                });
                self.pin(component, &fd, uid)?;
                traversed.push((component.to_path_buf(), Some(inode)));
                Ok(Some(fd))
            })?;
            if resolved != domain.parent || planned.next().is_some() {
                return Err(format!("{}: socket ancestry changed", path.display()));
            }
            let fd =
                fd.ok_or_else(|| format!("{}: socket parent was not opened", path.display()))?;
            Ok((
                fd,
                SocketDomain {
                    parent: resolved,
                    traversed,
                    uid: domain.uid,
                },
            ))
        }

        fn bind_one(
            &mut self,
            path: &Path,
            name: &OsStr,
            parent: usize,
            expected: Option<u32>,
        ) -> Result<UnixListener, String> {
            let directory = &mut self.parents[parent];
            let held = directory.hold()?;
            let previous = socket_entry_at(&directory.dir, name)
                .map_err(|e| format!("{}: stat socket entry: {e}", path.display()))?;
            if let Some(previous) = previous {
                if !FileType::from_raw_mode(previous.st_mode).is_socket() {
                    return Err(format!(
                        "{}: refusing to replace a non-socket",
                        path.display()
                    ));
                }
                if held.st_mode & 0o022 != 0
                    && previous.st_uid != 0
                    && previous.st_uid != rustix::process::geteuid().as_raw()
                {
                    return Err(format!(
                        "{}: refusing to replace a foreign-owned socket in a shared directory",
                        path.display()
                    ));
                }
            }
            use rustix::net::{self, AddressFamily, SocketAddrUnix, SocketType};
            // Keep pathname binds within the same NUL-terminated limit as std clients.
            SocketAddr::from_pathname(name)
                .map_err(|e| format!("{}: bind: {e}", path.display()))?;
            let address = SocketAddrUnix::new(Path::new(name))
                .map_err(|e| format!("{}: bind: {e}", path.display()))?;
            let fd = net::socket(AddressFamily::UNIX, SocketType::STREAM, None)
                .map_err(|e| format!("{}: socket: {e}", path.display()))?;
            rustix::io::fcntl_setfd(&fd, rustix::io::FdFlags::CLOEXEC)
                .map_err(|e| format!("{}: socket close on exec: {e}", path.display()))?;
            let mode = Mode::from_bits_truncate(if expected.is_some() { 0o666 } else { 0o600 });
            directory.ensure_stage()?;
            let stage = directory
                .stage
                .as_ref()
                .ok_or("socket staging directory is missing")?;
            let saved = self.entries.len().to_string();
            self.entries.push(BindEntry {
                parent,
                name: name.to_owned(),
                saved: None,
                created: None,
            });
            let entry = self
                .entries
                .last_mut()
                .ok_or("bound socket entry was not recorded")?;
            let published = (|| {
                in_socket_directory(&stage.sockets, || {
                    let _umask = UmaskGuard::for_mode(mode);
                    net::bind(&fd, &address).map_err(|e| format!("bind: {e}"))
                })?;
                let stat = rfs::statat(&stage.sockets, name, AtFlags::SYMLINK_NOFOLLOW)
                    .map_err(|e| format!("stat staged socket entry: {e}"))?;
                // As in UnixListener::bind, let Linux and macOS cap the native backlog.
                net::listen(&fd, -1).map_err(|e| format!("listen: {e}"))?;
                if previous.is_some() {
                    rfs::renameat(&directory.dir, name, &stage.dir, &saved)
                        .map_err(|e| format!("save prior socket entry: {e}"))?;
                    entry.saved = Some(saved);
                }
                rfs::renameat_with(
                    &stage.sockets,
                    name,
                    &directory.dir,
                    name,
                    RenameFlags::NOREPLACE,
                )
                .map_err(|e| format!("publish bound socket: {e}"))?;
                entry.created = Some(stat);
                Ok(())
            })();
            published
                .inspect_err(|_: &String| {
                    if let Err(e) = rfs::unlinkat(&stage.sockets, name, AtFlags::empty())
                        && e != Errno::NOENT
                    {
                        log(&format!(
                            "{}: remove staged socket: {e}",
                            directory.stage_path(stage).join("new").join(name).display()
                        ));
                    }
                })
                .map_err(|e| format!("{}: {e}", path.display()))?;
            Ok(UnixListener::from(fd))
        }

        fn restore_entry(directory: &mut BindParent, entry: BindEntry) -> Result<(), String> {
            let held = directory.hold()?;
            let current =
                socket_entry_at(&directory.dir, &entry.name).map_err(|e| e.to_string())?;
            let ours = matches!((&current, &entry.created),
            (Some(current), Some(created)) if same_inode(current, created) && current.st_uid == created.st_uid);
            if current.is_some() && !ours {
                return Err("the socket pathname is occupied by another entry".into());
            }
            if let Some(saved) = entry.saved {
                let backup = directory
                    .stage
                    .as_ref()
                    .ok_or("socket backup directory is missing")?;
                if current.is_none() && held.st_mode & 0o022 != 0 {
                    rfs::renameat_with(
                        &backup.dir,
                        &saved,
                        &directory.dir,
                        &entry.name,
                        RenameFlags::NOREPLACE,
                    )
                } else {
                    rfs::renameat(&backup.dir, &saved, &directory.dir, &entry.name)
                }
                .map_err(|e| e.to_string())?;
            } else if ours {
                rfs::unlinkat(&directory.dir, &entry.name, AtFlags::empty())
                    .map_err(|e| e.to_string())?;
            }
            Ok(())
        }

        fn rollback(&mut self) {
            for entry in self.entries.drain(..).rev() {
                if entry.created.is_none() && entry.saved.is_none() {
                    continue;
                }
                let directory = &mut self.parents[entry.parent];
                let path = directory.path.join(&entry.name);
                let backup = entry.saved.as_ref().and_then(|saved| {
                    directory
                        .stage
                        .as_ref()
                        .map(|backup| directory.stage_path(backup).join(saved))
                });
                if let Err(error) = Self::restore_entry(directory, entry) {
                    log(&format!(
                        "{}: restore socket entry: {error}",
                        path.display()
                    ));
                    if let Some(backup) = backup {
                        log(&format!("saved socket entry: {}", backup.display()));
                    }
                }
            }
            for directory in self.parents.iter_mut().filter(|dir| dir.stage.is_some()) {
                if let Err(error) = directory.hold().and_then(|_| directory.remove_stage(false)) {
                    log(&error);
                }
            }
            for created in self.directories.iter().rev() {
                if let Some(child) = self.parents.iter_mut().find(|directory| {
                    directory.changed && same_inode(&created.inode, &directory.original)
                }) && let Err(error) = child.hold()
                {
                    log(&error);
                    continue;
                }
                let parent = &mut self.parents[created.parent];
                if let Err(error) = parent.hold().and_then(|_| {
                    remove_socket_startup_entry(
                        &parent.dir,
                        &created.name,
                        &created.inode,
                        AtFlags::REMOVEDIR,
                    )
                    .map_err(|e| e.to_string())
                }) {
                    log(&format!(
                        "{}: remove new socket directory: {error}",
                        parent.path.join(&created.name).display()
                    ));
                }
            }
            for directory in self.parents.iter_mut().rev() {
                if let Err(error) = directory.finish(false) {
                    log(&error);
                }
            }
        }

        fn discard_backups(&self) {
            for entry in &self.entries {
                let directory = &self.parents[entry.parent];
                if let (Some(saved), Some(stage)) = (&entry.saved, &directory.stage)
                    && let Err(error) = rfs::unlinkat(&stage.dir, saved, AtFlags::empty())
                {
                    log(&format!(
                        "{}: remove saved socket: {error}",
                        directory.stage_path(stage).join(saved).display()
                    ));
                }
            }
            for directory in &self.parents {
                if let Err(error) = directory.remove_stage(true) {
                    log(&error);
                }
            }
        }

        fn prepare_cleanup(&mut self) -> Result<(), String> {
            let uid = rustix::process::geteuid().as_raw();
            let peer_directories: HashSet<_> = self
                .parents
                .iter()
                .filter(|directory| directory.published_owner() != uid)
                .map(|directory| (directory.original.st_dev, directory.original.st_ino))
                .collect();
            let saved_parents: HashSet<_> = self
                .entries
                .iter()
                .filter(|entry| entry.saved.is_some())
                .map(|entry| entry.parent)
                .collect();
            for (index, directory) in self.parents.iter_mut().enumerate() {
                if directory.stage.is_none() {
                    continue;
                }
                if !saved_parents.contains(&index) {
                    directory.remove_stage(false)?;
                    directory.stage = None;
                } else if directory.published_owner() != uid
                    && let Some(stage) = &mut directory.stage
                {
                    let mut previous = None;
                    for path in directory.path.ancestors().skip(1) {
                        let anchor = match rfs::openat(
                            previous.as_ref().unwrap_or(&directory.dir),
                            "..",
                            DIRECTORY_FLAGS,
                            Mode::empty(),
                        ) {
                            Ok(fd) => fd,
                            Err(e) => {
                                log(&format!(
                                    "{}: open socket staging anchor: {e}",
                                    path.display()
                                ));
                                break;
                            }
                        };
                        let stat = match rfs::fstat(&anchor) {
                            Ok(stat) => stat,
                            Err(e) => {
                                log(&format!(
                                    "{}: stat socket staging anchor: {e}",
                                    path.display()
                                ));
                                break;
                            }
                        };
                        if stat.st_dev != stage.inode.st_dev {
                            break;
                        }
                        if !peer_directories.contains(&(stat.st_dev, stat.st_ino))
                            && socket_dir_stat(&anchor, path, None).is_ok()
                        {
                            match rfs::renameat_with(
                                &directory.dir,
                                &stage.name,
                                &anchor,
                                &stage.name,
                                RenameFlags::NOREPLACE,
                            ) {
                                Ok(()) => {
                                    stage.anchor = Some((anchor, path.to_path_buf()));
                                    break;
                                }
                                Err(Errno::XDEV) => break,
                                Err(e) => log(&format!(
                                    "{}: move socket staging directory: {e}",
                                    path.display()
                                )),
                            }
                        }
                        previous = Some(anchor);
                    }
                }
            }
            Ok(())
        }
    }

    pub(super) type Listeners = Vec<(UnixListener, PathBuf)>;

    pub(super) fn prepare_configured(
        endpoints: Vec<(&Path, Option<u32>)>,
    ) -> Result<(PendingBind, Listeners), String> {
        let euid = rustix::process::geteuid().as_raw();
        let plans: Vec<_> = endpoints
            .iter()
            .map(|(path, peer)| {
                let parent = path.parent().ok_or("socket requires a parent directory")?;
                socket_domain(
                    parent,
                    if euid == 0 { peer.unwrap_or(0) } else { euid },
                    |fd, path| socket_dir_stat(fd, path, *peer),
                )
            })
            .collect::<Result<_, _>>()?;
        check_socket_domains(&plans)?;
        let mut startup = BindStartup::default();
        let result = (|| {
            let mut parents = Vec::with_capacity(endpoints.len());
            let mut domains = Vec::with_capacity(endpoints.len());
            for ((path, expected), plan) in endpoints.iter().zip(&plans) {
                let parent_path = path.parent().ok_or("socket requires a parent directory")?;
                let (dir, domain) = startup.open_parent(parent_path, plan, *expected)?;
                parents.push(startup.pin(&domain.parent, &dir, *expected)?);
                domains.push(domain);
            }
            check_socket_domains(&domains)?;

            if euid == 0 {
                let inode = |stat: &Stat| (stat.st_dev, stat.st_ino);
                let mut searchable: HashSet<_> = domains
                    .iter()
                    .filter(|domain| domain.uid != 0)
                    .flat_map(|domain| {
                        domain
                            .traversed
                            .iter()
                            .filter_map(|(_, stat)| stat.as_ref().map(inode))
                    })
                    .collect();
                for domain in domains.iter().filter(|domain| domain.uid != 0) {
                    if let Some(stat) = domain.parent_stat() {
                        searchable.remove(&inode(stat));
                    }
                }
                let created: HashSet<_> = startup
                    .directories
                    .iter()
                    .map(|dir| inode(&dir.inode))
                    .collect();
                for directory in &mut startup.parents {
                    let identity = inode(&directory.original);
                    if searchable.contains(&identity) && created.contains(&identity) {
                        directory.target = Some((Uid::ROOT, Mode::from_bits_truncate(0o711)));
                    }
                }
                for ((_, peer), &parent) in endpoints.iter().zip(&parents) {
                    let Some(owner) = peer else { continue };
                    let directory = &mut startup.parents[parent];
                    let identity = inode(&directory.original);
                    if searchable.contains(&identity) {
                        if created.contains(&identity) {
                            directory.target = Some((Uid::ROOT, Mode::from_bits_truncate(0o511)));
                        }
                    } else if *owner != 0 || directory.original.st_mode & 0o022 == 0 {
                        directory.target = Some((Uid::from_raw(*owner), Mode::RUSR | Mode::XUSR));
                    }
                }
            }

            let mut bound = HashMap::<_, &Path>::new();
            let mut out = Vec::with_capacity(endpoints.len());
            for ((path, expected), parent) in endpoints.into_iter().zip(parents) {
                let name = path.file_name().ok_or("socket requires a file name")?;
                if let Some(stat) = socket_entry_at(&startup.parents[parent].dir, name)
                    .map_err(|e| format!("{}: stat socket entry: {e}", path.display()))?
                    && let Some(previous) = bound.get(&(stat.st_dev, stat.st_ino))
                {
                    return Err(format!(
                        "{} and {} refer to the same socket entry",
                        previous.display(),
                        path.display()
                    ));
                }
                let listener = startup.bind_one(path, name, parent, expected)?;
                let entry = startup
                    .entries
                    .last()
                    .and_then(|entry| entry.created)
                    .ok_or("bound socket entry was not recorded")?;
                bound.insert((entry.st_dev, entry.st_ino), path);
                out.push((listener, path.to_path_buf()));
            }
            Ok(out)
        })();
        let pending = PendingBind(Some(startup));
        Ok((pending, result?))
    }

    #[cfg(test)]
    pub(super) fn bind_configured(
        endpoints: Vec<(&Path, Option<u32>)>,
    ) -> Result<Listeners, String> {
        let (mut pending, listeners) = prepare_configured(endpoints)?;
        pending.commit()?;
        Ok(listeners)
    }
}

fn prepare_bound_listeners(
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
fn validate_inherited_socket(fd: RawFd) -> Result<(), String> {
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

/// Enforce the absoluteness the config type docs promise: a CWD-relative
/// socket or keys path would resolve against whatever directory the
/// daemon happened to start in.
fn validate_absolute_paths(cfg: &Config) -> Result<(), String> {
    for path in cfg.credentials.keys() {
        if !path.is_absolute() {
            return Err(format!(
                "{}: socket path must be absolute (fail closed)",
                path.display()
            ));
        }
    }
    if let KeysSource::File(p) = &cfg.keys
        && !p.is_absolute()
    {
        return Err(format!(
            "{}: keys file path must be absolute (fail closed)",
            p.display()
        ));
    }
    Ok(())
}

/// Preflight: prove every credential is servable — and every peer_user
/// resolvable — before accepting anyone. An empty resolved value is
/// unservable (zero bytes means refusal on the wire), so it fails here
/// at startup naming the key rather than leaving
/// the daemon looking healthy while the credential permanently fails
/// with a misdiagnosing message.
fn preflight_credentials(
    cfg: &Config,
    ring: &KeyRing,
) -> Result<std::collections::HashMap<PathBuf, Option<u32>>, String> {
    let mut peer_uids: std::collections::HashMap<PathBuf, Option<u32>> =
        std::collections::HashMap::new();
    for (path, entry) in &cfg.credentials {
        let value = resolve(entry, ring, KeyNaming::Env)
            .map_err(|e| format!("preflight {}: {e}", path.display()))?;
        if value.is_empty() {
            return Err(format!(
                "preflight {}: {} resolved to an empty value, which can never be served (zero bytes means refusal on the wire)",
                path.display(),
                entry.key
            ));
        }
        let uid = entry
            .peer_user
            .as_deref()
            .map(uid_of)
            .transpose()
            .map_err(|e| format!("preflight {}: {e}", path.display()))?;
        peer_uids.insert(path.clone(), uid);
    }
    Ok(peer_uids)
}

/// Load keys under the configured source's custody rules, bind sockets, and serve credential requests.
///
/// The caller applies process hardening. Normally runs until process termination.
/// A single socket is served on the calling thread. Serving workers wait for
/// the socket transaction to commit before reading credentials.
///
/// # Errors
/// Returns startup failures and unwinding panics observed while serving a single
/// socket or joining workers. Builds with abort-on-panic terminate on a panic.
pub fn run(args: &Args) -> Result<(), String> {
    let raw = read_regular_capped(&args.config, rustix::fs::OFlags::empty())?;
    let cfg: Config =
        serde_json::from_slice(&raw).map_err(|e| format!("{}: {e}", args.config.display()))?;
    if cfg.credentials.is_empty() {
        return Err("config maps no credentials; nothing to do".into());
    }
    validate_absolute_paths(&cfg)?;

    // The daemon's fetch contract is dotenvx-style env entries only; the
    // bundle adapter is an exec-mode surface, so the ring requires Env
    // naming alone here.
    let path = keys_path(&cfg.keys)?;
    let namings = &[KeyNaming::Env];
    let ring = Arc::new(match cfg.keys {
        KeysSource::Credential(_) => crate::key_source::load_credential(&path, namings)?,
        KeysSource::File(_) => KeyRing::load(&path, namings)?,
    });

    let peer_uids = preflight_credentials(&cfg, &ring)?;
    log(&format!(
        "preflight ok: {} credential(s) decryptable",
        cfg.credentials.len()
    ));
    // --allow-nonroot never overrides a configured peer_user; say so once at startup
    // when both are present.
    if args.allow_nonroot && peer_uids.values().any(Option::is_some) {
        log(
            "note: --allow-nonroot does not override configured peer_user ACLs — peer_user sockets still verify the connecting uid",
        );
    }

    let (mut pending, listeners) = if args.bind {
        let (pending, listeners) = prepare_bound_listeners(&cfg, &peer_uids)?;
        (Some(pending), listeners)
    } else {
        (None, acquire_listeners(&cfg, false, &peer_uids)?)
    };
    let single_socket = listeners.len() == 1;
    let mut workers = Vec::with_capacity(listeners.len());
    let prepared = (|| {
        for (listener, path) in listeners {
            let entry = cfg
                .credentials
                .get(&path)
                .ok_or_else(|| {
                    format!(
                        "{}: internal: listener path missing from config",
                        path.display()
                    )
                })?
                .clone();
            let peer_uid = peer_uids.get(&path).copied().flatten();
            let ring = Arc::clone(&ring);
            let allow = args.allow_nonroot;
            let label = path.clone();
            let serve_socket = move || serve(listener, path, entry, peer_uid, ring, allow);
            if single_socket {
                if let Some(pending) = &mut pending {
                    pending.commit()?;
                }
                // A dedicated worker would allocate another stack within the memory-lock budget.
                log("serving 1 socket(s)");
                return std::panic::catch_unwind(serve_socket)
                    .map_err(|_| "credential server thread panicked".into());
            }
            let (start, gate) = std::sync::mpsc::channel();
            let handle = thread::Builder::new()
                .name(format!("serve:{}", label.display()))
                .spawn(move || {
                    if gate.recv().is_ok() {
                        serve_socket();
                    }
                })
                .map_err(|e| format!("spawn: {e}"))?;
            workers.push((start, handle));
        }
        if let Some(pending) = &mut pending {
            pending.commit()?;
        }
        Ok(())
    })();
    if let Err(error) = prepared {
        for (start, worker) in workers {
            drop(start);
            if worker.join().is_err() {
                log("credential server thread panicked during startup");
            }
        }
        return Err(error);
    }
    if !workers.is_empty() {
        log(&format!("serving {} socket(s)", workers.len()));
    }
    for (start, _) in &workers {
        start
            .send(())
            .map_err(|_| "credential server worker exited before serving".to_owned())?;
    }
    for (_, worker) in workers {
        worker
            .join()
            .map_err(|_| "credential server thread panicked")?;
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn fetch_bytes_roundtrip_and_empty_fails_closed() {
        let dir = crate::test_util::temp_dir::TestDir::new("server");
        let sock = dir.join("t.sock");
        let listener = UnixListener::bind(&sock).unwrap();
        let t = thread::spawn(move || {
            for (i, conn) in listener.incoming().take(2).enumerate() {
                let mut s = conn.unwrap();
                if i == 0 {
                    s.write_all(b"sekrit").unwrap();
                }
                let _ = s.shutdown(Shutdown::Both);
            }
        });
        assert_eq!(&*fetch_bytes(&sock).unwrap(), b"sekrit");
        assert!(fetch_bytes(&sock).unwrap_err().contains("zero bytes"));
        t.join().unwrap();
    }

    fn fetch_wire(bytes: &[u8], protocol: SocketProtocol) -> Result<Zeroizing<Vec<u8>>, String> {
        let dir = crate::test_util::temp_dir::TestDir::new("frame");
        let sock = dir.join("credential.sock");
        let listener = UnixListener::bind(&sock).map_err(|e| e.to_string())?;
        let bytes = bytes.to_vec();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let _ = stream.write_all(&bytes);
        });
        let response =
            fetch_bytes_with_options(&sock, protocol, Some(rustix::process::geteuid().as_raw()));
        server
            .join()
            .map_err(|_| "mock credential server panicked")?;
        response
    }

    #[test]
    fn framed_fetch_is_binary_exact_and_raw_remains_unframed() {
        let payload = b"a\0b\xff";
        let mut framed = Vec::new();
        write_credential(&mut framed, payload, SocketProtocol::Framed).unwrap();
        assert_eq!(&framed[..FRAME_HEADER_BYTES], b"PMCR\0\0\0\x01\0\0\0\x04");
        assert_eq!(
            &*fetch_wire(&framed, SocketProtocol::Framed).unwrap(),
            payload
        );
        let mut raw = Vec::new();
        write_credential(&mut raw, payload, SocketProtocol::Raw).unwrap();
        assert_eq!(raw, payload);
        assert_eq!(&*fetch_wire(&raw, SocketProtocol::Raw).unwrap(), payload);
    }

    #[test]
    fn framed_payload_cap_does_not_include_its_header() {
        let payload = vec![0x5a; MAX_READ_BYTES as usize];
        let mut frame = Vec::with_capacity(FRAME_HEADER_BYTES + payload.len());
        write_credential(&mut frame, &payload, SocketProtocol::Framed).unwrap();
        let received = fetch_wire(&frame, SocketProtocol::Framed).unwrap();
        assert_eq!(&*received, &payload);
    }

    #[test]
    fn framed_fetch_rejects_incomplete_invalid_and_extra_data() {
        let frame = b"PMCR\0\0\0\x01\0\0\0\x03a\0b";
        for length in 0..FRAME_HEADER_BYTES {
            assert!(
                fetch_wire(&frame[..length], SocketProtocol::Framed)
                    .unwrap_err()
                    .contains("truncated credential frame header")
            );
        }
        for length in FRAME_HEADER_BYTES..frame.len() {
            assert!(
                fetch_wire(&frame[..length], SocketProtocol::Framed)
                    .unwrap_err()
                    .contains("truncated credential frame payload")
            );
        }
        let mut invalid = frame.to_vec();
        invalid[7] = 2;
        assert!(
            fetch_wire(&invalid, SocketProtocol::Framed)
                .unwrap_err()
                .contains("magic/version")
        );
        invalid = frame.to_vec();
        invalid.push(0);
        assert!(
            fetch_wire(&invalid, SocketProtocol::Framed)
                .unwrap_err()
                .contains("extra bytes")
        );
        for length in [0, MAX_READ_BYTES as u32 + 1, u32::MAX] {
            let mut header = frame[..FRAME_HEADER_BYTES].to_vec();
            header[FRAME_MAGIC.len()..].copy_from_slice(&length.to_be_bytes());
            assert!(
                fetch_wire(&header, SocketProtocol::Framed)
                    .unwrap_err()
                    .contains("1..=16 MiB")
            );
        }
    }

    #[test]
    fn framed_fetch_checks_server_uid_before_reading() {
        let dir = crate::test_util::temp_dir::TestDir::new("frame-uid");
        let sock = dir.join("credential.sock");
        let listener = UnixListener::bind(&sock).unwrap();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut bytes = [0_u8; 1];
            assert_eq!(stream.read(&mut bytes).unwrap(), 0);
        });
        let start = Instant::now();
        let wrong_uid = rustix::process::geteuid().as_raw() ^ 1;
        let error =
            fetch_bytes_with_options(&sock, SocketProtocol::Framed, Some(wrong_uid)).unwrap_err();
        assert!(error.contains("does not match expected uid"), "{error}");
        assert!(start.elapsed() < IO_TIMEOUT);
        server.join().unwrap();
        assert!(
            fetch_bytes_with_options(&sock, SocketProtocol::Framed, None)
                .unwrap_err()
                .contains("requires an expected server uid")
        );
    }

    #[test]
    fn framed_fetch_uses_one_deadline_for_header_and_payload() {
        let (mut client, mut server) = UnixStream::pair().unwrap();
        let writer = thread::spawn(move || {
            server.write_all(b"PMCR\0\0\0\x01\0\0\x01\0").unwrap();
            while server.write_all(b"x").is_ok() {
                thread::sleep(Duration::from_millis(10));
            }
        });
        let start = Instant::now();
        let error = read_fetch(
            &mut client,
            Path::new("/test.sock"),
            start + Duration::from_millis(100),
            SocketProtocol::Framed,
        )
        .unwrap_err();
        assert!(error.contains("timed out"), "{error}");
        assert!(start.elapsed() < Duration::from_secs(2));
        drop(client);
        writer.join().unwrap();
    }

    #[test]
    fn fetch_deadline_rejects_a_slow_partial_response() {
        let (mut client, mut server) = UnixStream::pair().unwrap();
        let writer = thread::spawn(move || {
            while server.write_all(b"x").is_ok() {
                thread::sleep(Duration::from_millis(10));
            }
        });
        let start = Instant::now();
        assert!(
            read_fetch(
                &mut client,
                Path::new("/test.sock"),
                start + Duration::from_millis(100),
                SocketProtocol::Raw,
            )
            .is_err()
        );
        assert!(start.elapsed() < Duration::from_secs(2));
        drop(client);
        writer.join().unwrap();
    }

    #[test]
    fn regular_reads_reject_special_files_and_preserve_config_aliases() {
        let dir = crate::test_util::temp_dir::TestDir::new("regular-read");
        let fifo = dir.join("fifo");
        assert!(
            std::process::Command::new("mkfifo")
                .arg(&fifo)
                .status()
                .unwrap()
                .success()
        );
        assert!(
            read_regular_capped(&fifo, rustix::fs::OFlags::empty())
                .unwrap_err()
                .contains("not a regular file")
        );
        assert!(read_regular_capped(&dir, rustix::fs::OFlags::empty()).is_err());
        fs::write(dir.join("config"), b"{}").unwrap();
        std::os::unix::fs::symlink("config", dir.join("alias")).unwrap();
        assert_eq!(
            &*read_regular_capped(&dir.join("alias"), rustix::fs::OFlags::empty()).unwrap(),
            b"{}"
        );
        assert!(read_regular_capped(&dir.join("alias"), rustix::fs::OFlags::NOFOLLOW).is_err());
    }

    #[test]
    fn peer_user_is_never_an_id_option() {
        for name in ["", "-r", "--help"] {
            assert!(uid_of(name).unwrap_err().contains("expected a user name"));
        }
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn inherited_fds_must_be_open_listening_stream_sockets() {
        use std::os::fd::AsRawFd as _;
        assert!(validate_inherited_socket(-1).is_err());
        let dir = crate::test_util::temp_dir::TestDir::new("inherited-socket");
        let file = fs::File::create(dir.join("regular")).unwrap();
        assert!(validate_inherited_socket(file.as_raw_fd()).is_err());
        let (stream, _peer) = UnixStream::pair().unwrap();
        assert!(validate_inherited_socket(stream.as_raw_fd()).is_err());
        let tcp = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
        assert!(validate_inherited_socket(tcp.as_raw_fd()).is_err());
        let listener = UnixListener::bind(dir.join("listener.sock")).unwrap();
        validate_inherited_socket(listener.as_raw_fd()).unwrap();
    }

    #[test]
    fn socket_parent_walk_preserves_aliases_and_checks_ancestors() {
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
        let dir = crate::test_util::temp_dir::TestDir::new("socket-walk");
        let parent = dir.join("parent");
        fs::create_dir(&parent).unwrap();
        fs::set_permissions(&parent, fs::Permissions::from_mode(0o700)).unwrap();
        std::os::unix::fs::symlink(&parent, dir.join("alias")).unwrap();
        let path = dir.join("alias/new/../nested");
        let uid = rustix::process::geteuid().as_raw();
        let open = |path: &Path| {
            let plan = binding::socket_domain(path, uid, |fd, path| {
                binding::socket_dir_stat(fd, path, None)
            })?;
            binding::BindStartup::default()
                .open_parent(path, &plan, None)
                .map(|(fd, _)| fd)
        };
        let opened = open(&path);
        if !crate::test_util::root_has_trusted_owner() {
            assert_eq!(
                opened.unwrap_err(),
                "/: socket ancestor is owned by an untrusted user"
            );
            assert!(!parent.join("new").exists());
            assert!(!parent.join("nested").exists());
            return;
        }
        let opened = opened.unwrap();
        assert_eq!(
            rustix::fs::fstat(&opened).unwrap().st_ino,
            fs::metadata(parent.join("nested")).unwrap().ino()
        );
        assert!(open(&dir.join("alias")).is_err());
        fs::set_permissions(&parent, fs::Permissions::from_mode(0o777)).unwrap();
        assert!(open(&parent).unwrap_err().contains("untrusted replacement"));
        assert!(
            open(&parent.join("nested"))
                .unwrap_err()
                .contains("untrusted replacement")
        );
    }

    #[test]
    fn socket_bind_stays_in_its_pinned_directory_and_restores_cwd() {
        const CHILD: &str = "POSTMASTER_TEST_PINNED_SOCKET";
        if std::env::var_os(CHILD).is_none() {
            let status = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "server::tests::socket_bind_stays_in_its_pinned_directory_and_restores_cwd",
                ])
                .env(CHILD, "1")
                .status()
                .unwrap();
            assert!(status.success());
            return;
        }
        let dir = crate::test_util::temp_dir::TestDir::new("socket-pin");
        let parent = dir.join("parent");
        fs::create_dir(&parent).unwrap();
        let fd =
            binding::socket_domain(&parent, rustix::process::geteuid().as_raw(), |fd, path| {
                binding::socket_dir_stat(fd, path, None)
            })
            .and_then(|plan| {
                binding::BindStartup::default()
                    .open_parent(&parent, &plan, None)
                    .map(|(fd, _)| fd)
            });
        if !crate::test_util::root_has_trusted_owner() {
            assert_eq!(
                fd.unwrap_err(),
                "/: socket ancestor is owned by an untrusted user"
            );
            assert!(!parent.join("cred.sock").exists());
            return;
        }
        let fd = fd.unwrap();
        fs::rename(&parent, dir.join("pinned")).unwrap();
        fs::create_dir(dir.join("unrelated")).unwrap();
        std::os::unix::fs::symlink(dir.join("unrelated"), &parent).unwrap();
        let cwd = std::env::current_dir().unwrap();
        let listener = binding::bind_in_directory(&fd, std::ffi::OsStr::new("cred.sock")).unwrap();
        assert_eq!(std::env::current_dir().unwrap(), cwd);
        assert!(dir.join("pinned/cred.sock").exists());
        assert!(!dir.join("unrelated/cred.sock").exists());
        assert!(binding::bind_in_directory(&fd, std::ffi::OsStr::new("cred.sock")).is_err());
        assert_eq!(std::env::current_dir().unwrap(), cwd);
        drop(listener);
    }

    #[test]
    fn socket_bind_rejects_duplicate_endpoints_and_replaces_stale_sockets() {
        const CHILD: &str = "POSTMASTER_TEST_SOCKET_ENDPOINTS";
        if std::env::var_os(CHILD).is_none() {
            let status = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "server::tests::socket_bind_rejects_duplicate_endpoints_and_replaces_stale_sockets",
                ])
                .env(CHILD, "1")
                .status()
                .unwrap();
            assert!(status.success());
            return;
        }

        let dir = crate::test_util::temp_dir::TestDir::new("socket-endpoints");
        let parent = dir.join("real/sub");
        fs::create_dir_all(&parent).unwrap();
        std::os::unix::fs::symlink("real", dir.join("alias")).unwrap();
        let first = parent.join("first.sock");
        let alias = dir.join("alias/sub/first.sock");
        let other = dir.join("alias/sub/other.sock");
        let entry = Entry {
            env_file: dir.join(".env"),
            key: "KEY".into(),
            env_file_sha256: Vec::new(),
            peer_user: None,
            protocol: SocketProtocol::Raw,
        };
        let bind_pair = |second: &Path| {
            let cfg = Config {
                keys: KeysSource::File(dir.join(".env.keys")),
                credentials: [
                    (first.clone(), entry.clone()),
                    (second.into(), entry.clone()),
                ]
                .into(),
            };
            acquire_listeners(&cfg, true, &std::collections::HashMap::new())
        };

        if !crate::test_util::root_has_trusted_owner() {
            assert!(bind_pair(&alias).unwrap_err().contains("untrusted user"));
            return;
        }
        let err = bind_pair(&alias).unwrap_err();
        assert!(err.contains("same socket entry"), "{err}");
        assert!(err.contains(first.to_str().unwrap()), "{err}");
        assert!(err.contains(alias.to_str().unwrap()), "{err}");

        assert!(!first.exists());
        drop(UnixListener::bind(&first).unwrap());
        let listeners = bind_pair(&other).unwrap();
        assert_eq!(listeners.len(), 2);
        for (listener, path) in &listeners {
            listener.set_nonblocking(true).unwrap();
            let _client = UnixStream::connect(path).unwrap();
            assert!(
                listener.accept().is_ok(),
                "{} did not reach its listener",
                path.display()
            );
        }
    }

    #[test]
    fn socket_bind_preserves_access_and_rolls_back_the_set() {
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};

        const CHILD: &str = "POSTMASTER_TEST_SOCKET_STARTUP";
        if std::env::var_os(CHILD).is_none() {
            let status = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "server::tests::socket_bind_preserves_access_and_rolls_back_the_set",
                ])
                .env(CHILD, "1")
                .status()
                .unwrap();
            assert!(status.success());
            return;
        }

        if !crate::test_util::root_has_trusted_owner() {
            return;
        }
        let privileged = rustix::process::geteuid().is_root();
        let peer = if privileged {
            Some(uid_of("nobody").unwrap())
        } else {
            None
        };
        for reverse in [false, true] {
            let dir =
                crate::test_util::temp_dir::TestDir::new_in("socket-order", Path::new("/tmp"));
            let base = dir.join("base");
            fs::create_dir(&base).unwrap();
            fs::set_permissions(&base, fs::Permissions::from_mode(0o750)).unwrap();
            let missing = base.join("new");
            std::os::unix::fs::symlink(&missing, dir.join("alias")).unwrap();
            let first = base.join("first.sock");
            let second = dir.join("alias/peer/second.sock");
            let mut endpoints = vec![(first.as_path(), Some(0)), (second.as_path(), peer)];
            if reverse {
                endpoints.reverse();
            }
            let listeners = binding::bind_configured(endpoints).unwrap();
            for (listener, path) in listeners {
                listener.set_nonblocking(true).unwrap();
                let _client = UnixStream::connect(path).unwrap();
                assert!(listener.accept().is_ok());
            }
            assert_eq!(fs::metadata(&base).unwrap().mode() & 0o777, 0o750);
            if let Some(peer) = peer {
                assert_eq!(fs::metadata(&missing).unwrap().mode() & 0o777, 0o711);
                let parent = fs::metadata(missing.join("peer")).unwrap();
                assert_eq!((parent.uid(), parent.mode() & 0o777), (peer, 0o500));
            }
        }

        let dir = crate::test_util::temp_dir::TestDir::new_in("socket-rollback", Path::new("/tmp"));
        let parent = dir.join("parent");
        fs::create_dir(&parent).unwrap();
        let stale = parent.join("saved.sock");
        drop(UnixListener::bind(&stale).unwrap());
        fs::set_permissions(&parent, fs::Permissions::from_mode(0o750)).unwrap();
        if let Some(peer) = peer {
            rustix::fs::chown(&parent, Some(rustix::fs::Uid::from_raw(peer)), None).unwrap();
        }
        let original = fs::metadata(&stale).unwrap();
        let metadata = fs::metadata(&parent).unwrap();
        let fresh = dir.join("new/live.sock");
        let bad = dir.join("later").join("x".repeat(108));
        let error = binding::bind_configured(vec![(&stale, peer), (&fresh, None), (&bad, None)])
            .unwrap_err();
        assert!(error.contains("bind:"), "{error}");
        let restored = fs::metadata(&stale).unwrap();
        assert_eq!(
            (restored.dev(), restored.ino()),
            (original.dev(), original.ino())
        );
        let restored = fs::metadata(&parent).unwrap();
        assert_eq!(
            (restored.uid(), restored.gid(), restored.mode()),
            (metadata.uid(), metadata.gid(), metadata.mode()),
        );
        assert_eq!(fs::read_dir(&parent).unwrap().count(), 1);
        assert!(!dir.join("new").exists());
        assert!(!dir.join("later").exists());

        let (mut pending, listeners) =
            binding::prepare_configured(vec![(&fresh, None), (&stale, peer)]).unwrap();
        assert_eq!(
            pending.fail_after_first_handoff().unwrap_err(),
            "socket directory handoff failed"
        );
        drop(listeners);
        drop(pending);
        let restored = fs::metadata(&stale).unwrap();
        assert_eq!(
            (restored.dev(), restored.ino()),
            (original.dev(), original.ino())
        );
        let restored = fs::metadata(&parent).unwrap();
        assert_eq!(
            (restored.uid(), restored.gid(), restored.mode()),
            (metadata.uid(), metadata.gid(), metadata.mode())
        );
        assert_eq!(fs::read_dir(&parent).unwrap().count(), 1);
        assert!(!dir.join("new").exists());
    }

    #[test]
    #[cfg(not(target_os = "macos"))]
    fn verify_id_candidate_rejects_untrusted_file() {
        // A user-owned, group/other-writable file must fail: non-root
        // runs trip the root-ownership check, root runs trip the
        // write-bits check — either way the file is refused.
        use std::os::unix::fs::PermissionsExt;
        let fixture = crate::test_util::temp_dir::TestDir::new("server");
        let path = fixture.join("fixture");
        fs::write(&path, b"fake id").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o666)).unwrap();
        let p = path.to_str().unwrap().to_string();

        let err = verify_id_candidate(&p).unwrap_err();

        let _ = fs::remove_file(&path);
        if crate::test_util::root_has_trusted_owner() {
            assert!(
                err.contains("owned by uid") || err.contains("writable"),
                "{err}"
            );
        } else {
            assert_eq!(err, "/: directory path is owned by an untrusted user");
        }
    }

    #[test]
    #[cfg(not(target_os = "macos"))]
    fn verified_id_binary_uses_system_paths_or_fails_closed() {
        let paths = ["/usr/bin/id", "/bin/id", "/run/current-system/sw/bin/id"];
        let available = paths.iter().any(|p| Path::new(p).try_exists().unwrap());
        let result = verified_id_binary();
        if available && crate::test_util::root_has_trusted_owner() {
            assert!(result.unwrap().is_absolute());
        } else {
            let err = result.unwrap_err();
            assert!(err.starts_with("no trustworthy `id` binary found"), "{err}");
            assert!(err.contains("refusing PATH resolution"), "{err}");
            for path in paths {
                assert!(err.contains(path), "{err}");
            }
        }
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn id_lookup_accepts_trusted_nix_style_aliases() {
        use std::os::unix::fs::PermissionsExt as _;
        if !rustix::process::geteuid().is_root() {
            return;
        }
        let dir = crate::test_util::temp_dir::TestDir::new("id-alias");
        let target = dir.join("store/bin");
        fs::create_dir_all(&target).unwrap();
        fs::copy(verified_id_binary().unwrap(), target.join("id")).unwrap();
        fs::set_permissions(target.join("id"), fs::Permissions::from_mode(0o755)).unwrap();
        fs::create_dir(dir.join("current-system")).unwrap();
        std::os::unix::fs::symlink(dir.join("store"), dir.join("current-system/sw")).unwrap();
        std::os::unix::fs::symlink("id", target.join("id-link")).unwrap();
        let alias = dir.join("current-system/sw/bin/id-link");
        let verified = verify_id_candidate(alias.to_str().unwrap()).unwrap();
        assert_eq!(verified, target.join("id"));
        fs::remove_file(target.join("id-link")).unwrap();
        let out = std::process::Command::new(&verified)
            .arg("-u")
            .output()
            .unwrap();
        assert!(out.status.success());
        assert_eq!(out.stdout, b"0\n");
        fs::set_permissions(&verified, fs::Permissions::from_mode(0o775)).unwrap();
        assert!(
            verify_id_candidate(verified.to_str().unwrap())
                .unwrap_err()
                .contains("writable")
        );
    }

    #[test]
    fn preflight_rejects_empty_resolved_value() {
        // Zero bytes means refusal on the wire, so an empty value must fail at startup,
        // not at first fetch.
        let dir = crate::test_util::temp_dir::TestDir::new("server");
        let env_file = dir.join(".env");
        fs::write(&env_file, "KEY=\n").unwrap();
        let mut credentials = std::collections::HashMap::new();
        credentials.insert(
            PathBuf::from("/run/postmaster-credd/svc/KEY.sock"),
            Entry {
                env_file,
                key: "KEY".to_string(),
                env_file_sha256: vec![{
                    use sha2::Digest as _;
                    sha2::Sha256::digest(b"KEY=\n").into()
                }],
                peer_user: None,
                protocol: SocketProtocol::Raw,
            },
        );
        let cfg = Config {
            keys: KeysSource::File(dir.join(".env.keys")),
            credentials,
        };
        let ring = KeyRing::from_pairs(
            [(
                "DOTENV_PRIVATE_KEY".to_string(),
                Zeroizing::new("11".repeat(32)),
            )],
            &[KeyNaming::Env],
        )
        .unwrap();
        let err = preflight_credentials(&cfg, &ring).unwrap_err();
        assert!(err.contains("empty value"), "{err}");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn validate_absolute_paths_rejects_relative() {
        // Socket and keys paths must be absolute.
        let mut credentials = std::collections::HashMap::new();
        credentials.insert(
            PathBuf::from("relative/key.sock"),
            Entry {
                env_file: PathBuf::from("/x/.env"),
                key: "K".to_string(),
                env_file_sha256: Vec::new(),
                peer_user: None,
                protocol: SocketProtocol::Raw,
            },
        );
        let cfg = Config {
            keys: KeysSource::File(PathBuf::from("/abs/.env.keys")),
            credentials,
        };
        let err = validate_absolute_paths(&cfg).unwrap_err();
        assert!(err.contains("absolute"), "{err}");

        // The keys-file leg: a relative keys path is caught too.
        let cfg2 = Config {
            keys: KeysSource::File(PathBuf::from("rel/.env.keys")),
            credentials: std::collections::HashMap::new(),
        };
        let err = validate_absolute_paths(&cfg2).unwrap_err();
        assert!(err.contains("absolute"), "{err}");
    }

    #[test]
    fn read_capped_passes_at_cap_and_fails_over_cap() {
        // Accept the exact cap; reject excess bytes rather than serving a truncated secret.
        let at_cap = std::io::repeat(0x41).take(MAX_READ_BYTES);
        let got = read_capped(at_cap, Path::new("/test")).unwrap();
        assert_eq!(got.len() as u64, MAX_READ_BYTES);
        assert!(got.iter().all(|b| *b == 0x41));

        let over_cap = std::io::repeat(0x41).take(MAX_READ_BYTES + 1);
        let err = read_capped(over_cap, Path::new("/test")).unwrap_err();
        assert!(err.contains("size cap"), "{err}");
    }

    #[test]
    fn socket_domains_are_checked_before_mutation_including_aliases() {
        let dir = crate::test_util::temp_dir::TestDir::new("socket-domains");
        let parent = dir.join("sockets");
        fs::create_dir(&parent).unwrap();
        std::os::unix::fs::symlink(&parent, dir.join("alias")).unwrap();
        fs::create_dir_all(dir.join("outside/sub")).unwrap();
        std::os::unix::fs::symlink(dir.join("outside"), parent.join("escape")).unwrap();
        for second in [
            parent.join("B.sock"),
            parent.join("nested/B.sock"),
            dir.join("alias/nested/B.sock"),
            parent.join("unused/../B.sock"),
            parent.join("escape/sub/B.sock"),
        ] {
            let first = parent.join("A.sock");
            let check = |first_uid, second_uid| {
                // The package sandbox can deny custody at / before this topology
                // check. Exercise the ownership graph independently of that check.
                let stat =
                    |fd: &OwnedFd, _: &Path| rustix::fs::fstat(fd).map_err(|e| e.to_string());
                let domains = [
                    binding::socket_domain(first.parent().unwrap(), first_uid, stat)?,
                    binding::socket_domain(second.parent().unwrap(), second_uid, stat)?,
                ];
                binding::check_socket_domains(&domains)
            };
            assert!(
                check(1001, 1002)
                    .unwrap_err()
                    .contains("conflicting ownership")
            );
            assert_eq!(fs::read_dir(&parent).unwrap().count(), 1);
            check(1001, 1001).unwrap();
            check(0, 0).unwrap();
        }
    }
}
