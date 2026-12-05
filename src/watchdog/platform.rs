//! Native process watches and descriptor-based storage identities.

use std::os::fd::{AsFd, BorrowedFd, OwnedFd};

use rustix::io::{self, Errno};
use serde::{Deserialize, Serialize};

/// Process identity within one boot. A PID can be reused after exit.
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, Serialize)]
pub(super) struct Identity {
    pub(super) pid: u32,
    pub(super) start: u64,
}

impl Identity {
    /// Read the process incarnation from the kernel. An absent PID returns
    /// `None`; inaccessible or invalid identity data returns an error.
    pub(super) fn read(pid: u32) -> Result<Option<Self>, String> {
        raw_pid(pid)?;
        Ok(os::process_start(pid)?.map(|start| Self { pid, start }))
    }

    /// Verify that the two recorded live process incarnations are related.
    /// Returns an error if the relationship cannot be inspected.
    pub(super) fn child_of(self, parent: Self) -> Result<bool, String> {
        if self == parent
            || Self::read(parent.pid)? != Some(parent)
            || Self::read(self.pid)? != Some(self)
        {
            return Ok(false);
        }

        // Confirm both incarnations after reading the movable parent relationship.
        Ok(os::process_parent(self.pid)? == Some(parent.pid)
            && Self::read(self.pid)? == Some(self)
            && Self::read(parent.pid)? == Some(parent))
    }
}

fn raw_pid(pid: u32) -> Result<i32, String> {
    i32::try_from(pid)
        .ok()
        .filter(|&pid| pid > 0)
        .ok_or_else(|| "invalid watchdog process ID".into())
}

/// A pollable exit watch bound to one process incarnation.
#[derive(Debug)]
pub(super) struct Watch {
    fd: OwnedFd,
    #[cfg(target_os = "macos")]
    pid: u32,
    #[cfg(target_os = "macos")]
    exited: std::cell::Cell<bool>,
}

impl Watch {
    /// Install an exit watch and verify the identity around registration.
    /// A departed incarnation returns `None`. Uncertain liveness returns an error.
    pub(super) fn open(identity: Identity) -> Result<Option<Self>, String> {
        if Identity::read(identity.pid)? != Some(identity) {
            return Ok(None);
        }
        let Some(fd) = os::watch(identity.pid)? else {
            return Ok(None);
        };
        if Identity::read(identity.pid)? != Some(identity) {
            return Ok(None);
        }
        Ok(Some(Self {
            fd,
            #[cfg(target_os = "macos")]
            pid: identity.pid,
            #[cfg(target_os = "macos")]
            exited: std::cell::Cell::new(false),
        }))
    }

    /// Adopt a pidfd from an authenticated descriptor-store slot for this
    /// incarnation. Reject malformed descriptors, mismatched identities, and
    /// any descriptor that does not establish live or exited status.
    #[cfg(target_os = "linux")]
    pub(super) fn from_retained(identity: Identity, fd: OwnedFd) -> Result<Self, String> {
        io::fcntl_setfd(&fd, io::FdFlags::CLOEXEC)
            .map_err(|e| format!("retained watchdog pidfd CLOEXEC: {e}"))?;
        let watch = Self { fd };
        // Read fdinfo before and after consulting /proc. If the PID is reused
        // during this check, the pidfd's original task is either exited or gone.
        let pid = os::retained_pid(watch.as_fd())?;
        let expected = raw_pid(identity.pid)?;
        if pid == expected && Identity::read(identity.pid)? == Some(identity) {
            if matches!(os::retained_pid(watch.as_fd())?, n if n == expected || n == -1) {
                return Ok(watch);
            }
        } else if (pid == expected || pid == -1) && watch.dead()? {
            return Ok(watch);
        }
        Err("retained pidfd does not match the recorded process".into())
    }

    /// Bind the watch to the exact process that connected this Unix socket.
    /// Returns an error if the kernel cannot supply a matching live pidfd.
    #[cfg(target_os = "linux")]
    pub(super) fn from_peer(
        identity: Identity,
        stream: &std::os::unix::net::UnixStream,
    ) -> Result<Self, String> {
        let watch = Self {
            fd: os::peer_pidfd(stream)
                .map_err(|e| format!("read watchdog socket peer pidfd: {e}"))?,
        };
        if os::retained_pid(watch.as_fd())? != raw_pid(identity.pid)?
            || Identity::read(identity.pid)? != Some(identity)
            || watch.dead()?
        {
            return Err("watchdog socket peer no longer matches the recorded process".into());
        }
        Ok(watch)
    }

    /// Report proven exit. A failed or unexpected kernel observation returns an error.
    #[cfg(target_os = "linux")]
    pub(super) fn dead(&self) -> Result<bool, String> {
        use rustix::event::{PollFd, PollFlags, Timespec, poll};

        let mut fds = [PollFd::new(self, PollFlags::IN)];
        let zero = Timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        poll(&mut fds, Some(&zero)).map_err(|e| format!("poll watchdog pidfd: {e}"))?;
        let events = fds[0].revents();
        if events.intersects(PollFlags::ERR | PollFlags::NVAL) {
            return Err("watchdog pidfd reported a poll error".into());
        }
        Ok(events.intersects(PollFlags::IN | PollFlags::HUP))
    }

    /// Report a process-exit notification, remembering it after it is consumed.
    /// Failed or unexpected notifications return an error.
    #[cfg(target_os = "macos")]
    pub(super) fn dead(&self) -> Result<bool, String> {
        if self.exited.get() {
            return Ok(true);
        }
        let exited = os::watch_exited(self.as_fd(), self.pid)?;
        self.exited.set(exited);
        Ok(exited)
    }
}

impl AsFd for Watch {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.fd.as_fd()
    }
}

/// Identity of the opened payload directory and its backing mount.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct StorageId {
    pub(super) device: u64,
    pub(super) inode: u64,
    pub(super) mount: u64,
}

/// Validate and identify a pinned directory using fd-relative calls.
/// Returns an error if the backing filesystem or its identity is unsupported.
/// The post-fork monitor uses this without allocating.
pub(super) fn storage_id(fd: impl AsFd) -> io::Result<StorageId> {
    use rustix::fs::{FileType, fstat};

    let fd = fd.as_fd();
    let stat = fstat(fd)?;
    if !FileType::from_raw_mode(stat.st_mode).is_dir() {
        return Err(Errno::NOTDIR);
    }
    #[cfg(target_os = "linux")]
    let device = stat.st_dev;
    #[cfg(target_os = "macos")]
    let device = u64::from(stat.st_dev.cast_unsigned());
    Ok(StorageId {
        device,
        inode: stat.st_ino,
        mount: os::mount_identity(fd)?,
    })
}

/// Read and validate the kernel's boot UUID. Returns an error for an
/// unavailable or malformed identity.
pub(super) fn boot_id() -> Result<[u8; 16], String> {
    let value = os::boot_uuid()?;
    let value = value.trim_end();
    let bytes = value.as_bytes();
    if bytes.len() != 36 || [8, 13, 18, 23].into_iter().any(|i| bytes[i] != b'-') {
        return Err("invalid kernel boot UUID".into());
    }
    let mut id = [0_u8; 16];
    hex::decode_to_slice(value.replace('-', ""), &mut id)
        .map_err(|_| "invalid kernel boot UUID".to_owned())?;
    Ok(id)
}

#[cfg(target_os = "linux")]
mod os {
    use std::fs::File;
    use std::io::Read as _;
    use std::os::fd::{AsRawFd as _, BorrowedFd, FromRawFd as _, OwnedFd};
    use std::os::unix::net::UnixStream;

    use rustix::fs::{AtFlags, PROC_SUPER_MAGIC, StatxFlags, fstatfs, statx};
    use rustix::io::{self, Errno, FdFlags, fcntl_setfd};
    use rustix::process::{Pid, PidfdFlags, pidfd_open};

    use super::raw_pid;

    fn proc_file(file: File) -> Result<Vec<u8>, String> {
        let filesystem = fstatfs(&file).map_err(|e| format!("stat watchdog procfs: {e}"))?;
        if filesystem.f_type != PROC_SUPER_MAGIC {
            return Err("watchdog process metadata requires procfs".into());
        }
        const LIMIT: u64 = 4096;
        let mut bytes = Vec::new();
        file.take(LIMIT + 1)
            .read_to_end(&mut bytes)
            .map_err(|e| format!("read watchdog procfs: {e}"))?;
        if bytes.len() as u64 > LIMIT {
            return Err("watchdog procfs record is too large".into());
        }
        Ok(bytes)
    }

    fn process_fields(pid: u32) -> Result<Option<(u64, u32)>, String> {
        match File::open(format!("/proc/{pid}/stat")) {
            Ok(file) => parse_process_fields(&proc_file(file)?).map(Some),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                // procfs may hide a live process. Only the kernel may certify absence.
                if watch(pid)?.is_none() {
                    Ok(None)
                } else {
                    Err("watchdog could not inspect a live process".into())
                }
            }
            Err(e) => Err(format!("open watchdog process metadata: {e}")),
        }
    }

    fn parse_process_fields(data: &[u8]) -> Result<(u64, u32), String> {
        const INVALID: &str = "invalid watchdog process metadata";
        // The comm field may contain parentheses, whitespace and non-UTF-8 bytes.
        let end = data.iter().rposition(|&byte| byte == b')').ok_or(INVALID)?;
        let tail = data.get(end + 1..).ok_or(INVALID)?;
        let mut fields = tail
            .split(u8::is_ascii_whitespace)
            .filter(|field| !field.is_empty());
        fields.next().ok_or(INVALID)?;
        let parent = fields.next().ok_or(INVALID)?;
        let start_time = fields.nth(17).ok_or(INVALID)?;
        let parent = std::str::from_utf8(parent)
            .map_err(|_| INVALID)?
            .parse::<u32>()
            .map_err(|_| INVALID)?;
        let start_time = std::str::from_utf8(start_time)
            .map_err(|_| INVALID)?
            .parse::<u64>()
            .map_err(|_| INVALID)?;
        Ok((start_time, parent))
    }

    pub(super) fn process_start(pid: u32) -> Result<Option<u64>, String> {
        Ok(process_fields(pid)?.map(|(start, _)| start))
    }

    pub(super) fn process_parent(pid: u32) -> Result<Option<u32>, String> {
        Ok(process_fields(pid)?.map(|(_, parent)| parent))
    }

    pub(super) fn watch(pid: u32) -> Result<Option<OwnedFd>, String> {
        let pid = Pid::from_raw(raw_pid(pid)?).ok_or("invalid watchdog process ID")?;
        match pidfd_open(pid, PidfdFlags::empty()) {
            Ok(fd) => Ok(Some(fd)),
            Err(Errno::SRCH) => Ok(None),
            Err(e) => Err(format!("open watchdog pidfd: {e}")),
        }
    }

    pub(super) fn retained_pid(fd: BorrowedFd<'_>) -> Result<i32, String> {
        let path = format!("/proc/self/fdinfo/{}", fd.as_raw_fd());
        let file = File::open(path).map_err(|e| format!("inspect retained pidfd: {e}"))?;
        let bytes = proc_file(file)?;
        let record = std::str::from_utf8(&bytes).map_err(|_| "invalid retained pidfd metadata")?;
        record
            .lines()
            .find_map(|line| line.strip_prefix("Pid:"))
            .and_then(|pid| pid.trim().parse().ok())
            .ok_or_else(|| "retained descriptor is not a pidfd".into())
    }

    /// Return a close-on-exec pidfd for the kernel-authenticated socket peer.
    ///
    /// # Errors
    /// Returns `NOPROTOOPT` on kernels without peer pidfds. Other errors
    /// indicate descriptor retrieval, validation, or configuration failed.
    pub(super) fn peer_pidfd(stream: &UnixStream) -> io::Result<OwnedFd> {
        let mut raw: libc::c_int = -1;
        let size = libc::socklen_t::try_from(size_of_val(&raw)).map_err(|_| Errno::OVERFLOW)?;
        let mut len = size;
        // SAFETY: stream is a live Unix socket, raw is writable for size bytes,
        // and len points to a valid socklen_t initialized to that size.
        let result = unsafe {
            libc::getsockopt(
                stream.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_PEERPIDFD,
                (&raw mut raw).cast(),
                &raw mut len,
            )
        };
        if result != 0 {
            return Err(Errno::from_io_error(&std::io::Error::last_os_error()).unwrap_or(Errno::IO));
        }
        if raw < 0 {
            return Err(Errno::INVAL);
        }
        // SAFETY: SO_PEERPIDFD returned a fresh owned fd on success.
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };
        if len != size {
            return Err(Errno::INVAL);
        }
        fcntl_setfd(&fd, FdFlags::CLOEXEC)?;
        Ok(fd)
    }

    pub(super) fn mount_identity(fd: BorrowedFd<'_>) -> io::Result<u64> {
        const UNIQUE_MOUNT: StatxFlags = StatxFlags::from_bits_retain(libc::STATX_MNT_ID_UNIQUE);
        if fstatfs(fd)?.f_type != 0x0102_1994 {
            return Err(Errno::NOTSUP);
        }
        let stat = statx(fd, c"", AtFlags::EMPTY_PATH, UNIQUE_MOUNT)?;
        if stat.stx_mask & UNIQUE_MOUNT.bits() == 0 || stat.stx_mnt_id == 0 {
            return Err(Errno::NOTSUP);
        }
        Ok(stat.stx_mnt_id)
    }

    pub(super) fn boot_uuid() -> Result<String, String> {
        let file = File::open("/proc/sys/kernel/random/boot_id")
            .map_err(|e| format!("open watchdog boot UUID: {e}"))?;
        String::from_utf8(proc_file(file)?).map_err(|_| "invalid kernel boot UUID".into())
    }

    #[cfg(test)]
    #[test]
    fn reads_process_fields_after_the_last_command_delimiter() {
        let mut data = b"49 (arbitrary )\n\xff name) R 32 ".to_vec();
        data.extend_from_slice(b"0 ".repeat(17).as_slice());
        data.extend_from_slice(b"84 0 0\n");
        assert_eq!(parse_process_fields(&data), Ok((84, 32)));
    }
}

#[cfg(target_os = "macos")]
mod os {
    use std::ffi::CStr;
    use std::io::Error;
    use std::mem::MaybeUninit;
    use std::os::fd::{AsRawFd as _, BorrowedFd, FromRawFd as _, OwnedFd};
    use std::ptr;

    use rustix::io::{self, Errno, FdFlags, fcntl_setfd};
    use rustix::process::{Pid, test_kill_process};

    use super::raw_pid;

    fn absent(pid: i32) -> bool {
        Pid::from_raw(pid).is_some_and(|pid| matches!(test_kill_process(pid), Err(Errno::SRCH)))
    }

    pub(super) fn process_start(pid: u32) -> Result<Option<u64>, String> {
        let pid = raw_pid(pid)?;
        let mut usage = MaybeUninit::<libc::rusage_info_v0>::uninit();
        // SAFETY: the buffer matches RUSAGE_INFO_V0 and is writable for the call.
        if unsafe { libc::proc_pid_rusage(pid, libc::RUSAGE_INFO_V0, usage.as_mut_ptr().cast()) }
            != 0
        {
            let error = Error::last_os_error();
            return match error.raw_os_error() {
                Some(libc::ESRCH) if absent(pid) => Ok(None),
                _ => Err(format!("read watchdog process start: {error}")),
            };
        }
        // SAFETY: a successful RUSAGE_INFO_V0 query initialized the buffer.
        let start = unsafe { usage.assume_init() }.ri_proc_start_abstime;
        if start == 0 {
            return Err("kernel returned an empty watchdog process identity".into());
        }
        Ok(Some(start))
    }

    pub(super) fn process_parent(pid: u32) -> Result<Option<u32>, String> {
        let raw = raw_pid(pid)?;
        let mut info = MaybeUninit::<libc::proc_bsdinfo>::uninit();
        let size = i32::try_from(size_of::<libc::proc_bsdinfo>())
            .map_err(|_| "invalid watchdog process metadata size")?;
        // SAFETY: info points to a writable buffer of the requested flavor and size.
        let read = unsafe {
            libc::proc_pidinfo(
                raw,
                libc::PROC_PIDTBSDINFO,
                0,
                info.as_mut_ptr().cast(),
                size,
            )
        };
        match read {
            n if n <= 0 => match Error::last_os_error() {
                e if e.raw_os_error() == Some(libc::ESRCH) && absent(raw) => Ok(None),
                e => Err(format!("read watchdog process parent: {e}")),
            },
            n if n == size => {
                // SAFETY: the kernel returned a complete proc_bsdinfo.
                let info = unsafe { info.assume_init() };
                if info.pbi_pid != pid {
                    return Err("unexpected watchdog process ID".into());
                }
                Ok(Some(info.pbi_ppid))
            }
            _ => Err("incomplete watchdog process metadata".into()),
        }
    }

    pub(super) fn watch(pid: u32) -> Result<Option<OwnedFd>, String> {
        let raw_pid = raw_pid(pid)?;
        // SAFETY: kqueue has no input or memory preconditions.
        let raw = unsafe { libc::kqueue() };
        if raw < 0 {
            return Err(format!("open watchdog kqueue: {}", Error::last_os_error()));
        }
        // SAFETY: kqueue returned a newly owned descriptor.
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };
        fcntl_setfd(&fd, FdFlags::CLOEXEC).map_err(|e| format!("watchdog kqueue CLOEXEC: {e}"))?;
        let change = libc::kevent {
            ident: pid as usize,
            filter: libc::EVFILT_PROC,
            flags: libc::EV_ADD,
            fflags: libc::NOTE_EXIT,
            data: 0,
            udata: ptr::null_mut(),
        };
        // SAFETY: the changelist contains one initialized event. No output is requested.
        if unsafe { libc::kevent(fd.as_raw_fd(), &change, 1, ptr::null_mut(), 0, ptr::null()) } < 0
        {
            let error = Error::last_os_error();
            return match error.raw_os_error() {
                Some(libc::ESRCH) if absent(raw_pid) => Ok(None),
                _ => Err(format!("register watchdog process watch: {error}")),
            };
        }
        Ok(Some(fd))
    }

    pub(super) fn watch_exited(fd: BorrowedFd<'_>, pid: u32) -> Result<bool, String> {
        let mut event = MaybeUninit::<libc::kevent>::uninit();
        let zero = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        // SAFETY: event is writable for one kevent. The zero timeout makes the read nonblocking.
        match unsafe { libc::kevent(fd.as_raw_fd(), ptr::null(), 0, event.as_mut_ptr(), 1, &zero) }
        {
            -1 => Err(format!("poll watchdog kqueue: {}", Error::last_os_error())),
            0 => Ok(false),
            1 => {
                // SAFETY: exactly one event was written.
                let event = unsafe { event.assume_init() };
                if event.flags & libc::EV_ERROR != 0
                    || event.ident != pid as usize
                    || event.filter != libc::EVFILT_PROC
                    || event.fflags & libc::NOTE_EXIT == 0
                {
                    return Err("unexpected watchdog process event".into());
                }
                Ok(true)
            }
            _ => Err("invalid watchdog kqueue result".into()),
        }
    }

    pub(super) fn mount_identity(fd: BorrowedFd<'_>) -> io::Result<u64> {
        let filesystem = rustix::fs::fstatfs(fd)?;
        let [h, f, s, nul, ..] = filesystem.f_fstypename;
        if [h.cast_unsigned(), f.cast_unsigned(), s.cast_unsigned()] != *b"hfs"
            || nul != 0
            || filesystem.f_flags & libc::MNT_IGNORE_OWNERSHIP.cast_unsigned() != 0
        {
            return Err(Errno::NOTSUP);
        }
        // SAFETY: Darwin's fsid_t is a C struct containing exactly two i32 values.
        // libc hides that field; reinterpret its bits as two u32 values.
        let [first, second] =
            unsafe { std::mem::transmute::<libc::fsid_t, [u32; 2]>(filesystem.f_fsid) };
        Ok(u64::from(first) << 32 | u64::from(second))
    }

    pub(super) fn boot_uuid() -> Result<String, String> {
        let mut buffer = [0_u8; 37];
        let mut size = buffer.len();
        // SAFETY: the kernel key is NUL-terminated; buffer and size are valid for a read.
        if unsafe {
            libc::sysctlbyname(
                c"kern.bootsessionuuid".as_ptr(),
                buffer.as_mut_ptr().cast(),
                &mut size,
                ptr::null_mut(),
                0,
            )
        } != 0
        {
            return Err(format!(
                "read watchdog boot UUID: {}",
                Error::last_os_error()
            ));
        }
        let value =
            CStr::from_bytes_with_nul(buffer.get(..size).ok_or("invalid kernel boot UUID")?)
                .map_err(|_| "invalid kernel boot UUID")?;
        value
            .to_str()
            .map(str::to_owned)
            .map_err(|_| "invalid kernel boot UUID".into())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use rustix::event::{PollFd, PollFlags, Timespec, poll};
    use rustix::process::{Pid, WaitOptions, waitpid};

    use super::{Identity, Watch, boot_id};

    #[test]
    fn verifies_child_identity_and_retains_exit_observation() {
        assert_ne!(boot_id().unwrap(), [0; 16]);
        let (reader, writer) = std::io::pipe().unwrap();
        // SAFETY: the child performs only close/read/_exit, never returns to
        // the potentially multithreaded test process, and never accesses its locks.
        let child = unsafe { libc::fork() };
        if child == 0 {
            drop(writer);
            let status = i32::from(!matches!(rustix::io::read(reader, &mut [0_u8]), Ok(0)));
            // SAFETY: the child has completed its only test operation.
            unsafe { libc::_exit(status) }
        }
        let child = Pid::from_raw(child).filter(|_| child > 0).unwrap();
        drop(reader);
        let parent = Identity::read(std::process::id()).unwrap().unwrap();
        let original = Identity::read(child.as_raw_pid().cast_unsigned())
            .unwrap()
            .unwrap();
        assert!(original.child_of(parent).unwrap());
        let wrong_parent = Identity {
            start: parent.start ^ 1,
            ..parent
        };
        assert!(!original.child_of(wrong_parent).unwrap());
        let watcher = Watch::open(original).unwrap().unwrap();
        assert!(!watcher.dead().unwrap());
        #[cfg(target_os = "linux")]
        let retained = rustix::io::dup(&watcher).unwrap();
        drop(writer);
        let mut fds = [PollFd::new(&watcher, PollFlags::IN)];
        let timeout = Timespec {
            tv_sec: 1,
            tv_nsec: 0,
        };
        assert_eq!(poll(&mut fds, Some(&timeout)).unwrap(), 1);
        assert!(fds[0].revents().intersects(PollFlags::IN | PollFlags::HUP));
        assert_eq!(
            waitpid(Some(child), WaitOptions::empty())
                .unwrap()
                .unwrap()
                .1
                .exit_status(),
            Some(0)
        );
        assert!(watcher.dead().unwrap());
        assert!(watcher.dead().unwrap());
        #[cfg(target_os = "linux")]
        assert!(
            Watch::from_retained(original, retained)
                .unwrap()
                .dead()
                .unwrap()
        );
        assert!(Watch::open(original).unwrap().is_none());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn binds_watch_to_the_kernel_socket_peer() {
        let (local, _peer) = std::os::unix::net::UnixStream::pair().unwrap();
        let identity = Identity::read(std::process::id()).unwrap().unwrap();
        match super::os::peer_pidfd(&local) {
            // Native watchdog admission requires the real kernel option.
            Err(rustix::io::Errno::NOPROTOOPT) => {
                assert!(Watch::from_peer(identity, &local).is_err());
                return;
            }
            result => drop(result.unwrap()),
        }
        assert!(!Watch::from_peer(identity, &local).unwrap().dead().unwrap());
        let wrong = Identity {
            start: identity.start ^ 1,
            ..identity
        };
        assert!(Watch::from_peer(wrong, &local).is_err());
    }
}
