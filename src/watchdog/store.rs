//! Pinned control state and a short, process-scoped mutation gate.

use std::ffi::OsStr;
use std::fs::File;
use std::io::Write as _;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::path::Path;

use rustix::fs::{self, AtFlags, FileType, FlockOperation, Mode, OFlags, Stat};
use rustix::io::Errno;
use sha2::{Digest, Sha256};

use super::model::{RECORD_LEN, Record};
use super::platform::StorageId;
use crate::secret_files::{MANAGED_SENTINEL, check_file, clear_file_acl, read_dir_names};

pub(crate) const ENROLLED: &str = ".postmaster-watchdog";
const SINGLETON: &str = "owner";
const GATE: &str = "gate";
const STATE: &str = "state";
const NEXT_STATE: &str = ".pm-state-next";
const BOOTSTRAP: &[u8; 8] = b"PMWINIT1";
const MARKER_LEN: usize = 48;
const PRIVATE: Mode = Mode::RUSR.union(Mode::WUSR);
const PIN: OFlags = OFlags::NOFOLLOW
    .union(OFlags::CLOEXEC)
    .union(OFlags::NONBLOCK);

/// The monitor and launcher retain these capabilities without reopening the gate.
pub(super) struct Control {
    dir: OwnedFd,
    lock: OwnedFd,
    uid: u32,
}

impl Control {
    /// Lock the watchdog instance and open its lifecycle gate in the trusted directory.
    ///
    /// # Errors
    ///
    /// Fails if custody, exclusive ownership, or gate initialization cannot be verified.
    pub fn open(dir: &Path, uid: u32) -> Result<(Self, OwnedFd), String> {
        let canonical = crate::secret_files::validate_directory_path(dir)?;
        let fd = crate::secret_files::open_secrets_dir(&canonical)
            .map_err(|e| format!("watchdog control directory: {e}"))?;
        crate::secret_files::validate_projection(&fd, &canonical)?;
        Self::open_pinned(fd, uid)
    }

    /// Open the control locks through a directory whose ancestry has already been verified.
    ///
    /// # Errors
    ///
    /// Fails if the directory or locks cannot be verified, opened, or initialized.
    pub(super) fn open_pinned(fd: OwnedFd, uid: u32) -> Result<(Self, OwnedFd), String> {
        check_control_dir(&fd, uid).map_err(|e| format!("watchdog control directory: {e}"))?;

        let singleton = open_singleton(&fd, uid)?;
        let lock = match fs::openat(&fd, GATE, PIN | OFlags::RDWR, Mode::empty()) {
            Ok(lock) => lock,
            Err(Errno::NOENT) => {
                require_control_entries(&fd, &[SINGLETON, NEXT_STATE])?;
                discard_uncommitted(&fd, uid)?;
                // Publish the initialization stamp with the gate so neither can exist alone.
                atomic_private(&fd, GATE, BOOTSTRAP, true)?;
                fs::openat(&fd, GATE, PIN | OFlags::RDWR, Mode::empty())
                    .map_err(|e| format!("watchdog lifecycle gate: {e}"))?
            }
            Err(e) => return Err(format!("watchdog lifecycle gate: {e}")),
        };
        let control = Self::adopt(fd, lock, uid)?;
        Ok((control, singleton))
    }

    /// Adopt the watchdog's descriptors only if the gate is still the trusted named inode.
    ///
    /// # Errors
    /// Fails if the control directory or gate custody cannot be verified.
    pub fn adopt(dir: OwnedFd, lock: OwnedFd, uid: u32) -> Result<Self, String> {
        check_control_dir(&dir, uid).map_err(|e| format!("watchdog control directory: {e}"))?;
        let control = Self { dir, lock, uid };
        control
            .check_gate()
            .map_err(|e| format!("watchdog lifecycle gate: {e}"))?;
        crate::secret_files::validate_private_file_acl(&control.lock)?;
        Ok(control)
    }

    /// Borrow the control directory and gate in the order used by a grant.
    pub fn capabilities(&self) -> [BorrowedFd<'_>; 2] {
        [self.dir.as_fd(), self.lock.as_fd()]
    }

    /// Bind the enrollment to the exact plan and config, boot, and control inodes.
    ///
    /// # Errors
    /// Fails if either control descriptor cannot be inspected.
    pub fn bind(
        &self,
        trusted_plan: &[u8],
        config_digest: &[u8; 32],
        boot: &[u8; 16],
    ) -> Result<[u8; 32], Errno> {
        let mut digest = Sha256::new();
        digest.update(Sha256::digest(trusted_plan));
        digest.update(config_digest);
        digest.update(boot);
        for fd in self.capabilities() {
            let inode = fs::fstat(fd)?;
            digest.update(inode.st_dev.to_le_bytes());
            digest.update(inode.st_ino.to_le_bytes());
        }
        Ok(digest.finalize().into())
    }

    fn check_gate(&self) -> Result<(), Errno> {
        let previous = fs::fstat(&self.lock)?;
        let named = fs::statat(&self.dir, GATE, AtFlags::SYMLINK_NOFOLLOW)?;
        if !private(&previous, self.uid)
            || previous.st_dev != named.st_dev
            || previous.st_ino != named.st_ino
        {
            return Err(Errno::PERM);
        }
        Ok(())
    }

    /// Acquire the lifecycle lock and confirm the named gate still matches it.
    ///
    /// # Errors
    /// Returns `AGAIN` on contention and fails closed if gate custody is uncertain.
    pub fn lock(&self) -> Result<Gate<'_>, Errno> {
        match fs::fcntl_lock(&self.lock, FlockOperation::NonBlockingLockExclusive) {
            Err(Errno::ACCESS) => return Err(Errno::AGAIN),
            result => result?,
        }
        let gate = Gate(self);
        self.check_gate()?;
        Ok(gate)
    }
}

fn check_control_dir(fd: impl AsFd, uid: u32) -> Result<(), Errno> {
    let stat = fs::fstat(fd)?;
    if !FileType::from_raw_mode(stat.st_mode).is_dir()
        || stat.st_uid != uid
        || stat.st_mode & 0o7777 != 0o700
    {
        return Err(Errno::PERM);
    }
    Ok(())
}

fn private(stat: &Stat, uid: u32) -> bool {
    owned_file(stat, uid) && stat.st_mode & 0o7777 == 0o600
}

fn owned_file(stat: &Stat, uid: u32) -> bool {
    FileType::from_raw_mode(stat.st_mode).is_file() && stat.st_uid == uid && stat.st_nlink == 1
}

fn private_temporary(stat: &Stat, uid: u32) -> bool {
    // It may have been created under a restrictive umask and never chmod'ed.
    owned_file(stat, uid) && stat.st_mode & 0o7177 == 0
}

fn open_singleton(dir: impl AsFd, uid: u32) -> Result<OwnedFd, String> {
    let dir = dir.as_fd();
    let fd = match fs::openat(
        dir,
        SINGLETON,
        PIN | OFlags::RDWR | OFlags::CREATE | OFlags::EXCL,
        PRIVATE,
    ) {
        Ok(fd) => {
            clear_file_acl(&fd)?;
            fs::fchmod(&fd, PRIVATE).map_err(|e| format!("watchdog {SINGLETON}: {e}"))?;
            fd
        }
        Err(Errno::EXIST) => fs::openat(dir, SINGLETON, PIN | OFlags::RDWR, Mode::empty())
            .map_err(|e| format!("watchdog {SINGLETON}: {e}"))?,
        Err(e) => return Err(format!("watchdog {SINGLETON}: {e}")),
    };
    lock_singleton(dir, fd, uid)
}

fn lock_singleton(dir: BorrowedFd<'_>, fd: OwnedFd, uid: u32) -> Result<OwnedFd, String> {
    let info = fs::fstat(&fd).map_err(|e| format!("watchdog {SINGLETON}: {e}"))?;
    if !private(&info, uid) {
        return Err(format!("watchdog {SINGLETON}: untrusted lock file"));
    }
    crate::secret_files::validate_private_file_acl(&fd)?;
    fs::fcntl_lock(&fd, FlockOperation::NonBlockingLockExclusive)
        .map_err(|e| format!("watchdog already active or singleton unavailable: {e}"))?;
    let named = fs::statat(dir, SINGLETON, AtFlags::SYMLINK_NOFOLLOW)
        .map_err(|e| format!("watchdog {SINGLETON}: {e}"))?;
    if !private(&named, uid) || info.st_dev != named.st_dev || info.st_ino != named.st_ino {
        return Err(format!(
            "watchdog {SINGLETON}: lock file changed during acquisition"
        ));
    }
    Ok(fd)
}

/// Holds the lifecycle lock for one publication, cleanup, or state transition.
pub(super) struct Gate<'control>(&'control Control);

impl Drop for Gate<'_> {
    fn drop(&mut self) {
        if fs::fcntl_lock(&self.0.lock, FlockOperation::Unlock).is_err() {
            let _ = rustix::io::write(
                rustix::stdio::stderr(),
                b"postmaster watchdog: cannot release lifecycle gate\n",
            );
            std::process::abort();
        }
    }
}

impl Gate<'_> {
    /// Verify whether this gate still permits the first state record to be created.
    ///
    /// # Errors
    ///
    /// Fails if the stamp is unreadable, malformed, or accompanied by unexpected entries.
    pub fn is_bootstrapping(&self) -> Result<bool, String> {
        // Another open of the gate could release this process's POSIX lock on close.
        let lock = &self.0.lock;
        let size = fs::fstat(lock)
            .map_err(|e| format!("watchdog initialization stamp: {e}"))?
            .st_size;
        if size == 0 {
            return Ok(false);
        }
        let mut stamp = [0; BOOTSTRAP.len()];
        if size != stamp.len() as i64
            || rustix::io::pread(lock, stamp.as_mut_slice(), 0)
                .map_err(|e| format!("watchdog initialization stamp: {e}"))?
                != stamp.len()
            || &stamp != BOOTSTRAP
        {
            return Err("invalid watchdog initialization stamp".into());
        }
        require_control_entries(&self.0.dir, &[SINGLETON, GATE, STATE, NEXT_STATE])?;
        Ok(true)
    }

    /// Synchronize verified ownership before allowing admission.
    ///
    /// # Errors
    ///
    /// Fails if the record or the lifecycle gate cannot be synchronized.
    pub fn sync_enrollment(&self, bootstrapping: bool) -> Result<(), String> {
        // Make the state durable before removing the proof that it can be created.
        self.sync()?;
        if bootstrapping {
            fs::ftruncate(&self.0.lock, 0)
                .map_err(|e| format!("watchdog initialization commit: {e}"))?;
        }
        fs::fsync(&self.0.lock).map_err(|e| format!("watchdog initialization commit: {e}"))
    }

    /// Read the current named record each time, rather than retaining a replaced inode.
    ///
    /// # Errors
    /// Fails if the record is absent, unreadable, untrusted, or malformed.
    pub fn read(&self) -> Result<Record, Errno> {
        let bytes = read_fixed::<RECORD_LEN>(&self.0.dir, STATE, self.0.uid)?;
        Record::decode(&bytes).ok_or(Errno::INVAL)
    }

    /// Synchronize the control directory so its current state name is durable.
    ///
    /// # Errors
    /// Fails if the directory cannot be synchronized.
    pub fn sync(&self) -> Result<(), String> {
        fs::fsync(&self.0.dir).map_err(|e| format!("watchdog synchronization: {e}"))
    }

    /// Publish the ownership record atomically. The first publication requires
    /// the final state name to be unused.
    ///
    /// # Errors
    /// Fails if a previous write cannot be safely discarded or this state
    /// cannot be published durably.
    pub fn write(&self, record: Record, first: bool) -> Result<(), String> {
        self.discard_uncommitted()?;
        atomic_private(&self.0.dir, STATE, &record.encode(), first)
    }

    /// Remove a trusted temporary from an interrupted state publication.
    ///
    /// # Errors
    /// Fails if the temporary cannot be verified or removed.
    pub fn discard_uncommitted(&self) -> Result<(), String> {
        discard_uncommitted(&self.0.dir, self.0.uid)
    }

    /// Verify the pinned storage identity and the enrollment marker together.
    ///
    /// # Errors
    /// Fails if either identity cannot be read or does not match the enrollment.
    pub fn verify_payload(
        &self,
        fd: impl AsFd,
        record: Record,
        expected: StorageId,
    ) -> Result<(), Errno> {
        if super::platform::storage_id(fd.as_fd())? != expected
            || read_fixed::<MARKER_LEN>(fd, ENROLLED, self.0.uid)? != marker(record)
        {
            return Err(Errno::PERM);
        }
        Ok(())
    }

    /// Mark fresh storage or confirm an existing enrollment before publication.
    ///
    /// # Errors
    /// Refuses unexpected contents or a marker that cannot be made durable.
    pub fn enroll_payload(
        &self,
        fd: impl AsFd,
        record: Record,
        expected: StorageId,
    ) -> Result<(), String> {
        if self.verify_payload(fd.as_fd(), record, expected).is_ok() {
            return fs::fsync(fd).map_err(|e| format!("synchronize watchdog enrollment: {e}"));
        }
        let names = read_dir_names(fd.as_fd()).map_err(|e| format!("watchdog enrollment: {e}"))?;
        match names.as_slice() {
            [] => {}
            // A crash before marker publication may leave only its uncommitted file.
            [name] if name == NEXT_STATE => discard_uncommitted(fd.as_fd(), self.0.uid)?,
            _ => {
                return Err(
                    "watchdog requires a fresh empty directory or its existing enrollment".into(),
                );
            }
        }
        atomic_private(fd, ENROLLED, &marker(record), true)
    }

    /// Verify that only enrollment and cleanup infrastructure remain.
    ///
    /// # Errors
    /// Fails on invalid sentinel custody, unreadable entries, or remaining payloads.
    pub fn require_clean(&self, fd: impl AsFd) -> Result<(), String> {
        let fd = fd.as_fd();
        check_file(fd, OsStr::new(MANAGED_SENTINEL))?;
        if read_dir_names(fd)
            .map_err(|e| format!("watchdog cleanup verification: {e}"))?
            .iter()
            .any(|name| !infrastructure(name))
        {
            return Err("watchdog cleanup left unreconciled entries".into());
        }
        Ok(())
    }

    /// Remove a finished launch's payload after checking storage and every candidate.
    /// The caller must establish that the launch has exited or aborted.
    ///
    /// # Errors
    /// Fails on uncertain custody, unexpected contents, or incomplete removal.
    pub fn reconcile(
        &self,
        fd: impl AsFd,
        record: Record,
        expected: StorageId,
    ) -> Result<(), String> {
        let fd = fd.as_fd();
        self.verify_payload(fd, record, expected)
            .map_err(|e| format!("watchdog payload identity: {e}"))?;
        check_file(fd, OsStr::new(MANAGED_SENTINEL))?;
        let names = read_dir_names(fd).map_err(|e| format!("watchdog cleanup listing: {e}"))?;
        // Validate every candidate before unlinking any. Unexpected contents keep ownership active.
        for name in &names {
            if !infrastructure(name) {
                let Some(utf8) = name.to_str() else {
                    return Err("watchdog found an invalid filename during cleanup".into());
                };
                let is_temporary = temporary(utf8);
                if !crate::keys::is_ident(utf8) && !is_temporary {
                    return Err("watchdog found an unexpected entry during cleanup".into());
                }
                let info = fs::statat(fd, name, AtFlags::SYMLINK_NOFOLLOW)
                    .map_err(|e| format!("watchdog cleanup custody: {e}"))?;
                let trusted = if is_temporary {
                    private_temporary(&info, self.0.uid)
                } else {
                    private(&info, self.0.uid)
                };
                if !trusted {
                    return Err("watchdog found an untrusted file during cleanup".into());
                }
            }
        }
        for name in &names {
            if !infrastructure(name) {
                match fs::unlinkat(fd, name, AtFlags::empty()) {
                    Ok(()) | Err(Errno::NOENT) => {}
                    Err(e) => return Err(format!("watchdog cleanup: {e}")),
                }
            }
        }
        self.require_clean(fd)
    }

    /// Unlink known entries after verifying custody, without allocating after fork.
    ///
    /// # Errors
    /// Fails on untrusted file metadata or an unsuccessful unlink.
    pub fn cleanup_names(
        &self,
        fd: impl AsFd,
        names: impl Iterator<Item = impl rustix::path::Arg + Copy>,
    ) -> Result<(), Errno> {
        let fd = fd.as_fd();
        for name in names {
            match fs::statat(fd, name, AtFlags::SYMLINK_NOFOLLOW) {
                Ok(info) if private(&info, self.0.uid) => {}
                Ok(_) => return Err(Errno::PERM),
                Err(Errno::NOENT) => continue,
                Err(e) => return Err(e),
            }
            match fs::unlinkat(fd, name, AtFlags::empty()) {
                Ok(()) | Err(Errno::NOENT) => {}
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }
}

fn marker(record: Record) -> [u8; MARKER_LEN] {
    let mut bytes = [0; MARKER_LEN];
    bytes[..16].copy_from_slice(&record.epoch);
    bytes[16..].copy_from_slice(&record.binding);
    bytes
}

fn read_fixed<const N: usize>(dir: impl AsFd, name: &str, uid: u32) -> Result<[u8; N], Errno> {
    let fd = fs::openat(dir, name, PIN | OFlags::RDONLY, Mode::empty())?;
    let metadata = fs::fstat(&fd)?;
    if !private(&metadata, uid) || u64::try_from(metadata.st_size).ok() != Some(N as u64) {
        return Err(Errno::PERM);
    }
    let mut result = [0; N];
    let mut remaining = result.as_mut_slice();
    while !remaining.is_empty() {
        match rustix::io::read(&fd, &mut *remaining) {
            Ok(0) => return Err(Errno::INVAL),
            Ok(read) => remaining = &mut remaining[read..],
            Err(Errno::INTR) => continue,
            Err(e) => return Err(e),
        }
    }
    if rustix::io::read(&fd, &mut [0_u8; 1][..])? != 0 {
        return Err(Errno::INVAL);
    }
    Ok(result)
}

fn infrastructure(name: &OsStr) -> bool {
    name == MANAGED_SENTINEL || name == ENROLLED
}

fn temporary(name: &str) -> bool {
    name.strip_prefix(".postmaster-").is_some_and(|suffix| {
        suffix.len() == 32
            && suffix
                .bytes()
                .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
    })
}

fn require_control_entries(dir: impl AsFd, allowed: &[&str]) -> Result<(), String> {
    if read_dir_names(dir)
        .map_err(|e| format!("watchdog control entries: {e}"))?
        .iter()
        .any(|name| !name.to_str().is_some_and(|name| allowed.contains(&name)))
    {
        return Err("watchdog enrollment requires a fresh control directory".into());
    }
    Ok(())
}

fn discard_uncommitted(dir: impl AsFd, uid: u32) -> Result<(), String> {
    match fs::statat(&dir, NEXT_STATE, AtFlags::SYMLINK_NOFOLLOW) {
        Err(Errno::NOENT) => Ok(()),
        Ok(info) if private_temporary(&info, uid) => {
            if !read_dir_names(&dir)
                .map_err(|e| format!("inspect watchdog state temporary name: {e}"))?
                .iter()
                .any(|name| name == NEXT_STATE)
            {
                return Err("watchdog state temporary aliases an existing entry".into());
            }
            fs::unlinkat(dir, NEXT_STATE, AtFlags::empty())
                .map_err(|e| format!("discard uncommitted watchdog state: {e}"))
        }
        Ok(_) => Err("untrusted watchdog state temporary".into()),
        Err(e) => Err(format!("inspect uncommitted watchdog state: {e}")),
    }
}

fn atomic_private(dir: impl AsFd, name: &str, bytes: &[u8], first: bool) -> Result<(), String> {
    let dir = dir.as_fd();
    let fd = fs::openat(
        dir,
        NEXT_STATE,
        PIN | OFlags::WRONLY | OFlags::EXCL | OFlags::CREATE,
        PRIVATE,
    )
    .map_err(|e| format!("watchdog state create: {e}"))?;
    let result = (|| {
        clear_file_acl(&fd)?;
        fs::fchmod(&fd, PRIVATE).map_err(|e| format!("watchdog state permissions: {e}"))?;
        let mut file = File::from(fd);
        file.write_all(bytes)
            .map_err(|e| format!("watchdog state write: {e}"))?;
        fs::fsync(&file).map_err(|e| format!("watchdog state sync: {e}"))?;
        if first {
            fs::renameat_with(dir, NEXT_STATE, dir, name, fs::RenameFlags::NOREPLACE)
        } else {
            fs::renameat(dir, NEXT_STATE, dir, name)
        }
        .map_err(|e| format!("watchdog state publish: {e}"))?;
        fs::fsync(dir).map_err(|e| format!("watchdog directory sync: {e}"))
    })();
    if result.is_err()
        && let Err(e) = fs::unlinkat(dir, NEXT_STATE, AtFlags::empty())
        && e != Errno::NOENT
    {
        crate::server::log(&format!("watchdog temporary cleanup: {e}"));
    }
    result
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn singleton_refuses_a_lock_that_no_longer_names_the_open_file() {
        let dir = crate::test_util::temp_dir::TestDir::new("singleton");
        let directory = crate::secret_files::open_secrets_dir(&dir).unwrap();
        let create = |name| {
            let file = fs::openat(
                &directory,
                name,
                PIN | OFlags::RDWR | OFlags::CREATE | OFlags::EXCL,
                PRIVATE,
            )
            .unwrap();
            fs::fchmod(&file, PRIVATE).unwrap();
            file
        };
        let original = create(SINGLETON);
        drop(create("replacement"));
        fs::renameat(&directory, SINGLETON, &directory, "previous").unwrap();
        fs::renameat(&directory, "replacement", &directory, SINGLETON).unwrap();

        let uid = rustix::process::geteuid().as_raw();
        let error = lock_singleton(directory.as_fd(), original, uid).unwrap_err();
        assert!(error.contains("lock file changed"), "{error}");
        let _current = open_singleton(directory.as_fd(), uid).unwrap();
    }
}
