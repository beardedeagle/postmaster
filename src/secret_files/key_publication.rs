//! Publish key files atomically and recover recorded stages without listing key parents.

use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::io::{Read as _, Write as _};
use std::os::fd::{AsFd as _, BorrowedFd, OwnedFd};

use rustix::fs::{
    AtFlags, FileType, FlockOperation, Mode, OFlags, Stat, chmodat, fchmod, flock, fstat, mkdirat,
    openat, unlinkat,
};
use rustix::io::Errno;
use zeroize::Zeroizing;

use super::{
    Publication, check_file_stat, check_publication_size, clear_file_acl, open_private_temporary,
    publish_from, read_dir_names, stat_entry, validate_directory_acl, validate_private_file_acl,
};

const RECORD_PREFIX: &str = ".postmaster-key-record-";
const STAGE_PREFIX: &str = ".postmaster-key-stage-";
const RECORD_MAGIC: [u8; 8] = *b"PMKEYST1";
const RECORD_LEN: usize = 40;
const KEY_PENDING: &str = "pending";
const PRIVATE_FILE: Mode = Mode::RUSR.union(Mode::WUSR);

fn identity(stat: &Stat) -> [u8; 16] {
    #[cfg(target_os = "macos")]
    let device = u64::from(stat.st_dev.cast_unsigned());
    #[cfg(target_os = "linux")]
    let device = stat.st_dev;
    let mut bytes = [0; 16];
    bytes[..8].copy_from_slice(&device.to_le_bytes());
    bytes[8..].copy_from_slice(&stat.st_ino.to_le_bytes());
    bytes
}

fn held_stat(fd: impl std::os::fd::AsFd) -> Result<Stat, String> {
    fstat(fd).map_err(|e| format!("stat key publication entry: {e}"))
}

fn still_named(dir: BorrowedFd<'_>, name: &OsStr, stat: &Stat) -> Result<bool, String> {
    Ok(stat_entry(dir, name)?
        .is_some_and(|named| named.st_dev == stat.st_dev && named.st_ino == stat.st_ino))
}

fn unlink_record(control: BorrowedFd<'_>, name: &OsStr, stat: &Stat) -> Result<(), String> {
    if !still_named(control, name, stat)? {
        return Err("key publication record changed".into());
    }
    unlinkat(control, name, AtFlags::empty())
        .map_err(|e| format!("remove key publication record: {e}"))
}

fn open_stage(parent: BorrowedFd<'_>, name: &OsStr) -> Result<OwnedFd, Errno> {
    openat(
        parent,
        name,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
}

struct Stage {
    name: OsString,
    record: OsString,
    dir: OwnedFd,
    stat: Stat,
}

impl Stage {
    fn create(parent: BorrowedFd<'_>, destination: &OsStr) -> Result<Self, String> {
        validate_directory_acl(parent)?;
        for _ in 0..16 {
            let mut nonce = [0; 16];
            getrandom::fill(&mut nonce).map_err(|e| format!("key staging name: {e}"))?;
            let nonce = hex::encode(nonce);
            let name = OsString::from(format!("{STAGE_PREFIX}{nonce}"));
            match mkdirat(parent, &name, Mode::RWXU) {
                Ok(()) => {}
                Err(Errno::EXIST) => continue,
                Err(e) => return Err(format!("create key staging directory: {e}")),
            }
            let stat = stat_entry(parent, &name)?.ok_or("key staging directory disappeared")?;
            if stat.st_uid != rustix::process::geteuid().as_raw()
                || !FileType::from_raw_mode(stat.st_mode).is_dir()
            {
                return Err("untrusted key staging directory".into());
            }

            let prepared = (|| -> Result<OwnedFd, String> {
                if Mode::from_raw_mode(stat.st_mode) != Mode::RWXU {
                    // The parent custody check protects the name while restoring owner bits
                    // removed by umask. The directory is empty throughout preparation.
                    chmodat(parent, &name, Mode::RWXU, AtFlags::empty())
                        .map_err(|e| format!("restrict key staging directory: {e}"))?;
                }
                let dir = open_stage(parent, &name)
                    .map_err(|e| format!("open key staging directory: {e}"))?;
                let held = held_stat(&dir)?;
                if held.st_dev != stat.st_dev || held.st_ino != stat.st_ino {
                    return Err("key staging directory changed".into());
                }
                clear_file_acl(&dir)?;
                validate_private_file_acl(&dir)?;
                Ok(dir)
            })();
            let aliases = still_named(parent, destination, &stat);
            match (prepared, aliases) {
                (Ok(dir), Ok(false)) => {
                    return Ok(Self {
                        name,
                        record: OsString::from(format!("{RECORD_PREFIX}{nonce}")),
                        dir,
                        stat,
                    });
                }
                (prepared, aliases) => {
                    remove_stage_dir(parent, &name, &stat)?;
                    prepared?;
                    aliases?;
                }
            }
        }
        Err("could not allocate a distinct key staging name".into())
    }

    fn record(&self, parent: BorrowedFd<'_>, control: BorrowedFd<'_>) -> Result<File, String> {
        let parent = held_stat(parent)?;
        let fd = open_private_temporary(control, &self.record)?;
        let stat = held_stat(&fd)?;
        let result = (|| {
            flock(&fd, FlockOperation::LockExclusive)
                .map_err(|e| format!("lock key publication record: {e}"))?;
            fchmod(&fd, PRIVATE_FILE)
                .map_err(|e| format!("restrict key publication record: {e}"))?;
            clear_file_acl(&fd)?;
            let mut file = File::from(fd);
            let mut record = [0; RECORD_LEN];
            record[..8].copy_from_slice(&RECORD_MAGIC);
            record[8..24].copy_from_slice(&identity(&parent));
            record[24..].copy_from_slice(&identity(&self.stat));
            file.write_all(&record)
                .map_err(|e| format!("write key publication record: {e}"))?;
            Ok(file)
        })();
        if result.is_err()
            && let Err(e) = unlink_record(control, &self.record, &stat)
        {
            crate::server::log(&e);
        }
        result
    }
}

fn remove_stage_dir(parent: BorrowedFd<'_>, name: &OsStr, stat: &Stat) -> Result<(), String> {
    if !still_named(parent, name, stat)? {
        return Err("key staging directory changed".into());
    }
    unlinkat(parent, name, AtFlags::REMOVEDIR)
        .map_err(|e| format!("remove key staging directory: {e}"))
}

fn clean_stage(
    parent: BorrowedFd<'_>,
    name: &OsStr,
    dir: &OwnedFd,
    stat: &Stat,
) -> Result<(), String> {
    validate_private_file_acl(dir)?;
    if let Some(pending) = stat_entry(dir, OsStr::new(KEY_PENDING))? {
        check_file_stat(Some(pending))?;
        if !PRIVATE_FILE.contains(Mode::from_raw_mode(pending.st_mode)) {
            return Err("untrusted key staging payload".into());
        }
        unlinkat(dir, KEY_PENDING, AtFlags::empty())
            .map_err(|e| format!("remove key staging payload: {e}"))?;
    }
    remove_stage_dir(parent, name, stat)
}

fn recover_record(
    parent: BorrowedFd<'_>,
    parent_id: &[u8; 16],
    control: BorrowedFd<'_>,
    name: &OsStr,
    nonce: &str,
) -> Result<(), String> {
    let fd = match openat(
        control,
        name,
        OFlags::RDONLY | OFlags::NONBLOCK | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(fd) => fd,
        Err(Errno::NOENT | Errno::LOOP | Errno::ACCESS) => return Ok(()),
        Err(e) => return Err(format!("open key publication record: {e}")),
    };
    let stat = held_stat(&fd)?;
    if check_file_stat(Some(stat)).is_err()
        || Mode::from_raw_mode(stat.st_mode) != PRIVATE_FILE
        || usize::try_from(stat.st_size).ok() != Some(RECORD_LEN)
    {
        return Ok(());
    }
    match flock(&fd, FlockOperation::NonBlockingLockExclusive) {
        Ok(()) => {}
        Err(Errno::WOULDBLOCK) => return Ok(()),
        Err(e) => return Err(format!("lock key publication record: {e}")),
    }
    if !still_named(control, name, &stat)? {
        return Ok(());
    }
    let file = File::from(fd);
    let mut bytes = Zeroizing::new([0; RECORD_LEN]);
    (&file)
        .read_exact(&mut bytes[..])
        .map_err(|e| format!("read key publication record: {e}"))?;
    if bytes[..8] != RECORD_MAGIC || bytes[8..24] != *parent_id {
        return Ok(());
    }
    let stage_id = &bytes[24..];
    validate_private_file_acl(&file)?;
    let stage_name = OsString::from(format!("{STAGE_PREFIX}{nonce}"));
    match open_stage(parent, &stage_name) {
        Ok(stage) => {
            let held = held_stat(&stage)?;
            if identity(&held) != stage_id
                || held.st_uid != rustix::process::geteuid().as_raw()
                || Mode::from_raw_mode(held.st_mode) != Mode::RWXU
                || !still_named(parent, &stage_name, &held)?
            {
                return Err("recorded key staging directory changed".into());
            }
            clean_stage(parent, &stage_name, &stage, &held)?;
        }
        Err(Errno::NOENT) => {}
        Err(e) => return Err(format!("open recorded key staging directory: {e}")),
    }
    unlink_record(control, name, &stat)
}

/// Recover recorded staging beneath a pinned key parent using private setup metadata.
///
/// # Errors
///
/// Returns an error if a matching record cannot be verified or safely reclaimed.
pub(crate) fn recover_key_publication(
    parent: BorrowedFd<'_>,
    control: BorrowedFd<'_>,
) -> Result<(), String> {
    let parent_id = identity(&held_stat(parent)?);
    let names =
        read_dir_names(control).map_err(|e| format!("read key publication records: {e}"))?;
    for name in names {
        if let Some(nonce) = name
            .to_str()
            .and_then(|name| name.strip_prefix(RECORD_PREFIX))
            && nonce.len() == 32
            && nonce.bytes().all(|b| b.is_ascii_hexdigit())
        {
            recover_record(parent, &parent_id, control, &name, nonce)?;
        }
    }
    Ok(())
}

/// Publish an owner-only key file while holding any existing destination inode.
///
/// # Errors
///
/// Fails for untrusted custody, a changed destination, or a publication error.
pub(crate) fn publish_key_file(
    parent: BorrowedFd<'_>,
    control: BorrowedFd<'_>,
    name: &OsStr,
    value: &[u8],
    original: Option<(BorrowedFd<'_>, Stat)>,
) -> Result<(), String> {
    check_publication_size(value.len().max(RECORD_LEN))?;
    if let Some((fd, _)) = original {
        // Filesystem aliases share the inode and therefore serialize on the same lock.
        flock(fd, FlockOperation::LockExclusive).map_err(|e| format!("lock keys file: {e}"))?;
    }
    let stage = Stage::create(parent, name)?;
    let mut record = None;
    let result = (|| {
        record = Some(stage.record(parent, control)?);
        publish_from(
            parent,
            name,
            stage.dir.as_fd(),
            OsStr::new(KEY_PENDING),
            value,
            || {
                let Some((_, original)) = original else {
                    return Ok(Publication::Create);
                };
                let current =
                    stat_entry(parent, name)?.ok_or("keys file changed while awaiting input")?;
                if current.st_dev != original.st_dev || current.st_ino != original.st_ino {
                    return Err("keys file changed while awaiting input".into());
                }
                check_file_stat(Some(current))?;
                Ok(Publication::Replace)
            },
        )
        .map(drop)
    })();
    if let Err(e) = clean_stage(parent, &stage.name, &stage.dir, &stage.stat) {
        crate::server::log(&e);
    } else if let Some(file) = record
        && let Err(e) =
            held_stat(&file).and_then(|stat| unlink_record(control, &stage.record, &stat))
    {
        crate::server::log(&e);
    }
    result
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)]
mod tests {
    use std::fs;

    #[cfg(target_os = "macos")]
    use super::super::open_search_dir;
    use super::super::open_secrets_dir;
    #[cfg(target_os = "macos")]
    use super::super::tests::tdir;
    use super::*;
    #[test]
    fn abandoned_key_publication_reclaims_only_marked_staging() {
        let dir = crate::test_util::temp_dir::TestDir::new("key-publication");
        let control = crate::test_util::temp_dir::TestDir::new("key-control");
        let pinned = open_secrets_dir(&dir).unwrap();
        let metadata = open_secrets_dir(&control).unwrap();
        let name = OsStr::new(".env.keys");
        fs::write(dir.join(name), b"current").unwrap();
        let simulate_interruption = |marked: bool, mode| {
            let stage = Stage::create(pinned.as_fd(), name).unwrap();
            let _record = marked.then(|| stage.record(pinned.as_fd(), metadata.as_fd()).unwrap());
            let pending = open_private_temporary(&stage.dir, OsStr::new(KEY_PENDING)).unwrap();
            fchmod(&pending, mode).unwrap();
            File::from(pending).write_all(b"unfinished").unwrap();
            stage.name
        };

        let staging = simulate_interruption(true, PRIVATE_FILE);
        recover_key_publication(pinned.as_fd(), metadata.as_fd()).unwrap();
        assert!(!dir.join(&staging).exists());
        assert_eq!(fs::read(dir.join(name)).unwrap(), b"current");

        let staging = simulate_interruption(true, Mode::empty());
        recover_key_publication(pinned.as_fd(), metadata.as_fd()).unwrap();
        assert!(!dir.join(&staging).exists());
        let alternate = OsStr::new(".ENV.KEYS");
        let original = stat_entry(&pinned, alternate).unwrap();
        let handle = original.map(|_| File::open(dir.join(alternate)).unwrap());
        publish_key_file(
            pinned.as_fd(),
            metadata.as_fd(),
            alternate,
            b"replacement",
            handle
                .as_ref()
                .zip(original)
                .map(|(fd, stat)| (fd.as_fd(), stat)),
        )
        .unwrap();
        assert_eq!(fs::read(dir.join(alternate)).unwrap(), b"replacement");
        let current = if original.is_some() {
            b"replacement".as_slice()
        } else {
            b"current".as_slice()
        };

        let staging = simulate_interruption(false, PRIVATE_FILE);
        recover_key_publication(pinned.as_fd(), metadata.as_fd()).unwrap();
        assert_eq!(
            fs::read(dir.join(&staging).join(KEY_PENDING)).unwrap(),
            b"unfinished"
        );
        assert_eq!(fs::read(dir.join(name)).unwrap(), current);
        assert!(read_dir_names(&metadata).unwrap().is_empty());
    }

    #[test]
    fn recovery_preserves_active_staging_and_reclaims_it_after_release() {
        let dir = crate::test_util::temp_dir::TestDir::new("live-key-stage");
        let control = crate::test_util::temp_dir::TestDir::new("live-key-control");
        let pinned = open_secrets_dir(&dir).unwrap();
        let metadata = open_secrets_dir(&control).unwrap();
        let stage = Stage::create(pinned.as_fd(), OsStr::new(".env.keys")).unwrap();
        let record = stage.record(pinned.as_fd(), metadata.as_fd()).unwrap();
        let payload = dir.join(&stage.name).join(KEY_PENDING);
        fs::write(&payload, b"active publication").unwrap();
        fchmod(File::open(&payload).unwrap(), PRIVATE_FILE).unwrap();

        recover_key_publication(pinned.as_fd(), metadata.as_fd()).unwrap();
        assert_eq!(fs::read(&payload).unwrap(), b"active publication");

        drop(record);
        recover_key_publication(pinned.as_fd(), metadata.as_fd()).unwrap();
        assert!(!dir.join(&stage.name).exists());
        assert!(read_dir_names(&metadata).unwrap().is_empty());
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn key_publication_accepts_directory_only_acl_inheritance() {
        let dir = tdir("key-staging-acl");
        assert!(
            std::process::Command::new("/bin/chmod")
                .args(["+a", "everyone allow list,directory_inherit"])
                .arg(&*dir)
                .status()
                .unwrap()
                .success()
        );
        let pinned = open_search_dir(&dir).unwrap();
        let name = OsStr::new(".env.keys");

        let control = tdir("key-control-acl");
        let metadata = open_secrets_dir(&control).unwrap();
        publish_key_file(pinned.as_fd(), metadata.as_fd(), name, b"new key", None).unwrap();

        assert_eq!(fs::read(dir.join(name)).unwrap(), b"new key");
        validate_private_file_acl(File::open(dir.join(name)).unwrap()).unwrap();
        assert_eq!(
            read_dir_names(open_secrets_dir(&dir).unwrap()).unwrap(),
            [name]
        );
    }
}
