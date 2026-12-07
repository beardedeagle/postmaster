//! Stage key-file setup and recover interrupted publications under the same lock.

use std::ffi::{OsStr, OsString};
use std::os::fd::{AsFd as _, BorrowedFd, OwnedFd};

use super::{
    Publication, check_file_stat, clear_file_acl, open_private_temporary, publish_from,
    read_dir_names, stat_entry, validate_directory_acl, validate_private_file_acl,
};

const KEY_MARKER: &str = "key-publication-v1";
const KEY_PENDING: &str = "pending";

fn key_stage_name() -> OsString {
    // A shared name covers filesystem aliases without listing the key's parent.
    OsString::from(format!(
        ".postmaster-key-{}",
        rustix::process::geteuid().as_raw()
    ))
}

fn lock_key_stage(
    dir: BorrowedFd<'_>,
    stage: &OsStr,
    create: bool,
) -> Result<Option<OwnedFd>, String> {
    use rustix::fs::{
        AtFlags, FlockOperation, Mode, OFlags, chmodat, flock, fstat, mkdirat, openat,
    };
    use rustix::io::Errno;
    validate_directory_acl(dir)?;
    let open = || {
        openat(
            dir,
            stage,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
    };
    loop {
        let fd = match open() {
            Ok(fd) => fd,
            Err(Errno::NOENT) if !create => return Ok(None),
            Err(Errno::NOENT) => {
                match mkdirat(dir, stage, Mode::RWXU) {
                    Ok(()) => {
                        let Some(created) = stat_entry(dir, stage)? else {
                            continue;
                        };
                        if !rustix::fs::FileType::from_raw_mode(created.st_mode).is_dir()
                            || created.st_uid != rustix::process::geteuid().as_raw()
                        {
                            return Err("untrusted key staging directory".into());
                        }
                        if Mode::from_raw_mode(created.st_mode) != Mode::RWXU {
                            // Publishers refuse to use or remove a directory with a masked mode.
                            chmodat(dir, stage, Mode::RWXU, AtFlags::empty())
                                .map_err(|e| format!("restrict key staging directory: {e}"))?;
                        }
                    }
                    Err(Errno::EXIST) => {}
                    Err(e) => return Err(format!("create key staging directory: {e}")),
                }
                continue;
            }
            Err(e) => return Err(format!("open key staging directory: {e}")),
        };
        let info = fstat(&fd).map_err(|e| format!("stat key staging directory: {e}"))?;
        if info.st_uid != rustix::process::geteuid().as_raw()
            || Mode::from_raw_mode(info.st_mode) != Mode::RWXU
        {
            return Err("untrusted key staging directory".into());
        }
        flock(&fd, FlockOperation::LockExclusive)
            .map_err(|e| format!("lock key staging directory: {e}"))?;
        let named = stat_entry(dir, stage)?;
        // A publisher may have removed the staging directory while this opener waited.
        if named.is_some_and(|named| named.st_dev == info.st_dev && named.st_ino == info.st_ino) {
            validate_directory_acl(&fd)?;
            return Ok(Some(fd));
        }
    }
}

fn check_key_stage(stage: &OwnedFd) -> Result<bool, String> {
    use rustix::fs::Mode;
    let mut marked = false;
    let mut payload = false;
    for name in read_dir_names(stage).map_err(|e| format!("read key staging directory: {e}"))? {
        let info = stat_entry(stage, &name)?.ok_or("key staging entry disappeared")?;
        check_file_stat(Some(info))?;
        if Mode::from_raw_mode(info.st_mode) != (Mode::RUSR | Mode::WUSR) {
            return Err("key staging directory contains an untrusted entry".into());
        }
        match name.to_str() {
            Some(KEY_MARKER) if info.st_size == 0 => marked = true,
            Some(KEY_PENDING) => payload = true,
            _ => return Err("key staging directory contains an unexpected entry".into()),
        }
    }
    if payload && !marked {
        return Err("unmarked key staging directory contains a file".into());
    }
    if marked {
        validate_private_file_acl(stage)?;
    }
    Ok(marked)
}

fn remove_key_stage(dir: BorrowedFd<'_>, name: &OsStr, stage: &OwnedFd) -> Result<(), String> {
    use rustix::fs::{AtFlags, unlinkat};
    for component in [KEY_PENDING, KEY_MARKER] {
        match unlinkat(stage, component, AtFlags::empty()) {
            Ok(()) | Err(rustix::io::Errno::NOENT) => {}
            Err(e) => return Err(format!("remove key staging entry: {e}")),
        }
    }
    unlinkat(dir, name, AtFlags::REMOVEDIR)
        .map_err(|e| format!("remove key staging directory: {e}"))
}

/// Reclaim verified staging for this user beneath a pinned key directory.
///
/// # Errors
/// Fails if a staging directory exists but cannot be verified or reclaimed.
pub(crate) fn recover_key_publication(dir: BorrowedFd<'_>) -> Result<(), String> {
    let staging = key_stage_name();
    if let Some(stage) = lock_key_stage(dir, &staging, false)?
        && check_key_stage(&stage)?
    {
        remove_key_stage(dir, &staging, &stage)?;
    }
    Ok(())
}

/// Publish an owner-only key file, checking an existing destination against its prior identity.
///
/// # Errors
/// Fails for an oversized file, untrusted staging or destination, or an I/O error.
pub(crate) fn publish_key_file(
    dir: BorrowedFd<'_>,
    name: &OsStr,
    value: &[u8],
    original: Option<rustix::fs::Stat>,
) -> Result<(), String> {
    use rustix::fs::{AtFlags, Mode, unlinkat};
    use rustix::process::{Resource, getrlimit};
    if getrlimit(Resource::Fsize)
        .current
        .is_some_and(|limit| u64::try_from(value.len()).map_or(true, |length| length > limit))
    {
        return Err("keys file exceeds the process file-size limit".into());
    }
    let staging = key_stage_name();
    let stage = lock_key_stage(dir, &staging, true)?.ok_or("key staging directory is missing")?;
    let marked = check_key_stage(&stage)?;
    let result = (|| {
        if marked {
            match unlinkat(&stage, KEY_PENDING, AtFlags::empty()) {
                Ok(()) | Err(rustix::io::Errno::NOENT) => {}
                Err(e) => return Err(format!("remove abandoned key staging entry: {e}")),
            }
        } else {
            // A directory-only ACL may be inherited before the empty stage is opened.
            clear_file_acl(&stage)?;
            validate_private_file_acl(&stage)?;
            let marker = open_private_temporary(&stage, OsStr::new(KEY_MARKER))?;
            rustix::fs::fchmod(&marker, Mode::RUSR | Mode::WUSR)
                .map_err(|e| format!("restrict key staging marker: {e}"))?;
        }
        publish_from(
            dir,
            name,
            stage.as_fd(),
            OsStr::new(KEY_PENDING),
            value,
            || {
                let Some(original) = original else {
                    return Ok(Publication::Create);
                };
                let current =
                    stat_entry(dir, name)?.ok_or("keys file changed while awaiting input")?;
                if current.st_dev != original.st_dev || current.st_ino != original.st_ino {
                    return Err("keys file changed while awaiting input".into());
                }
                check_file_stat(Some(current))?;
                Ok(Publication::Replace)
            },
        )
        .map(drop)
    })();
    if let Err(error) = remove_key_stage(dir, &staging, &stage) {
        crate::server::log(&error);
    }
    result
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)]
mod tests {
    use std::fs;
    use std::io::Write as _;

    #[cfg(target_os = "macos")]
    use super::super::open_search_dir;
    use super::super::open_secrets_dir;
    #[cfg(target_os = "macos")]
    use super::super::tests::tdir;
    use super::*;
    #[test]
    fn abandoned_key_publication_reclaims_only_marked_staging() {
        use rustix::fs::{Mode, fchmod};
        let dir = crate::test_util::temp_dir::TestDir::new("key-publication");
        let pinned = open_secrets_dir(&dir).unwrap();
        let name = OsStr::new(".env.keys");
        fs::write(dir.join(name), b"current").unwrap();
        let staging = key_stage_name();
        let simulate_interruption = |marked| {
            let stage = lock_key_stage(pinned.as_fd(), &staging, true)
                .unwrap()
                .unwrap();
            if marked {
                let marker = open_private_temporary(&stage, OsStr::new(KEY_MARKER)).unwrap();
                fchmod(&marker, Mode::RUSR | Mode::WUSR).unwrap();
            }
            let pending = open_private_temporary(&stage, OsStr::new(KEY_PENDING)).unwrap();
            fchmod(&pending, Mode::RUSR | Mode::WUSR).unwrap();
            fs::File::from(pending).write_all(b"unfinished").unwrap();
        };

        simulate_interruption(true);
        recover_key_publication(pinned.as_fd()).unwrap();
        assert!(!dir.join(&staging).exists());
        assert_eq!(fs::read(dir.join(name)).unwrap(), b"current");

        simulate_interruption(true);
        let alternate = OsStr::new(".ENV.KEYS");
        let original = stat_entry(&pinned, alternate).unwrap();
        publish_key_file(pinned.as_fd(), alternate, b"replacement", original).unwrap();
        assert!(!dir.join(&staging).exists());
        assert_eq!(fs::read(dir.join(alternate)).unwrap(), b"replacement");
        let current = if original.is_some() {
            b"replacement".as_slice()
        } else {
            b"current".as_slice()
        };

        simulate_interruption(false);
        let error = recover_key_publication(pinned.as_fd()).unwrap_err();
        assert!(error.contains("unmarked"), "{error}");
        assert_eq!(
            fs::read(dir.join(&staging).join(KEY_PENDING)).unwrap(),
            b"unfinished"
        );
        assert_eq!(fs::read(dir.join(name)).unwrap(), current);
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

        publish_key_file(pinned.as_fd(), name, b"new key", None).unwrap();

        assert_eq!(fs::read(dir.join(name)).unwrap(), b"new key");
        validate_private_file_acl(fs::File::open(dir.join(name)).unwrap()).unwrap();
        assert_eq!(
            read_dir_names(open_secrets_dir(&dir).unwrap()).unwrap(),
            [name]
        );
    }
}
