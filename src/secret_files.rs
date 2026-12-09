//! Secret file operations — writing, cleanup, and pruning of plaintext
//! secret files on RAM-backed filesystems.
//!
//! The secrets directory is pinned by an open fd (`O_DIRECTORY|O_NOFOLLOW`),
//! and permissions are checked on opened inodes. Subsequent
//! output creation, entry checks, and cleanup are relative to that pinned inode.
//! Exported-path validation separately checks lexical and resolved ancestry.

use std::collections::HashMap;
use std::ffi::{OsStr, OsString};
use std::fs;
use std::io::Write;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::ffi::OsStringExt;
use std::path::{Path, PathBuf};

use zeroize::Zeroizing;

#[cfg(target_os = "macos")]
mod acl;

mod cleanup;
mod key_publication;

pub(crate) use cleanup::{cleanup_failed_launch, cleanup_written_at, prune_stale_at};
pub use cleanup::{cleanup_written, prune_stale};
pub(crate) use key_publication::{publish_key_file, recover_key_publication};

/// Remove extended grants before writing private file contents.
pub(crate) fn clear_file_acl(fd: impl AsFd) -> Result<(), String> {
    #[cfg(target_os = "macos")]
    acl::clear(fd)?;
    #[cfg(not(target_os = "macos"))]
    let _ = fd;
    Ok(())
}

/// Check private-file ACL grants on the opened inode without changing it.
pub(crate) fn validate_private_file_acl(fd: impl AsFd) -> Result<(), String> {
    #[cfg(target_os = "macos")]
    acl::validate_private_file(fd)?;
    #[cfg(not(target_os = "macos"))]
    let _ = fd;
    Ok(())
}

/// Reject directory ACL grants that permit untrusted entry replacement.
pub(crate) fn validate_directory_acl(fd: impl AsFd) -> Result<(), String> {
    #[cfg(target_os = "macos")]
    acl::validate(fd)?;
    #[cfg(not(target_os = "macos"))]
    let _ = fd;
    Ok(())
}

/// Resolved values keyed by name, each zeroized on drop.
pub type Resolved = Vec<(String, Zeroizing<Vec<u8>>)>;

/// Marker file postmaster creates in any secrets_dir it writes to.
/// `prune_stale` and `cleanup` refuse to
/// bulk-delete in a non-empty directory that lacks it — foreign files
/// could be present. A permission-mode check cannot make that
/// distinction: the Linux files-mode secrets dir is a namespace-private
/// tmpfs systemd mounts 1777, which is dedicated yet world-accessible.
pub const MANAGED_SENTINEL: &str = ".postmaster-managed";

/// Resolved values → env pairs. Env values cannot hold NUL; fail closed
/// rather than truncate.
pub fn env_pairs(resolved: &Resolved) -> Result<Vec<(OsString, OsString)>, String> {
    let mut out = Vec::with_capacity(resolved.len());
    for (k, v) in resolved {
        if v.contains(&0) {
            return Err(format!(
                "{k}: value contains a NUL byte; cannot be an environment variable (use files mode)"
            ));
        }
        out.push((OsString::from(k.clone()), OsString::from_vec(v.to_vec())));
    }
    Ok(out)
}

/// Open and pin a secrets directory by fd: `O_RDONLY|O_DIRECTORY|
/// O_NOFOLLOW|O_CLOEXEC` rejects a final-component symlink or non-directory and
/// pins the inode, so subsequent `*at` operations are relative to it
/// rather than to a re-resolved path.
pub(crate) fn open_secrets_dir(dir: &Path) -> rustix::io::Result<OwnedFd> {
    open_directory(dir, rustix::fs::OFlags::RDONLY)
}

/// Pin a directory for named lookups and metadata checks without requiring list access.
///
/// # Errors
/// Returns an OS error if the path cannot be opened as a directory without
/// following a final-component symlink.
pub(crate) fn open_search_dir(dir: &Path) -> rustix::io::Result<OwnedFd> {
    use rustix::fs::OFlags;

    #[cfg(target_os = "linux")]
    let access = OFlags::PATH;
    #[cfg(target_os = "macos")]
    let access = OFlags::from_bits_retain(libc::O_SEARCH.cast_unsigned());
    open_directory(dir, access)
}

fn open_directory(dir: &Path, access: rustix::fs::OFlags) -> rustix::io::Result<OwnedFd> {
    use rustix::fs::{Mode, OFlags};
    rustix::fs::open(
        dir,
        access | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
}

/// Verify every lexical and resolved ancestor before exporting a pathname.
/// Root and the effective user are trusted; sticky shared parents protect their entries.
pub(crate) fn validate_directory_path(dir: &Path) -> Result<PathBuf, String> {
    use std::os::unix::fs::MetadataExt as _;
    let absolute = if dir.is_absolute() {
        dir.to_path_buf()
    } else {
        std::env::current_dir()
            .map_err(|e| format!("current directory: {e}"))?
            .join(dir)
    };
    let euid = rustix::process::geteuid().as_raw();
    let check = |path: &Path, symlink: bool| -> Result<(), String> {
        let md = fs::symlink_metadata(path).map_err(|e| format!("{}: {e}", path.display()))?;
        if md.uid() != 0 && md.uid() != euid {
            return Err(format!(
                "{}: directory path is owned by an untrusted user",
                path.display()
            ));
        }
        if symlink && md.file_type().is_symlink() {
            return Ok(());
        }
        if !md.is_dir() || md.mode() & 0o022 != 0 && md.mode() & 0o1000 == 0 {
            return Err(format!(
                "{}: directory path permits untrusted replacement",
                path.display()
            ));
        }
        #[cfg(target_os = "macos")]
        {
            let fd = open_search_dir(path).map_err(|e| format!("{}: {e}", path.display()))?;
            validate_directory_acl(&fd).map_err(|e| format!("{}: {e}", path.display()))?;
        }
        Ok(())
    };
    let mut lexical = PathBuf::new();
    for component in absolute.components() {
        lexical.push(component);
        check(&lexical, true)?;
        // Check symlink targets too: trusting the link alone does not protect its target.
        let resolved =
            fs::canonicalize(&lexical).map_err(|e| format!("{}: {e}", lexical.display()))?;
        let mut prefix = PathBuf::new();
        for component in resolved.components() {
            prefix.push(component);
            check(&prefix, false)?;
        }
    }
    fs::canonicalize(&absolute).map_err(|e| format!("{}: {e}", absolute.display()))
}

/// Check that an exported directory still names the inode used for writes.
pub(crate) fn validate_projection(dir_fd: impl AsFd, dir: &Path) -> Result<PathBuf, String> {
    use std::os::unix::fs::MetadataExt as _;
    let canonical = validate_directory_path(dir)?;
    let pinned = rustix::fs::fstat(dir_fd).map_err(|e| format!("{}: stat: {e}", dir.display()))?;
    let named = fs::metadata(&canonical).map_err(|e| format!("{}: {e}", dir.display()))?;
    #[cfg(target_os = "macos")]
    let device = pinned.st_dev as u64;
    #[cfg(target_os = "linux")]
    let device = pinned.st_dev;
    if device != named.dev() || pinned.st_ino != named.ino() {
        return Err(format!(
            "{}: directory changed during validation",
            dir.display()
        ));
    }
    Ok(canonical)
}

/// Enumerate entry names beneath an already-pinned directory fd,
/// excluding `.` and `..`. `Dir::read_from` re-opens `.` beneath the
/// fd, so enumeration is relative to the pinned inode and the caller's
/// fd offset is untouched. A directory removed after it was pinned
/// reads as empty.
pub(crate) fn read_dir_names(dir_fd: impl AsFd) -> rustix::io::Result<Vec<OsString>> {
    let reader = match rustix::fs::Dir::read_from(dir_fd) {
        Ok(r) => r,
        // Raced away between the open and here: nothing inside.
        Err(rustix::io::Errno::NOENT) => return Ok(Vec::new()),
        Err(e) => return Err(e),
    };
    let mut names = Vec::new();
    for entry in reader {
        let entry = entry?;
        let name = entry.file_name().to_bytes();
        if name == b"." || name == b".." {
            continue;
        }
        names.push(OsString::from_vec(name.to_vec()));
    }
    Ok(names)
}

/// Reject foreign, linked or special existing files before publication.
pub(crate) fn check_file(dir_fd: impl AsFd, name: &OsStr) -> Result<(), String> {
    check_file_stat(stat_entry(dir_fd, name)?)
}

fn stat_entry(dir_fd: impl AsFd, name: &OsStr) -> Result<Option<rustix::fs::Stat>, String> {
    use rustix::fs::{AtFlags, statat};
    match statat(dir_fd, name, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(stat) => Ok(Some(stat)),
        Err(rustix::io::Errno::NOENT) => Ok(None),
        Err(e) => Err(format!("stat: {e}")),
    }
}

fn check_file_stat(stat: Option<rustix::fs::Stat>) -> Result<(), String> {
    if let Some(stat) = stat
        && (!rustix::fs::FileType::from_raw_mode(stat.st_mode).is_file()
            || stat.st_uid != rustix::process::geteuid().as_raw()
            || stat.st_nlink != 1)
    {
        return Err("refusing foreign, linked or non-regular file".into());
    }
    Ok(())
}

enum Publication {
    Create,
    Replace,
}

fn publish_file(
    dir_fd: BorrowedFd<'_>,
    name: &OsStr,
    value: &[u8],
    check_destination: impl FnOnce() -> Result<Publication, String>,
) -> Result<fs::File, String> {
    validate_directory_acl(dir_fd)?;
    let mut random = [0; 16];
    getrandom::fill(&mut random).map_err(|e| format!("random temporary name: {e}"))?;
    let temporary = format!(".postmaster-{}", hex::encode(random));
    publish_from(
        dir_fd,
        name,
        dir_fd,
        OsStr::new(&temporary),
        value,
        check_destination,
    )
}

fn open_private_temporary(dir: impl AsFd, temporary: &OsStr) -> Result<OwnedFd, String> {
    use rustix::fs::{Mode, OFlags, openat};
    openat(
        dir,
        temporary,
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::RUSR | Mode::WUSR,
    )
    .map_err(|e| format!("create temporary file: {e}"))
}

fn check_publication_size(len: usize) -> Result<(), String> {
    use rustix::process::{Resource, getrlimit};
    if getrlimit(Resource::Fsize)
        .current
        .is_some_and(|limit| u64::try_from(len).map_or(true, |length| length > limit))
    {
        return Err("value exceeds the process file-size limit".into());
    }
    Ok(())
}

fn publish_from(
    dir: BorrowedFd<'_>,
    name: &OsStr,
    stage: BorrowedFd<'_>,
    temporary: &OsStr,
    value: &[u8],
    check_destination: impl FnOnce() -> Result<Publication, String>,
) -> Result<fs::File, String> {
    use rustix::fs::{AtFlags, Mode, RenameFlags, renameat, renameat_with, unlinkat};
    check_publication_size(value.len())?;
    let fd = open_private_temporary(stage, temporary)?;
    let result = (|| {
        rustix::fs::fchmod(&fd, Mode::RUSR | Mode::WUSR).map_err(|e| format!("fchmod: {e}"))?;
        clear_file_acl(&fd)?;
        let mut file = fs::File::from(fd);
        file.write_all(value)
            .and_then(|()| file.flush())
            .map_err(|e| format!("write: {e}"))?;
        match check_destination()? {
            // Let the filesystem check for entries created after the lookup, including aliases.
            Publication::Create => {
                renameat_with(stage, temporary, dir, name, RenameFlags::NOREPLACE)
            }
            Publication::Replace => renameat(stage, temporary, dir, name),
        }
        .map_err(|e| format!("publish: {e}"))?;
        Ok(file)
    })();
    if result.is_err()
        && let Err(e) = unlinkat(stage, temporary, AtFlags::empty())
    {
        crate::server::log(&format!(
            "remove temporary file after failed publication: {e}"
        ));
    }
    result
}

/// Write a fresh 0600 file beneath the pinned directory and return its consumer path.
/// Refuse filename aliases and foreign, linked or special entries. Refresh exact-name
/// regular owner-held files atomically.
///
/// # Errors
///
/// Fails for an enrolled directory, an invalid key, untrusted custody, or
/// an unsuccessful write or publication.
pub fn write_secret_file(
    dir_fd: impl AsFd,
    dir: &Path,
    key: &str,
    value: &[u8],
) -> Result<PathBuf, String> {
    crate::watchdog::require_legacy(&dir_fd)?;
    SecretFileWriter::new(&dir_fd, dir).write(key, value)
}

/// Reuse observed directory entries across the file projections of one launch.
pub(crate) struct SecretFileWriter<'directory> {
    dir_fd: BorrowedFd<'directory>,
    dir: &'directory Path,
    entries: Option<HashMap<OsString, u64>>,
}

impl<'directory> SecretFileWriter<'directory> {
    pub(crate) fn new(dir_fd: &'directory impl AsFd, dir: &'directory Path) -> Self {
        Self {
            dir_fd: dir_fd.as_fd(),
            dir,
            entries: None,
        }
    }

    fn check_name(&mut self, name: &OsStr) -> Result<Option<rustix::fs::Stat>, String> {
        let Some(stat) = stat_entry(self.dir_fd, name)? else {
            return Ok(None);
        };
        let inode = stat.st_ino;
        if self.entries.as_ref().and_then(|entries| entries.get(name)) != Some(&inode) {
            // A lookup can hit a different spelling. Index the directory's literal names.
            let names = read_dir_names(self.dir_fd).map_err(|e| format!("list: {e}"))?;
            let entries = self.entries.get_or_insert_with(HashMap::new);
            entries.clear();
            for entry in names {
                if let Ok(Some(stat)) = stat_entry(self.dir_fd, &entry) {
                    entries.insert(entry, stat.st_ino);
                }
            }
            if entries.get(name) != Some(&inode) {
                return Err("filename aliases an existing entry".into());
            }
        }
        Ok(Some(stat))
    }

    pub(crate) fn write(&mut self, key: &str, value: &[u8]) -> Result<PathBuf, String> {
        use rustix::fs::{Mode, OFlags, openat};

        if !crate::keys::is_ident(key) {
            return Err("secret filename must be an identifier".into());
        }
        let dir_fd = self.dir_fd;
        let path = self.dir.join(key);
        let name = OsStr::new(key);
        self.check_name(name)
            .map_err(|e| format!("{}: {e}", path.display()))?;

        let sentinel = OsStr::new(MANAGED_SENTINEL);
        check_file(dir_fd, sentinel).map_err(|e| format!("{}: sentinel: {e}", path.display()))?;
        let sentinel_fd = openat(
            dir_fd,
            sentinel,
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::RUSR | Mode::WUSR,
        );
        match sentinel_fd {
            Ok(fd) => clear_file_acl(&fd)?,
            Err(rustix::io::Errno::EXIST) => {
                check_file(dir_fd, sentinel)
                    .map_err(|e| format!("{}: sentinel: {e}", path.display()))?;
            }
            Err(e) => return Err(format!("{}: sentinel: {e}", path.display())),
        }
        check_file(dir_fd, name).map_err(|e| format!("{}: {e}", path.display()))?;
        let file = publish_file(dir_fd, name, value, || {
            let stat = self.check_name(name)?;
            let publication = if stat.is_some() {
                Publication::Replace
            } else {
                Publication::Create
            };
            check_file_stat(stat)?;
            Ok(publication)
        })
        .map_err(|e| format!("{}: {e}", path.display()))?;
        if let Some(entries) = &mut self.entries {
            match rustix::fs::fstat(&file) {
                Ok(stat) => {
                    entries.insert(name.to_os_string(), stat.st_ino);
                }
                Err(_) => {
                    entries.remove(name);
                }
            }
        }
        Ok(path)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)]
mod tests;
