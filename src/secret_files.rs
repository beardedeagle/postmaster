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

fn publish_from(
    dir: BorrowedFd<'_>,
    name: &OsStr,
    stage: BorrowedFd<'_>,
    temporary: &OsStr,
    value: &[u8],
    check_destination: impl FnOnce() -> Result<Publication, String>,
) -> Result<fs::File, String> {
    use rustix::fs::{AtFlags, Mode, RenameFlags, renameat, renameat_with, unlinkat};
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

/// Unlink the named entries beneath the pinned secrets-dir fd
/// (best-effort) after a launch failure or observed service exit.
/// Unlinking by name relative to the
/// pinned fd (not by path) keeps the deletes on the inode the writes
/// went to even if the directory path has been swapped since. The
/// caller must only push names of successfully-written secret files
/// here; an already-vanished entry is ignored.
pub fn cleanup_written(dir_fd: impl AsFd, names: &[String]) {
    let dir_fd = dir_fd.as_fd();
    for name in names {
        if let Err(error) = rustix::fs::unlinkat(dir_fd, name, rustix::fs::AtFlags::empty())
            && error != rustix::io::Errno::NOENT
        {
            // The monitor also calls this after fork: use no allocation or stdio locks.
            let stderr = rustix::stdio::stderr();
            let _ = rustix::io::write(stderr, b"postmaster: cleanup: could not unlink ");
            let _ = rustix::io::write(stderr, name.as_bytes());
            let _ = rustix::io::write(stderr, b"\n");
        }
    }
}

/// Remove published values and custody-checked leftovers when materialization fails.
pub(crate) fn cleanup_failed_launch(dir_fd: impl AsFd, dir: &Path, written: &[String]) {
    let dir_fd = dir_fd.as_fd();
    cleanup_written(dir_fd, written);
    if let Err(error) = prune_stale_at(dir_fd, dir, &[]) {
        crate::server::log(&format!(
            "{}: failed-launch cleanup: {error}",
            dir.display()
        ));
    }
}

/// Prune stale secret files from `dir` that are not in `keep_keys`. This
/// removes plaintext files left behind by a previous launch whose config
/// has since changed (a key removed from credential_keys or a resolved key
/// set that no longer includes a prior entry). Best-effort: logs but does
/// not fail if a file cannot be removed, since the primary invariant —
/// plaintext is transient — is best served by cleaning what we can rather
/// than aborting the launch over an unrelated stale file.
///
/// # Errors
///
/// Fails if custody cannot be verified or the directory requires its watchdog.
pub fn prune_stale(dir: &Path, keep_keys: &[String]) -> Result<(), String> {
    // Pin the directory by fd: O_DIRECTORY|O_NOFOLLOW rejects a symlinked or
    // non-directory secrets dir at open, and the sentinel check, the per-entry stat,
    // and every unlink below are all relative to the pinned inode — no path is ever
    // re-resolved.
    let dir_fd = match open_secrets_dir(dir) {
        Ok(fd) => fd,
        // If the directory does not exist yet, there is nothing to prune.
        Err(rustix::io::Errno::NOENT) => return Ok(()),
        Err(e @ (rustix::io::Errno::LOOP | rustix::io::Errno::NOTDIR)) => {
            return Err(format!(
                "{}: prune: refusing a symlinked or non-directory secrets dir ({e})",
                dir.display()
            ));
        }
        Err(e) => return Err(format!("{}: prune: {e}", dir.display())),
    };
    validate_projection(&dir_fd, dir)?;
    prune_stale_at(&dir_fd, dir, keep_keys)
}

/// Prune through the same pinned directory used for verification and writes.
pub(crate) fn prune_stale_at(
    dir_fd: impl AsFd,
    dir: &Path,
    keep_keys: &[String],
) -> Result<(), String> {
    let dir_fd = dir_fd.as_fd();
    crate::watchdog::require_legacy(dir_fd)?;
    let keep: std::collections::HashSet<&str> = keep_keys.iter().map(String::as_str).collect();
    let names = read_dir_names(dir_fd).map_err(|e| format!("{}: prune: {e}", dir.display()))?;
    // An empty directory is trivially safe (first launch).
    if names.is_empty() {
        return Ok(());
    }
    // Managed-dir guard: non-empty and no sentinel means postmaster never wrote here —
    // bulk deletes could hit foreign files. Refuse.
    match rustix::fs::statat(
        dir_fd,
        MANAGED_SENTINEL,
        rustix::fs::AtFlags::SYMLINK_NOFOLLOW,
    ) {
        Ok(stat) if rustix::fs::FileType::from_raw_mode(stat.st_mode).is_file() => {}
        _ => {
            return Err(format!(
                "{}: prune: no {MANAGED_SENTINEL} sentinel; refusing to bulk-delete in a directory postmaster did not write to",
                dir.display()
            ));
        }
    }
    check_file(dir_fd, OsStr::new(MANAGED_SENTINEL))
        .map_err(|e| format!("{}: prune: sentinel: {e}", dir.display()))?;
    for name in &names {
        let Some(name_str) = name.to_str() else {
            // Every other skip in this loop logs; a foreign file with a non-UTF8 name
            // must not persist silently.
            crate::server::log(&format!(
                "{}: prune: skipping non-UTF8 entry name",
                dir.display()
            ));
            continue;
        };
        // The sentinel is infrastructure, not a secret — never prune it.
        if name_str == MANAGED_SENTINEL || keep.contains(name_str) {
            continue;
        }
        // Only unlink regular files; skip subdirectories and symlinks to
        // avoid following attacker-controlled links in a shared dir. Both
        // the stat (SYMLINK_NOFOLLOW) and the unlink are relative to the
        // pinned dir fd, so a swapped entry cannot redirect either one.
        let path = dir.join(name);
        match rustix::fs::statat(dir_fd, name, rustix::fs::AtFlags::SYMLINK_NOFOLLOW) {
            Ok(stat) if rustix::fs::FileType::from_raw_mode(stat.st_mode).is_file() => {
                if let Err(e) = check_file(dir_fd, name) {
                    crate::server::log(&format!("{}: prune: {e}", path.display()));
                    continue;
                }
                if let Err(e) = rustix::fs::unlinkat(dir_fd, name, rustix::fs::AtFlags::empty()) {
                    crate::server::log(&format!("{}: prune: {e}", path.display()));
                }
            }
            Ok(stat) => {
                crate::server::log(&format!(
                    "{}: prune: skipping non-file (type {:?})",
                    path.display(),
                    rustix::fs::FileType::from_raw_mode(stat.st_mode)
                ));
            }
            Err(e) => {
                crate::server::log(&format!("{}: prune: stat: {e}", path.display()));
            }
        }
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)]
mod tests {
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

    fn tdir(tag: &str) -> crate::test_util::temp_dir::TestDir {
        let d = crate::test_util::temp_dir::TestDir::new(tag);
        // prune_stale requires a postmaster-managed (owner-only) dir; match real
        // deployments.
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&d, fs::Permissions::from_mode(0o700)).unwrap();
        d
    }

    #[test]
    fn env_pairs_rejects_interior_nul() {
        let ok = vec![("A".to_string(), Zeroizing::new(b"x\ny".to_vec()))];
        assert_eq!(env_pairs(&ok).unwrap().len(), 1);
        let bad = vec![("A".to_string(), Zeroizing::new(b"x\0y".to_vec()))];
        assert!(env_pairs(&bad).unwrap_err().contains("NUL"));
    }

    #[test]
    fn write_secret_file_writes_0600_via_pinned_fd() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tdir("write-ok");
        let dir_fd = open_secrets_dir(&dir).unwrap();

        let path = write_secret_file(&dir_fd, &dir, "KEY", b"plaintext").unwrap();

        assert_eq!(fs::read(&path).unwrap(), b"plaintext");
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600,
            "secret file must be owner-only"
        );
        assert!(
            dir.join(MANAGED_SENTINEL).exists(),
            "the write drops the managed-dir sentinel (A19)"
        );
    }

    #[test]
    fn write_secret_file_keeps_distinct_case_keys_separate() {
        let dir = tdir("filename-alias");
        let fd = open_secrets_dir(&dir).unwrap();
        let first = write_secret_file(&fd, &dir, "Case", b"old").unwrap();
        let other = write_secret_file(&fd, &dir, "OTHER", b"other-old").unwrap();
        let mut writer = SecretFileWriter::new(&fd, &dir);
        writer.write("Case", b"refresh").unwrap();
        writer.write("OTHER", b"other-new").unwrap();
        writer.write("Case", b"first").unwrap();
        let second = dir.join("CASE");

        match fs::metadata(&second) {
            Ok(_) => {
                let error = writer.write("CASE", b"second").unwrap_err();
                assert!(
                    error.contains("filename aliases an existing entry"),
                    "{error}"
                );
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                assert_eq!(writer.write("CASE", b"second").unwrap(), second);
                assert_eq!(fs::read(&second).unwrap(), b"second");
            }
            Err(error) => panic!("could not look up the second filename: {error}"),
        }
        assert_eq!(fs::read(&first).unwrap(), b"first");
        assert_eq!(fs::read(&other).unwrap(), b"other-new");
    }

    #[test]
    fn create_publication_preserves_an_occupied_name() {
        let dir = tdir("publish-new");
        let dir_fd = open_secrets_dir(&dir).unwrap();
        fs::write(dir.join("Case"), b"existing").unwrap();
        let name = if dir.join("CASE").exists() {
            "CASE"
        } else {
            "Case"
        };

        let error = publish_file(dir_fd.as_fd(), OsStr::new(name), b"new", || {
            Ok(Publication::Create)
        })
        .unwrap_err();

        assert_eq!(error, format!("publish: {}", rustix::io::Errno::EXIST));
        assert_eq!(fs::read(dir.join("Case")).unwrap(), b"existing");
        assert_eq!(read_dir_names(&dir_fd).unwrap(), [OsString::from("Case")]);
    }

    #[test]
    fn write_secret_file_refuses_symlink() {
        let dir = tdir("symlink");
        // A persistent-disk target that must never receive the plaintext.
        let real_target = dir.join("real-target");
        fs::write(&real_target, b"untouched").unwrap();
        // Attacker-planted symlink at the path write_secret_file will target.
        let link_path = dir.join("KEY");
        std::os::unix::fs::symlink(&real_target, &link_path).unwrap();

        let dir_fd = open_secrets_dir(&dir).unwrap();
        let result = write_secret_file(&dir_fd, &dir, "KEY", b"attacker-controlled-plaintext");

        assert!(
            result.is_err(),
            "write_secret_file must refuse to follow a symlink at the target path"
        );
        assert_eq!(
            fs::read(&real_target).unwrap(),
            b"untouched",
            "the symlink's target file must not be written to"
        );
    }

    #[test]
    fn refresh_does_not_write_to_old_handles_or_linked_inodes() {
        use std::io::Read as _;
        use std::os::unix::fs::MetadataExt as _;
        let dir = tdir("refresh");
        let fd = open_secrets_dir(&dir).unwrap();
        let path = write_secret_file(&fd, &dir, "KEY", b"old").unwrap();
        let old_inode = fs::metadata(&path).unwrap().ino();
        let mut old_handle = fs::File::open(&path).unwrap();
        write_secret_file(&fd, &dir, "KEY", b"new").unwrap();
        assert_ne!(old_inode, fs::metadata(&path).unwrap().ino());
        let mut old = Vec::new();
        old_handle.read_to_end(&mut old).unwrap();
        assert_eq!(old, b"old");
        assert_eq!(fs::read(&path).unwrap(), b"new");
        fs::hard_link(&path, dir.join("LINK")).unwrap();
        assert!(write_secret_file(&fd, &dir, "KEY", b"never").is_err());
        assert_eq!(fs::read(dir.join("LINK")).unwrap(), b"new");
        assert!(
            !read_dir_names(&fd)
                .unwrap()
                .iter()
                .any(|n| n.to_string_lossy().starts_with(".postmaster-") && n != MANAGED_SENTINEL)
        );
    }

    #[test]
    fn special_secret_and_sentinel_files_fail_without_opening() {
        let dir = tdir("special");
        let fd = open_secrets_dir(&dir).unwrap();
        assert!(
            std::process::Command::new("mkfifo")
                .arg(dir.join("KEY"))
                .status()
                .unwrap()
                .success()
        );
        assert!(write_secret_file(&fd, &dir, "KEY", b"never").is_err());
        fs::remove_file(dir.join(MANAGED_SENTINEL)).unwrap();
        std::os::unix::fs::symlink(dir.join("target"), dir.join(MANAGED_SENTINEL)).unwrap();
        assert!(write_secret_file(&fd, &dir, "OTHER", b"never").is_err());
        assert!(!dir.join("target").exists());
    }

    #[test]
    fn projection_checks_ancestors_and_preserves_sticky_and_trusted_aliases() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tdir("ancestry");
        let shared = dir.join("shared");
        let secret = shared.join("service");
        fs::create_dir_all(&secret).unwrap();
        fs::set_permissions(&shared, fs::Permissions::from_mode(0o777)).unwrap();
        let fd = open_secrets_dir(&secret).unwrap();
        let error = validate_projection(&fd, &secret).unwrap_err();
        let trusted_root = crate::test_util::root_has_trusted_owner();
        if trusted_root {
            assert!(error.contains("untrusted replacement"), "{error}");
        } else {
            assert_eq!(error, "/: directory path is owned by an untrusted user");
        }
        fs::set_permissions(&shared, fs::Permissions::from_mode(0o1777)).unwrap();
        let direct = validate_projection(&fd, &secret);
        std::os::unix::fs::symlink(&shared, dir.join("alias")).unwrap();
        let alias = validate_projection(&fd, &dir.join("alias/service"));
        if trusted_root {
            assert_eq!(direct.unwrap(), secret);
            assert_eq!(alias.unwrap(), secret);
            write_secret_file(&fd, &secret, "KEY", b"secret").unwrap();
            let child = std::process::Command::new("/bin/sh")
                .args(["-c", "cat \"$KEY_FILE\""])
                .env("KEY_FILE", secret.join("KEY"))
                .output()
                .unwrap();
            assert!(child.status.success());
            assert_eq!(child.stdout, b"secret");
        } else {
            assert_eq!(direct.unwrap_err(), error);
            assert_eq!(alias.unwrap_err(), error);
            assert!(!secret.join("KEY").exists());
        }
    }

    #[test]
    fn untrusted_user_cannot_replace_exported_sticky_paths_or_receive_refreshes() {
        use std::os::unix::fs::PermissionsExt as _;
        use std::os::unix::process::CommandExt as _;
        if !rustix::process::geteuid().is_root() {
            return;
        }
        let dir = tdir("projection-user");
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
        let shared = dir.join("shared");
        let service = shared.join("service");
        fs::create_dir_all(&service).unwrap();
        fs::set_permissions(&shared, fs::Permissions::from_mode(0o1777)).unwrap();
        let fd = open_secrets_dir(&service).unwrap();
        let projected = validate_projection(&fd, &service).unwrap();
        write_secret_file(&fd, &projected, "KEY", b"protected").unwrap();
        let attempt = std::process::Command::new("/bin/mv")
            .arg(&service)
            .arg(shared.join("replaced"))
            .uid(65534)
            .gid(65534)
            .output()
            .unwrap();
        assert!(!attempt.status.success());
        let child = std::process::Command::new("/bin/sh")
            .args([
                "-c",
                "test \"$(cat \"$KEY_FILE\")\" = protected && cat \"$CREDENTIALS_DIRECTORY/KEY\"",
            ])
            .env("KEY_FILE", projected.join("KEY"))
            .env("CREDENTIALS_DIRECTORY", &projected)
            .output()
            .unwrap();
        assert!(child.status.success());
        assert_eq!(child.stdout, b"protected");
        let foreign = service.join("FOREIGN");
        fs::write(&foreign, b"old").unwrap();
        fs::set_permissions(&foreign, fs::Permissions::from_mode(0o644)).unwrap();
        rustix::fs::chown(&foreign, Some(rustix::fs::Uid::from_raw(65534)), None).unwrap();
        assert!(write_secret_file(&fd, &service, "FOREIGN", b"never").is_err());
        assert_eq!(fs::read(&foreign).unwrap(), b"old");
        assert_eq!(
            fs::metadata(&foreign).unwrap().permissions().mode() & 0o777,
            0o644
        );
    }

    #[test]
    fn prune_stale_removes_unconfigured_files() {
        let dir = tdir("prune");
        // Simulate a previous launch that wrote KEY_A and KEY_B (the
        // sentinel marks the directory as managed).
        fs::write(dir.join("KEY_A"), b"old-a").unwrap();
        fs::write(dir.join("KEY_B"), b"old-b").unwrap();
        fs::write(dir.join(MANAGED_SENTINEL), b"").unwrap();

        // New config only keeps KEY_A; KEY_B should be pruned.
        let result = prune_stale(&dir, &["KEY_A".to_string()]);
        let trusted_root = crate::test_util::root_has_trusted_owner();
        if trusted_root {
            result.unwrap();
        } else {
            assert_eq!(
                result.unwrap_err(),
                "/: directory path is owned by an untrusted user"
            );
        }

        assert!(dir.join("KEY_A").exists(), "KEY_A should survive prune");
        assert_eq!(dir.join("KEY_B").exists(), !trusted_root);
        assert!(
            dir.join(MANAGED_SENTINEL).exists(),
            "sentinel is never pruned"
        );
    }

    #[test]
    fn prune_stale_refuses_unmanaged_dir() {
        // A non-empty dir without the sentinel was never written by postmaster; bulk
        // deletes could hit foreign files.
        let dir = tdir("prune-unmanaged");
        fs::write(dir.join("FOREIGN"), b"not-ours").unwrap();

        let err = prune_stale(&dir, &[]).unwrap_err();

        if crate::test_util::root_has_trusted_owner() {
            assert!(err.contains("sentinel"), "{err}");
        } else {
            assert_eq!(err, "/: directory path is owned by an untrusted user");
        }
        assert!(dir.join("FOREIGN").exists(), "nothing may be deleted");
    }

    #[test]
    fn prune_stale_refuses_linked_sentinel_and_preserves_linked_files() {
        let dir = tdir("prune-linked");
        let outside = tdir("prune-outside");
        fs::write(dir.join("SECRET"), b"secret").unwrap();
        fs::write(dir.join(MANAGED_SENTINEL), b"").unwrap();
        fs::hard_link(dir.join(MANAGED_SENTINEL), outside.join("sentinel")).unwrap();

        let err = prune_stale(&dir, &[]).unwrap_err();
        let trusted_root = crate::test_util::root_has_trusted_owner();
        if trusted_root {
            assert!(err.contains("sentinel"), "{err}");
        } else {
            assert_eq!(err, "/: directory path is owned by an untrusted user");
        }
        assert!(dir.join("SECRET").exists());

        fs::remove_file(outside.join("sentinel")).unwrap();
        fs::hard_link(dir.join("SECRET"), outside.join("secret")).unwrap();
        let result = prune_stale(&dir, &[]);
        if trusted_root {
            result.unwrap();
        } else {
            assert_eq!(
                result.unwrap_err(),
                "/: directory path is owned by an untrusted user"
            );
        }
        assert_eq!(fs::read(dir.join("SECRET")).unwrap(), b"secret");
        assert_eq!(fs::read(outside.join("secret")).unwrap(), b"secret");
    }

    #[test]
    fn prune_stale_refuses_symlinked_dir() {
        // A symlink swapped in at the secrets-dir path itself must be
        // rejected at open (O_DIRECTORY|O_NOFOLLOW), never traversed.
        let dir = tdir("prune-symlinked");
        let real = dir.join("real");
        fs::create_dir(&real).unwrap();
        fs::write(real.join("FOREIGN"), b"not-ours").unwrap();
        let link = dir.join("link");
        std::os::unix::fs::symlink(&real, &link).unwrap();

        let err = prune_stale(&link, &[]).unwrap_err();

        assert!(err.contains("refusing"), "{err}");
        assert!(real.join("FOREIGN").exists(), "nothing may be deleted");
    }

    #[test]
    fn prune_stale_empty_dir_needs_no_sentinel() {
        // First launch: the secrets dir exists but is empty — nothing to
        // prune, no sentinel required.
        let dir = tdir("prune-empty");
        let result = prune_stale(&dir, &[]);
        if crate::test_util::root_has_trusted_owner() {
            result.unwrap();
        } else {
            assert_eq!(
                result.unwrap_err(),
                "/: directory path is owned by an untrusted user"
            );
        }
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 0);
    }

    #[test]
    fn prune_stale_skips_non_files_and_missing_dir() {
        let dir = tdir("prune-nonfile");
        // A subdirectory should be skipped, not unlinked.
        fs::create_dir(dir.join("subdir")).unwrap();
        // A file that is kept should survive.
        fs::write(dir.join("KEEP_ME"), b"data").unwrap();
        // A symlink is skipped too — prune never follows links in a
        // shared dir.
        std::os::unix::fs::symlink(dir.join("KEEP_ME"), dir.join("a-link")).unwrap();
        fs::write(dir.join(MANAGED_SENTINEL), b"").unwrap();

        let result = prune_stale(&dir, &["KEEP_ME".to_string()]);
        if crate::test_util::root_has_trusted_owner() {
            result.unwrap();
        } else {
            assert_eq!(
                result.unwrap_err(),
                "/: directory path is owned by an untrusted user"
            );
        }
        assert!(dir.join("KEEP_ME").exists());
        assert!(dir.join("subdir").is_dir(), "subdir should not be removed");
        assert!(
            fs::symlink_metadata(dir.join("a-link"))
                .unwrap()
                .file_type()
                .is_symlink(),
            "symlink should be skipped, not unlinked"
        );

        // Non-existent directory: no error, nothing to prune.
        let ghost = dir.join("does-not-exist");
        assert!(prune_stale(&ghost, &["X".to_string()]).is_ok());
    }

    #[test]
    fn cleanup_written_unlinks_files() {
        let dir = tdir("cleanup");
        let f1 = dir.join("A");
        let f2 = dir.join("B");
        fs::write(&f1, b"secret-a").unwrap();
        fs::write(&f2, b"secret-b").unwrap();
        let dir_fd = open_secrets_dir(&dir).unwrap();

        // A name that does not exist is ignored (best-effort).
        cleanup_written(
            &dir_fd,
            &["A".to_string(), "B".to_string(), "MISSING".to_string()],
        );

        assert!(!f1.exists(), "cleanup should unlink f1");
        assert!(!f2.exists(), "cleanup should unlink f2");
    }

    #[test]
    fn failed_launch_cleans_prior_plaintext_without_unlinking_foreign_entries() {
        let dir = tdir("failed-launch");
        let outside = tdir("failed-launch-outside");
        let fd = open_secrets_dir(&dir).unwrap();
        write_secret_file(&fd, &dir, "A", b"old-a").unwrap();
        write_secret_file(&fd, &dir, "B", b"old-b").unwrap();
        fs::hard_link(dir.join("A"), outside.join("A")).unwrap();

        assert!(write_secret_file(&fd, &dir, "A", b"new-a").is_err());
        cleanup_failed_launch(&fd, &dir, &[]);

        assert!(
            !dir.join("B").exists(),
            "unreached prior plaintext must be removed"
        );
        assert_eq!(fs::read(dir.join("A")).unwrap(), b"old-a");
        assert_eq!(fs::read(outside.join("A")).unwrap(), b"old-a");
    }
}
