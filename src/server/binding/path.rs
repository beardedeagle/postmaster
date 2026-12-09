//! Walk pinned socket ancestry and compare ownership domains before binding.

use std::collections::{HashSet, VecDeque};
use std::ffi::{OsStr, OsString};
use std::os::fd::OwnedFd;
use std::os::unix::ffi::OsStringExt as _;
use std::path::{Path, PathBuf};

use rustix::fs::{self as rfs, AtFlags, FileType, Mode, OFlags, Stat};
use rustix::io::Errno;

pub(super) const DIRECTORY_FLAGS: OFlags = OFlags::RDONLY
    .union(OFlags::DIRECTORY)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::CLOEXEC);

pub(in crate::server) struct SocketDomain {
    pub(super) parent: PathBuf,
    pub(super) traversed: Vec<(PathBuf, Option<Stat>)>,
    pub(super) uid: u32,
}

pub(super) fn same_inode(a: &Stat, b: &Stat) -> bool {
    a.st_dev == b.st_dev && a.st_ino == b.st_ino
}

pub(in crate::server) fn socket_dir_stat(
    fd: &OwnedFd,
    path: &Path,
    uid: Option<u32>,
) -> Result<Stat, String> {
    let stat =
        rfs::fstat(fd).map_err(|e| format!("{}: stat socket directory: {e}", path.display()))?;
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
pub(super) fn walk_socket_parent(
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
                    let target = rfs::readlinkat(dir, &part, Vec::new())
                        .map_err(|e| format!("{}: socket parent link: {e}", parent.display()))?;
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

pub(in crate::server) fn socket_domain(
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

pub(in crate::server) fn check_socket_domains(domains: &[SocketDomain]) -> Result<(), String> {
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
            let same = domain.parent == other.parent || parent.is_some() && parent == other_parent;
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
    pub(super) fn parent_stat(&self) -> Option<&Stat> {
        self.traversed
            .iter()
            .rev()
            .find(|(path, _)| *path == self.parent)
            .and_then(|(_, stat)| stat.as_ref())
    }
}

pub(super) fn socket_entry_at(dir: &OwnedFd, name: &OsStr) -> Result<Option<Stat>, Errno> {
    match rfs::statat(dir, name, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(stat) => Ok(Some(stat)),
        Err(Errno::NOENT) => Ok(None),
        Err(error) => Err(error),
    }
}

pub(super) fn remove_socket_startup_entry(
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
