//! Record socket startup changes and roll back directory and entry mutations.

use std::collections::HashSet;
use std::ffi::{OsStr, OsString};
use std::os::fd::OwnedFd;
use std::os::unix::net::{SocketAddr, UnixListener};
use std::path::Path;

use rustix::fs::{self as rfs, AtFlags, FileType, Mode, RenameFlags, Stat};
use rustix::io::Errno;

use super::super::log;
use super::directory::{BindParent, UmaskGuard, in_socket_directory, make_private_dir};
use super::path::{
    DIRECTORY_FLAGS, SocketDomain, remove_socket_startup_entry, same_inode, socket_dir_stat,
    socket_entry_at, walk_socket_parent,
};

pub(super) struct CreatedSocketDirectory {
    parent: usize,
    name: OsString,
    pub(super) inode: Stat,
}

pub(super) struct BindEntry {
    parent: usize,
    name: OsString,
    saved: Option<String>,
    pub(super) created: Option<Stat>,
}

#[derive(Default)]
pub(in crate::server) struct BindStartup {
    pub(super) parents: Vec<BindParent>,
    pub(super) directories: Vec<CreatedSocketDirectory>,
    pub(super) entries: Vec<BindEntry>,
}

impl BindStartup {
    pub(super) fn pin(
        &mut self,
        path: &Path,
        fd: &OwnedFd,
        uid: Option<u32>,
    ) -> Result<usize, String> {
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

    pub(in crate::server) fn open_parent(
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
            if let Err(e) = rfs::renameat_with(parent, &stage, parent, name, RenameFlags::NOREPLACE)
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
        let fd = fd.ok_or_else(|| format!("{}: socket parent was not opened", path.display()))?;
        Ok((
            fd,
            SocketDomain {
                parent: resolved,
                traversed,
                uid: domain.uid,
            },
        ))
    }

    pub(super) fn bind_one(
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
        SocketAddr::from_pathname(name).map_err(|e| format!("{}: bind: {e}", path.display()))?;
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
        let current = socket_entry_at(&directory.dir, &entry.name).map_err(|e| e.to_string())?;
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

    pub(super) fn rollback(&mut self) {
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

    pub(super) fn discard_backups(&self) {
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

    pub(super) fn prepare_cleanup(&mut self) -> Result<(), String> {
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
