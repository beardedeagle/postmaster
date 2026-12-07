//! Hold socket-directory custody and manage its private staging area.

#[cfg(test)]
use std::ffi::OsStr;
use std::ffi::OsString;
use std::os::fd::OwnedFd;
#[cfg(test)]
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};

use rustix::fs::{self as rfs, AtFlags, Mode, Stat, Uid};
use rustix::io::Errno;

use super::super::log;
use super::path::{DIRECTORY_FLAGS, remove_socket_startup_entry, socket_dir_stat};

/// Set exact creation permissions and restore the prior umask on drop.
/// Used only during single-threaded socket setup.
#[derive(Debug)]
pub(super) struct UmaskGuard(Mode);

impl UmaskGuard {
    pub(super) fn for_mode(mode: Mode) -> Self {
        let mask = !mode & Mode::from_bits_truncate(0o777);
        Self(rustix::process::umask(mask))
    }
}

impl Drop for UmaskGuard {
    fn drop(&mut self) {
        rustix::process::umask(self.0);
    }
}

pub(super) fn in_socket_directory<T>(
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
pub(in crate::server) fn bind_in_directory(
    dir: &OwnedFd,
    name: &OsStr,
) -> Result<UnixListener, String> {
    in_socket_directory(dir, || {
        UnixListener::bind(Path::new(name)).map_err(|e| e.to_string())
    })
}

pub(super) struct SocketStage {
    pub(super) dir: OwnedFd,
    pub(super) name: OsString,
    pub(super) inode: Stat,
    pub(super) sockets: OwnedFd,
    pub(super) anchor: Option<(OwnedFd, PathBuf)>,
}

pub(super) fn make_private_dir(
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
        let dir = rfs::openat(parent, &name, DIRECTORY_FLAGS, Mode::empty())
            .map_err(|e| format!("{}: open socket staging directory: {e}", staging.display()))?;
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

pub(super) struct BindParent {
    pub(super) dir: OwnedFd,
    pub(super) path: PathBuf,
    pub(super) original: Stat,
    // Owner and mode to publish on success. Intermediate custody is temporary.
    pub(super) target: Option<(Uid, Mode)>,
    pub(super) changed: bool,
    pub(super) stage: Option<SocketStage>,
}

impl BindParent {
    pub(super) fn hold(&mut self) -> Result<Stat, String> {
        let effective = rustix::process::geteuid();
        let before = socket_dir_stat(
            &self.dir,
            &self.path,
            self.target
                .map(|(uid, _)| uid.as_raw())
                .or(Some(self.original.st_uid)),
        )?;
        if effective.is_root() && before.st_uid != 0 {
            rfs::fchown(&self.dir, Some(effective), None)
                .map_err(|e| format!("{}: take socket parent custody: {e}", self.path.display()))?;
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
            rfs::fchown(&self.dir, Some(owner), None)
                .map_err(|e| format!("{}: set socket parent owner: {e}", self.path.display()))?;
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

    pub(super) fn finish(&mut self, commit: bool) -> Result<(), String> {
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

    pub(super) fn published_owner(&self) -> u32 {
        self.target
            .map_or(self.original.st_uid, |(uid, _)| uid.as_raw())
    }

    pub(super) fn ensure_stage(&mut self) -> Result<(), String> {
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

    pub(super) fn stage_path(&self, stage: &SocketStage) -> PathBuf {
        stage
            .anchor
            .as_ref()
            .map_or(&self.path, |(_, path)| path)
            .join(&stage.name)
    }

    pub(super) fn remove_stage(&self, published: bool) -> Result<(), String> {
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
