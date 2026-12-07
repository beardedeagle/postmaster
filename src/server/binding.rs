//! Plan self-bound sockets and commit only after all listeners are ready.

use std::collections::{HashMap, HashSet};
use std::os::unix::net::{SocketAddr, UnixListener};
use std::path::{Path, PathBuf};

use rustix::fs::{Mode, Stat, Uid};

mod directory;
mod path;
mod transaction;

use directory::BindParent;
#[cfg(test)]
pub(super) use directory::bind_in_directory;
use path::socket_entry_at;
pub(super) use path::{check_socket_domains, socket_dir_stat, socket_domain};
pub(super) use transaction::BindStartup;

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

pub(super) type Listeners = Vec<(UnixListener, PathBuf)>;

pub(super) fn prepare_configured(
    endpoints: Vec<(&Path, Option<u32>)>,
) -> Result<(PendingBind, Listeners), String> {
    for (path, _) in &endpoints {
        if path.file_name().is_none_or(|name| {
            !path
                .as_os_str()
                .as_encoded_bytes()
                .ends_with(name.as_encoded_bytes())
        }) {
            return Err(format!(
                "{}: socket path must end with a socket file name",
                path.display()
            ));
        }
        // Clients connect using the configured path, even though staging binds by basename.
        SocketAddr::from_pathname(path)
            .map_err(|e| format!("{}: invalid socket address: {e}", path.display()))?;
    }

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
pub(super) fn bind_configured(endpoints: Vec<(&Path, Option<u32>)>) -> Result<Listeners, String> {
    let (mut pending, listeners) = prepare_configured(endpoints)?;
    pending.commit()?;
    Ok(listeners)
}
