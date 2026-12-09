//! Remove owned plaintext and prune stale entries from managed directories.

use std::ffi::OsStr;
use std::os::fd::AsFd;
use std::path::Path;

use rustix::path::Arg;

use super::{MANAGED_SENTINEL, check_file, open_secrets_dir, read_dir_names, validate_projection};

/// Unlink the named entries beneath the pinned secrets-dir fd
/// (best-effort) after a launch failure or observed service exit.
/// Unlinking by name relative to the
/// pinned fd (not by path) keeps the deletes on the inode the writes
/// went to even if the directory path has been swapped since. The
/// caller must only push names of successfully-written secret files
/// here; an already-vanished entry is ignored.
pub fn cleanup_written(dir_fd: impl AsFd, names: &[String]) {
    cleanup_written_at(
        dir_fd,
        names.iter().map(|name| (name.as_str(), name.as_bytes())),
    );
}

pub(crate) fn cleanup_written_at<'name>(
    dir_fd: impl AsFd,
    names: impl Iterator<Item = (impl Arg, &'name [u8])>,
) {
    let dir_fd = dir_fd.as_fd();
    for (name, label) in names {
        if let Err(error) = rustix::fs::unlinkat(dir_fd, name, rustix::fs::AtFlags::empty())
            && error != rustix::io::Errno::NOENT
        {
            // The monitor also calls this after fork: use no allocation or stdio locks.
            let stderr = rustix::stdio::stderr();
            let _ = rustix::io::write(stderr, b"postmaster: cleanup: could not unlink ");
            let _ = rustix::io::write(stderr, label);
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
    use std::fs;

    use super::super::tests::tdir;
    use super::super::write_secret_file;
    use super::*;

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
