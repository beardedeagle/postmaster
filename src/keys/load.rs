//! `.env.keys` loading with directory custody and opened-inode checks.

use std::ffi::OsStr;
use std::os::fd::OwnedFd;
use std::path::Path;

use super::KeyRing;
use crate::adapter::KeyNaming;
use crate::secret_files::{open_search_dir, validate_directory_path, validate_projection};

/// Key file custody policy selected by configuration.
pub(super) enum KeyFileSource {
    File,
    Credential,
}

/// Validate the key file's directory ancestry and pin its parent for named lookups.
///
/// # Errors
///
/// Returns an error if the parent is inaccessible, fails custody checks, or
/// no longer names the opened directory.
pub(super) fn open_key_file_parent(path: &Path) -> Result<OwnedFd, String> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let parent = validate_directory_path(parent)?;
    let dir_fd =
        open_search_dir(&parent).map_err(|e| format!("{}: parent: {e}", path.display()))?;
    validate_projection(&dir_fd, &parent)?;
    Ok(dir_fd)
}

/// Use the literal final component so setup and loading agree on the file name.
pub(super) fn key_file_name(path: &Path) -> Result<&OsStr, String> {
    path.file_name()
        .filter(|name| {
            path.as_os_str()
                .as_encoded_bytes()
                .ends_with(name.as_encoded_bytes())
        })
        .ok_or_else(|| format!("keys file {}: not a regular file", path.display()))
}

/// Open a regular keys file relative to its parent and check its source's custody rules.
///
/// # Errors
///
/// Returns an error for an invalid path, inaccessible or untrusted ancestry,
/// or an opened inode that fails type, link count, ownership, permission, or ACL checks.
pub(super) fn open_key_file(path: &Path, source: KeyFileSource) -> Result<std::fs::File, String> {
    let name = key_file_name(path)?;
    let dir_fd = open_key_file_parent(path)?;
    let oflags = rustix::fs::OFlags::RDONLY
        | rustix::fs::OFlags::NOFOLLOW
        | rustix::fs::OFlags::CLOEXEC
        | rustix::fs::OFlags::NONBLOCK;
    let fd = rustix::fs::openat(&dir_fd, name, oflags, rustix::fs::Mode::empty()).map_err(|e| {
        format!(
            "keys file {}: {e} (refusing to follow a symlink)",
            path.display()
        )
    })?;
    let stat =
        rustix::fs::fstat(&fd).map_err(|e| format!("keys file {}: fstat: {e}", path.display()))?;
    // Regular files only: Mode carries no S_IFMT bits, so a directory would pass the
    // permission mask below and fail later with an opaque parse error.
    if !rustix::fs::FileType::from_raw_mode(stat.st_mode).is_file() {
        return Err(format!(
            "keys file {}: not a regular file (fail closed)",
            path.display()
        ));
    }
    if matches!(source, KeyFileSource::File) && stat.st_nlink != 1 {
        return Err(format!(
            "keys file {}: refusing a hard-linked keys file",
            path.display()
        ));
    }
    let euid = rustix::process::geteuid().as_raw();
    #[cfg(target_os = "linux")]
    if matches!(source, KeyFileSource::Credential) && stat.st_uid == 0 && euid != 0 {
        validate_root_credential_acl(&fd, euid)
            .map_err(|e| format!("keys file {}: {e}", path.display()))?;
        return Ok(std::fs::File::from(fd));
    }

    let mode = rustix::fs::Mode::from_bits_truncate(stat.st_mode);
    // Reject group or world accessibility. 0o077 masks both RWXG and RWXO.
    if mode.intersects(rustix::fs::Mode::RWXG | rustix::fs::Mode::RWXO) {
        return Err(format!(
            "keys file {}: permissions {:#o} are group/world accessible; expected 0400 or 0600 (fail closed)",
            path.display(),
            stat.st_mode
        ));
    }
    if stat.st_uid != euid {
        return Err(format!(
            "keys file {}: owned by uid {} but postmaster euid is {euid} (fail closed)",
            path.display(),
            stat.st_uid
        ));
    }
    crate::secret_files::validate_private_file_acl(&fd)
        .map_err(|e| format!("keys file {}: {e}", path.display()))?;
    Ok(std::fs::File::from(fd))
}

#[cfg(target_os = "linux")]
const ACCESS_ACL: &str = "system.posix_acl_access";
#[cfg(target_os = "linux")]
const INVALID_ACL: &str = "invalid credential access ACL";

#[cfg(target_os = "linux")]
fn validate_root_credential_acl(fd: impl std::os::fd::AsFd, euid: u32) -> Result<(), String> {
    let read_error = |e| format!("cannot read credential access ACL: {e}");
    let len = rustix::fs::fgetxattr_query(&fd, ACCESS_ACL).map_err(read_error)?;
    if len > 65_536 {
        return Err(INVALID_ACL.into());
    }
    let mut acl = Vec::with_capacity(len);
    rustix::fs::fgetxattr(&fd, ACCESS_ACL, rustix::buffer::spare_capacity(&mut acl))
        .map_err(read_error)?;
    validate_credential_access(&acl, euid)
}

#[cfg(target_os = "linux")]
fn validate_credential_access(acl: &[u8], euid: u32) -> Result<(), String> {
    // Linux exposes access ACLs in the format defined by linux/posix_acl_xattr.h.
    const USER_OBJ: u16 = 0x01;
    const USER: u16 = 0x02;
    const GROUP_OBJ: u16 = 0x04;
    const GROUP: u16 = 0x08;
    const MASK: u16 = 0x10;
    const OTHER: u16 = 0x20;
    const READ: u16 = 0o4;
    const UNTRUSTED: &str = "credential ACL grants untrusted access";

    let Some(([2, 0, 0, 0], payload)) = acl.split_first_chunk::<4>() else {
        return Err(INVALID_ACL.into());
    };
    let (entries, []) = payload.as_chunks::<8>() else {
        return Err(INVALID_ACL.into());
    };

    let mut mask = None;
    let mut service = None;
    let mut untrusted = 0;
    for &[tag_lo, tag_hi, perm_lo, perm_hi, id_0, id_1, id_2, id_3] in entries {
        let tag = u16::from_le_bytes([tag_lo, tag_hi]);
        let permissions = u16::from_le_bytes([perm_lo, perm_hi]);
        let id = u32::from_le_bytes([id_0, id_1, id_2, id_3]);
        if permissions > 0o7 {
            return Err(INVALID_ACL.into());
        }
        match tag {
            USER_OBJ => {}
            USER if id == 0 => {}
            USER if id == euid => {
                if service.replace(permissions).is_some() {
                    return Err(INVALID_ACL.into());
                }
            }
            USER | GROUP_OBJ | GROUP => untrusted |= permissions,
            MASK if mask.is_none() => mask = Some(permissions),
            OTHER if permissions == 0 => {}
            OTHER => return Err(UNTRUSTED.into()),
            _ => return Err(INVALID_ACL.into()),
        }
    }
    // The mask limits named users and groups. It does not limit the other entry.
    let mask = mask.ok_or(INVALID_ACL)?;
    if untrusted & mask != 0 {
        return Err(UNTRUSTED.into());
    }
    if service.unwrap_or(0) & mask != READ {
        return Err("credential ACL must grant the service user read-only access".into());
    }
    Ok(())
}

/// Implementation of [`KeyRing::load`].
pub(super) fn load(path: &Path, namings: &[KeyNaming]) -> Result<KeyRing, String> {
    load_from_source(path, namings, KeyFileSource::File)
}

/// Read a key ring after validating the opened file for its configured source.
///
/// # Errors
/// Returns an error for rejected custody, unreadable contents, or invalid key data.
pub(super) fn load_from_source(
    path: &Path,
    namings: &[KeyNaming],
    source: KeyFileSource,
) -> Result<KeyRing, String> {
    let file = open_key_file(path, source)?;
    let contents = crate::server::read_capped(file, path)?;
    let pairs = super::dotenv::parse_key_file(&contents, path)?;
    KeyRing::from_pairs(pairs, namings).map_err(|e| format!("keys file {}: {e}", path.display()))
}

#[cfg(all(test, target_os = "linux"))]
#[allow(clippy::unwrap_used)]
mod acl_tests {
    use super::validate_credential_access;

    #[test]
    fn credential_access_limits_effective_permissions_to_the_service_user() {
        check_effective_access(validate_credential_access);
    }

    pub(super) fn check_effective_access(validate: impl Fn(&[u8], u32) -> Result<(), String>) {
        let service_uid = 42;
        let no_id = u32::MAX;
        let baseline = [
            (0x01, 0o4, no_id),
            (0x02, 0o4, service_uid),
            (0x04, 0, no_id),
            (0x10, 0o4, no_id),
            (0x20, 0, no_id),
        ];
        let check = |entries: &[(u16, u16, u32)]| {
            let mut acl = [2, 0, 0, 0].to_vec();
            for &(tag, permissions, id) in entries {
                acl.extend(tag.to_le_bytes());
                acl.extend(permissions.to_le_bytes());
                acl.extend(id.to_le_bytes());
            }
            validate(&acl, service_uid)
        };
        check(&baseline).unwrap();

        let mut with_extra_user = baseline.to_vec();
        with_extra_user.insert(2, (0x02, 0o2, 43));
        check(&with_extra_user).unwrap(); // The ACL mask removes this grant.
        with_extra_user[2].1 = 0o4;
        assert!(check(&with_extra_user).is_err());

        let mut with_extra_group = baseline.to_vec();
        with_extra_group.insert(3, (0x08, 0o4, 43));
        assert!(check(&with_extra_group).is_err());

        let mut writable = baseline;
        writable[1].1 = 0o6;
        writable[3].1 = 0o6;
        assert!(check(&writable).is_err());

        let mut public = baseline;
        public[4].1 = 0o4;
        assert!(check(&public).is_err());
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic, unused_qualifications)]
mod native_key_files {
    use super::*;
    use crate::keys::tests::{tdir, with_temp_keys};
    use std::io::Write;

    #[test]
    #[cfg(target_os = "linux")]
    fn root_credential_acl_limits_effective_access_to_the_service_user() {
        // Test the kernel ACL reader independently of the current mount's ACL support.
        let file =
            rustix::fs::memfd_create("credential-acl", rustix::fs::MemfdFlags::CLOEXEC).unwrap();
        super::acl_tests::check_effective_access(|acl, service_uid| {
            rustix::fs::fsetxattr(&file, ACCESS_ACL, acl, rustix::fs::XattrFlags::empty()).unwrap();
            validate_root_credential_acl(&file, service_uid)
        });
    }

    #[test]
    #[cfg(target_os = "macos")]
    fn runtime_load_rejects_untrusted_acls_without_mutating_read_only_keys() {
        use std::os::unix::fs::PermissionsExt as _;
        let identity = std::process::Command::new("/usr/bin/id")
            .arg("-un")
            .output()
            .unwrap();
        assert!(identity.status.success());
        let username = String::from_utf8(identity.stdout).unwrap();
        for mode in [0o400, 0o600] {
            with_temp_keys(
                &format!("DOTENV_PRIVATE_KEY={}\n", "11".repeat(32)),
                |path| {
                    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
                    for grant in ["everyone allow read", "everyone allow write"] {
                        assert!(
                            std::process::Command::new("/bin/chmod")
                                .args(["+a", grant])
                                .arg(path)
                                .status()
                                .unwrap()
                                .success()
                        );
                        for _ in 0..2 {
                            assert!(
                                KeyRing::load(path, &[KeyNaming::Env])
                                    .unwrap_err()
                                    .contains("ACL")
                            );
                        }
                        let config = path.with_extension("json");
                        std::fs::write(
                            &config,
                            serde_json::json!({
                                "mode": "env", "keys": [{"file": path}],
                                "env_files": [path.parent().unwrap().join(".env")]
                            })
                            .to_string(),
                        )
                        .unwrap();
                        assert!(
                            crate::keys::provisioning::setup(&config, true, true, false, None)
                                .unwrap_err()
                                .contains("ACL")
                        );
                        assert_eq!(
                            std::fs::metadata(path).unwrap().permissions().mode() & 0o777,
                            mode
                        );
                        assert!(
                            std::process::Command::new("/bin/chmod")
                                .arg("-N")
                                .arg(path)
                                .status()
                                .unwrap()
                                .success()
                        );
                    }
                    let trusted = format!("user:{} allow read,write", username.trim());
                    assert!(
                        std::process::Command::new("/bin/chmod")
                            .args(["+a", &trusted])
                            .arg(path)
                            .status()
                            .unwrap()
                            .success()
                    );
                    KeyRing::load(path, &[KeyNaming::Env]).unwrap();
                },
            );
        }
    }

    #[test]
    fn load_rejects_bad_hex() {
        let content = "DOTENV_PRIVATE_KEY=not-hex\n";
        with_temp_keys(content, |p| match KeyRing::load(p, &[KeyNaming::Env]) {
            Err(e) if e.contains("not valid hex") => {}
            other => panic!("expected bad hex error, got {other:?}"),
        });
    }

    #[test]
    fn load_rejects_duplicate_key_variables() {
        for name in ["DOTENV_PRIVATE_KEY", "POSTMASTER_KEY"] {
            let content = format!("{name}={}\n{name}={}\n", "11".repeat(32), "22".repeat(32));
            with_temp_keys(&content, |path| {
                let error = KeyRing::load(path, &[KeyNaming::Env, KeyNaming::Bundle]).unwrap_err();
                assert_eq!(
                    error,
                    format!(
                        "keys file {}: {name}: duplicate key variable",
                        path.display()
                    )
                );
            });
        }
    }

    #[test]
    fn load_rejects_keys_files_larger_than_the_input_limit() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tdir("oversized-keys");
        let path = dir.join("keys");
        let file = std::fs::File::create(&path).unwrap();
        file.set_len(16 * 1024 * 1024 + 1).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(
            KeyRing::load(&path, &[KeyNaming::Env])
                .unwrap_err()
                .contains("size cap")
        );
    }

    #[test]
    fn load_preserves_key_file_substitution_and_rotation() {
        let first = "11".repeat(32);
        let second = "22".repeat(32);
        with_temp_keys(
            &format!(
                "export FIXTURE_FIRST='{first}'\nFIXTURE_SECOND={second}\nDOTENV_PRIVATE_KEY=\"${{FIXTURE_FIRST}},${{FIXTURE_SECOND}}\"\n"
            ),
            |path| {
                let ring = KeyRing::load(path, &[KeyNaming::Env]).unwrap();
                let keys = ring.candidates("DOTENV_PRIVATE_KEY").unwrap();
                assert_eq!(*keys[0], [0x11; 32]);
                assert_eq!(*keys[1], [0x22; 32]);
            },
        );
    }

    #[test]
    fn load_rejects_over_budget_key_file_assignments() {
        with_temp_keys(&"FIXTURE_UNUSED=\n".repeat(65_537), |path| {
            let error = KeyRing::load(path, &[KeyNaming::Env]).unwrap_err();
            assert!(error.contains("dotenv resource limit exceeded"), "{error}");
        });
    }

    #[test]
    fn load_redacts_malformed_private_key_assignments() {
        let key = "11".repeat(32);
        for value in [format!("\"{key}"), format!("\"{key}\" trailing")] {
            with_temp_keys(&format!("DOTENV_PRIVATE_KEY={value}\n"), |p| {
                let error = KeyRing::load(p, &[KeyNaming::Env]).unwrap_err();
                assert!(
                    !error.contains(&key),
                    "parser error must not expose the key"
                );
                assert!(error.contains(p.to_str().unwrap()));
                assert!(error.contains("cannot read or parse dotenv"));
            });
        }
    }

    #[test]
    fn load_rejects_directory_keys_file() {
        // Mode carries no S_IFMT bits, so a directory would pass the permission mask —
        // reject by file type.
        let dir = tdir("dir-as-keys");
        match KeyRing::load(&dir, &[KeyNaming::Env]) {
            Err(e) if e.contains("not a regular file") => {}
            other => panic!("expected not-a-regular-file error, got {other:?}"),
        }
    }

    #[test]
    fn load_rejects_regular_key_paths_with_directory_suffixes() {
        with_temp_keys(
            &format!("DOTENV_PRIVATE_KEY={}\n", "11".repeat(32)),
            |path| {
                for suffix in ["/", "/."] {
                    let mut invalid = path.as_os_str().to_os_string();
                    invalid.push(suffix);
                    assert!(KeyRing::load(Path::new(&invalid), &[KeyNaming::Env]).is_err());
                }
            },
        );
    }

    #[test]
    fn load_rejects_world_readable_keys_file() {
        use std::os::unix::fs::PermissionsExt;
        let dir = crate::test_util::temp_dir::TestDir::new("load");
        let path = dir.join("fixture");
        {
            let mut f = std::fs::File::create(&path).unwrap();
            writeln!(f, "DOTENV_PRIVATE_KEY={}", "11".repeat(32)).unwrap();
        }
        // 0644: world-readable — must be rejected.
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        match KeyRing::load(&path, &[KeyNaming::Env]) {
            Err(e) if e.contains("group/world accessible") => {}
            other => panic!("expected group/world permission error, got {other:?}"),
        }
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn load_rejects_group_readable_keys_file() {
        use std::os::unix::fs::PermissionsExt;
        let dir = crate::test_util::temp_dir::TestDir::new("load");
        let path = dir.join("fixture");
        {
            let mut f = std::fs::File::create(&path).unwrap();
            writeln!(f, "DOTENV_PRIVATE_KEY={}", "11".repeat(32)).unwrap();
        }
        // 0640: group-readable — must be rejected.
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o640)).unwrap();
        match KeyRing::load(&path, &[KeyNaming::Env]) {
            Err(e) if e.contains("group/world accessible") => {}
            other => panic!("expected group permission error, got {other:?}"),
        }
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn load_rejects_symlink_keys_file() {
        let dir = tdir("symlink-keys");
        let real = dir.join("real-keys");
        std::fs::write(&real, format!("DOTENV_PRIVATE_KEY={}\n", "11".repeat(32))).unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&real, std::fs::Permissions::from_mode(0o600)).unwrap();
        let link = dir.join(".env.keys");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        match KeyRing::load(&link, &[KeyNaming::Env]) {
            Err(e) if e.contains("symlink") => {}
            other => panic!("expected symlink rejection error, got {other:?}"),
        }
    }

    #[test]
    fn load_accepts_0600_keys_file() {
        // Sanity: a properly locked-down keys file (0600, owned by euid)
        // loads normally. This guards against false positives from the
        // permission and ownership checks.
        let content = format!("DOTENV_PRIVATE_KEY={}\n", "11".repeat(32));
        with_temp_keys(&content, |p| {
            KeyRing::load(p, &[KeyNaming::Env]).expect("0600 keys file owned by euid should load");
        });
    }

    #[test]
    fn load_accepts_0400_keys_file() {
        use std::os::unix::fs::PermissionsExt;
        let dir = crate::test_util::temp_dir::TestDir::new("load");
        let path = dir.join("fixture");
        {
            let mut f = std::fs::File::create(&path).unwrap();
            writeln!(f, "DOTENV_PRIVATE_KEY={}", "11".repeat(32)).unwrap();
        }
        // 0400: read-only by owner — stricter than 0600, must pass.
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o400)).unwrap();
        KeyRing::load(&path, &[KeyNaming::Env]).expect("0400 keys file owned by euid should load");
        let _ = std::fs::remove_file(&path);
    }
}
