//! Key source selection — loads the private key ring from the first
//! available source per the exec config's ordered `keys` list.
//!
//! `credential` is skippable (absent `$CREDENTIALS_DIRECTORY` or file ⇒
//! try the next source); every other source is terminal: once selected,
//! its failure fails the launcher.

use std::fs;
use std::path::{Path, PathBuf};

use super::load::{KeyFileSource, load_from_source};
use crate::adapter::KeyNaming;
use crate::exec_config::{KeySourceSpec, validate_key_file_path};
use crate::keys::KeyRing;

/// Read systemd's credential directory, rejecting a set but invalid path.
pub(crate) fn credential_directory() -> Result<Option<PathBuf>, String> {
    std::env::var_os("CREDENTIALS_DIRECTORY")
        .map(|dir| {
            let path = PathBuf::from(dir);
            if !path.is_absolute() {
                return Err("$CREDENTIALS_DIRECTORY must be an absolute path".into());
            }
            Ok(path)
        })
        .transpose()
}

/// Resolve an optional credential source without following its final symlink.
pub(crate) fn credential_path(name: &str) -> Result<Option<PathBuf>, String> {
    let Some(dir) = credential_directory()? else {
        return Ok(None);
    };
    let path = dir.join(name);
    match fs::symlink_metadata(&path) {
        Ok(md) if md.file_type().is_symlink() => Err(format!(
            "{}: credential source is a symlink; refusing to follow",
            path.display()
        )),
        Ok(md) if md.is_file() => Ok(Some(path)),
        Ok(_) => Err(format!(
            "{}: credential source is not a regular file",
            path.display()
        )),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!(
            "{}: cannot stat credential source: {e}",
            path.display()
        )),
    }
}

/// Load a resolved credential key file using its source-specific custody rules.
///
/// # Errors
/// Returns an error if custody checks fail or the key ring cannot be read or parsed.
pub(crate) fn load_credential(path: &Path, namings: &[KeyNaming]) -> Result<KeyRing, String> {
    load_from_source(path, namings, KeyFileSource::Credential)
}

/// Ordered key-source selection. `credential` is skippable (no
/// $CREDENTIALS_DIRECTORY or file absent ⇒ try next source); every other
/// source is terminal: once selected, its failure fails the launcher.
///
/// `namings` is the adapter set the config's artifacts require
/// (`ExecConfig::required_namings`): the ring admits exactly those key
/// prefixes, including both namespaces for mixed dotenv and bundle inputs.
// `wanted_vars` is only consumed by the macOS keychain source; on other
// targets the parameter is unused, so silence that leg's clippy warning
// without touching the signature or source-selection semantics.
#[cfg_attr(not(target_os = "macos"), allow(unused_variables))]
pub fn load_ring(
    specs: &[KeySourceSpec],
    wanted_vars: &[String],
    namings: &[KeyNaming],
) -> Result<KeyRing, String> {
    for spec in specs {
        match spec {
            KeySourceSpec::Credential(name) => {
                if let Some(path) = credential_path(name)? {
                    return load_credential(&path, namings);
                }
            }
            KeySourceSpec::File(p) => {
                validate_key_file_path(p)?;
                if p.starts_with("/nix/store") {
                    return Err(format!(
                        "{}: refusing plaintext private keys from the world-readable Nix store",
                        p.display()
                    ));
                }
                return KeyRing::load(p, namings);
            }
            KeySourceSpec::Keychain(service) => {
                #[cfg(target_os = "macos")]
                return KeyRing::from_keychain(service, wanted_vars, namings);
                #[cfg(not(target_os = "macos"))]
                return Err(format!(
                    "key source keychain({service}) is only available on macOS"
                ));
            }
            KeySourceSpec::Environment => return KeyRing::from_env(namings),
        }
    }
    Err("no usable key source (configure keys=[…] or set DOTENV_PRIVATE_KEY*)".into())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic, unused_qualifications)]
mod tests {
    use super::*;
    use crate::exec_config::KeySourceSpec;
    use crate::test_util::ENV_LOCK;

    #[test]
    fn native_key_files_credential_source_is_skippable() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = crate::test_util::temp_dir::TestDir::new("credential-fallback");
        let keys = dir.join("keys");
        fs::write(&keys, format!("DOTENV_PRIVATE_KEY={}\n", "11".repeat(32))).unwrap();
        fs::set_permissions(&keys, fs::Permissions::from_mode(0o600)).unwrap();
        let _guard = ENV_LOCK.lock().unwrap();
        let original = std::env::var_os("CREDENTIALS_DIRECTORY");
        for credential_dir in [None, Some(dir.as_os_str())] {
            // SAFETY: serialized against other environment-mutating tests by ENV_LOCK.
            unsafe {
                if let Some(path) = credential_dir {
                    std::env::set_var("CREDENTIALS_DIRECTORY", path);
                } else {
                    std::env::remove_var("CREDENTIALS_DIRECTORY");
                }
            }
            let specs = [
                KeySourceSpec::Credential("absent".into()),
                KeySourceSpec::File(keys.clone()),
            ];
            let ring = load_ring(&specs, &[], &[KeyNaming::Env]).unwrap();
            assert_eq!(
                &ring.candidates("DOTENV_PRIVATE_KEY").unwrap()[0][..],
                &[0x11; 32]
            );
        }
        // SAFETY: ENV_LOCK remains held while the original value is restored.
        unsafe {
            if let Some(value) = original {
                std::env::set_var("CREDENTIALS_DIRECTORY", value);
            } else {
                std::env::remove_var("CREDENTIALS_DIRECTORY");
            }
        }
    }

    #[test]
    fn credential_directory_rejects_empty_and_relative_paths() {
        let _guard = ENV_LOCK.lock().unwrap();
        let original = std::env::var_os("CREDENTIALS_DIRECTORY");
        for value in ["", "relative"] {
            // SAFETY: serialized by ENV_LOCK.
            unsafe {
                std::env::set_var("CREDENTIALS_DIRECTORY", value);
            }
            assert!(credential_directory().unwrap_err().contains("absolute"));
        }
        // SAFETY: ENV_LOCK remains held while restoring the original environment.
        unsafe {
            if let Some(value) = original {
                std::env::set_var("CREDENTIALS_DIRECTORY", value);
            } else {
                std::env::remove_var("CREDENTIALS_DIRECTORY");
            }
        }
    }

    #[test]
    fn load_ring_credential_rejects_symlink() {
        // A symlink planted at $CREDENTIALS_DIRECTORY/<name> must be rejected, not
        // followed.
        use std::os::unix::fs::PermissionsExt;
        let d = crate::test_util::temp_dir::TestDir::new("source");
        let real = d.join("real-keys");
        fs::write(&real, format!("DOTENV_PRIVATE_KEY={}\n", "11".repeat(32))).unwrap();
        fs::set_permissions(&real, fs::Permissions::from_mode(0o600)).unwrap();
        let cred_dir = d.join("creds");
        fs::create_dir_all(&cred_dir).unwrap();
        let link = cred_dir.join("dotenv-private-key");
        std::os::unix::fs::symlink(&real, &link).unwrap();

        // SAFETY: set_var/remove_var are unsafe on edition 2024 (not
        // thread-safe). Serialized via the process-wide ENV_LOCK
        // (crate::test_util) shared by every env-mutating test.
        let _guard = ENV_LOCK.lock().unwrap();
        unsafe {
            std::env::set_var("CREDENTIALS_DIRECTORY", &cred_dir);
        }
        let specs = vec![KeySourceSpec::Credential("dotenv-private-key".to_string())];
        let err = load_ring(&specs, &[], &[KeyNaming::Env]).unwrap_err();
        unsafe {
            std::env::remove_var("CREDENTIALS_DIRECTORY");
        }
        assert!(
            err.contains("symlink"),
            "credential symlink should be rejected; got: {err}"
        );
    }

    #[test]
    fn load_ring_credential_stat_error_is_terminal() {
        // A permission-denied credential dir is misconfigured, not "absent" — it must
        // hard-error rather than fall through to the next source.
        use std::os::unix::fs::PermissionsExt;
        if rustix::process::geteuid().is_root() {
            // chmod 000 does not exclude root; the EACCES leg is
            // unobservable in a root test run.
            return;
        }
        let d = crate::test_util::temp_dir::TestDir::new("source");
        let cred_dir = d.join("locked");
        fs::create_dir_all(&cred_dir).unwrap();
        fs::set_permissions(&cred_dir, fs::Permissions::from_mode(0o000)).unwrap();

        // SAFETY: set_var/remove_var are unsafe on edition 2024 (not
        // thread-safe). Serialized via the process-wide ENV_LOCK
        // (crate::test_util) shared by every env-mutating test.
        let _guard = ENV_LOCK.lock().unwrap();
        unsafe {
            std::env::set_var("CREDENTIALS_DIRECTORY", &cred_dir);
        }
        let specs = vec![
            KeySourceSpec::Credential("keys".to_string()),
            KeySourceSpec::Environment,
        ];
        let err = load_ring(&specs, &[], &[KeyNaming::Env]).unwrap_err();
        unsafe {
            std::env::remove_var("CREDENTIALS_DIRECTORY");
        }
        fs::set_permissions(&cred_dir, fs::Permissions::from_mode(0o700)).unwrap();
        let _ = fs::remove_dir_all(&d);
        assert!(
            err.contains("cannot stat credential source"),
            "stat failure must be terminal, not a fall-through; got: {err}"
        );
    }

    #[test]
    fn load_ring_credential_rejects_non_file() {
        // A directory as a credential source name should be rejected,
        // not silently skipped or treated as a file.
        let d = crate::test_util::temp_dir::TestDir::new("source");
        let cred_dir = d.join("creds");
        fs::create_dir_all(&cred_dir).unwrap();
        let sub = cred_dir.join("subdir");
        fs::create_dir_all(&sub).unwrap();

        // SAFETY: set_var/remove_var are unsafe on edition 2024 (not
        // thread-safe). Serialized via the process-wide ENV_LOCK
        // (crate::test_util) shared by every env-mutating test.
        let _guard = ENV_LOCK.lock().unwrap();
        unsafe {
            std::env::set_var("CREDENTIALS_DIRECTORY", &cred_dir);
        }
        let specs = vec![KeySourceSpec::Credential("subdir".to_string())];
        let err = load_ring(&specs, &[], &[KeyNaming::Env]).unwrap_err();
        unsafe {
            std::env::remove_var("CREDENTIALS_DIRECTORY");
        }
        assert!(
            err.contains("not a regular file"),
            "credential directory should be rejected; got: {err}"
        );
    }

    #[test]
    fn native_key_files_file_source_is_terminal() {
        // file source with a nonexistent path should return an error
        // immediately, NOT fall through to the next source. We verify this
        // by putting a valid "environment" source after the bad file source:
        // if file were skippable, load_ring would try environment and fail
        // with "environment:" — instead it must fail with the file path.
        let fixture = crate::test_util::temp_dir::TestDir::new("missing-source");
        let ghost_path = fixture.join("ghost.keys");
        let specs = vec![
            KeySourceSpec::File(ghost_path.clone()),
            KeySourceSpec::Environment,
        ];
        let err = load_ring(&specs, &[], &[KeyNaming::Env]).unwrap_err();
        assert!(
            err.contains("ghost.keys"),
            "file source should be terminal and error with the path; got: {err}"
        );
    }

    #[test]
    fn load_ring_file_rejects_nix_store() {
        // file source under /nix/store must return immediately with an
        // error, not fall through to a subsequent source.
        let specs = vec![
            KeySourceSpec::File(std::path::PathBuf::from("/nix/store/abc/.env.keys")),
            KeySourceSpec::Environment,
        ];
        let err = load_ring(&specs, &[], &[KeyNaming::Env]).unwrap_err();
        assert!(
            err.contains("Nix store"),
            "file source under /nix/store should be terminal and reject; got: {err}"
        );
    }

    #[test]
    fn load_ring_environment_is_terminal() {
        // environment source with no DOTENV_PRIVATE_KEY* vars should return
        // an error immediately, not fall through. Since it's the last source,
        // we verify the error is from from_env, not from the "no usable key
        // source" fallback message.
        //
        // SAFETY: set_var/remove_var are unsafe on edition 2024 (not
        // thread-safe). Serialized via the process-wide ENV_LOCK
        // (crate::test_util) shared by every env-mutating test.
        let _guard = ENV_LOCK.lock().unwrap();
        let var_name = "DOTENV_PRIVATE_KEY_TESTTERMINAL";
        unsafe {
            std::env::remove_var(var_name);
        }
        let specs = vec![
            KeySourceSpec::Credential("skipped".to_string()),
            KeySourceSpec::Environment,
        ];
        // Remove CREDENTIALS_DIRECTORY so credential is skippable.
        unsafe {
            std::env::remove_var("CREDENTIALS_DIRECTORY");
        }
        let err = load_ring(&specs, &[], &[KeyNaming::Env]).unwrap_err();
        // The error must be from environment (terminal), not "no usable key
        // source" (which would mean environment also fell through).
        assert!(
            !err.contains("no usable key source"),
            "environment should be terminal, not fall through; got: {err}"
        );
    }

    #[test]
    fn load_ring_admits_bundle_naming_when_required() {
        // Regression for the bundle-ring gap: load_ring used to hardcode
        // KeyNaming::Env at every source leg, so POSTMASTER_KEY material
        // never entered the ring and every bundle config failed at
        // resolve_bundle time. With Bundle in the required namings, the
        // environment source must admit it.
        //
        // SAFETY: set_var/remove_var are unsafe on edition 2024 (not
        // thread-safe). Serialized via the process-wide ENV_LOCK
        // (crate::test_util) shared by every env-mutating test.
        let _guard = ENV_LOCK.lock().unwrap();
        let var_name = "POSTMASTER_KEY_TESTLOADRING";
        unsafe {
            std::env::set_var(var_name, "aa".repeat(32));
        }
        let specs = vec![KeySourceSpec::Environment];
        let ring = load_ring(&specs, &[], &[KeyNaming::Bundle]);
        unsafe {
            std::env::remove_var(var_name);
        }
        let ring =
            ring.expect("environment source must admit POSTMASTER_KEY* when Bundle is required");
        assert!(ring.candidates(var_name).is_some());
    }

    #[test]
    fn load_ring_excludes_unrequired_namings() {
        // Least privilege: a bundle config's ring must NOT carry
        // DOTENV_PRIVATE_KEY* material just because the source provides
        // it, and vice versa — the ring admits exactly the required set.
        //
        // SAFETY: set_var/remove_var are unsafe on edition 2024 (not
        // thread-safe). Serialized via the process-wide ENV_LOCK
        // (crate::test_util) shared by every env-mutating test.
        let _guard = ENV_LOCK.lock().unwrap();
        let dotenv_var = "DOTENV_PRIVATE_KEY_TESTLOADRING";
        let bundle_var = "POSTMASTER_KEY_TESTLOADRING";
        unsafe {
            std::env::set_var(dotenv_var, "bb".repeat(32));
            std::env::set_var(bundle_var, "cc".repeat(32));
        }
        let specs = vec![KeySourceSpec::Environment];
        let ring = load_ring(&specs, &[], &[KeyNaming::Bundle]);
        unsafe {
            std::env::remove_var(dotenv_var);
            std::env::remove_var(bundle_var);
        }
        let ring = ring.expect("bundle-required ring should load from POSTMASTER_KEY*");
        assert!(ring.candidates(bundle_var).is_some());
        assert!(
            ring.candidates(dotenv_var).is_none(),
            "an unrequired naming must not enter the ring"
        );
    }

    #[test]
    fn native_key_files_credential_loads_present_file() {
        // The positive credential leg — a present, well-formed credential file loads
        // through the same selection path the negative legs reject.
        use std::os::unix::fs::PermissionsExt;
        let d = crate::test_util::temp_dir::TestDir::new("source");
        let cred_dir = d.join("creds");
        fs::create_dir_all(&cred_dir).unwrap();
        let cred = cred_dir.join("dotenv-keys");
        fs::write(&cred, format!("DOTENV_PRIVATE_KEY={}\n", "11".repeat(32))).unwrap();
        fs::set_permissions(&cred, fs::Permissions::from_mode(0o600)).unwrap();

        // SAFETY: set_var/remove_var are unsafe on edition 2024 (not
        // thread-safe). Serialized via the process-wide ENV_LOCK
        // (crate::test_util) shared by every env-mutating test.
        let _guard = ENV_LOCK.lock().unwrap();
        unsafe {
            std::env::set_var("CREDENTIALS_DIRECTORY", &cred_dir);
        }
        let ring = load_ring(
            &[KeySourceSpec::Credential("dotenv-keys".to_string())],
            &[],
            &[KeyNaming::Env],
        );
        unsafe {
            std::env::remove_var("CREDENTIALS_DIRECTORY");
        }
        let _ = fs::remove_dir_all(&d);

        let ring = ring.expect("a present credential file must load");
        assert!(ring.candidates("DOTENV_PRIVATE_KEY").is_some());
    }
}
