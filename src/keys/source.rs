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
    use crate::test_util::{env_case, run_env_case, temp_dir::TestDir};
    use std::os::unix::fs::PermissionsExt as _;

    #[test]
    fn native_key_files_credential_source_is_skippable() {
        if env_case().is_none() {
            let dir = TestDir::new("credential-fallback");
            let keys = dir.join("keys");
            fs::write(&keys, format!("DOTENV_PRIVATE_KEY={}\n", "11".repeat(32))).unwrap();
            fs::set_permissions(&keys, fs::Permissions::from_mode(0o600)).unwrap();
            run_env_case("unset directory", |command| {
                command.current_dir(&dir);
            });
            run_env_case("absent credential", |command| {
                command
                    .current_dir(&dir)
                    .env("CREDENTIALS_DIRECTORY", dir.as_os_str());
            });
            return;
        }
        let specs = [
            KeySourceSpec::Credential("absent".into()),
            KeySourceSpec::File(std::env::current_dir().unwrap().join("keys")),
        ];
        let ring = load_ring(&specs, &[], &[KeyNaming::Env]).unwrap();
        assert_eq!(
            &ring.candidates("DOTENV_PRIVATE_KEY").unwrap()[0][..],
            &[0x11; 32]
        );
    }

    #[test]
    fn credential_directory_rejects_empty_and_relative_paths() {
        if env_case().is_some() {
            assert!(credential_directory().unwrap_err().contains("absolute"));
            return;
        }
        for (case, directory) in [("empty", ""), ("relative", "relative")] {
            run_env_case(case, |command| {
                command.env("CREDENTIALS_DIRECTORY", directory);
            });
        }
    }

    #[test]
    fn load_ring_credential_rejects_symlink() {
        if env_case().is_none() {
            let dir = TestDir::new("credential-symlink");
            let real = dir.join("real-keys");
            fs::write(&real, format!("DOTENV_PRIVATE_KEY={}\n", "11".repeat(32))).unwrap();
            fs::set_permissions(&real, fs::Permissions::from_mode(0o600)).unwrap();
            let cred_dir = dir.join("creds");
            fs::create_dir(&cred_dir).unwrap();
            std::os::unix::fs::symlink(&real, cred_dir.join("dotenv-private-key")).unwrap();
            run_env_case("symlinked credential", |command| {
                command.env("CREDENTIALS_DIRECTORY", &cred_dir);
            });
            return;
        }
        let specs = vec![KeySourceSpec::Credential("dotenv-private-key".to_string())];
        let err = load_ring(&specs, &[], &[KeyNaming::Env]).unwrap_err();
        assert!(
            err.contains("symlink"),
            "credential symlink should be rejected; got: {err}"
        );
    }

    #[test]
    fn load_ring_credential_stat_error_is_terminal() {
        if rustix::process::geteuid().is_root() {
            // chmod 000 does not exclude root.
            return;
        }
        if env_case().is_none() {
            let dir = TestDir::new("locked-credential");
            run_env_case("permission denied", |command| {
                command.env("CREDENTIALS_DIRECTORY", dir.as_os_str());
            });
            return;
        }
        let cred_dir = PathBuf::from(std::env::var_os("CREDENTIALS_DIRECTORY").unwrap());
        fs::set_permissions(&cred_dir, fs::Permissions::from_mode(0o000)).unwrap();
        let specs = vec![
            KeySourceSpec::Credential("keys".to_string()),
            KeySourceSpec::Environment,
        ];
        let ring = load_ring(&specs, &[], &[KeyNaming::Env]);
        fs::set_permissions(&cred_dir, fs::Permissions::from_mode(0o700)).unwrap();
        let err = ring.unwrap_err();
        assert!(
            err.contains("cannot stat credential source"),
            "stat failure must be terminal, not a fall-through; got: {err}"
        );
    }

    #[test]
    fn load_ring_credential_rejects_non_file() {
        if env_case().is_none() {
            let dir = TestDir::new("directory-credential");
            fs::create_dir(dir.join("subdir")).unwrap();
            run_env_case("directory credential", |command| {
                command.env("CREDENTIALS_DIRECTORY", dir.as_os_str());
            });
            return;
        }
        let specs = vec![KeySourceSpec::Credential("subdir".to_string())];
        let err = load_ring(&specs, &[], &[KeyNaming::Env]).unwrap_err();
        assert!(
            err.contains("not a regular file"),
            "credential directory should be rejected; got: {err}"
        );
    }

    #[test]
    fn native_key_files_file_source_is_terminal() {
        // A failed file source must report the path before trying the environment.
        let fixture = TestDir::new("missing-source");
        let ghost_path = fixture.join("ghost.keys");
        let specs = vec![KeySourceSpec::File(ghost_path), KeySourceSpec::Environment];
        let err = load_ring(&specs, &[], &[KeyNaming::Env]).unwrap_err();
        assert!(
            err.contains("ghost.keys"),
            "file source should be terminal and error with the path; got: {err}"
        );
    }

    #[test]
    fn load_ring_file_rejects_nix_store() {
        let specs = vec![
            KeySourceSpec::File(PathBuf::from("/nix/store/abc/.env.keys")),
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
        if env_case().is_none() {
            run_env_case("unset credential directory and keys", |_| {});
            return;
        }
        let specs = vec![
            KeySourceSpec::Credential("skipped".to_string()),
            KeySourceSpec::Environment,
        ];
        let err = load_ring(&specs, &[], &[KeyNaming::Env]).unwrap_err();
        assert!(
            err.starts_with("environment:") && !err.contains("no usable key source"),
            "environment should report its own terminal error; got: {err}"
        );
    }

    #[test]
    fn load_ring_admits_bundle_naming_when_required() {
        const BUNDLE: &str = "POSTMASTER_KEY_TESTLOADRING";
        if env_case().is_none() {
            run_env_case("bundle key", |command| {
                command.env(BUNDLE, "aa".repeat(32));
            });
            return;
        }
        let specs = vec![KeySourceSpec::Environment];
        let ring = load_ring(&specs, &[], &[KeyNaming::Bundle])
            .expect("environment source must admit POSTMASTER_KEY* when Bundle is required");
        assert!(ring.candidates(BUNDLE).is_some());
    }

    #[test]
    fn load_ring_excludes_unrequired_namings() {
        const DOTENV: &str = "DOTENV_PRIVATE_KEY_TESTLOADRING";
        const BUNDLE: &str = "POSTMASTER_KEY_TESTLOADRING";
        if env_case().is_none() {
            run_env_case("bundle and dotenv keys", |command| {
                command
                    .env(DOTENV, "bb".repeat(32))
                    .env(BUNDLE, "cc".repeat(32));
            });
            return;
        }
        let specs = vec![KeySourceSpec::Environment];
        let ring = load_ring(&specs, &[], &[KeyNaming::Bundle])
            .expect("bundle-required ring should load from POSTMASTER_KEY*");
        assert!(ring.candidates(BUNDLE).is_some());
        assert!(
            ring.candidates(DOTENV).is_none(),
            "an unrequired naming must not enter the ring"
        );
    }

    #[test]
    fn native_key_files_credential_loads_present_file() {
        if env_case().is_none() {
            let dir = TestDir::new("credential-source");
            let cred = dir.join("dotenv-keys");
            fs::write(&cred, format!("DOTENV_PRIVATE_KEY={}\n", "11".repeat(32))).unwrap();
            fs::set_permissions(&cred, fs::Permissions::from_mode(0o600)).unwrap();
            run_env_case("present credential", |command| {
                command.env("CREDENTIALS_DIRECTORY", dir.as_os_str());
            });
            return;
        }
        let ring = load_ring(
            &[KeySourceSpec::Credential("dotenv-keys".to_string())],
            &[],
            &[KeyNaming::Env],
        )
        .expect("a present credential file must load");
        assert!(ring.candidates("DOTENV_PRIVATE_KEY").is_some());
    }
}
