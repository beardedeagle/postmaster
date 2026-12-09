use super::*;
use crate::test_util::{env_case, run_env_case, temp_dir::TestDir};

#[cfg(target_os = "macos")]
#[test]
fn default_keys_dir_uses_only_nonempty_home() {
    if let Some(expected) = env_case() {
        assert_eq!(default_keys_dir(), PathBuf::from(expected));
        return;
    }
    for (home, expected) in [
        (None, "/var/lib/postmaster"),
        (Some(""), "/var/lib/postmaster"),
        (
            Some("/postmaster-test-home"),
            "/postmaster-test-home/Library/Application Support/postmaster",
        ),
    ] {
        run_env_case(expected, |command| {
            if let Some(home) = home {
                command.env("HOME", home);
            }
        });
    }
}

fn env_only_cfg() -> ExecConfig {
    serde_json::from_str(r#"{"mode":"env","keys":["environment"],"env_files":["/x/.env"]}"#)
        .unwrap()
}

#[test]
fn verify_key_sources_uses_from_env_predicate() {
    const VALID: &str = "DOTENV_PRIVATE_KEY_PMVERIFY";
    const BOGUS: &str = "DOTENV_PRIVATE_KEYFOO_PMVERIFY";

    if let Some(case) = env_case() {
        let result = verify_key_sources(&env_only_cfg(), &[]);
        if case == "valid prefix" {
            assert!(
                result.is_ok(),
                "an exact PREFIX_<suffix> variable must pass verification"
            );
        } else {
            assert_eq!(case, "prefix collision");
            let err = result.expect_err("a prefix-substring variable must fail verification");
            assert!(err.contains("environment:"), "{err}");
        }
        return;
    }
    for (case, variable) in [("valid prefix", VALID), ("prefix collision", BOGUS)] {
        run_env_case(case, |command| {
            command.env(variable, "aa".repeat(32));
        });
    }
}

#[test]
fn verify_key_sources_credential_rejects_symlink() {
    if env_case().is_none() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = TestDir::new("verify-symlink");
        let cred_dir = dir.join("creds");
        fs::create_dir(&cred_dir).unwrap();
        let real = dir.join("real-keys");
        fs::write(&real, format!("DOTENV_PRIVATE_KEY={}\n", "11".repeat(32))).unwrap();
        fs::set_permissions(&real, fs::Permissions::from_mode(0o600)).unwrap();
        std::os::unix::fs::symlink(&real, cred_dir.join("link-keys")).unwrap();
        run_env_case("symlinked credential", |command| {
            command.env("CREDENTIALS_DIRECTORY", &cred_dir);
        });
        return;
    }

    let cfg: ExecConfig = serde_json::from_str(
        r#"{"mode":"env","keys":[{"credential":"link-keys"}],"env_files":["/x/.env"]}"#,
    )
    .unwrap();
    let err =
        verify_key_sources(&cfg, &[]).expect_err("a symlinked credential must fail verification");
    assert!(err.contains("symlink"), "{err}");
}

#[test]
fn native_key_files_verification_follows_runtime_fallback_and_credential_custody() {
    use std::os::unix::fs::PermissionsExt as _;

    let Some(case) = env_case() else {
        let dir = TestDir::new("verify-fallback");
        let fallback = dir.join("fallback");
        fs::write(
            &fallback,
            format!("DOTENV_PRIVATE_KEY={}\n", "11".repeat(32)),
        )
        .unwrap();
        fs::set_permissions(&fallback, fs::Permissions::from_mode(0o600)).unwrap();
        run_env_case("unset directory", |command| {
            command.current_dir(&dir);
        });
        run_env_case("configured directory", |command| {
            command
                .current_dir(&dir)
                .env("CREDENTIALS_DIRECTORY", dir.as_os_str());
        });
        return;
    };

    let dir = std::env::current_dir().unwrap();
    let credential = dir.join("credential");
    let mut cfg: ExecConfig = serde_json::from_value(serde_json::json!({
        "mode": "env", "env_files": ["/x/.env"],
        "keys": [{"credential": "credential"}, {"file": dir.join("fallback")}]
    }))
    .unwrap();
    verify_key_sources(&cfg, &[]).unwrap();
    if case == "unset directory" {
        return;
    }

    assert_eq!(case, "configured directory");
    fs::write(&credential, b"private").unwrap();
    fs::set_permissions(&credential, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(
        verify_key_sources(&cfg, &[])
            .unwrap_err()
            .contains("group/world accessible")
    );
    fs::set_permissions(&credential, fs::Permissions::from_mode(0o400)).unwrap();
    cfg.keys.push(KeySourceSpec::File(dir.join("unreachable")));
    verify_key_sources(&cfg, &[]).unwrap();
}

fn ensure_keys_file_with_control(path: &Path, force: bool, unattended: bool) -> Result<(), String> {
    use std::os::fd::AsFd as _;
    let control_dir = TestDir::new("key-publication-control");
    let control = crate::secret_files::open_secrets_dir(&control_dir)
        .map_err(|error| format!("open test control directory: {error}"))?;
    ensure_keys_file(path, force, unattended, control.as_fd())
}

#[test]
fn ensure_keys_file_force_unattended_fails_closed() {
    // --force re-prompts for contents, which unattended mode cannot do.
    use std::os::unix::fs::PermissionsExt as _;
    let dir = TestDir::new("mod");
    let keys = dir.join(".env.keys");
    let contents = format!("DOTENV_PRIVATE_KEY={}\n", "11".repeat(32));
    fs::write(&keys, &contents).unwrap();
    fs::set_permissions(&keys, fs::Permissions::from_mode(0o600)).unwrap();

    let err = ensure_keys_file_with_control(&keys, true, true)
        .expect_err("force + unattended must fail closed");
    let verification = ensure_keys_file_with_control(&keys, false, true);
    if crate::test_util::root_has_trusted_owner() {
        assert!(err.contains("unattended"), "{err}");
        verification.expect("valid file must verify without force");
    } else {
        assert_eq!(err, "/: directory path is owned by an untrusted user");
        assert_eq!(verification.unwrap_err(), err);
    }
    assert_eq!(fs::read_to_string(&keys).unwrap(), contents);
}

fn bundle_only_cfg() -> ExecConfig {
    serde_json::from_str(r#"{"mode":"env","keys":["environment"],"bundle_files":["/x/s.json"]}"#)
        .unwrap()
}

fn mixed_cfg() -> ExecConfig {
    serde_json::from_str(
        r#"{"mode":"env","keys":["environment"],"env_files":["/x/.env"],"bundle_files":["/x/s.json"]}"#,
    )
    .unwrap()
}

#[test]
fn verify_key_sources_requires_each_required_naming() {
    const DOTENV: &str = "DOTENV_PRIVATE_KEY_PMREQUIRED";
    const BUNDLE: &str = "POSTMASTER_KEY_PMREQUIRED";
    match env_case().as_deref() {
        Some("bundle only") => {
            assert!(
                verify_key_sources(&bundle_only_cfg(), &[]).is_ok(),
                "a bundle config's own POSTMASTER_KEY must satisfy verification"
            );
            let err = verify_key_sources(&env_only_cfg(), &[])
                .expect_err("POSTMASTER_KEY must not satisfy an env-only config");
            assert!(err.contains("DOTENV_PRIVATE_KEY"), "{err}");
        }
        Some("dotenv only") => {
            let err = verify_key_sources(&mixed_cfg(), &[])
                .expect_err("a mixed config requires POSTMASTER_KEY too");
            assert!(err.contains("POSTMASTER_KEY"), "{err}");
        }
        Some("both") => {
            assert!(
                verify_key_sources(&mixed_cfg(), &[]).is_ok(),
                "both required namings present must pass"
            );
        }
        Some(case) => panic!("unexpected key source case {case:?}"),
        None => {
            for (case, variables) in [
                ("bundle only", &[BUNDLE][..]),
                ("dotenv only", &[DOTENV][..]),
                ("both", &[DOTENV, BUNDLE][..]),
            ] {
                run_env_case(case, |command| {
                    command.envs(variables.iter().map(|name| (name, "aa".repeat(32))));
                });
            }
        }
    }
}

#[test]
fn ensure_keys_dir_creates_0700_and_corrects_wide_modes() {
    // Creation and repair must both leave the directory at 0700.
    use std::os::unix::fs::PermissionsExt;
    // Canonicalize the temp base: on macOS it sits under /var →
    // /private/var, and the directory-prefix walk would refuse
    // the symlinked /var component for reasons unrelated to this test.
    let d = TestDir::new("mod");

    let created = d.join("new-keys");
    ensure_keys_dir(&created).expect("create should succeed");
    let mode = fs::metadata(&created).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o700, "fresh keys dir must be 0700, got {mode:o}");

    let wide = d.join("wide-keys");
    fs::create_dir_all(&wide).unwrap();
    fs::set_permissions(&wide, fs::Permissions::from_mode(0o755)).unwrap();
    ensure_keys_dir(&wide).expect("verify/correct should succeed");
    let mode = fs::metadata(&wide).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o700, "a 0755 keys dir must be corrected to 0700");

    let _ = fs::remove_dir_all(&d);
}

#[test]
#[cfg(target_os = "macos")]
fn ensure_keys_dir_clears_existing_and_inherited_acl_grants() {
    use std::os::unix::fs::PermissionsExt as _;

    let dir = TestDir::new("key-dir-acl");
    assert!(
        std::process::Command::new("/bin/chmod")
            .args(["+a", "everyone allow list,directory_inherit"])
            .arg(dir.as_path())
            .status()
            .unwrap()
            .success()
    );
    let list_acl = |path: &Path| {
        let out = std::process::Command::new("/bin/ls")
            .arg("-lde")
            .arg(path)
            .output()
            .unwrap();
        assert!(out.status.success());
        String::from_utf8(out.stdout).unwrap()
    };
    let existing = dir.join("existing");
    fs::create_dir(&existing).unwrap();
    fs::set_permissions(&existing, fs::Permissions::from_mode(0o700)).unwrap();
    let acl = list_acl(&existing);
    assert!(acl.contains("allow list"), "{acl}");

    for keys_dir in [existing, dir.join("new")] {
        ensure_keys_dir(&keys_dir).unwrap();
        let acl = list_acl(&keys_dir);
        assert!(!acl.contains("allow list"), "{acl}");
    }
}

#[test]
fn ensure_keys_dir_refuses_a_symlinked_prefix() {
    // create_dir_all follows intermediate symlinks, so the prefix walk must refuse
    // them before anything is created. Canonicalize the temp base (macOS /var →
    // /private/var) so the walk reaches OUR planted symlink instead of refusing the
    // OS-provided /var component first.
    let d = TestDir::new("mod");
    let real = d.join("real");
    fs::create_dir_all(&real).unwrap();
    std::os::unix::fs::symlink(&real, d.join("link")).unwrap();

    let err = ensure_keys_dir(&d.join("link").join("keys"))
        .expect_err("a symlinked path component must be refused");
    assert!(err.contains("symlink"), "{err}");
    assert!(
        !real.join("keys").exists(),
        "nothing may be created through the symlink"
    );

    let _ = fs::remove_dir_all(&d);
}

#[test]
fn ensure_keys_file_corrects_mode_and_missing_unattended_fails() {
    // A 0644 keys file is corrected to 0600; a missing file in unattended mode
    // fails closed (no prompt).
    use std::os::unix::fs::PermissionsExt;
    let d = TestDir::new("mod");
    let keys = d.join(".env.keys");
    let contents = format!("DOTENV_PRIVATE_KEY={}\n", "11".repeat(32));
    fs::write(&keys, &contents).unwrap();
    fs::set_permissions(&keys, fs::Permissions::from_mode(0o644)).unwrap();

    let verification = ensure_keys_file_with_control(&keys, false, true);
    let mode = fs::metadata(&keys).unwrap().permissions().mode() & 0o777;

    let missing = d.join("absent.keys");
    let err = ensure_keys_file_with_control(&missing, false, true)
        .expect_err("missing file + unattended must fail closed");
    if crate::test_util::root_has_trusted_owner() {
        verification.expect("verify/correct should succeed");
        assert_eq!(mode, 0o600, "a 0644 keys file must be corrected to 0600");
        assert!(err.contains("unattended mode"), "{err}");
    } else {
        assert_eq!(err, "/: directory path is owned by an untrusted user");
        assert_eq!(verification.unwrap_err(), err);
        assert_eq!(mode, 0o644, "untrusted ancestry must prevent mutation");
    }
    assert_eq!(fs::read_to_string(&keys).unwrap(), contents);
    assert!(!missing.exists());

    let _ = fs::remove_dir_all(&d);
}

#[test]
fn keys_files_reject_linked_special_and_foreign_inodes_before_mutation() {
    use std::os::unix::fs::PermissionsExt as _;
    let dir = TestDir::new("key-custody");
    let path = dir.join("keys");
    fs::write(&path, b"unchanged").unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
    fs::hard_link(&path, dir.join("link")).unwrap();
    assert!(ensure_keys_file_with_control(&path, false, true).is_err());
    assert_eq!(
        fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o644
    );
    fs::remove_file(&path).unwrap();
    assert!(
        std::process::Command::new("mkfifo")
            .arg(&path)
            .status()
            .unwrap()
            .success()
    );
    assert!(ensure_keys_file_with_control(&path, false, true).is_err());
    if rustix::process::geteuid().is_root() {
        fs::remove_file(&path).unwrap();
        fs::write(&path, b"foreign").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        rustix::fs::chown(&path, Some(rustix::fs::Uid::from_raw(65534)), None).unwrap();
        assert!(ensure_keys_file_with_control(&path, false, true).is_err());
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o644
        );
        let foreign = dir.join("directory");
        fs::create_dir(&foreign).unwrap();
        fs::set_permissions(&foreign, fs::Permissions::from_mode(0o755)).unwrap();
        rustix::fs::chown(&foreign, Some(rustix::fs::Uid::from_raw(65534)), None).unwrap();
        assert!(ensure_keys_dir(&foreign).is_err());
        assert_eq!(
            fs::metadata(&foreign).unwrap().permissions().mode() & 0o777,
            0o755
        );
    }
}
