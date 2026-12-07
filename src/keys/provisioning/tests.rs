use super::*;
use crate::adapter::KeyNaming;
use crate::test_util::ENV_LOCK;

#[cfg(target_os = "macos")]
#[test]
fn default_keys_dir_uses_only_nonempty_home() {
    const EXPECTED: &str = "POSTMASTER_TEST_DEFAULT_KEYS_DIR";
    if let Some(expected) = std::env::var_os(EXPECTED) {
        assert_eq!(default_keys_dir(), PathBuf::from(expected));
        return;
    }

    let thread = std::thread::current();
    let test_name = thread.name().unwrap();
    for (home, expected) in [
        (None, "/var/lib/postmaster"),
        (Some(""), "/var/lib/postmaster"),
        (
            Some("/postmaster-test-home"),
            "/postmaster-test-home/Library/Application Support/postmaster",
        ),
    ] {
        let mut command = std::process::Command::new(std::env::current_exe().unwrap());
        command.args(["--exact", test_name]).env(EXPECTED, expected);
        command.env_remove("HOME");
        if let Some(home) = home {
            command.env("HOME", home);
        }
        let output = command.output().unwrap();
        assert!(
            output.status.success(),
            "HOME={home:?}: {}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr),
        );
    }
}

fn env_only_cfg() -> ExecConfig {
    serde_json::from_str(r#"{"mode":"env","keys":["environment"],"env_files":["/x/.env"]}"#)
        .unwrap()
}

#[test]
fn verify_key_sources_uses_from_env_predicate() {
    // Verification must admit exactly what KeyRing::from_env admits. A
    // prefix-substring collision like DOTENV_PRIVATE_KEYFOO is NOT a key var, so
    // with only such a var set, verification must fail.
    let _guard = ENV_LOCK.lock().unwrap();
    let cfg = env_only_cfg();
    let bogus = "DOTENV_PRIVATE_KEYFOO_PMVERIFY";
    let valid = "DOTENV_PRIVATE_KEY_PMVERIFY";

    // Positive leg: an exact `PREFIX_<suffix>` var passes. Robust
    // against any valid key vars ambient in the test runner's own
    // environment.
    // SAFETY: set_var/remove_var are unsafe on edition 2024 (not
    // thread-safe). Serialized via the process-wide ENV_LOCK
    // (crate::test_util) shared by every env-mutating test.
    unsafe {
        std::env::set_var(valid, "aa".repeat(32));
    }
    assert!(
        verify_key_sources(&cfg, &[]).is_ok(),
        "an exact PREFIX_<suffix> variable must pass verification"
    );

    // Negative leg: only a prefix-substring collision remains.
    unsafe {
        std::env::remove_var(valid);
        std::env::set_var(bogus, "aa".repeat(32));
    }
    let res = verify_key_sources(&cfg, &[]);
    unsafe {
        std::env::remove_var(bogus);
    }
    // Guard against an ambient valid key var in the test runner's
    // own environment (e.g. DOTENV_PRIVATE_KEY exported in CI): if
    // one is present, the negative leg is not observable — skip
    // rather than flake. A concurrent test cannot be the source:
    // every env-mutating test holds the shared ENV_LOCK. Only the
    // Env prefix counts here: this config requires Env naming alone.
    let any_valid = std::env::vars()
        .any(|(k, _)| crate::keys::is_key_var_name(KeyNaming::Env.key_prefix(), &k));
    if !any_valid {
        let err = res.expect_err("a prefix-substring variable must fail verification");
        assert!(err.contains("environment:"), "{err}");
    }
}

#[test]
fn verify_key_sources_credential_rejects_symlink() {
    // Rechecks must reject symlinks just as runtime loading does.
    use std::os::unix::fs::PermissionsExt;
    let d = crate::test_util::temp_dir::TestDir::new("mod");
    let cred_dir = d.join("creds");
    fs::create_dir_all(&cred_dir).unwrap();
    let real = d.join("real-keys");
    fs::write(&real, format!("DOTENV_PRIVATE_KEY={}\n", "11".repeat(32))).unwrap();
    fs::set_permissions(&real, fs::Permissions::from_mode(0o600)).unwrap();
    std::os::unix::fs::symlink(&real, cred_dir.join("link-keys")).unwrap();

    let cfg: ExecConfig = serde_json::from_str(
        r#"{"mode":"env","keys":[{"credential":"link-keys"}],"env_files":["/x/.env"]}"#,
    )
    .unwrap();

    // SAFETY: set_var/remove_var are unsafe on edition 2024 (not
    // thread-safe). Serialized via the process-wide ENV_LOCK
    // (crate::test_util) shared by every env-mutating test.
    let _guard = ENV_LOCK.lock().unwrap();
    unsafe {
        std::env::set_var("CREDENTIALS_DIRECTORY", &cred_dir);
    }
    let res = verify_key_sources(&cfg, &[]);
    unsafe {
        std::env::remove_var("CREDENTIALS_DIRECTORY");
    }
    let _ = fs::remove_dir_all(&d);
    let err = res.expect_err("a symlinked credential must fail verification");
    assert!(err.contains("symlink"), "{err}");
}

#[test]
fn native_key_files_verification_follows_runtime_fallback_and_credential_custody() {
    use std::os::unix::fs::PermissionsExt as _;

    let dir = crate::test_util::temp_dir::TestDir::new("verify-fallback");
    let fallback = dir.join("fallback");
    let credential = dir.join("credential");
    fs::write(
        &fallback,
        format!("DOTENV_PRIVATE_KEY={}\n", "11".repeat(32)),
    )
    .unwrap();
    fs::set_permissions(&fallback, fs::Permissions::from_mode(0o600)).unwrap();
    let mut cfg: ExecConfig = serde_json::from_value(serde_json::json!({
        "mode": "env", "env_files": ["/x/.env"],
        "keys": [{"credential": "credential"}, {"file": fallback}]
    }))
    .unwrap();
    let _guard = ENV_LOCK.lock().unwrap();
    let original = std::env::var_os("CREDENTIALS_DIRECTORY");
    // SAFETY: environment mutations are serialized by ENV_LOCK.
    unsafe { std::env::remove_var("CREDENTIALS_DIRECTORY") };
    verify_key_sources(&cfg, &[]).unwrap();
    // SAFETY: ENV_LOCK remains held.
    unsafe { std::env::set_var("CREDENTIALS_DIRECTORY", dir.as_os_str()) };
    verify_key_sources(&cfg, &[]).unwrap();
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
fn ensure_keys_file_force_unattended_fails_closed() {
    // --force re-prompts for contents, which unattended mode cannot do — fail
    // closed rather than silently skipping the re-create the operator asked for.
    use std::os::unix::fs::PermissionsExt;
    let d = crate::test_util::temp_dir::TestDir::new("mod");
    let keys = d.join(".env.keys");
    let contents = format!("DOTENV_PRIVATE_KEY={}\n", "11".repeat(32));
    fs::write(&keys, &contents).unwrap();
    fs::set_permissions(&keys, fs::Permissions::from_mode(0o600)).unwrap();

    let err = ensure_keys_file(&keys, true, true).expect_err("force + unattended must fail closed");
    let verification = ensure_keys_file(&keys, false, true);
    if crate::test_util::root_has_trusted_owner() {
        assert!(err.contains("unattended"), "{err}");
        verification.expect("valid file must verify without force");
    } else {
        assert_eq!(err, "/: directory path is owned by an untrusted user");
        assert_eq!(verification.unwrap_err(), err);
    }
    assert_eq!(fs::read_to_string(&keys).unwrap(), contents);
    let _ = fs::remove_dir_all(&d);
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

/// True when a valid key var for `prefix` exists that this test did
/// NOT set itself (i.e. ambient in the runner's own environment).
fn ambient_key_var(prefix: &str, mine: &[&str]) -> bool {
    std::env::vars()
        .any(|(k, _)| !mine.contains(&k.as_str()) && crate::keys::is_key_var_name(prefix, &k))
}

#[test]
fn verify_key_sources_requires_each_required_naming() {
    // The compounding half of the bundle-ring gap: verification used
    // to accept EITHER prefix for the environment source, so an
    // env-files-only config passed with only POSTMASTER_KEY present
    // (then failed at exec), and a bundle-only config failed despite
    // its POSTMASTER_KEY being right there. Every required naming
    // must now be present.
    //
    // SAFETY: set_var/remove_var are unsafe on edition 2024 (not
    // thread-safe). Serialized via the process-wide ENV_LOCK
    // (crate::test_util) shared by every env-mutating test.
    let _guard = ENV_LOCK.lock().unwrap();
    let dotenv = "DOTENV_PRIVATE_KEY_PMREQUIRED";
    let bundle = "POSTMASTER_KEY_PMREQUIRED";
    let key_hex = "aa".repeat(32);
    unsafe {
        std::env::remove_var(dotenv);
        std::env::remove_var(bundle);
    }

    // bundle-only config + its POSTMASTER_KEY present → passes.
    unsafe {
        std::env::set_var(bundle, &key_hex);
    }
    assert!(
        verify_key_sources(&bundle_only_cfg(), &[]).is_ok(),
        "a bundle config's own POSTMASTER_KEY must satisfy verification"
    );

    // env-only config + only bundle material → fails (the old lie).
    let res = verify_key_sources(&env_only_cfg(), &[]);
    if !ambient_key_var(KeyNaming::Env.key_prefix(), &[dotenv, bundle]) {
        let err = res.expect_err("POSTMASTER_KEY must not satisfy an env-only config");
        assert!(err.contains("DOTENV_PRIVATE_KEY"), "{err}");
    }

    // mixed config with only ONE of the two required namings → fails.
    unsafe {
        std::env::remove_var(bundle);
        std::env::set_var(dotenv, &key_hex);
    }
    let res = verify_key_sources(&mixed_cfg(), &[]);
    if !ambient_key_var(KeyNaming::Bundle.key_prefix(), &[dotenv, bundle]) {
        let err = res.expect_err("a mixed config requires POSTMASTER_KEY too");
        assert!(err.contains("POSTMASTER_KEY"), "{err}");
    }

    // mixed config with both required namings present → passes.
    unsafe {
        std::env::set_var(bundle, &key_hex);
    }
    assert!(
        verify_key_sources(&mixed_cfg(), &[]).is_ok(),
        "both required namings present must pass"
    );

    unsafe {
        std::env::remove_var(dotenv);
        std::env::remove_var(bundle);
    }
}

#[test]
fn ensure_keys_dir_creates_0700_and_corrects_wide_modes() {
    // Creation and repair must both leave the directory at 0700.
    use std::os::unix::fs::PermissionsExt;
    // Canonicalize the temp base: on macOS it sits under /var →
    // /private/var, and the directory-prefix walk would refuse
    // the symlinked /var component for reasons unrelated to this test.
    let d = crate::test_util::temp_dir::TestDir::new("mod");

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

    let dir = crate::test_util::temp_dir::TestDir::new("key-dir-acl");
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
    let d = crate::test_util::temp_dir::TestDir::new("mod");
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
    let d = crate::test_util::temp_dir::TestDir::new("mod");
    let keys = d.join(".env.keys");
    let contents = format!("DOTENV_PRIVATE_KEY={}\n", "11".repeat(32));
    fs::write(&keys, &contents).unwrap();
    fs::set_permissions(&keys, fs::Permissions::from_mode(0o644)).unwrap();

    let verification = ensure_keys_file(&keys, false, true);
    let mode = fs::metadata(&keys).unwrap().permissions().mode() & 0o777;

    let missing = d.join("absent.keys");
    let err = ensure_keys_file(&missing, false, true)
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
    let dir = crate::test_util::temp_dir::TestDir::new("key-custody");
    let path = dir.join("keys");
    fs::write(&path, b"unchanged").unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
    fs::hard_link(&path, dir.join("link")).unwrap();
    assert!(ensure_keys_file(&path, false, true).is_err());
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
    assert!(ensure_keys_file(&path, false, true).is_err());
    if rustix::process::geteuid().is_root() {
        fs::remove_file(&path).unwrap();
        fs::write(&path, b"foreign").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        rustix::fs::chown(&path, Some(rustix::fs::Uid::from_raw(65534)), None).unwrap();
        assert!(ensure_keys_file(&path, false, true).is_err());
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
