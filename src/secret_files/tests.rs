use super::*;

pub(super) fn tdir(tag: &str) -> crate::test_util::temp_dir::TestDir {
    let d = crate::test_util::temp_dir::TestDir::new(tag);
    // prune_stale requires a postmaster-managed (owner-only) dir; match real
    // deployments.
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(&d, fs::Permissions::from_mode(0o700)).unwrap();
    d
}

#[test]
fn env_pairs_rejects_interior_nul() {
    let ok = vec![("A".to_string(), Zeroizing::new(b"x\ny".to_vec()))];
    assert_eq!(env_pairs(&ok).unwrap().len(), 1);
    let bad = vec![("A".to_string(), Zeroizing::new(b"x\0y".to_vec()))];
    assert!(env_pairs(&bad).unwrap_err().contains("NUL"));
}

#[test]
fn write_secret_file_writes_0600_via_pinned_fd() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tdir("write-ok");
    let dir_fd = open_secrets_dir(&dir).unwrap();

    let path = write_secret_file(&dir_fd, &dir, "KEY", b"plaintext").unwrap();

    assert_eq!(fs::read(&path).unwrap(), b"plaintext");
    assert_eq!(
        fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o600,
        "secret file must be owner-only"
    );
    assert!(
        dir.join(MANAGED_SENTINEL).exists(),
        "the write drops the managed-dir sentinel (A19)"
    );
}

#[test]
fn write_secret_file_keeps_distinct_case_keys_separate() {
    let dir = tdir("filename-alias");
    let fd = open_secrets_dir(&dir).unwrap();
    let first = write_secret_file(&fd, &dir, "Case", b"old").unwrap();
    let other = write_secret_file(&fd, &dir, "OTHER", b"other-old").unwrap();
    let mut writer = SecretFileWriter::new(&fd, &dir);
    writer.write("Case", b"refresh").unwrap();
    writer.write("OTHER", b"other-new").unwrap();
    writer.write("Case", b"first").unwrap();
    let second = dir.join("CASE");

    match fs::metadata(&second) {
        Ok(_) => {
            let error = writer.write("CASE", b"second").unwrap_err();
            assert!(
                error.contains("filename aliases an existing entry"),
                "{error}"
            );
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            assert_eq!(writer.write("CASE", b"second").unwrap(), second);
            assert_eq!(fs::read(&second).unwrap(), b"second");
        }
        Err(error) => panic!("could not look up the second filename: {error}"),
    }
    assert_eq!(fs::read(&first).unwrap(), b"first");
    assert_eq!(fs::read(&other).unwrap(), b"other-new");
}

#[test]
fn create_publication_preserves_an_occupied_name() {
    let dir = tdir("publish-new");
    let dir_fd = open_secrets_dir(&dir).unwrap();
    fs::write(dir.join("Case"), b"existing").unwrap();
    let name = if dir.join("CASE").exists() {
        "CASE"
    } else {
        "Case"
    };

    let error = publish_file(dir_fd.as_fd(), OsStr::new(name), b"new", || {
        Ok(Publication::Create)
    })
    .unwrap_err();

    assert_eq!(error, format!("publish: {}", rustix::io::Errno::EXIST));
    assert_eq!(fs::read(dir.join("Case")).unwrap(), b"existing");
    assert_eq!(read_dir_names(&dir_fd).unwrap(), [OsString::from("Case")]);
}

#[test]
fn write_secret_file_refuses_symlink() {
    let dir = tdir("symlink");
    // A persistent-disk target that must never receive the plaintext.
    let real_target = dir.join("real-target");
    fs::write(&real_target, b"untouched").unwrap();
    // Attacker-planted symlink at the path write_secret_file will target.
    let link_path = dir.join("KEY");
    std::os::unix::fs::symlink(&real_target, &link_path).unwrap();

    let dir_fd = open_secrets_dir(&dir).unwrap();
    let result = write_secret_file(&dir_fd, &dir, "KEY", b"attacker-controlled-plaintext");

    assert!(
        result.is_err(),
        "write_secret_file must refuse to follow a symlink at the target path"
    );
    assert_eq!(
        fs::read(&real_target).unwrap(),
        b"untouched",
        "the symlink's target file must not be written to"
    );
}

#[test]
fn refresh_does_not_write_to_old_handles_or_linked_inodes() {
    use std::io::Read as _;
    use std::os::unix::fs::MetadataExt as _;
    let dir = tdir("refresh");
    let fd = open_secrets_dir(&dir).unwrap();
    let path = write_secret_file(&fd, &dir, "KEY", b"old").unwrap();
    let old_inode = fs::metadata(&path).unwrap().ino();
    let mut old_handle = fs::File::open(&path).unwrap();
    write_secret_file(&fd, &dir, "KEY", b"new").unwrap();
    assert_ne!(old_inode, fs::metadata(&path).unwrap().ino());
    let mut old = Vec::new();
    old_handle.read_to_end(&mut old).unwrap();
    assert_eq!(old, b"old");
    assert_eq!(fs::read(&path).unwrap(), b"new");
    fs::hard_link(&path, dir.join("LINK")).unwrap();
    assert!(write_secret_file(&fd, &dir, "KEY", b"never").is_err());
    assert_eq!(fs::read(dir.join("LINK")).unwrap(), b"new");
    assert!(
        !read_dir_names(&fd)
            .unwrap()
            .iter()
            .any(|n| n.to_string_lossy().starts_with(".postmaster-") && n != MANAGED_SENTINEL)
    );
}

#[test]
fn special_secret_and_sentinel_files_fail_without_opening() {
    let dir = tdir("special");
    let fd = open_secrets_dir(&dir).unwrap();
    assert!(
        std::process::Command::new("mkfifo")
            .arg(dir.join("KEY"))
            .status()
            .unwrap()
            .success()
    );
    assert!(write_secret_file(&fd, &dir, "KEY", b"never").is_err());
    fs::remove_file(dir.join(MANAGED_SENTINEL)).unwrap();
    std::os::unix::fs::symlink(dir.join("target"), dir.join(MANAGED_SENTINEL)).unwrap();
    assert!(write_secret_file(&fd, &dir, "OTHER", b"never").is_err());
    assert!(!dir.join("target").exists());
}

#[test]
fn projection_checks_ancestors_and_preserves_sticky_and_trusted_aliases() {
    use std::os::unix::fs::PermissionsExt as _;
    let dir = tdir("ancestry");
    let shared = dir.join("shared");
    let secret = shared.join("service");
    fs::create_dir_all(&secret).unwrap();
    fs::set_permissions(&shared, fs::Permissions::from_mode(0o777)).unwrap();
    let fd = open_secrets_dir(&secret).unwrap();
    let error = validate_projection(&fd, &secret).unwrap_err();
    let trusted_root = crate::test_util::root_has_trusted_owner();
    if trusted_root {
        assert!(error.contains("untrusted replacement"), "{error}");
    } else {
        assert_eq!(error, "/: directory path is owned by an untrusted user");
    }
    fs::set_permissions(&shared, fs::Permissions::from_mode(0o1777)).unwrap();
    let direct = validate_projection(&fd, &secret);
    std::os::unix::fs::symlink(&shared, dir.join("alias")).unwrap();
    let alias = validate_projection(&fd, &dir.join("alias/service"));
    if trusted_root {
        assert_eq!(direct.unwrap(), secret);
        assert_eq!(alias.unwrap(), secret);
        write_secret_file(&fd, &secret, "KEY", b"secret").unwrap();
        let child = std::process::Command::new("/bin/sh")
            .args(["-c", "cat \"$KEY_FILE\""])
            .env("KEY_FILE", secret.join("KEY"))
            .output()
            .unwrap();
        assert!(child.status.success());
        assert_eq!(child.stdout, b"secret");
    } else {
        assert_eq!(direct.unwrap_err(), error);
        assert_eq!(alias.unwrap_err(), error);
        assert!(!secret.join("KEY").exists());
    }
}

#[test]
fn untrusted_user_cannot_replace_exported_sticky_paths_or_receive_refreshes() {
    use std::os::unix::fs::PermissionsExt as _;
    use std::os::unix::process::CommandExt as _;
    if !rustix::process::geteuid().is_root() {
        return;
    }
    let dir = tdir("projection-user");
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
    let shared = dir.join("shared");
    let service = shared.join("service");
    fs::create_dir_all(&service).unwrap();
    fs::set_permissions(&shared, fs::Permissions::from_mode(0o1777)).unwrap();
    let fd = open_secrets_dir(&service).unwrap();
    let projected = validate_projection(&fd, &service).unwrap();
    write_secret_file(&fd, &projected, "KEY", b"protected").unwrap();
    let attempt = std::process::Command::new("/bin/mv")
        .arg(&service)
        .arg(shared.join("replaced"))
        .uid(65534)
        .gid(65534)
        .output()
        .unwrap();
    assert!(!attempt.status.success());
    let child = std::process::Command::new("/bin/sh")
        .args([
            "-c",
            "test \"$(cat \"$KEY_FILE\")\" = protected && cat \"$CREDENTIALS_DIRECTORY/KEY\"",
        ])
        .env("KEY_FILE", projected.join("KEY"))
        .env("CREDENTIALS_DIRECTORY", &projected)
        .output()
        .unwrap();
    assert!(child.status.success());
    assert_eq!(child.stdout, b"protected");
    let foreign = service.join("FOREIGN");
    fs::write(&foreign, b"old").unwrap();
    fs::set_permissions(&foreign, fs::Permissions::from_mode(0o644)).unwrap();
    rustix::fs::chown(&foreign, Some(rustix::fs::Uid::from_raw(65534)), None).unwrap();
    assert!(write_secret_file(&fd, &service, "FOREIGN", b"never").is_err());
    assert_eq!(fs::read(&foreign).unwrap(), b"old");
    assert_eq!(
        fs::metadata(&foreign).unwrap().permissions().mode() & 0o777,
        0o644
    );
}
