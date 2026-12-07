use std::os::fd::OwnedFd;

use super::*;

#[test]
fn socket_parent_walk_preserves_aliases_and_checks_ancestors() {
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
    let dir = crate::test_util::temp_dir::TestDir::new("socket-walk");
    let parent = dir.join("parent");
    fs::create_dir(&parent).unwrap();
    fs::set_permissions(&parent, fs::Permissions::from_mode(0o700)).unwrap();
    std::os::unix::fs::symlink(&parent, dir.join("alias")).unwrap();
    let path = dir.join("alias/new/../nested");
    let uid = rustix::process::geteuid().as_raw();
    let open = |path: &Path| {
        let plan = binding::socket_domain(path, uid, |fd, path| {
            binding::socket_dir_stat(fd, path, None)
        })?;
        binding::BindStartup::default()
            .open_parent(path, &plan, None)
            .map(|(fd, _)| fd)
    };
    let opened = open(&path);
    if !crate::test_util::root_has_trusted_owner() {
        assert_eq!(
            opened.unwrap_err(),
            "/: socket ancestor is owned by an untrusted user"
        );
        assert!(!parent.join("new").exists());
        assert!(!parent.join("nested").exists());
        return;
    }
    let opened = opened.unwrap();
    assert_eq!(
        rustix::fs::fstat(&opened).unwrap().st_ino,
        fs::metadata(parent.join("nested")).unwrap().ino()
    );
    assert!(open(&dir.join("alias")).is_err());
    fs::set_permissions(&parent, fs::Permissions::from_mode(0o777)).unwrap();
    assert!(open(&parent).unwrap_err().contains("untrusted replacement"));
    assert!(
        open(&parent.join("nested"))
            .unwrap_err()
            .contains("untrusted replacement")
    );
}

#[test]
fn socket_bind_stays_in_its_pinned_directory_and_restores_cwd() {
    const CHILD: &str = "POSTMASTER_TEST_PINNED_SOCKET";
    if std::env::var_os(CHILD).is_none() {
        let status = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "server::tests::socket_binding::socket_bind_stays_in_its_pinned_directory_and_restores_cwd",
                ])
                .env(CHILD, "1")
                .status()
                .unwrap();
        assert!(status.success());
        return;
    }
    let dir = crate::test_util::temp_dir::TestDir::new("socket-pin");
    let parent = dir.join("parent");
    fs::create_dir(&parent).unwrap();
    let fd = binding::socket_domain(&parent, rustix::process::geteuid().as_raw(), |fd, path| {
        binding::socket_dir_stat(fd, path, None)
    })
    .and_then(|plan| {
        binding::BindStartup::default()
            .open_parent(&parent, &plan, None)
            .map(|(fd, _)| fd)
    });
    if !crate::test_util::root_has_trusted_owner() {
        assert_eq!(
            fd.unwrap_err(),
            "/: socket ancestor is owned by an untrusted user"
        );
        assert!(!parent.join("cred.sock").exists());
        return;
    }
    let fd = fd.unwrap();
    fs::rename(&parent, dir.join("pinned")).unwrap();
    fs::create_dir(dir.join("unrelated")).unwrap();
    std::os::unix::fs::symlink(dir.join("unrelated"), &parent).unwrap();
    let cwd = std::env::current_dir().unwrap();
    let listener = binding::bind_in_directory(&fd, std::ffi::OsStr::new("cred.sock")).unwrap();
    assert_eq!(std::env::current_dir().unwrap(), cwd);
    assert!(dir.join("pinned/cred.sock").exists());
    assert!(!dir.join("unrelated/cred.sock").exists());
    assert!(binding::bind_in_directory(&fd, std::ffi::OsStr::new("cred.sock")).is_err());
    assert_eq!(std::env::current_dir().unwrap(), cwd);
    drop(listener);
}

#[test]
fn socket_bind_rejects_duplicate_endpoints_and_replaces_stale_sockets() {
    const CHILD: &str = "POSTMASTER_TEST_SOCKET_ENDPOINTS";
    if std::env::var_os(CHILD).is_none() {
        let status = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "server::tests::socket_binding::socket_bind_rejects_duplicate_endpoints_and_replaces_stale_sockets",
                ])
                .env(CHILD, "1")
                .status()
                .unwrap();
        assert!(status.success());
        return;
    }

    let dir = crate::test_util::temp_dir::TestDir::new("socket-endpoints");
    let parent = dir.join("real/sub");
    fs::create_dir_all(&parent).unwrap();
    std::os::unix::fs::symlink("real", dir.join("alias")).unwrap();
    let first = parent.join("first.sock");
    let alias = dir.join("alias/sub/first.sock");
    let other = dir.join("alias/sub/other.sock");
    let entry = Entry {
        env_file: dir.join(".env"),
        key: "KEY".into(),
        env_file_sha256: Vec::new(),
        peer_user: None,
        protocol: SocketProtocol::Raw,
    };
    let bind_pair = |second: &Path| {
        let cfg = Config {
            keys: KeysSource::File(dir.join(".env.keys")),
            credentials: [
                (first.clone(), entry.clone()),
                (second.into(), entry.clone()),
            ]
            .into(),
        };
        acquire_listeners(&cfg, true, &std::collections::HashMap::new())
    };

    if !crate::test_util::root_has_trusted_owner() {
        assert!(bind_pair(&alias).unwrap_err().contains("untrusted user"));
        return;
    }
    let err = bind_pair(&alias).unwrap_err();
    assert!(err.contains("same socket entry"), "{err}");
    assert!(err.contains(first.to_str().unwrap()), "{err}");
    assert!(err.contains(alias.to_str().unwrap()), "{err}");

    assert!(!first.exists());
    drop(UnixListener::bind(&first).unwrap());
    let listeners = bind_pair(&other).unwrap();
    assert_eq!(listeners.len(), 2);
    for (listener, path) in &listeners {
        listener.set_nonblocking(true).unwrap();
        let _client = UnixStream::connect(path).unwrap();
        assert!(
            listener.accept().is_ok(),
            "{} did not reach its listener",
            path.display()
        );
    }
}

#[test]
fn socket_bind_rejects_unusable_addresses_before_mutation() {
    use std::os::unix::fs::MetadataExt as _;

    const CHILD: &str = "POSTMASTER_TEST_SOCKET_ADDRESSES";
    if std::env::var_os(CHILD).is_none() {
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "server::tests::socket_binding::socket_bind_rejects_unusable_addresses_before_mutation",
            ])
            .env(CHILD, "1")
            .status()
            .unwrap();
        assert!(status.success());
        return;
    }

    let dir = crate::test_util::temp_dir::TestDir::new_in("socket-address", Path::new("/tmp"));
    let stale = dir.join("old.sock");
    drop(UnixListener::bind(&stale).unwrap());
    let inode = fs::metadata(&stale).unwrap().ino();
    let fresh = dir.join("new/valid.sock");
    let long_parent = dir.join("x".repeat(108)).join("sub");
    let overlong = long_parent.join("long.sock");
    let directory_form = |suffix: &str| {
        let mut path = stale.as_os_str().to_owned();
        path.push(suffix);
        PathBuf::from(path)
    };
    let checks = [
        (directory_form("/"), "must end with a socket file name"),
        (directory_form("/."), "must end with a socket file name"),
        (overlong, "invalid socket address"),
    ];
    let results = checks.map(|(path, message)| {
        let error = binding::bind_configured(vec![(&fresh, None), (&path, None)]).err();
        (path, message, error)
    });
    for (path, expected, error) in &results {
        assert!(
            error.as_ref().is_some_and(|error| error.contains(expected)),
            "{}: {results:?}",
            path.display()
        );
    }
    assert_eq!(fs::metadata(&stale).unwrap().ino(), inode);
    assert!(!dir.join("new").exists());
    assert!(!long_parent.exists());

    if crate::test_util::root_has_trusted_owner() {
        fs::create_dir_all(&long_parent).unwrap();
        std::os::unix::fs::symlink(long_parent.parent().unwrap(), dir.join("alias")).unwrap();
        let short = dir.join("alias/sub/long.sock");
        let listeners = binding::bind_configured(vec![(&short, None)]).unwrap();
        let _client = UnixStream::connect(&short).unwrap();
        listeners[0].0.set_nonblocking(true).unwrap();
        assert!(listeners[0].0.accept().is_ok());
    }
}

#[test]
fn socket_bind_preserves_access_and_rolls_back_the_set() {
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};

    const CHILD: &str = "POSTMASTER_TEST_SOCKET_STARTUP";
    if std::env::var_os(CHILD).is_none() {
        let status = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "server::tests::socket_binding::socket_bind_preserves_access_and_rolls_back_the_set",
                ])
                .env(CHILD, "1")
                .status()
                .unwrap();
        assert!(status.success());
        return;
    }

    if !crate::test_util::root_has_trusted_owner() {
        return;
    }
    let privileged = rustix::process::geteuid().is_root();
    let peer = if privileged {
        Some(uid_of("nobody").unwrap())
    } else {
        None
    };
    for reverse in [false, true] {
        let dir = crate::test_util::temp_dir::TestDir::new_in("socket-order", Path::new("/tmp"));
        let base = dir.join("base");
        fs::create_dir(&base).unwrap();
        fs::set_permissions(&base, fs::Permissions::from_mode(0o750)).unwrap();
        let missing = base.join("new");
        std::os::unix::fs::symlink(&missing, dir.join("alias")).unwrap();
        let first = base.join("first.sock");
        let second = dir.join("alias/peer/second.sock");
        let mut endpoints = vec![(first.as_path(), Some(0)), (second.as_path(), peer)];
        if reverse {
            endpoints.reverse();
        }
        let listeners = binding::bind_configured(endpoints).unwrap();
        for (listener, path) in listeners {
            listener.set_nonblocking(true).unwrap();
            let _client = UnixStream::connect(path).unwrap();
            assert!(listener.accept().is_ok());
        }
        assert_eq!(fs::metadata(&base).unwrap().mode() & 0o777, 0o750);
        if let Some(peer) = peer {
            assert_eq!(fs::metadata(&missing).unwrap().mode() & 0o777, 0o711);
            let parent = fs::metadata(missing.join("peer")).unwrap();
            assert_eq!((parent.uid(), parent.mode() & 0o777), (peer, 0o500));
        }
    }

    let dir = crate::test_util::temp_dir::TestDir::new_in("socket-rollback", Path::new("/tmp"));
    let parent = dir.join("parent");
    fs::create_dir(&parent).unwrap();
    let stale = parent.join("saved.sock");
    drop(UnixListener::bind(&stale).unwrap());
    fs::set_permissions(&parent, fs::Permissions::from_mode(0o750)).unwrap();
    if let Some(peer) = peer {
        rustix::fs::chown(&parent, Some(rustix::fs::Uid::from_raw(peer)), None).unwrap();
    }
    let original = fs::metadata(&stale).unwrap();
    let metadata = fs::metadata(&parent).unwrap();
    let fresh = dir.join("new/live.sock");
    let later = dir.join("later/other.sock");
    let occupied = dir.join("occupied.sock");
    fs::write(&occupied, b"existing file").unwrap();
    let error = binding::bind_configured(vec![
        (&stale, peer),
        (&fresh, None),
        (&later, None),
        (&occupied, None),
    ])
    .unwrap_err();
    assert!(
        error.contains("refusing to replace a non-socket"),
        "{error}"
    );
    let restored = fs::metadata(&stale).unwrap();
    assert_eq!(
        (restored.dev(), restored.ino()),
        (original.dev(), original.ino())
    );
    let restored = fs::metadata(&parent).unwrap();
    assert_eq!(
        (restored.uid(), restored.gid(), restored.mode()),
        (metadata.uid(), metadata.gid(), metadata.mode()),
    );
    assert_eq!(fs::read_dir(&parent).unwrap().count(), 1);
    assert!(!dir.join("new").exists());
    assert!(!dir.join("later").exists());
    assert_eq!(fs::read(&occupied).unwrap(), b"existing file");

    let (mut pending, listeners) =
        binding::prepare_configured(vec![(&fresh, None), (&stale, peer)]).unwrap();
    assert_eq!(
        pending.fail_after_first_handoff().unwrap_err(),
        "socket directory handoff failed"
    );
    drop(listeners);
    drop(pending);
    let restored = fs::metadata(&stale).unwrap();
    assert_eq!(
        (restored.dev(), restored.ino()),
        (original.dev(), original.ino())
    );
    let restored = fs::metadata(&parent).unwrap();
    assert_eq!(
        (restored.uid(), restored.gid(), restored.mode()),
        (metadata.uid(), metadata.gid(), metadata.mode())
    );
    assert_eq!(fs::read_dir(&parent).unwrap().count(), 1);
    assert!(!dir.join("new").exists());
}
#[test]
fn socket_domains_are_checked_before_mutation_including_aliases() {
    let dir = crate::test_util::temp_dir::TestDir::new("socket-domains");
    let parent = dir.join("sockets");
    fs::create_dir(&parent).unwrap();
    std::os::unix::fs::symlink(&parent, dir.join("alias")).unwrap();
    fs::create_dir_all(dir.join("outside/sub")).unwrap();
    std::os::unix::fs::symlink(dir.join("outside"), parent.join("escape")).unwrap();
    for second in [
        parent.join("B.sock"),
        parent.join("nested/B.sock"),
        dir.join("alias/nested/B.sock"),
        parent.join("unused/../B.sock"),
        parent.join("escape/sub/B.sock"),
    ] {
        let first = parent.join("A.sock");
        let check = |first_uid, second_uid| {
            // The package sandbox can deny custody at / before this topology
            // check. Exercise the ownership graph independently of that check.
            let stat = |fd: &OwnedFd, _: &Path| rustix::fs::fstat(fd).map_err(|e| e.to_string());
            let domains = [
                binding::socket_domain(first.parent().unwrap(), first_uid, stat)?,
                binding::socket_domain(second.parent().unwrap(), second_uid, stat)?,
            ];
            binding::check_socket_domains(&domains)
        };
        assert!(
            check(1001, 1002)
                .unwrap_err()
                .contains("conflicting ownership")
        );
        assert_eq!(fs::read_dir(&parent).unwrap().count(), 1);
        check(1001, 1001).unwrap();
        check(0, 0).unwrap();
    }
}
