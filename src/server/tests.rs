use std::fs;
use std::io::{Read as _, Write as _};
use std::net::Shutdown;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use zeroize::Zeroizing;

#[cfg(target_os = "linux")]
use super::activation::validate_inherited_socket;
use super::credentials::MAX_READ_BYTES;
#[cfg(not(target_os = "macos"))]
use super::process::{verified_id_binary, verify_id_candidate};
use super::protocol::{FRAME_HEADER_BYTES, FRAME_MAGIC, IO_TIMEOUT, read_fetch, write_credential};
use super::*;
use crate::config::{Entry, SocketProtocol};

mod socket_binding;

#[test]
fn fetch_bytes_roundtrip_and_empty_fails_closed() {
    let dir = crate::test_util::temp_dir::TestDir::new("server");
    let sock = dir.join("t.sock");
    let listener = UnixListener::bind(&sock).unwrap();
    let t = thread::spawn(move || {
        for (i, conn) in listener.incoming().take(2).enumerate() {
            let mut s = conn.unwrap();
            if i == 0 {
                s.write_all(b"sekrit").unwrap();
            }
            let _ = s.shutdown(Shutdown::Both);
        }
    });
    assert_eq!(&*fetch_bytes(&sock).unwrap(), b"sekrit");
    assert!(fetch_bytes(&sock).unwrap_err().contains("zero bytes"));
    t.join().unwrap();
}

fn fetch_wire(bytes: &[u8], protocol: SocketProtocol) -> Result<Zeroizing<Vec<u8>>, String> {
    let dir = crate::test_util::temp_dir::TestDir::new("frame");
    let sock = dir.join("credential.sock");
    let listener = UnixListener::bind(&sock).map_err(|e| e.to_string())?;
    let bytes = bytes.to_vec();
    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let _ = stream.write_all(&bytes);
    });
    let response =
        fetch_bytes_with_options(&sock, protocol, Some(rustix::process::geteuid().as_raw()));
    server
        .join()
        .map_err(|_| "mock credential server panicked")?;
    response
}

#[test]
fn framed_fetch_is_binary_exact_and_raw_remains_unframed() {
    let payload = b"a\0b\xff";
    let mut framed = Vec::new();
    write_credential(&mut framed, payload, SocketProtocol::Framed).unwrap();
    assert_eq!(&framed[..FRAME_HEADER_BYTES], b"PMCR\0\0\0\x01\0\0\0\x04");
    assert_eq!(
        &*fetch_wire(&framed, SocketProtocol::Framed).unwrap(),
        payload
    );
    let mut raw = Vec::new();
    write_credential(&mut raw, payload, SocketProtocol::Raw).unwrap();
    assert_eq!(raw, payload);
    assert_eq!(&*fetch_wire(&raw, SocketProtocol::Raw).unwrap(), payload);
}

#[test]
fn framed_payload_cap_does_not_include_its_header() {
    let payload = vec![0x5a; MAX_READ_BYTES as usize];
    let mut frame = Vec::with_capacity(FRAME_HEADER_BYTES + payload.len());
    write_credential(&mut frame, &payload, SocketProtocol::Framed).unwrap();
    let received = fetch_wire(&frame, SocketProtocol::Framed).unwrap();
    assert_eq!(&*received, &payload);
}

#[test]
fn framed_fetch_rejects_incomplete_invalid_and_extra_data() {
    let frame = b"PMCR\0\0\0\x01\0\0\0\x03a\0b";
    for length in 0..FRAME_HEADER_BYTES {
        assert!(
            fetch_wire(&frame[..length], SocketProtocol::Framed)
                .unwrap_err()
                .contains("truncated credential frame header")
        );
    }
    for length in FRAME_HEADER_BYTES..frame.len() {
        assert!(
            fetch_wire(&frame[..length], SocketProtocol::Framed)
                .unwrap_err()
                .contains("truncated credential frame payload")
        );
    }
    let mut invalid = frame.to_vec();
    invalid[7] = 2;
    assert!(
        fetch_wire(&invalid, SocketProtocol::Framed)
            .unwrap_err()
            .contains("magic/version")
    );
    invalid = frame.to_vec();
    invalid.push(0);
    assert!(
        fetch_wire(&invalid, SocketProtocol::Framed)
            .unwrap_err()
            .contains("extra bytes")
    );
    for length in [0, MAX_READ_BYTES as u32 + 1, u32::MAX] {
        let mut header = frame[..FRAME_HEADER_BYTES].to_vec();
        header[FRAME_MAGIC.len()..].copy_from_slice(&length.to_be_bytes());
        assert!(
            fetch_wire(&header, SocketProtocol::Framed)
                .unwrap_err()
                .contains("1..=16 MiB")
        );
    }
}

#[test]
fn framed_fetch_checks_server_uid_before_reading() {
    let dir = crate::test_util::temp_dir::TestDir::new("frame-uid");
    let sock = dir.join("credential.sock");
    let listener = UnixListener::bind(&sock).unwrap();
    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut bytes = [0_u8; 1];
        assert_eq!(stream.read(&mut bytes).unwrap(), 0);
    });
    let start = Instant::now();
    let wrong_uid = rustix::process::geteuid().as_raw() ^ 1;
    let error =
        fetch_bytes_with_options(&sock, SocketProtocol::Framed, Some(wrong_uid)).unwrap_err();
    assert!(error.contains("does not match expected uid"), "{error}");
    assert!(start.elapsed() < IO_TIMEOUT);
    server.join().unwrap();
    assert!(
        fetch_bytes_with_options(&sock, SocketProtocol::Framed, None)
            .unwrap_err()
            .contains("requires an expected server uid")
    );
}

#[test]
fn framed_fetch_uses_one_deadline_for_header_and_payload() {
    let (mut client, mut server) = UnixStream::pair().unwrap();
    let writer = thread::spawn(move || {
        server.write_all(b"PMCR\0\0\0\x01\0\0\x01\0").unwrap();
        while server.write_all(b"x").is_ok() {
            thread::sleep(Duration::from_millis(10));
        }
    });
    let start = Instant::now();
    let error = read_fetch(
        &mut client,
        Path::new("/test.sock"),
        start + Duration::from_millis(100),
        SocketProtocol::Framed,
    )
    .unwrap_err();
    assert!(error.contains("timed out"), "{error}");
    assert!(start.elapsed() < Duration::from_secs(2));
    drop(client);
    writer.join().unwrap();
}

#[test]
fn fetch_deadline_rejects_a_slow_partial_response() {
    let (mut client, mut server) = UnixStream::pair().unwrap();
    let writer = thread::spawn(move || {
        while server.write_all(b"x").is_ok() {
            thread::sleep(Duration::from_millis(10));
        }
    });
    let start = Instant::now();
    assert!(
        read_fetch(
            &mut client,
            Path::new("/test.sock"),
            start + Duration::from_millis(100),
            SocketProtocol::Raw,
        )
        .is_err()
    );
    assert!(start.elapsed() < Duration::from_secs(2));
    drop(client);
    writer.join().unwrap();
}

#[test]
fn regular_reads_reject_special_files_and_preserve_config_aliases() {
    let dir = crate::test_util::temp_dir::TestDir::new("regular-read");
    let fifo = dir.join("fifo");
    assert!(
        std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .unwrap()
            .success()
    );
    assert!(
        read_regular_capped(&fifo, rustix::fs::OFlags::empty())
            .unwrap_err()
            .contains("not a regular file")
    );
    assert!(read_regular_capped(&dir, rustix::fs::OFlags::empty()).is_err());
    fs::write(dir.join("config"), b"{}").unwrap();
    std::os::unix::fs::symlink("config", dir.join("alias")).unwrap();
    assert_eq!(
        &*read_regular_capped(&dir.join("alias"), rustix::fs::OFlags::empty()).unwrap(),
        b"{}"
    );
    assert!(read_regular_capped(&dir.join("alias"), rustix::fs::OFlags::NOFOLLOW).is_err());
}

#[test]
fn peer_user_is_never_an_id_option() {
    for name in ["", "-r", "--help"] {
        assert!(uid_of(name).unwrap_err().contains("expected a user name"));
    }
}

#[test]
#[cfg(target_os = "linux")]
fn inherited_fds_must_be_open_listening_stream_sockets() {
    use std::os::fd::AsRawFd as _;
    assert!(validate_inherited_socket(-1).is_err());
    let dir = crate::test_util::temp_dir::TestDir::new("inherited-socket");
    let file = fs::File::create(dir.join("regular")).unwrap();
    assert!(validate_inherited_socket(file.as_raw_fd()).is_err());
    let (stream, _peer) = UnixStream::pair().unwrap();
    assert!(validate_inherited_socket(stream.as_raw_fd()).is_err());
    let tcp = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
    assert!(validate_inherited_socket(tcp.as_raw_fd()).is_err());
    let listener = UnixListener::bind(dir.join("listener.sock")).unwrap();
    validate_inherited_socket(listener.as_raw_fd()).unwrap();
}

#[test]
#[cfg(not(target_os = "macos"))]
fn verify_id_candidate_rejects_untrusted_file() {
    // A user-owned, group/other-writable file must fail: non-root
    // runs trip the root-ownership check, root runs trip the
    // write-bits check — either way the file is refused.
    use std::os::unix::fs::PermissionsExt;
    let fixture = crate::test_util::temp_dir::TestDir::new("server");
    let path = fixture.join("fixture");
    fs::write(&path, b"fake id").unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o666)).unwrap();
    let p = path.to_str().unwrap().to_string();

    let err = verify_id_candidate(&p).unwrap_err();

    let _ = fs::remove_file(&path);
    if crate::test_util::root_has_trusted_owner() {
        assert!(
            err.contains("owned by uid") || err.contains("writable"),
            "{err}"
        );
    } else {
        assert_eq!(err, "/: directory path is owned by an untrusted user");
    }
}

#[test]
#[cfg(not(target_os = "macos"))]
fn verified_id_binary_uses_system_paths_or_fails_closed() {
    let paths = ["/usr/bin/id", "/bin/id", "/run/current-system/sw/bin/id"];
    let available = paths.iter().any(|p| Path::new(p).try_exists().unwrap());
    let result = verified_id_binary();
    if available && crate::test_util::root_has_trusted_owner() {
        assert!(result.unwrap().is_absolute());
    } else {
        let err = result.unwrap_err();
        assert!(err.starts_with("no trustworthy `id` binary found"), "{err}");
        assert!(err.contains("refusing PATH resolution"), "{err}");
        for path in paths {
            assert!(err.contains(path), "{err}");
        }
    }
}

#[test]
#[cfg(target_os = "linux")]
fn id_lookup_accepts_trusted_nix_style_aliases() {
    use std::os::unix::fs::PermissionsExt as _;
    if !rustix::process::geteuid().is_root() {
        return;
    }
    let dir = crate::test_util::temp_dir::TestDir::new("id-alias");
    let target = dir.join("store/bin");
    fs::create_dir_all(&target).unwrap();
    fs::copy(verified_id_binary().unwrap(), target.join("id")).unwrap();
    fs::set_permissions(target.join("id"), fs::Permissions::from_mode(0o755)).unwrap();
    fs::create_dir(dir.join("current-system")).unwrap();
    std::os::unix::fs::symlink(dir.join("store"), dir.join("current-system/sw")).unwrap();
    std::os::unix::fs::symlink("id", target.join("id-link")).unwrap();
    let alias = dir.join("current-system/sw/bin/id-link");
    let verified = verify_id_candidate(alias.to_str().unwrap()).unwrap();
    assert_eq!(verified, target.join("id"));
    fs::remove_file(target.join("id-link")).unwrap();
    let out = std::process::Command::new(&verified)
        .arg("-u")
        .output()
        .unwrap();
    assert!(out.status.success());
    assert_eq!(out.stdout, b"0\n");
    fs::set_permissions(&verified, fs::Permissions::from_mode(0o775)).unwrap();
    assert!(
        verify_id_candidate(verified.to_str().unwrap())
            .unwrap_err()
            .contains("writable")
    );
}

#[test]
fn preflight_rejects_empty_resolved_value() {
    // Zero bytes means refusal on the wire, so an empty value must fail at startup,
    // not at first fetch.
    let dir = crate::test_util::temp_dir::TestDir::new("server");
    let env_file = dir.join(".env");
    fs::write(&env_file, "KEY=\n").unwrap();
    let mut credentials = std::collections::HashMap::new();
    credentials.insert(
        PathBuf::from("/run/postmaster-credd/svc/KEY.sock"),
        Entry {
            env_file,
            key: "KEY".to_string(),
            env_file_sha256: vec![{
                use sha2::Digest as _;
                sha2::Sha256::digest(b"KEY=\n").into()
            }],
            peer_user: None,
            protocol: SocketProtocol::Raw,
        },
    );
    let cfg = Config {
        keys: KeysSource::File(dir.join(".env.keys")),
        credentials,
    };
    let ring = KeyRing::from_pairs(
        [(
            "DOTENV_PRIVATE_KEY".to_string(),
            Zeroizing::new("11".repeat(32)),
        )],
        &[KeyNaming::Env],
    )
    .unwrap();
    let err = preflight_credentials(&cfg, &ring).unwrap_err();
    assert!(err.contains("empty value"), "{err}");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn validate_absolute_paths_rejects_relative() {
    // Socket and keys paths must be absolute.
    let mut credentials = std::collections::HashMap::new();
    credentials.insert(
        PathBuf::from("relative/key.sock"),
        Entry {
            env_file: PathBuf::from("/x/.env"),
            key: "K".to_string(),
            env_file_sha256: Vec::new(),
            peer_user: None,
            protocol: SocketProtocol::Raw,
        },
    );
    let cfg = Config {
        keys: KeysSource::File(PathBuf::from("/abs/.env.keys")),
        credentials,
    };
    let err = validate_absolute_paths(&cfg).unwrap_err();
    assert!(err.contains("absolute"), "{err}");

    // The keys-file leg: a relative keys path is caught too.
    let cfg2 = Config {
        keys: KeysSource::File(PathBuf::from("rel/.env.keys")),
        credentials: std::collections::HashMap::new(),
    };
    let err = validate_absolute_paths(&cfg2).unwrap_err();
    assert!(err.contains("absolute"), "{err}");
}

#[test]
fn read_capped_passes_at_cap_and_fails_over_cap() {
    // Accept the exact cap; reject excess bytes rather than serving a truncated secret.
    let at_cap = std::io::repeat(0x41).take(MAX_READ_BYTES);
    let got = read_capped(at_cap, Path::new("/test")).unwrap();
    assert_eq!(got.len() as u64, MAX_READ_BYTES);
    assert!(got.iter().all(|b| *b == 0x41));

    let over_cap = std::io::repeat(0x41).take(MAX_READ_BYTES + 1);
    let err = read_capped(over_cap, Path::new("/test")).unwrap_err();
    assert!(err.contains("size cap"), "{err}");
}
