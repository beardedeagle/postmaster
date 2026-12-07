use super::*;
use crate::adapter::KeyNaming;

/// Test secret key hex — never use outside tests.
pub const TEST_SK_HEX: &str = "1111111111111111111111111111111111111111111111111111111111111111";

/// Build a test key ring with the test secret key under
/// `POSTMASTER_KEY` (for bundle adapter tests).
pub fn make_test_ring() -> KeyRing {
    let pairs = vec![(
        "POSTMASTER_KEY".to_string(),
        Zeroizing::new(TEST_SK_HEX.to_string()),
    )];
    KeyRing::from_pairs(pairs, &[KeyNaming::Bundle]).unwrap()
}
use std::io::Write;
use std::path::Path;

/// Shared with the `load` submodule's tests.
pub fn with_temp_keys(content: &str, f: impl FnOnce(&Path)) {
    use std::os::unix::fs::PermissionsExt;
    let dir = crate::test_util::temp_dir::TestDir::new("mod");
    let path = dir.join("fixture");
    {
        let mut f = std::fs::File::create(&path).unwrap();
        writeln!(f, "{}", content).unwrap();
    }
    // Match the owner-only permissions required by KeyRing::load.
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    f(&path);
    let _ = std::fs::remove_file(&path);
}

/// Shared with the `load` submodule's tests.
pub fn tdir(tag: &str) -> crate::test_util::temp_dir::TestDir {
    crate::test_util::temp_dir::TestDir::new(tag)
}

#[test]
fn malformed_dotenv_diagnostics_do_not_contain_values() {
    use sha2::Digest as _;
    let dir = tdir("redaction");
    let path = dir.join(".env");
    let ring = KeyRing(HashMap::new());
    for value in [
        "\"PRIVATE_SENTINEL",
        "\"PRIVATE_SENTINEL\" trailing",
        "\"PRIVATE_SENTINEL\\q\"",
        "\"PRIVATE_SENTINEL\nsecond",
    ] {
        std::fs::write(&path, format!("SECRET={value}\n")).unwrap();
        let entry = Entry {
            env_file: path.clone(),
            key: "SECRET".into(),
            env_file_sha256: vec![sha2::Sha256::digest(std::fs::read(&path).unwrap()).into()],
            peer_user: None,
            protocol: crate::cli::SocketProtocol::Raw,
        };
        let error = resolve(&entry, &ring, KeyNaming::Env).unwrap_err();
        assert!(!error.contains("PRIVATE_SENTINEL"));
        assert!(error.contains(path.to_str().unwrap()));
        for strict in [false, true] {
            let error = resolve_all(
                std::slice::from_ref(&path),
                &ring,
                false,
                strict,
                &|_| false,
                KeyNaming::Env,
            )
            .unwrap_err();
            assert!(!error.contains("PRIVATE_SENTINEL"));
            assert!(error.contains(path.to_str().unwrap()));
        }
    }
}

#[test]
fn daemon_authorizes_source_before_interpolation_or_decryption() {
    use sha2::Digest as _;
    let dir = tdir("authorized");
    let path = dir.join(".env");
    let (sk, pk) = ecies::utils::generate_keypair();
    let ring = KeyRing::from_pairs(
        [(
            "DOTENV_PRIVATE_KEY".into(),
            Zeroizing::new(format!(
                "{},{}",
                "11".repeat(32),
                hex::encode(sk.serialize())
            )),
        )],
        &[KeyNaming::Env],
    )
    .unwrap();
    let allowed = ecies::encrypt(&pk.serialize(), b"allowed").unwrap();
    let foreign = ecies::encrypt(&pk.serialize(), b"foreign").unwrap();
    let encoded = BASE64.encode(&allowed);
    let wrapped = encoded
        .as_bytes()
        .chunks(7)
        .map(|c| std::str::from_utf8(c).unwrap())
        .collect::<Vec<_>>()
        .join(" \n");
    std::fs::write(
        &path,
        format!("SECRET=discarded\nSOURCE='encrypted:{wrapped}'\nSECRET=${{SOURCE}}\n"),
    )
    .unwrap();
    let mut entry = Entry {
        env_file: path.clone(),
        key: "SECRET".into(),
        env_file_sha256: vec![sha2::Sha256::digest(std::fs::read(&path).unwrap()).into()],
        peer_user: None,
        protocol: crate::cli::SocketProtocol::Raw,
    };
    assert_eq!(
        &*resolve(&entry, &ring, KeyNaming::Env).unwrap(),
        b"allowed"
    );
    // Both authentic foreign ciphertext and plaintext substitutions are unauthorized.
    for raw in [
        format!("SECRET='encrypted:{}'\n", BASE64.encode(&foreign)),
        "SECRET=${PATH}\n".into(),
        "SECRET=chosen\n".into(),
    ] {
        std::fs::write(&path, raw).unwrap();
        assert!(
            resolve(&entry, &ring, KeyNaming::Env)
                .unwrap_err()
                .contains("not authorized")
        );
    }
    entry
        .env_file_sha256
        .push(sha2::Sha256::digest(std::fs::read(&path).unwrap()).into());
    assert_eq!(&*resolve(&entry, &ring, KeyNaming::Env).unwrap(), b"chosen");
    entry.env_file_sha256.clear();
    assert!(
        resolve(&entry, &ring, KeyNaming::Env)
            .unwrap_err()
            .contains("not authorized")
    );
}

#[test]
fn resolve_plaintext_passthrough_with_empty_ring() {
    use sha2::Digest as _;
    // Create a real .env file with a plaintext value (simulating --plain)
    let env_dir = crate::test_util::temp_dir::TestDir::new("mod");
    let env_path = env_dir.join("fixture");
    {
        let mut f = std::fs::File::create(&env_path).unwrap();
        writeln!(f, "PLAIN=hello-world").unwrap();
    }

    let entry = Entry {
        env_file: env_path.clone(),
        key: "PLAIN".to_string(),
        env_file_sha256: vec![sha2::Sha256::digest(std::fs::read(&env_path).unwrap()).into()],
        peer_user: None,
        protocol: crate::cli::SocketProtocol::Raw,
    };
    // Ring can be empty for plaintext path
    let ring = KeyRing(HashMap::new());
    let result = resolve(&entry, &ring, KeyNaming::Env).unwrap();
    assert_eq!(&*result, b"hello-world");

    let _ = std::fs::remove_file(&env_path);
}

#[test]
fn from_pairs_filters_and_rotates() {
    for ignored in ["UNRELATED", "POSTMASTER_KEY"] {
        let ring = KeyRing::from_pairs(
            [
                (ignored.to_string(), Zeroizing::new("x".to_string())),
                (ignored.to_string(), Zeroizing::new("y".to_string())),
                (
                    "DOTENV_PRIVATE_KEY_PRODUCTION".to_string(),
                    Zeroizing::new(format!("{},{}", "22".repeat(32), "33".repeat(32))),
                ),
            ],
            &[KeyNaming::Env],
        )
        .unwrap();
        assert_eq!(ring.0.len(), 1);
        let keys = &ring.0["DOTENV_PRIVATE_KEY_PRODUCTION"];
        assert_eq!(keys.len(), 2);
        assert_eq!(&*keys[0], &[0x22; 32]);
        assert_eq!(&*keys[1], &[0x33; 32]);
    }
}

#[test]
fn from_pairs_rejects_duplicate_key_variables() {
    for name in [
        "DOTENV_PRIVATE_KEY",
        "DOTENV_PRIVATE_KEY_PRODUCTION",
        "POSTMASTER_KEY",
        "POSTMASTER_KEY_PRODUCTION",
    ] {
        for second in ["22", "33"] {
            let error = KeyRing::from_pairs(
                [
                    (name.to_string(), Zeroizing::new("22".repeat(32))),
                    (name.to_string(), Zeroizing::new(second.repeat(32))),
                ],
                &[KeyNaming::Env, KeyNaming::Bundle],
            )
            .unwrap_err();
            assert_eq!(error, format!("{name}: duplicate key variable"));
        }
    }
}

#[test]
fn from_pairs_admits_exactly_the_required_namings() {
    // The bundle-ring gap fix: a config requiring both adapters must
    // get both prefix families in the ring, and nothing else.
    let pairs = || {
        [
            (
                "DOTENV_PRIVATE_KEY".to_string(),
                Zeroizing::new("22".repeat(32)),
            ),
            (
                "POSTMASTER_KEY".to_string(),
                Zeroizing::new("33".repeat(32)),
            ),
            ("UNRELATED".to_string(), Zeroizing::new("44".repeat(32))),
        ]
    };

    let both = KeyRing::from_pairs(pairs(), &[KeyNaming::Env, KeyNaming::Bundle]).unwrap();
    assert!(both.candidates("DOTENV_PRIVATE_KEY").is_some());
    assert!(both.candidates("POSTMASTER_KEY").is_some());
    assert_eq!(both.0.len(), 2, "UNRELATED must be dropped");

    // Least privilege: a naming the config does not require is NOT
    // admitted, even when the source provides it.
    let env_only = KeyRing::from_pairs(pairs(), &[KeyNaming::Env]).unwrap();
    assert!(env_only.candidates("DOTENV_PRIVATE_KEY").is_some());
    assert!(env_only.candidates("POSTMASTER_KEY").is_none());

    // A bundle-only requirement with only Env material present fails
    // closed with the adapter's own empty message.
    let err = KeyRing::from_pairs(
        [(
            "DOTENV_PRIVATE_KEY".to_string(),
            Zeroizing::new("22".repeat(32)),
        )],
        &[KeyNaming::Bundle],
    )
    .unwrap_err();
    assert_eq!(err, KeyNaming::Bundle.empty_error());
}

#[test]
fn from_pairs_empty_is_error() {
    assert!(
        KeyRing::from_pairs(
            [("A".to_string(), Zeroizing::new("b".to_string()))],
            &[KeyNaming::Env]
        )
        .is_err()
    );
}

#[test]
fn is_ident_rules() {
    assert!(is_ident("DATABASE_URL") && is_ident("_x9"));
    assert!(!is_ident("9x") && !is_ident("a-b") && !is_ident("") && !is_ident("a b"));
}

#[test]
fn resolve_all_precedence() {
    let d = tdir("prec");
    std::fs::write(
        d.join(".env"),
        "A=first\nB=one\nB=two\nDOTENV_PUBLIC_KEY=zz\n",
    )
    .unwrap();
    std::fs::write(d.join(".env.local"), "A=second\nC=three\n").unwrap();
    let files = [d.join(".env"), d.join(".env.local")];
    let ring = KeyRing(HashMap::new());

    // default: first file wins; within a file last assignment wins;
    // process-env presence suppresses; DOTENV_* filtered.
    let out = resolve_all(&files, &ring, false, true, &|k| k == "C", KeyNaming::Env).unwrap();
    let got: Vec<(&str, &[u8])> = out
        .resolved
        .iter()
        .map(|(k, v)| (k.as_str(), &v[..]))
        .collect();
    assert_eq!(
        got,
        vec![("A", b"first".as_slice()), ("B", b"two".as_slice())]
    );

    // overload: later file wins, env presence ignored.
    let out = resolve_all(&files, &ring, true, true, &|k| k == "C", KeyNaming::Env).unwrap();
    let got: Vec<(&str, &[u8])> = out
        .resolved
        .iter()
        .map(|(k, v)| (k.as_str(), &v[..]))
        .collect();
    assert_eq!(
        got,
        vec![
            ("A", b"second".as_slice()),
            ("B", b"two".as_slice()),
            ("C", b"three".as_slice())
        ]
    );
}

#[test]
fn resolve_all_rejects_non_identifier() {
    // dotenvy rejects keys starting with `-` or digit during parsing, but accepts `.`
    // in subsequent characters (e.g., BAD.KEY=x parses fine). Our is_ident check rejects
    // `.` in all positions, so a dotted key exercises the rejection branch in resolve_all.
    let d = tdir("ident");
    std::fs::write(d.join(".env"), "BAD.KEY=x\n").unwrap();
    let ring = KeyRing(HashMap::new());
    let e = resolve_all(
        &[d.join(".env")],
        &ring,
        false,
        true,
        &|_| false,
        KeyNaming::Env,
    )
    .unwrap_err();
    assert!(e.contains("non-identifier"), "{e}");
}

#[test]
fn resolve_all_strict_fails_on_undecryptable() {
    let d = tdir("strict");
    std::fs::write(d.join(".env"), "A=encrypted:!!!notbase64\n").unwrap();
    let ring = KeyRing(HashMap::new());
    assert!(
        resolve_all(
            &[d.join(".env")],
            &ring,
            false,
            true,
            &|_| false,
            KeyNaming::Env
        )
        .is_err()
    );
    // Non-strict: skipped, not served wrong — and the skip is recorded so
    // --verify-keys can fail closed on it.
    let out = resolve_all(
        &[d.join(".env")],
        &ring,
        false,
        false,
        &|_| false,
        KeyNaming::Env,
    )
    .unwrap();
    assert!(out.resolved.is_empty());
    assert_eq!(out.failed.len(), 1);
    assert_eq!(out.failed[0].0, "A");
}

#[test]
fn keyring_debug_redacts_key_material() {
    // A derived Debug would print every 32-byte key verbatim (Zeroizing's Debug
    // passes through to the inner value). Names only.
    let ring = KeyRing::from_pairs(
        [(
            "DOTENV_PRIVATE_KEY".to_string(),
            Zeroizing::new("11".repeat(32)),
        )],
        &[KeyNaming::Env],
    )
    .unwrap();
    let dbg = format!("{ring:?}");
    assert!(dbg.contains("DOTENV_PRIVATE_KEY"));
    assert!(
        !dbg.contains("17, 17"),
        "debug output must not contain raw key bytes: {dbg}"
    );
}

#[test]
fn resolution_debug_redacts_plaintext() {
    // Debug output must expose names without decrypted values.
    let r = Resolution {
        resolved: vec![(
            "MY_SECRET".to_string(),
            Zeroizing::new(b"super-secret-plaintext".to_vec()),
        )],
        failed: vec![("OTHER".to_string(), "decrypt failed".to_string())],
    };
    let dbg = format!("{r:?}");
    assert!(dbg.contains("MY_SECRET"));
    assert!(dbg.contains("OTHER"));
    assert!(
        !dbg.contains("super-secret"),
        "debug output must not contain plaintext: {dbg}"
    );
}

#[test]
fn from_pairs_uses_the_exact_key_var_predicate() {
    // Reject prefix lookalikes consistently across file and environment sources.
    let ring = KeyRing::from_pairs(
        [
            (
                "DOTENV_PRIVATE_KEYFOO".to_string(),
                Zeroizing::new("22".repeat(32)),
            ),
            (
                "DOTENV_PRIVATE_KEY".to_string(),
                Zeroizing::new("33".repeat(32)),
            ),
        ],
        &[KeyNaming::Env],
    )
    .unwrap();
    assert!(ring.candidates("DOTENV_PRIVATE_KEY").is_some());
    assert!(ring.candidates("DOTENV_PRIVATE_KEYFOO").is_none());
}

#[test]
fn resolve_all_refuses_symlinked_env_file() {
    // A symlink at a configured .env path must fail before reading its target.
    let d = tdir("symlink");
    std::fs::write(d.join(".env.real"), "A=plain\n").unwrap();
    std::os::unix::fs::symlink(d.join(".env.real"), d.join(".env")).unwrap();
    let ring = KeyRing(HashMap::new());
    let err = resolve_all(
        &[d.join(".env")],
        &ring,
        false,
        true,
        &|_| false,
        KeyNaming::Env,
    )
    .unwrap_err();
    assert!(err.contains("symlink"), "{err}");
}

#[test]
fn decrypt_value_fails_closed_on_bad_base64_and_missing_ring_entry() {
    // decrypt_value's two fail-closed legs, exercised directly (the resolve paths
    // reach them only indirectly).
    let env_file = Path::new(".env");
    let ring = KeyRing(HashMap::new());

    // Malformed base64 after the encrypted: prefix → parse error
    // naming the file and key, never a decrypt attempt.
    let err = decrypt_value(
        env_file,
        "KEY",
        "encrypted:!!!not-base64",
        &ring,
        KeyNaming::Env,
    )
    .unwrap_err();
    assert!(err.contains("KEY is not valid base64"), "{err}");

    // Well-formed base64 but the ring lacks the file's mapped key
    // variable → missing-entry error.
    let b64 = BASE64.encode(b"well-formed");
    let raw = format!("encrypted:{b64}");
    let err = decrypt_value(env_file, "KEY", &raw, &ring, KeyNaming::Env).unwrap_err();
    assert!(
        err.contains("key ring has no DOTENV_PRIVATE_KEY entry"),
        "{err}"
    );
}
