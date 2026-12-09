#![allow(clippy::unwrap_used, clippy::panic, missing_docs)]

#[path = "../src/test_util/temp_dir.rs"]
mod temp_dir;

use std::path::{Path, PathBuf};
use std::process::Command;

use postmaster::exec_config::{CredentialSocket, ExecConfig, KeySourceSpec};

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).to_path_buf()
}

fn fixture(path: &str) -> PathBuf {
    repo_root().join(path)
}

fn tmpdir(tag: &str) -> temp_dir::TestDir {
    temp_dir::TestDir::new(tag)
}

fn run_check(config: &Path) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_postmaster"))
        .args(["exec", "--config"])
        .arg(config)
        .arg("--check")
        .output()
        .unwrap()
}

#[test]
fn docs_exec_schema_is_valid_json() {
    let raw = std::fs::read(fixture("docs/schema/exec.schema.json")).unwrap();
    let schema: serde_json::Value = serde_json::from_slice(&raw).unwrap();
    assert_eq!(
        schema.get("$schema").and_then(serde_json::Value::as_str),
        Some("https://json-schema.org/draft/2020-12/schema")
    );
    assert!(schema.get("$defs").is_some());
}

#[test]
fn docs_exec_examples_parse_and_validate() {
    let mut found = false;
    for entry in std::fs::read_dir(fixture("docs/examples")).unwrap() {
        let entry = entry.unwrap();
        let name = entry.file_name();
        let name = name.as_encoded_bytes();
        if !name.starts_with(b"exec-") || !name.ends_with(b".json") {
            continue;
        }
        let path = entry.path();
        let example = path.display();
        let raw = std::fs::read(&path).unwrap_or_else(|e| panic!("{example}: {e}"));
        let cfg: ExecConfig = serde_json::from_slice(&raw).unwrap_or_else(|e| {
            panic!("{example}: failed to parse as ExecConfig: {e}");
        });
        cfg.validate_shape()
            .unwrap_or_else(|e| panic!("{example}: failed validate_shape: {e}"));
        found = true;
    }
    assert!(found, "no docs/examples/exec-*.json fixtures found");
}

#[test]
fn exec_check_accepts_valid_shape_without_secret_state() {
    let out = run_check(&fixture("docs/examples/exec-env.json"));
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn exec_check_limits_watchdog_to_local_projection() {
    let dir = tmpdir("watchdog-config");
    let config = dir.join("exec.json");
    let socket = "/run/postmaster/watchdog.sock";
    for (mut value, allowed) in [
        (
            serde_json::json!({
                "mode": "files", "keys": [{"file": "keys"}], "env_files": [".env"],
                "secrets_dir": "/run/secrets", "watchdog_socket": socket
            }),
            true,
        ),
        (
            serde_json::json!({
                "mode": "credentials", "credential_keys": ["DB"], "secrets_dir": "/run/secrets",
                "sockets": {"DB": {"path": "/run/db.sock", "protocol": "raw", "server_uid": 0}},
                "watchdog_socket": socket
            }),
            true,
        ),
        (
            serde_json::json!({
                "mode": "env", "keys": [{"file": "keys"}], "env_files": [".env"],
                "watchdog_socket": socket
            }),
            false,
        ),
        (
            serde_json::json!({
                "mode": "credentials", "credential_keys": ["DB"], "watchdog_socket": socket
            }),
            false,
        ),
    ] {
        if allowed && cfg!(target_os = "macos") {
            value["verify_ramdisk"] = serde_json::json!("/run");
        }
        std::fs::write(&config, value.to_string()).unwrap();
        let out = run_check(&config);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.success(), allowed, "{value}: {stderr}");
        if !allowed {
            assert!(stderr.contains("does not use watchdog_socket"), "{stderr}");
        }
    }
}

#[test]
fn exec_check_validates_watchdog_storage_paths_without_opening_them() {
    let dir = tmpdir("watchdog-storage");
    let config = dir.join("exec.json");
    let mut value = serde_json::json!({
        "mode": "credentials", "credential_keys": ["DB"],
        "sockets": {"DB": {"path": dir.join("input.sock"), "protocol": "raw", "server_uid": 0}},
        "watchdog_socket": dir.join("watchdog.sock"),
        "secrets_dir": dir.join("ram/secrets")
    });
    let mut cases = vec![("secrets_dir", serde_json::json!("relative"), "secrets_dir")];
    if cfg!(target_os = "macos") {
        value["verify_ramdisk"] = serde_json::json!(dir.join("ram"));
        cases.extend([
            ("verify_ramdisk", serde_json::Value::Null, "verify_ramdisk"),
            (
                "verify_ramdisk",
                serde_json::json!("relative"),
                "verify_ramdisk",
            ),
        ]);
    }
    for (field, invalid, expected) in cases {
        let mut invalid_config = value.clone();
        invalid_config[field] = invalid;
        std::fs::write(&config, invalid_config.to_string()).unwrap();
        let out = run_check(&config);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(!out.status.success(), "accepted {invalid_config}");
        assert!(stderr.contains(expected), "{stderr}");
    }
    std::fs::write(&config, value.to_string()).unwrap();
    let out = run_check(&config);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    let mut files = serde_json::json!({
        "mode": "files", "keys": ["environment"], "env_files": [".env"],
        "watchdog_socket": "/run/watchdog.sock",
        "secrets_dir": "relative", "verify_ramdisk": "/run"
    });
    std::fs::write(&config, files.to_string()).unwrap();
    let out = run_check(&config);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("absolute secrets_dir"));
    files["secrets_dir"] = serde_json::json!("/run/secrets");
    std::fs::write(&config, files.to_string()).unwrap();
    assert!(run_check(&config).status.success());
}

#[test]
fn exec_check_rejects_invalid_watchdog_socket_paths() {
    let dir = tmpdir("watchdog-path");
    let config = dir.join("exec.json");
    let long_path = format!("/{}.sock", "a".repeat(128));
    let limit = if cfg!(target_os = "macos") { 103 } else { 107 };
    let max_length = format!("/{}", "é".repeat((limit - 1) / 2));
    let too_many_bytes = format!("{max_length}é");
    for path in [
        "",
        "watchdog.sock",
        "/",
        "/run/",
        "/run/.",
        "/run/..",
        "/run/wd\0.sock",
        &long_path,
        &too_many_bytes,
    ] {
        let value = serde_json::json!({
            "mode": "files", "keys": [{"file": "keys"}], "env_files": [".env"],
            "secrets_dir": "/run/secrets", "watchdog_socket": path
        });
        std::fs::write(&config, value.to_string()).unwrap();
        let out = run_check(&config);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(!out.status.success(), "accepted {path:?}");
        assert!(stderr.contains("watchdog_socket"), "{path:?}: {stderr}");
    }
    let valid = serde_json::json!({
        "mode": "files", "keys": [{"file": "keys"}], "env_files": [".env"],
        "secrets_dir": "/run/secrets", "verify_ramdisk": "/run", "watchdog_socket": max_length
    });
    std::fs::write(&config, valid.to_string()).unwrap();
    let out = run_check(&config);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn exec_check_rejects_unknown_future_fields() {
    let d = tmpdir("unknown");
    let cfg = d.join("exec.json");
    std::fs::write(
        &cfg,
        r#"{"mode":"credentials","credential_keys":["DB_URL"],"adapter":"env"}"#,
    )
    .unwrap();

    let out = run_check(&cfg);

    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("unknown field"), "stderr: {stderr}");
}

#[test]
fn exec_check_rejects_structurally_incomplete_credentials_fetch_config() {
    let d = tmpdir("missing-socket");
    let cfg = d.join("exec.json");
    std::fs::write(
        &cfg,
        r#"{
          "mode": "credentials",
          "credential_keys": ["DB_URL", "REDIS_URL"],
          "secrets_dir": "/private/var/run/postmaster/myapp",
          "sockets": {
            "DB_URL": {"path":"/private/var/run/postmaster-credd/myapp/DB_URL.sock", "protocol":"raw", "server_uid":0}
          }
        }"#,
    )
    .unwrap();

    let out = run_check(&cfg);

    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("REDIS_URL: no socket mapped"),
        "stderr: {stderr}"
    );
}

#[test]
fn exec_check_validates_credential_socket_addresses_without_connecting() {
    let dir = tmpdir("credential-socket-address");
    let config = dir.join("exec.json");
    let overlong = "é".repeat(65);
    for (path, valid) in [
        ("db.sock", true),
        ("/run/postmaster/db.sock", true),
        ("", false),
        (".", false),
        ("..", false),
        ("/run/db.sock/", false),
        ("db.sock/.", false),
        ("/run/..", false),
        ("db\0.sock", false),
        (overlong.as_str(), false),
    ] {
        let value = serde_json::json!({
            "mode": "credentials", "credential_keys": ["DB"], "secrets_dir": "/unused",
            "sockets": {"DB": {"path": path, "protocol": "raw", "server_uid": 0}}
        });
        std::fs::write(&config, value.to_string()).unwrap();
        let out = run_check(&config);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.success(), valid, "{path:?}: {stderr}");
        if !valid {
            assert!(
                stderr.contains("DB:") && stderr.contains("socket"),
                "{stderr}"
            );
        }
    }
}

#[test]
fn exec_check_rejects_store_path_private_key_source_without_reading_it() {
    let d = tmpdir("store-key");
    let cfg = d.join("exec.json");
    let cases: Vec<(String, bool)> =
        serde_json::from_str(include_str!("fixtures/key-file-paths.json")).unwrap();
    for (path, in_store) in cases {
        let config = serde_json::json!({
            "mode": "env", "keys": [{"file": path}], "env_files": [".env"]
        });
        std::fs::write(&cfg, config.to_string()).unwrap();
        let out = run_check(&cfg);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.success(), !in_store, "{path:?}: {stderr}");
        if in_store {
            assert!(stderr.contains("Nix store"), "{path:?}: {stderr}");
        }
    }

    let config = serde_json::json!({
        "mode": "env",
        "keys": [{"credential": "keys"}, {"file": "/nix/store/example/.env.keys"}],
        "env_files": [".env"]
    });
    std::fs::write(&cfg, config.to_string()).unwrap();
    let out = run_check(&cfg);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !out.status.success(),
        "fallback in the Nix store passed --check"
    );
    assert!(stderr.contains("Nix store"), "{stderr}");
}

#[test]
fn exec_check_validates_primary_key_file_path() {
    let dir = tmpdir("primary-key-file");
    let cfg = dir.join("exec.json");
    for (path, error) in [
        ("", "must not be empty"),
        ("keys\0file", "contains a NUL byte"),
    ] {
        let config = serde_json::json!({
            "mode": "env", "keys": [{"file": path}], "env_files": [".env"]
        });
        std::fs::write(&cfg, config.to_string()).unwrap();
        let out = run_check(&cfg);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(!out.status.success(), "{path:?} passed --check");
        assert!(stderr.contains(error), "{path:?}: {stderr}");
    }
}

#[test]
fn exec_and_recheck_validate_fallback_key_file_when_reached() {
    use std::os::unix::fs::PermissionsExt as _;

    let dir = tmpdir("fallback-key-file");
    let cfg = dir.join("exec.json");
    let credential = dir.join("keys");
    std::fs::write(dir.join(".env"), "LABEL=plain\n").unwrap();

    for (path, error) in [
        ("", "must not be empty"),
        ("keys\0file", "contains a NUL byte"),
    ] {
        let config = serde_json::json!({
            "mode": "env", "keys": [{"credential": "keys"}, {"file": path}],
            "env_files": [".env"]
        });
        std::fs::write(&cfg, config.to_string()).unwrap();
        assert!(run_check(&cfg).status.success(), "{path:?} failed --check");

        for credential_present in [false, true] {
            if credential_present {
                std::fs::write(
                    &credential,
                    format!("DOTENV_PRIVATE_KEY={}\n", "11".repeat(32)),
                )
                .unwrap();
                std::fs::set_permissions(&credential, std::fs::Permissions::from_mode(0o600))
                    .unwrap();
            }
            let postmaster = env!("CARGO_BIN_EXE_postmaster");
            for (command, args) in [
                ("setup", &["--recheck"][..]),
                ("exec", &["--verify-keys", "--", postmaster, "help"][..]),
            ] {
                let out = Command::new(postmaster)
                    .args([command, "--config"])
                    .arg(&cfg)
                    .args(args)
                    .current_dir(dir.as_path())
                    .env("CREDENTIALS_DIRECTORY", dir.as_path())
                    .output()
                    .unwrap();
                let stderr = String::from_utf8_lossy(&out.stderr);
                assert_eq!(
                    out.status.success(),
                    credential_present,
                    "{command}: {stderr}"
                );
                if !credential_present {
                    assert!(stderr.contains(error), "{command} {path:?}: {stderr}");
                }
            }
        }
        std::fs::remove_file(&credential).unwrap();
    }
}

#[test]
fn exec_check_rejects_path_like_credential_source_names() {
    let d = tmpdir("credential-source");
    let cfg = d.join("exec.json");
    for name in [
        "../postmaster-myapp",
        "postmaster-myapp/",
        "postmaster-myapp/.",
    ] {
        let config = serde_json::json!({
            "mode": "env", "keys": [{"credential": name}], "env_files": [".env"]
        });
        std::fs::write(&cfg, config.to_string()).unwrap();
        let out = run_check(&cfg);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            !out.status.success() && stderr.contains("credential source"),
            "{name}: {stderr}"
        );
    }
}

#[test]
fn exec_check_rejects_duplicate_credentials_in_both_modes() {
    let dir = tmpdir("duplicate-credentials");
    let config = dir.join("exec.json");
    let mut value = serde_json::json!({
        "mode": "credentials", "credential_keys": ["DB", "DB"]
    });
    for sockets in [false, true] {
        if sockets {
            value["secrets_dir"] = serde_json::json!("/run/secrets");
            value["sockets"] = serde_json::json!({
                "DB": {"path": "/run/db.sock", "protocol": "raw", "server_uid": 0}
            });
        }
        std::fs::write(&config, value.to_string()).unwrap();
        let out = run_check(&config);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            !out.status.success() && stderr.contains("duplicate credential key"),
            "{stderr}"
        );
    }
}

#[test]
fn exec_check_requires_nonempty_keychain_service() {
    let dir = tmpdir("keychain-service");
    let cfg = dir.join("exec.json");
    for service in ["", "postmaster"] {
        let config = serde_json::json!({
            "mode": "env",
            "keys": [{"keychain": service}],
            "env_files": [".env"]
        });
        std::fs::write(&cfg, config.to_string()).unwrap();
        let out = run_check(&cfg);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.success(), !service.is_empty(), "{stderr}");
        if service.is_empty() {
            assert!(
                stderr.contains("Keychain service name must not be empty"),
                "{stderr}"
            );
        }
    }
}

#[test]
fn docs_exec_schema_covers_config_and_socket_fields() {
    let raw = std::fs::read(fixture("docs/schema/exec.schema.json")).unwrap();
    let schema: serde_json::Value = serde_json::from_slice(&raw).unwrap();
    assert_schema_fields::<ExecConfig>(&schema, &["mode"]);

    let socket_ref = schema["properties"]["sockets"]["additionalProperties"]["$ref"]
        .as_str()
        .and_then(|reference| reference.strip_prefix('#'))
        .expect("socket entries must reference a local schema");
    let socket_schema = schema
        .pointer(socket_ref)
        .expect("socket schema must exist");
    assert_schema_fields::<CredentialSocket>(socket_schema, &["path", "protocol", "server_uid"]);
    let protocols = &socket_schema["properties"]["protocol"]["enum"];
    assert_eq!(protocols, &serde_json::json!(["raw", "framed"]));
    for protocol in protocols.as_array().unwrap() {
        assert!(
            serde_json::from_value::<CredentialSocket>(serde_json::json!({
                "path": "/run/cred.sock", "server_uid": 0, "protocol": protocol
            }))
            .is_ok()
        );
    }
}

#[test]
fn docs_exec_schema_covers_key_source_variants() {
    let schema: serde_json::Value =
        serde_json::from_slice(&std::fs::read(fixture("docs/schema/exec.schema.json")).unwrap())
            .unwrap();
    let branches = schema["$defs"]["key_source"]["oneOf"].as_array().unwrap();
    let examples = [
        serde_json::json!({"credential": "keys"}),
        serde_json::json!({"file": "/run/private/.env.keys"}),
        serde_json::json!({"keychain": "postmaster"}),
        serde_json::json!("environment"),
    ];
    assert_eq!(branches.len(), examples.len());
    for example in examples {
        let expected = match serde_json::from_value::<KeySourceSpec>(example).unwrap() {
            KeySourceSpec::Credential(_) => "credential",
            KeySourceSpec::File(_) => "file",
            KeySourceSpec::Keychain(_) => "keychain",
            KeySourceSpec::Environment => "environment",
        };
        assert_eq!(
            branches
                .iter()
                .filter(|branch| {
                    if expected == "environment" {
                        branch["const"] == expected
                    } else {
                        branch["required"] == serde_json::json!([expected])
                            && branch["properties"].get(expected).is_some()
                    }
                })
                .count(),
            1,
            "{expected}"
        );
    }
}

#[test]
fn docs_exec_schema_preserves_mode_constraints() {
    let raw = std::fs::read(fixture("docs/schema/exec.schema.json")).unwrap();
    let schema: serde_json::Value = serde_json::from_slice(&raw).unwrap();

    let mut modes: Vec<_> = schema["properties"]["mode"]["enum"]
        .as_array()
        .expect("mode must enumerate the supported values")
        .iter()
        .map(|mode| mode.as_str().expect("mode values must be strings"))
        .collect();
    modes.sort_unstable();
    assert_eq!(modes, ["credentials", "env", "files"]);

    let rules = schema["allOf"]
        .as_array()
        .expect("schema must define mode-specific constraints");
    let files_mode = rules
        .iter()
        .find(|rule| rule["if"]["properties"]["mode"]["const"] == "files")
        .expect("schema must constrain files mode");
    assert!(
        files_mode["then"]["required"]
            .as_array()
            .expect("files mode must declare required fields")
            .iter()
            .any(|field| field == "secrets_dir"),
        "files mode must require secrets_dir"
    );
    let only_null = serde_json::json!({"const": null});
    let env = rules
        .iter()
        .find(|rule| rule["if"]["properties"]["mode"]["const"] == "env")
        .unwrap();
    assert_eq!(
        env["then"]["properties"]["watchdog_socket"], only_null,
        "env mode must forbid a configured watchdog"
    );

    let credentials = rules
        .iter()
        .find(|rule| rule["then"]["if"]["properties"]["sockets"]["maxProperties"] == 0)
        .unwrap();
    assert_eq!(
        credentials["if"]["properties"]["mode"]["const"],
        "credentials"
    );
    assert_eq!(
        credentials["then"]["then"]["properties"]["watchdog_socket"], only_null,
        "systemd credentials must forbid a configured watchdog"
    );
}

fn assert_schema_fields<T: serde::de::DeserializeOwned>(
    schema: &serde_json::Value,
    expected_required: &[&str],
) {
    use serde::de::{self, Deserializer, Visitor};
    use std::collections::BTreeSet;

    // Capture the field names provided by Serde's derived struct deserializer.
    struct CaptureFields<'capture>(&'capture mut Option<&'static [&'static str]>);

    impl<'de> Deserializer<'de> for CaptureFields<'_> {
        type Error = de::value::Error;

        fn deserialize_struct<V: Visitor<'de>>(
            self,
            _name: &'static str,
            fields: &'static [&'static str],
            visitor: V,
        ) -> Result<V::Value, Self::Error> {
            *self.0 = Some(fields);
            self.deserialize_any(visitor)
        }

        fn deserialize_any<V: Visitor<'de>>(self, _visitor: V) -> Result<V::Value, Self::Error> {
            Err(de::Error::custom(
                "field capture does not deserialize values",
            ))
        }

        serde::forward_to_deserialize_any! {
            bool i8 i16 i32 i64 u8 u16 u32 u64 f32 f64 char str string bytes byte_buf option
            unit unit_struct newtype_struct seq tuple tuple_struct map enum identifier ignored_any
        }
    }

    let type_name = std::any::type_name::<T>();
    let mut fields = None;
    assert!(T::deserialize(CaptureFields(&mut fields)).is_err());
    let fields = fields.unwrap_or_else(|| panic!("{type_name} must deserialize as a named struct"));

    let properties = schema
        .get("properties")
        .and_then(serde_json::Value::as_object)
        .unwrap();
    assert_eq!(
        properties
            .keys()
            .map(String::as_str)
            .collect::<BTreeSet<_>>(),
        fields.iter().copied().collect::<BTreeSet<_>>(),
        "schema field names for {type_name}"
    );
    assert_eq!(
        schema.get("additionalProperties"),
        Some(&serde_json::Value::Bool(false)),
        "additionalProperties for {type_name}"
    );
    let mut required: Vec<_> = schema["required"]
        .as_array()
        .unwrap_or_else(|| panic!("schema must declare required fields for {type_name}"))
        .iter()
        .map(|field| {
            field
                .as_str()
                .expect("required field names must be strings")
        })
        .collect();
    required.sort_unstable();
    assert_eq!(
        required, expected_required,
        "required fields for {type_name}"
    );
}
