//! Exec configuration — the `exec.json` data model and validation.
//!
//! This module defines the cross-binding contract for `postmaster exec`:
//! the `ExecConfig` struct, `ExecMode` enum, `KeySourceSpec` enum, and
//! all validation functions that check config shape without touching
//! local secret material or the host filesystem.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

use serde::Deserialize;

use crate::adapter::KeyNaming;
use crate::cli::SocketProtocol;

/// Public launcher configuration shared by deployment integrations.
/// Contains input paths, key-source names, and projection settings, not secret values.
#[derive(Deserialize, Debug)]
#[serde(deny_unknown_fields)]
pub struct ExecConfig {
    /// How resolved values are projected into the child process.
    pub mode: ExecMode,
    /// Ordered key sources; see launcher::load_ring for selection rules.
    #[serde(default)]
    pub keys: Vec<KeySourceSpec>,
    /// Encrypted env files, in precedence order (first wins unless overload).
    #[serde(default)]
    pub env_files: Vec<PathBuf>,
    /// Encrypted `postmaster_bundle` files, resolved after `env_files`.
    /// Each file is a JSON container with `format: "postmaster.bundle"`.
    /// The first definition wins unless `overload` selects the last.
    /// Bundle keys use the same identifier rule and injection modes.
    #[serde(default)]
    pub bundle_files: Vec<PathBuf>,
    /// Undecryptable dotenv values abort before exec unless false.
    /// Bundle authentication failures always abort.
    #[serde(default = "default_true")]
    pub strict: bool,
    /// File values override process env; later files override earlier.
    #[serde(default)]
    pub overload: bool,
    /// Output directory for files mode and the credentials socket-fetch path.
    #[serde(default)]
    pub secrets_dir: Option<PathBuf>,
    /// Files-mode keys also exported as environment values alongside file pointers.
    #[serde(default)]
    pub passthrough: Vec<String>,
    /// credentials mode: keys exposed as `$CREDENTIALS_DIRECTORY/<KEY>`.
    #[serde(default)]
    pub credential_keys: Vec<String>,
    /// Credentials-mode key names mapped to local Postmaster sockets.
    /// Non-empty selects the fetch path; empty means systemd already
    /// materialized the credentials.
    #[serde(default)]
    pub sockets: HashMap<String, CredentialSocket>,
    /// On macOS, require a RAM-backed HFS mount and an owned `secrets_dir`
    /// on that device before writing plaintext.
    #[serde(default)]
    pub verify_ramdisk: Option<PathBuf>,
    /// Absolute watchdog socket for managed files or local credential projection.
    /// Enrollment requires an absolute output directory and, on macOS, an
    /// absolute RAM mount path.
    #[serde(default)]
    pub watchdog_socket: Option<PathBuf>,
}

/// Explicit listener address, wire protocol, and authenticated server identity.
#[derive(Deserialize, Debug)]
#[serde(deny_unknown_fields)]
pub struct CredentialSocket {
    /// Relative or absolute Unix socket path.
    pub path: PathBuf,
    /// Wire protocol configured on the corresponding daemon entry.
    pub protocol: SocketProtocol,
    /// Expected socket creator UID, which can be the manager for activated sockets.
    pub server_uid: u32,
}

/// How resolved secret values are projected into the child process.
#[derive(Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ExecMode {
    /// Export all resolved values as environment variables.
    Env,
    /// Write each resolved value as a file under `secrets_dir`.
    Files,
    /// systemd credentials: export `<KEY>_FILE` pointers into
    /// `$CREDENTIALS_DIRECTORY`.
    Credentials,
}

/// Where the launcher's private keys come from. Selection contract:
/// `credential` is skippable (absent $CREDENTIALS_DIRECTORY or file ⇒ try
/// the next source); `file`/`keychain`/`environment` are terminal — once
/// reached, their failure is the launcher's failure (fail closed).
#[derive(Deserialize, Debug, Clone)]
#[serde(rename_all = "snake_case")]
pub enum KeySourceSpec {
    /// Read from `$CREDENTIALS_DIRECTORY/<name>` (systemd LoadCredential).
    Credential(String),
    /// Read from a local file path (must not be in the Nix store).
    File(PathBuf),
    /// Read from a nonempty macOS Keychain service name (terminal, macOS only).
    Keychain(String),
    /// Read the required adapters' private-key variables from the environment.
    Environment,
}

impl ExecConfig {
    /// Validate the public shape of an exec config without touching local
    /// secret material, decrypting values, probing sockets, or inspecting the
    /// host filesystem. This is the parser-authoritative `--check` contract
    /// automation bindings can run in CI before deployment.
    ///
    /// # Errors
    ///
    /// Returns an error if a field is invalid or incompatible with its mode.
    pub fn validate_shape(&self) -> Result<(), String> {
        validate_key_sources(&self.keys)?;
        validate_ident_list("passthrough", &self.passthrough)?;
        validate_mode_irrelevant_fields(self)?;
        validate_mode_required_fields(self)?;
        if let Some(path) = &self.watchdog_socket {
            validate_watchdog_socket(path)?;
            if !self.secrets_dir.as_deref().is_some_and(Path::is_absolute) {
                return Err("watchdog requires an absolute secrets_dir".into());
            }
            #[cfg(target_os = "macos")]
            if !self
                .verify_ramdisk
                .as_deref()
                .is_some_and(Path::is_absolute)
            {
                return Err("watchdog requires an absolute verify_ramdisk path on macOS".into());
            }
        }
        Ok(())
    }

    /// Return the key-naming conventions required by the configured inputs.
    /// `load_ring` admits only these namespaces: `Env` for dotenv files,
    /// `Bundle` for bundles, or both for mixed inputs.
    pub fn required_namings(&self) -> Vec<KeyNaming> {
        let mut namings = Vec::with_capacity(2);
        if !self.env_files.is_empty() {
            namings.push(KeyNaming::Env);
        }
        if !self.bundle_files.is_empty() {
            namings.push(KeyNaming::Bundle);
        }
        namings
    }
}

fn validate_mode_required_fields(cfg: &ExecConfig) -> Result<(), String> {
    match cfg.mode {
        ExecMode::Env => {
            validate_decrypting_mode(cfg, "env")?;
        }
        ExecMode::Files => {
            validate_decrypting_mode(cfg, "files")?;
            if cfg.secrets_dir.is_none() {
                return Err("files mode requires secrets_dir".into());
            }
        }
        ExecMode::Credentials => {
            if cfg.credential_keys.is_empty() {
                return Err("credentials mode requires credential_keys".into());
            }
            validate_credential_keys(&cfg.credential_keys)?;
            if !cfg.sockets.is_empty() {
                if cfg.secrets_dir.is_none() {
                    return Err("credentials(fetch) mode requires secrets_dir".into());
                }
                for key in &cfg.credential_keys {
                    match cfg.sockets.get(key) {
                        None => return Err(format!("{key}: no socket mapped in exec config")),
                        Some(socket) if socket.path.as_os_str().is_empty() => {
                            return Err(format!("{key}: socket path must not be empty"));
                        }
                        Some(_) => {}
                    }
                }
                if cfg
                    .sockets
                    .keys()
                    .any(|key| !cfg.credential_keys.contains(key))
                {
                    return Err("sockets contains a key absent from credential_keys".into());
                }
            }
        }
    }
    Ok(())
}

/// Reject fields that are irrelevant to the selected mode. This catches
/// binding bugs early — before any secret material transits — so a config
/// generator that accidentally includes `env_files` in a credentials-mode
/// config or `credential_keys` in an env-mode config fails at `--check`
/// rather than silently ignoring the stray field. Default/empty values
/// (empty vecs, `None`, `false`) are accepted since serde fills them in
/// even when the generator omits the field entirely.
fn validate_mode_irrelevant_fields(cfg: &ExecConfig) -> Result<(), String> {
    match cfg.mode {
        ExecMode::Env => {
            if cfg.secrets_dir.is_some() {
                return Err("env mode does not use secrets_dir".into());
            }
            if !cfg.credential_keys.is_empty() {
                return Err("env mode does not use credential_keys".into());
            }
            if !cfg.sockets.is_empty() {
                return Err("env mode does not use sockets".into());
            }
            if cfg.verify_ramdisk.is_some() {
                return Err("env mode does not use verify_ramdisk".into());
            }
            if cfg.watchdog_socket.is_some() {
                return Err("env mode does not use watchdog_socket".into());
            }
            if !cfg.passthrough.is_empty() {
                return Err("env mode does not use passthrough".into());
            }
        }
        ExecMode::Files => {
            if !cfg.credential_keys.is_empty() {
                return Err("files mode does not use credential_keys".into());
            }
            if !cfg.sockets.is_empty() {
                return Err("files mode does not use sockets".into());
            }
        }
        ExecMode::Credentials => {
            if !cfg.keys.is_empty() {
                return Err(
                    "credentials mode does not use keys (key material lives on the daemon)".into(),
                );
            }
            if !cfg.env_files.is_empty() {
                return Err(
                    "credentials mode does not use env_files (ciphertext lives on the daemon)"
                        .into(),
                );
            }
            if !cfg.bundle_files.is_empty() {
                return Err(
                    "credentials mode does not use bundle_files (ciphertext lives on the daemon)"
                        .into(),
                );
            }
            if cfg.overload {
                return Err("credentials mode does not use overload".into());
            }
            if !cfg.passthrough.is_empty() {
                return Err("credentials mode does not use passthrough".into());
            }
            if !cfg.strict {
                return Err("credentials mode does not use strict".into());
            }
            if cfg.sockets.is_empty() {
                if cfg.secrets_dir.is_some() {
                    return Err("systemd credentials mode does not use secrets_dir".into());
                }
                if cfg.verify_ramdisk.is_some() {
                    return Err("systemd credentials mode does not use verify_ramdisk".into());
                }
                if cfg.watchdog_socket.is_some() {
                    return Err("systemd credentials mode does not use watchdog_socket".into());
                }
            }
        }
    }
    Ok(())
}

fn validate_watchdog_socket(path: &Path) -> Result<(), String> {
    if !path.is_absolute() {
        return Err("watchdog_socket must be an absolute path".into());
    }
    let name = path
        .as_os_str()
        .as_encoded_bytes()
        .rsplit(|&b| b == b'/')
        .next();
    if matches!(name, Some(b"" | b"." | b"..")) {
        return Err("watchdog_socket path must name a socket file".into());
    }
    std::os::unix::net::SocketAddr::from_pathname(path)
        .map_err(|error| format!("invalid watchdog_socket: {error}"))?;
    Ok(())
}

fn validate_decrypting_mode(cfg: &ExecConfig, mode: &str) -> Result<(), String> {
    if cfg.env_files.is_empty() && cfg.bundle_files.is_empty() {
        return Err(format!(
            "{mode} mode requires env_files or bundle_files (at least one non-empty)"
        ));
    }
    if cfg.keys.is_empty() {
        return Err(format!("{mode} mode requires keys"));
    }
    for path in &cfg.env_files {
        KeyNaming::Env.key_var_for(path)?;
    }
    Ok(())
}

fn validate_key_sources(specs: &[KeySourceSpec]) -> Result<(), String> {
    // A later file may be bypassed by an earlier usable source.
    if let Some(KeySourceSpec::File(path)) = specs.first() {
        validate_key_file_path(path)?;
    }
    for spec in specs {
        match spec {
            KeySourceSpec::Credential(name) => validate_credential_source_name(name)?,
            KeySourceSpec::Keychain(service) if service.is_empty() => {
                return Err("Keychain service name must not be empty".into());
            }
            KeySourceSpec::File(path) if path.starts_with("/nix/store") => {
                return Err(format!(
                    "{}: refusing plaintext private keys from the world-readable Nix store",
                    path.display()
                ));
            }
            _ => {}
        }
    }
    Ok(())
}

/// Check that a configured key-file path can be passed to the filesystem.
///
/// # Errors
///
/// Returns an error if the path is empty or contains a NUL byte.
pub(crate) fn validate_key_file_path(path: &Path) -> Result<(), String> {
    let bytes = path.as_os_str().as_encoded_bytes();
    if bytes.is_empty() {
        return Err("keys file path must not be empty".into());
    }
    if bytes.contains(&0) {
        return Err("keys file path contains a NUL byte".into());
    }
    Ok(())
}

/// Check that a credential source names a literal file in the credential directory.
///
/// # Errors
///
/// Returns an error for NUL bytes, separators, or a non-file component.
pub(crate) fn validate_credential_source_name(name: &str) -> Result<(), String> {
    if name.contains('\0') {
        return Err(format!(
            "credential source {name:?}: contains NUL byte (not a valid path component)"
        ));
    }
    if name.contains('/') || matches!(name, "" | "." | "..") {
        return Err(format!(
            "credential source {name:?}: must be a single relative path component"
        ));
    }
    Ok(())
}

fn validate_credential_keys(keys: &[String]) -> Result<(), String> {
    validate_ident_list("credential_keys", keys)?;
    let mut seen = HashSet::with_capacity(keys.len());
    for key in keys {
        if !seen.insert(key) {
            return Err(format!(
                "credential_keys entry {key:?}: duplicate credential key"
            ));
        }
    }
    Ok(())
}

fn validate_ident_list(field: &str, keys: &[String]) -> Result<(), String> {
    for key in keys {
        if !crate::keys::is_ident(key) {
            return Err(format!("{field} entry {key:?}: not a valid identifier"));
        }
        if crate::keys::is_private_key_var_name(key) {
            return Err(format!(
                "{field} entry {key:?}: reserved for private-key provisioning"
            ));
        }
    }
    Ok(())
}

fn default_true() -> bool {
    true
}

#[cfg(test)]
#[allow(unused_qualifications, clippy::panic, clippy::unwrap_used)]
/// Tests for exec config parsing and validation.
mod tests {
    use super::*;

    #[test]
    fn credential_keys_require_distinct_identifiers() {
        assert!(validate_credential_keys(&["DB_URL".into()]).is_ok());
        for bad in ["../evil", "/abs", "a/b", "", "A B"] {
            let err = validate_credential_keys(&[bad.into()]).unwrap_err();
            assert!(err.contains("identifier"), "key {bad:?}: {err}");
        }
        let err = validate_credential_keys(&["DB_URL".into(), "DB_URL".into()]).unwrap_err();
        assert!(err.contains("duplicate credential key"), "{err}");
    }

    #[test]
    fn credential_socket_requires_path_protocol_and_server_identity() {
        for protocol in ["raw", "framed"] {
            let mut raw = serde_json::json!({
                "mode":"credentials", "credential_keys":["K"], "secrets_dir":"/run/secrets",
                "sockets":{"K":{"path":"relative.sock", "protocol":protocol, "server_uid":42}}
            });
            let cfg: ExecConfig = serde_json::from_value(raw.clone()).unwrap();
            cfg.validate_shape().unwrap();
            assert_eq!(cfg.sockets["K"].server_uid, 42);
            for field in ["path", "protocol", "server_uid"] {
                let mut incomplete = raw.clone();
                incomplete["sockets"]["K"]
                    .as_object_mut()
                    .unwrap()
                    .remove(field);
                assert!(serde_json::from_value::<ExecConfig>(incomplete).is_err());
            }
            raw["sockets"]["K"]["unexpected"] = serde_json::json!(true);
            assert!(serde_json::from_value::<ExecConfig>(raw).is_err());
        }
        for socket in [
            serde_json::json!("/run/credential.sock"),
            serde_json::json!({"path":"/run/k.sock", "protocol":"auto", "server_uid":42}),
            serde_json::json!({"path":"/run/k.sock", "protocol":"framed", "server_uid":-1}),
        ] {
            assert!(
                serde_json::from_value::<ExecConfig>(serde_json::json!({
                    "mode":"credentials", "credential_keys":["K"], "secrets_dir":"/run/secrets",
                    "sockets":{"K":socket}
                }))
                .is_err()
            );
        }
        let cfg: ExecConfig = serde_json::from_value(serde_json::json!({
            "mode":"credentials", "credential_keys":["K"], "secrets_dir":"/run/secrets",
            "sockets":{"K":{"path":"", "protocol":"framed", "server_uid":42}}
        }))
        .unwrap();
        assert!(cfg.validate_shape().unwrap_err().contains("empty"));
    }

    #[test]
    fn credentials_reject_unused_fields_and_unmapped_sockets() {
        for extra in [
            serde_json::json!({"secrets_dir":"/run/secrets"}),
            serde_json::json!({"verify_ramdisk":"/run/secrets"}),
            serde_json::json!({"strict":false}),
            serde_json::json!({"secrets_dir":"/run/secrets", "sockets":{"DB":{"path":"/run/db.sock", "protocol":"raw", "server_uid":0}, "UNUSED":{"path":"/run/unused.sock", "protocol":"raw", "server_uid":0}}}),
        ] {
            let mut raw = serde_json::json!({"mode":"credentials", "credential_keys":["DB"]});
            raw.as_object_mut()
                .unwrap()
                .extend(extra.as_object().unwrap().clone());
            let cfg: ExecConfig = serde_json::from_value(raw).unwrap();
            assert!(cfg.validate_shape().is_err());
        }
        let cfg: ExecConfig = serde_json::from_value(serde_json::json!({"mode":"credentials", "credential_keys":["DB"], "secrets_dir":"/run/secrets", "sockets":{"DB":{"path":"/run/db.sock", "protocol":"raw", "server_uid":0}}, "verify_ramdisk":"/run/ramdisk"})).unwrap();
        assert!(cfg.validate_shape().is_ok());
    }

    #[test]
    fn exec_config_parses() {
        let json = r#"{
      "mode": "files",
      "keys": [{"credential": "postmaster-myapp"}, "environment"],
      "env_files": ["/nix/store/x/.env.production"],
      "strict": true,
      "overload": false,
      "secrets_dir": "/run/postmaster",
      "passthrough": ["RUST_LOG"]
    }"#;
        let c: ExecConfig = serde_json::from_str(json).unwrap();
        assert!(matches!(c.mode, ExecMode::Files));
        assert_eq!(c.keys.len(), 2);
        assert!(matches!(c.keys[1], KeySourceSpec::Environment));
        assert!(c.strict && !c.overload);
        assert!(c.sockets.is_empty() && c.verify_ramdisk.is_none());
    }

    #[test]
    fn exec_config_minimal_credentials() {
        let json = r#"{"mode":"credentials","credential_keys":["DB_URL"]}"#;
        let c: ExecConfig = serde_json::from_str(json).unwrap();
        assert!(matches!(c.mode, ExecMode::Credentials));
        assert!(c.strict, "strict must default to true");

        c.validate_shape().unwrap();
    }

    #[test]
    fn exec_config_rejects_unknown_fields() {
        let json = r#"{"mode":"credentials","credential_keys":["DB_URL"],"adapter":"dotenvx"}"#;
        let err = serde_json::from_str::<ExecConfig>(json).unwrap_err();
        assert!(
            err.to_string().contains("unknown field"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn exec_config_validate_shape_catches_mode_requirements() {
        let files_missing_dir: ExecConfig = serde_json::from_str(
            r#"{"mode":"files","keys":["environment"],"env_files":["/nix/store/x/.env"]}"#,
        )
        .unwrap();
        assert!(
            files_missing_dir
                .validate_shape()
                .unwrap_err()
                .contains("secrets_dir")
        );

        let invalid_credential_key: ExecConfig =
            serde_json::from_str(r#"{"mode":"credentials","credential_keys":["../DB_URL"]}"#)
                .unwrap();
        assert!(
            invalid_credential_key
                .validate_shape()
                .unwrap_err()
                .contains("identifier")
        );

        let store_key: ExecConfig = serde_json::from_str(
            r#"{"mode":"env","keys":[{"file":"/nix/store/abc/.env.keys"}],"env_files":["/nix/store/x/.env"]}"#,
        )
        .unwrap();
        assert!(
            store_key
                .validate_shape()
                .unwrap_err()
                .contains("Nix store")
        );
    }

    #[test]
    fn validate_shape_rejects_mode_irrelevant_fields() {
        // env mode should reject secrets_dir, credential_keys, sockets,
        // verify_ramdisk, and passthrough.
        let env_with_secrets_dir: ExecConfig = serde_json::from_str(
            r#"{"mode":"env","keys":["environment"],"env_files":["/nix/store/x/.env"],"secrets_dir":"/run/x"}"#,
        )
        .unwrap();
        assert!(
            env_with_secrets_dir
                .validate_shape()
                .unwrap_err()
                .contains("env mode does not use secrets_dir")
        );

        let env_with_credential_keys: ExecConfig = serde_json::from_str(
            r#"{"mode":"env","keys":["environment"],"env_files":["/nix/store/x/.env"],"credential_keys":["DB"]}"#,
        )
        .unwrap();
        assert!(
            env_with_credential_keys
                .validate_shape()
                .unwrap_err()
                .contains("env mode does not use credential_keys")
        );

        // files mode should reject credential_keys and sockets.
        let files_with_sockets: ExecConfig = serde_json::from_str(
            r#"{"mode":"files","keys":["environment"],"env_files":["/nix/store/x/.env"],"secrets_dir":"/run/x","sockets":{"DB":{"path":"/s.sock", "protocol":"raw", "server_uid":0}}}"#,
        )
        .unwrap();
        assert!(
            files_with_sockets
                .validate_shape()
                .unwrap_err()
                .contains("files mode does not use sockets")
        );

        // credentials mode should reject keys, env_files, overload, passthrough.
        let creds_with_env_files: ExecConfig = serde_json::from_str(
            r#"{"mode":"credentials","credential_keys":["DB"],"env_files":["/nix/store/x/.env"]}"#,
        )
        .unwrap();
        assert!(
            creds_with_env_files
                .validate_shape()
                .unwrap_err()
                .contains("credentials mode does not use env_files")
        );

        let creds_with_overload: ExecConfig = serde_json::from_str(
            r#"{"mode":"credentials","credential_keys":["DB"],"overload":true}"#,
        )
        .unwrap();
        assert!(
            creds_with_overload
                .validate_shape()
                .unwrap_err()
                .contains("credentials mode does not use overload")
        );
    }
}
