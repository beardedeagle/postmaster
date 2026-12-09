//! Key loading, variable name resolution, and ciphertext decryption.
//!
//! The key ring and resolved values use zeroizing buffers. Decryption tries
//! rotation candidates in order; the source environment is not zeroized.
//! Plaintext values (from `dotenvx set --plain`) are passed through.
//!
//! The `KeyNaming` enum in `adapter/mod.rs` defines the dotenv and bundle
//! namespaces used by loading and resolution.

use std::collections::{HashMap, hash_map::Entry as MapEntry};
use std::path::{Path, PathBuf};

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use zeroize::{Zeroize, Zeroizing};

use crate::adapter::KeyNaming;
use crate::config::Entry;

mod dotenv;
mod env;
#[cfg(target_os = "macos")]
mod keychain;
mod load;
pub mod provisioning;
pub mod source;
mod verify;

/// Shared external-helper verification.
pub use verify::verify_external_binary;

/// Key-variable predicates shared by loading, setup and launch validation.
pub(crate) use env::{is_key_var_name, is_private_key_var_name};

/// Full variable name (adapter-specific, e.g. `DOTENV_PRIVATE_KEY[_<ENV>]`)
/// → candidate secret keys. Multiple candidates per name come from
/// comma-separated rotation convention; decryption tries each in order.
pub struct KeyRing(HashMap<String, Vec<Zeroizing<[u8; 32]>>>);

// Zeroizing forwards Debug to its inner value; derive would expose every private key.
impl std::fmt::Debug for KeyRing {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KeyRing")
            .field("vars", &self.0.keys().collect::<Vec<_>>())
            .finish()
    }
}

impl KeyRing {
    /// Look up candidate keys for a given key variable name.
    /// Returns `None` if the variable has no candidates in the ring.
    pub fn candidates(&self, var: &str) -> Option<&[Zeroizing<[u8; 32]>]> {
        self.0.get(var).map(|v| v.as_slice())
    }

    /// Load a `.env.keys` file from `path` and build a key ring.
    ///
    /// Checks apply to the opened inode, so path replacement cannot change
    /// which file is validated and read:
    ///   - `O_NOFOLLOW`: reject a symlink at `path` (defense-in-depth; also
    ///     closes the credential-source symlink attack leg).
    ///   - `mode & 0o077 == 0`: no group or world read/write/exec. A keys
    ///     file accidentally `chmod 0644` would expose private keys to every
    ///     process on the host; fail closed instead.
    ///   - `st_uid == euid`: the file must be owned by the service user.
    ///   - macOS ACLs: reject read or mutation grants to principals other
    ///     than root or the effective user without changing the source ACL.
    ///
    /// `namings` is the required adapter set; entries under other
    /// prefixes are dropped (and zeroized) at parse time.
    /// Duplicate admitted key-variable names are rejected.
    pub fn load(path: &Path, namings: &[KeyNaming]) -> Result<Self, String> {
        load::load(path, namings)
    }

    /// Parse key values shared by all local key sources.
    ///
    /// Keep names matching the required adapters' exact prefix or a prefix
    /// followed by `_<nonempty suffix>`. Split comma-separated rotation
    /// candidates and decode each into a zeroizing 32-byte key.
    /// `namings` comes from `ExecConfig::required_namings`; other namespaces
    /// are discarded. Input values use `Zeroizing<String>` so discarded
    /// material is wiped on drop.
    ///
    /// # Errors
    ///
    /// Return an error for duplicate admitted names, invalid key material,
    /// or an empty required ring.
    pub fn from_pairs(
        pairs: impl IntoIterator<Item = (String, Zeroizing<String>)>,
        namings: &[KeyNaming],
    ) -> Result<Self, String> {
        let mut map: HashMap<String, Vec<Zeroizing<[u8; 32]>>> = HashMap::new();
        for (name, mut value) in pairs {
            if !namings
                .iter()
                .any(|n| is_key_var_name(n.key_prefix(), &name))
            {
                value.zeroize();
                continue;
            }
            let mut keys = Vec::new();
            for part in value.split(',') {
                let part = part.trim();
                if part.is_empty() {
                    continue;
                }
                let mut raw =
                    hex::decode(part).map_err(|_| format!("{name}: entry is not valid hex"))?;
                if raw.len() != 32 {
                    raw.zeroize();
                    return Err(format!("{name}: expected a 32-byte key"));
                }
                let mut arr = Zeroizing::new([0_u8; 32]);
                arr.copy_from_slice(&raw);
                raw.zeroize();
                keys.push(arr);
            }
            value.zeroize();
            if keys.is_empty() {
                return Err(format!("{name}: no usable keys"));
            }
            match map.entry(name) {
                MapEntry::Vacant(entry) => {
                    entry.insert(keys);
                }
                MapEntry::Occupied(entry) => {
                    return Err(format!("{}: duplicate key variable", entry.key()));
                }
            }
        }
        if map.is_empty() {
            return Err(empty_error(namings));
        }
        Ok(KeyRing(map))
    }

    /// Read private-key variables matching the required adapter namespaces
    /// from the process environment.
    pub fn from_env(namings: &[KeyNaming]) -> Result<Self, String> {
        env::from_env(namings)
    }

    /// Read macOS Keychain through the default search list. Each variable uses
    /// one generic-password item:
    /// service = `service`, account = the adapter's key variable name.
    /// Only the vars actually needed (derived from artifact names) are
    /// fetched. Repeated account requests are read once in first-request order.
    #[cfg(target_os = "macos")]
    pub fn from_keychain(
        service: &str,
        vars: &[String],
        namings: &[KeyNaming],
    ) -> Result<Self, String> {
        keychain::from_keychain(service, vars, namings)
    }
}

/// Human-readable empty-ring error for a naming set: a single naming
/// keeps its adapter-specific message; multiple namings join them.
fn empty_error(namings: &[KeyNaming]) -> String {
    match namings {
        [] => "no key material admitted (empty naming set)".to_string(),
        [single] => single.empty_error(),
        many => format!(
            "no {}",
            many.iter()
                .map(|n| n.empty_error().trim_start_matches("no ").to_string())
                .collect::<Vec<_>>()
                .join(" or ")
        ),
    }
}

/// Check an ASCII identifier used for environment names and secret filenames.
pub fn is_ident(k: &str) -> bool {
    let mut cs = k.chars();
    matches!(cs.next(), Some(c) if c.is_ascii_alphabetic() || c == '_')
        && cs.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// Decrypt one raw value: `encrypted:<b64>` via the ring (rotation-aware),
/// anything else passed through as opaque bytes (plaintext passthrough).
/// Base64 payload may contain ASCII whitespace (spaces, newlines, tabs, CR),
/// matching the lenient decoding for line-wrapped values.
pub fn decrypt_value(
    env_file: &Path,
    key: &str,
    raw: &str,
    ring: &KeyRing,
    naming: KeyNaming,
) -> Result<Zeroizing<Vec<u8>>, String> {
    let Some(b64) = raw.strip_prefix("encrypted:") else {
        return Ok(Zeroizing::new(raw.as_bytes().to_vec()));
    };
    let ciphertext: Zeroizing<Vec<u8>> = {
        if b64.chars().any(|c| c.is_ascii_whitespace()) {
            // Zeroizing: b64_clean holds derived ciphertext material (base64
            // of the encrypted blob). Zeroize on drop for defense-in-depth,
            // matching the crate's hygiene posture on key and plaintext buffers.
            let b64_clean = Zeroizing::new(
                b64.chars()
                    .filter(|c| !c.is_ascii_whitespace())
                    .collect::<String>(),
            );
            Zeroizing::new(
                BASE64
                    .decode(&*b64_clean)
                    .map_err(|_| format!("{}: {key} is not valid base64", env_file.display()))?,
            )
        } else {
            Zeroizing::new(
                BASE64
                    .decode(b64)
                    .map_err(|_| format!("{}: {key} is not valid base64", env_file.display()))?,
            )
        }
    };
    let var = naming.key_var_for(env_file)?;
    let candidates = ring
        .0
        .get(&var)
        .ok_or_else(|| format!("key ring has no {var} entry"))?;
    for sk in candidates {
        if let Ok(pt) = ecies::decrypt(&sk[..], &ciphertext) {
            return Ok(Zeroizing::new(pt));
        }
    }
    // No candidate count in the error text — the rotation-set size is not something
    // errors should leak.
    Err(format!(
        "{}: no key under {var} decrypts {key}",
        env_file.display()
    ))
}

/// Resolve a single entry using the key ring.
/// Supports both encrypted values and plaintext passthrough.
pub fn resolve(
    entry: &Entry,
    ring: &KeyRing,
    naming: KeyNaming,
) -> Result<Zeroizing<Vec<u8>>, String> {
    if is_private_key_var_name(&entry.key)
        || naming
            .metadata_prefix()
            .is_some_and(|prefix| entry.key.starts_with(prefix))
    {
        return Err(format!(
            "{}: reserved credential key {:?}",
            entry.env_file.display(),
            entry.key
        ));
    }
    let mut budget = dotenv::Budget::default();
    let iter = dotenv::read(&entry.env_file, &mut budget, Some(&entry.env_file_sha256))?;
    // Last assignment wins, matching dotenv semantics within one file.
    let mut found: Option<Zeroizing<String>> = None;
    for item in iter {
        let (k, v) = item;
        if k == entry.key {
            found = Some(v);
        }
    }
    let raw =
        found.ok_or_else(|| format!("{}: no key named {}", entry.env_file.display(), entry.key))?;

    decrypt_value(&entry.env_file, &entry.key, &raw, ring, naming)
}

/// Resolved (name, secret-bytes) pairs, in injection order.
pub type ResolvedVars = Vec<(String, Zeroizing<Vec<u8>>)>;

/// Outcome of a [`resolve_all`] pass.
pub struct Resolution {
    /// Resolved (name, plaintext) pairs in injection order.
    pub resolved: ResolvedVars,
    /// `(name, error)` for each encrypted value that could not be
    /// decrypted and was skipped under `strict: false`. Recorded so
    /// `--verify-keys` can fail closed on a partial key rotation.
    /// Always empty under `strict: true`, where
    /// the first failure aborts the whole pass instead.
    pub failed: Vec<(String, String)>,
}

// A derived Debug implementation would expose decrypted values; print names only.
impl std::fmt::Debug for Resolution {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Resolution")
            .field(
                "resolved",
                &self.resolved.iter().map(|(k, _)| k).collect::<Vec<_>>(),
            )
            .field(
                "failed",
                &self.failed.iter().map(|(k, _)| k).collect::<Vec<_>>(),
            )
            .finish()
    }
}

/// Resolve every key across `files` per the precedence contract
/// (see `docs/src/reference/launcher-contract.md`): within one file the last
/// assignment wins; across files the first file defining a key wins
/// unless `overload`; keys already present in the process environment are
/// skipped unless `overload`. Adapter metadata keys are dropped;
/// non-identifier keys are a hard error (they become env names/filenames).
/// Undecryptable values abort under `strict`; otherwise they are skipped
/// and recorded in [`Resolution::failed`].
pub fn resolve_all(
    files: &[PathBuf],
    ring: &KeyRing,
    overload: bool,
    strict: bool,
    env_has: &dyn Fn(&str) -> bool,
    naming: KeyNaming,
) -> Result<Resolution, String> {
    let metadata_prefix = naming.metadata_prefix();
    let mut order: Vec<String> = Vec::new();
    let mut merged: HashMap<String, (PathBuf, Zeroizing<String>)> = HashMap::new();
    let mut budget = dotenv::Budget::default();
    for f in files {
        let iter = dotenv::read(f, &mut budget, None)?;
        let mut file_vals: HashMap<String, Zeroizing<String>> = HashMap::new();
        let mut file_order: Vec<String> = Vec::new();
        for item in iter {
            let (k, v) = item;
            if is_private_key_var_name(&k) {
                return Err(format!(
                    "{}: key {k:?} is reserved for private-key provisioning",
                    f.display()
                ));
            }
            if let Some(prefix) = metadata_prefix
                && k.starts_with(prefix)
            {
                continue;
            }
            if !is_ident(&k) {
                return Err(format!(
                    "{}: refusing non-identifier key {k:?}",
                    f.display()
                ));
            }
            if !file_vals.contains_key(&k) {
                file_order.push(k.clone());
            }
            file_vals.insert(k, v); // last assignment within a file wins
        }
        for k in file_order {
            // Unreachable invariant (file_order mirrors file_vals), but a clear error
            // beats an abort under panic=abort.
            let Some(v) = file_vals.remove(&k) else {
                return Err(format!("internal: {k} in file_order but not file_vals"));
            };
            if let Some(slot) = merged.get_mut(&k) {
                if overload {
                    *slot = (f.clone(), v); // later file wins under overload
                }
            } else {
                order.push(k.clone());
                merged.insert(k, (f.clone(), v));
            }
        }
    }
    let mut out = Vec::new();
    let mut failed = Vec::new();
    for k in order {
        if !overload && env_has(&k) {
            continue; // process environment wins
        }
        // Unreachable invariant (order mirrors merged), but a clear error beats an
        // abort under panic=abort.
        let Some((file, raw)) = merged.remove(&k) else {
            return Err(format!("internal: {k} in order but not merged"));
        };
        match decrypt_value(&file, &k, &raw, ring, naming) {
            Ok(v) => out.push((k, v)),
            Err(e) if strict => return Err(e),
            Err(e) => {
                crate::server::log(&format!("non-strict: skipping {k}: {e}"));
                failed.push((k, e));
            }
        }
    }
    Ok(Resolution {
        resolved: out,
        failed,
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic, unused_qualifications)]
/// Unit tests for key loading, resolution, and decryption.
pub mod tests;
