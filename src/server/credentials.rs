//! Bound reads of secret inputs and verify configured credentials before serving.

use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

use zeroize::Zeroizing;

use super::uid_of;
use crate::adapter::KeyNaming;
use crate::config::{Config, KeysSource};
use crate::keys::{KeyRing, resolve};

/// Maximum bytes accepted for a credential fetch payload, bundle JSON, or config
/// read. These payloads are small; the cap keeps a hostile or broken
/// peer from forcing unbounded heap allocation. Oversized payloads fail.
pub(super) const MAX_READ_BYTES: u64 = 16 * 1024 * 1024;

/// Read `reader` to EOF with a hard size cap.
/// Fails rather than truncates when the stream exceeds the cap — a
/// truncated secret must never be served as if complete.
pub(crate) fn read_capped<R: Read>(reader: R, path: &Path) -> Result<Zeroizing<Vec<u8>>, String> {
    let mut limited = reader.take(MAX_READ_BYTES + 1);
    let mut buf = Zeroizing::new(Vec::new());
    limited
        .read_to_end(&mut buf)
        .map_err(|e| format!("{}: read: {e}", path.display()))?;
    if buf.len() as u64 > MAX_READ_BYTES {
        return Err(format!(
            "{}: exceeds the {}-byte size cap",
            path.display(),
            MAX_READ_BYTES
        ));
    }
    Ok(buf)
}

/// Open a regular file without blocking on special files, then read within the byte cap.
pub(crate) fn read_regular_capped(
    path: &Path,
    extra_flags: rustix::fs::OFlags,
) -> Result<Zeroizing<Vec<u8>>, String> {
    use rustix::fs::{FileType, Mode, OFlags, fstat, open};
    let fd = open(
        path,
        OFlags::RDONLY | OFlags::NONBLOCK | OFlags::CLOEXEC | extra_flags,
        Mode::empty(),
    )
    .map_err(|e| {
        if extra_flags.contains(OFlags::NOFOLLOW) && e == rustix::io::Errno::LOOP {
            format!(
                "{}: open: {e} (refusing to follow a symlink)",
                path.display()
            )
        } else {
            format!("{}: open: {e}", path.display())
        }
    })?;
    let stat = fstat(&fd).map_err(|e| format!("{}: stat: {e}", path.display()))?;
    if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile {
        return Err(format!("{}: not a regular file", path.display()));
    }
    read_capped(fs::File::from(fd), path)
}

/// Resolve the keys file path from a `KeysSource` configuration.
pub fn keys_path(source: &KeysSource) -> Result<PathBuf, String> {
    match source {
        KeysSource::Credential(name) => {
            // Same discipline as the exec-config credential source: the name must be a
            // single relative path component — otherwise "../../…" would escape
            // $CREDENTIALS_DIRECTORY and read an arbitrary root-readable file as key
            // material.
            crate::exec_config::validate_credential_source_name(name)?;
            let dir = crate::key_source::credential_directory()?.ok_or(
                "keys.credential configured but $CREDENTIALS_DIRECTORY is unset \
                 (is LoadCredential wired on the postmaster unit?)",
            )?;
            Ok(Path::new(&dir).join(name))
        }
        KeysSource::File(p) => {
            if p.starts_with("/nix/store") {
                return Err(format!(
                    "{}: refusing plaintext private keys from the world-readable Nix store",
                    p.display()
                ));
            }
            Ok(p.clone())
        }
    }
}

/// Enforce the absoluteness the config type docs promise: a CWD-relative
/// socket or keys path would resolve against whatever directory the
/// daemon happened to start in.
pub(super) fn validate_absolute_paths(cfg: &Config) -> Result<(), String> {
    for path in cfg.credentials.keys() {
        if !path.is_absolute() {
            return Err(format!(
                "{}: socket path must be absolute (fail closed)",
                path.display()
            ));
        }
    }
    if let KeysSource::File(p) = &cfg.keys
        && !p.is_absolute()
    {
        return Err(format!(
            "{}: keys file path must be absolute (fail closed)",
            p.display()
        ));
    }
    Ok(())
}

/// Preflight: prove every credential is servable — and every peer_user
/// resolvable — before accepting anyone. An empty resolved value is
/// unservable (zero bytes means refusal on the wire), so it fails here
/// at startup naming the key rather than leaving
/// the daemon looking healthy while the credential permanently fails
/// with a misdiagnosing message.
pub(super) fn preflight_credentials(
    cfg: &Config,
    ring: &KeyRing,
) -> Result<std::collections::HashMap<PathBuf, Option<u32>>, String> {
    let mut peer_uids: std::collections::HashMap<PathBuf, Option<u32>> =
        std::collections::HashMap::new();
    for (path, entry) in &cfg.credentials {
        let value = resolve(entry, ring, KeyNaming::Env)
            .map_err(|e| format!("preflight {}: {e}", path.display()))?;
        if value.is_empty() {
            return Err(format!(
                "preflight {}: {} resolved to an empty value, which can never be served (zero bytes means refusal on the wire)",
                path.display(),
                entry.key
            ));
        }
        let uid = entry
            .peer_user
            .as_deref()
            .map(uid_of)
            .transpose()
            .map_err(|e| format!("preflight {}: {e}", path.display()))?;
        peer_uids.insert(path.clone(), uid);
    }
    Ok(peer_uids)
}
