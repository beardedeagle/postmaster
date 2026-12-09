//! Key provisioning — setup and verification of key sources, key
//! directory creation, keychain seeding, and runtime key source checks.
//!
//! This module implements the `postmaster setup` and `postmaster cleanup`
//! commands, plus the key-provisioning helpers they depend on.

use std::fs;
use std::os::fd::{AsFd as _, BorrowedFd, OwnedFd};
use std::path::{Path, PathBuf};

use crate::exec_config::{ExecConfig, KeySourceSpec, validate_key_file_path};
use crate::server::log;

mod cleanup;
mod input;
mod setup;

/// The `postmaster cleanup` command, re-exported at the crate root for
/// `main()` via lib.rs.
pub use cleanup::cleanup;
/// The `postmaster setup` command, re-exported at the crate root for
/// `main()` via lib.rs.
pub use setup::setup;

/// Default keys directory path: `/var/lib/postmaster` on Linux,
/// `~/Library/Application Support/postmaster` on macOS.
/// Empty or unset `HOME` falls back to `/var/lib/postmaster`.
fn default_keys_dir() -> PathBuf {
    #[cfg(target_os = "macos")]
    {
        if let Some(home) = std::env::var_os("HOME")
            && !home.is_empty()
        {
            return PathBuf::from(home)
                .join("Library")
                .join("Application Support")
                .join("postmaster");
        }
    }
    PathBuf::from("/var/lib/postmaster")
}

/// Create a 0700 keys directory, or check the existing directory's ownership
/// and remove group or other access, including macOS extended ACLs.
#[allow(clippy::print_stderr)]
fn ensure_keys_dir(keys_dir: &Path) -> Result<OwnedFd, String> {
    if keys_dir.exists() {
        // Open the directory itself and work on the fd throughout:
        // O_DIRECTORY|O_NOFOLLOW rejects symlinks and non-directories at open, and
        // fchmod on the fd eliminates the TOCTOU between a path-based check and a
        // path-based chmod.
        let dir_fd = rustix::fs::open(
            keys_dir,
            rustix::fs::OFlags::RDONLY
                | rustix::fs::OFlags::DIRECTORY
                | rustix::fs::OFlags::NOFOLLOW
                | rustix::fs::OFlags::CLOEXEC,
            rustix::fs::Mode::empty(),
        )
        .map_err(|e| {
            format!(
                "{}: cannot open keys directory: {e} (refusing a symlink or non-directory)",
                keys_dir.display()
            )
        })?;
        let stat = rustix::fs::fstat(&dir_fd)
            .map_err(|e| format!("{}: fstat: {e}", keys_dir.display()))?;
        if stat.st_uid != rustix::process::geteuid().as_raw() {
            return Err(format!(
                "{}: keys directory is owned by another user",
                keys_dir.display()
            ));
        }
        let mode = rustix::fs::Mode::from_bits_truncate(stat.st_mode);
        if mode.intersects(rustix::fs::Mode::RWXG | rustix::fs::Mode::RWXO) {
            // Fix permissions if we can
            rustix::fs::fchmod(&dir_fd, rustix::fs::Mode::RWXU)
                .map_err(|e| format!("{}: cannot fix permissions: {e}", keys_dir.display()))?;
            log(&format!(
                "{}: permissions corrected to 0700",
                keys_dir.display()
            ));
        }
        crate::secret_files::clear_file_acl(&dir_fd)
            .map_err(|e| format!("{}: {e}", keys_dir.display()))?;
        log(&format!("{}: keys directory verified", keys_dir.display()));
        return Ok(dir_fd);
    }

    // Create the directory with 0700. create_dir_all follows intermediate symlinks, so
    // first reject any existing symlink component in the prefix. Residual TOCTOU: a
    // component could be swapped between this check and the create, but an attacker
    // with that write access could plant the symlink outright — and the open below is
    // still NOFOLLOW on the final component.
    let mut prefix = PathBuf::new();
    for comp in keys_dir.components() {
        prefix.push(comp);
        if let Ok(md) = fs::symlink_metadata(&prefix)
            && md.file_type().is_symlink()
        {
            return Err(format!(
                "{}: refusing to create keys directory through a symlinked component",
                prefix.display()
            ));
        }
    }
    fs::create_dir_all(keys_dir)
        .map_err(|e| format!("{}: cannot create keys directory: {e}", keys_dir.display()))?;
    let dir_fd = rustix::fs::open(
        keys_dir,
        rustix::fs::OFlags::RDONLY
            | rustix::fs::OFlags::DIRECTORY
            | rustix::fs::OFlags::NOFOLLOW
            | rustix::fs::OFlags::CLOEXEC,
        rustix::fs::Mode::empty(),
    )
    .map_err(|e| format!("{}: cannot open keys directory: {e}", keys_dir.display()))?;
    let stat =
        rustix::fs::fstat(&dir_fd).map_err(|e| format!("{}: stat: {e}", keys_dir.display()))?;
    if stat.st_uid != rustix::process::geteuid().as_raw() {
        return Err(format!(
            "{}: keys directory is owned by another user",
            keys_dir.display()
        ));
    }
    rustix::fs::fchmod(&dir_fd, rustix::fs::Mode::RWXU)
        .map_err(|e| format!("{}: cannot set permissions: {e}", keys_dir.display()))?;
    crate::secret_files::clear_file_acl(&dir_fd)
        .map_err(|e| format!("{}: {e}", keys_dir.display()))?;
    log(&format!(
        "{}: keys directory created with 0700",
        keys_dir.display()
    ));
    Ok(dir_fd)
}

/// Check an owned, regular key file and remove group or other access.
/// Prompt to create a missing file in interactive mode or fail if unattended.
/// New files and forced replacements use fresh 0600 inodes.
///
/// `--force` prompts for replacement contents after checking the existing file's
/// custody. The check does not parse the file.
#[allow(clippy::print_stderr)]
fn ensure_keys_file(
    path: &Path,
    force: bool,
    unattended: bool,
    control: BorrowedFd<'_>,
) -> Result<(), String> {
    use crate::secret_files::{publish_key_file, recover_key_publication};
    use rustix::fs::{FileType, Mode, OFlags, fstat, openat};
    validate_key_file_path(path)?;
    let name = super::load::key_file_name(path)?;
    let dir_fd = super::load::open_key_file_parent(path)?;
    recover_key_publication(dir_fd.as_fd(), control)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    let original = match openat(
        &dir_fd,
        name,
        OFlags::RDONLY | OFlags::NONBLOCK | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(fd) => {
            let st = fstat(&fd).map_err(|e| format!("{}: stat: {e}", path.display()))?;
            if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile
                || st.st_uid != rustix::process::geteuid().as_raw()
                || st.st_nlink != 1
            {
                return Err(format!(
                    "{}: refusing foreign, linked or non-regular keys file",
                    path.display()
                ));
            }
            if st.st_mode & 0o077 != 0 {
                rustix::fs::fchmod(&fd, Mode::RUSR | Mode::WUSR)
                    .map_err(|e| format!("{}: chmod: {e}", path.display()))?;
                log(&format!(
                    "{}: permissions corrected to 0600",
                    path.display()
                ));
            }
            crate::secret_files::clear_file_acl(&fd)?;
            if !force {
                log(&format!("{}: keys file custody checked", path.display()));
                return Ok(());
            }
            Some((fd, st))
        }
        Err(rustix::io::Errno::NOENT) => None,
        Err(e) => {
            return Err(format!(
                "{}: {e} (refusing to follow a symlink)",
                path.display()
            ));
        }
    };
    if unattended {
        return Err(format!(
            "{}: {} (unattended mode cannot prompt)",
            path.display(),
            if original.is_some() {
                "--force re-prompts for key contents"
            } else {
                "keys file not found"
            }
        ));
    }
    if original.is_some() {
        eprintln!(
            "{}: existing keys file passed custody checks.",
            path.display()
        );
        eprintln!("--force given: replace its contents now? [y/N] ");
    } else {
        eprintln!("{}: keys file not found.", path.display());
        eprintln!(
            "Create it now? You will need to paste the key contents (DOTENV_PRIVATE_KEY=<64-hex>...). [y/N] "
        );
    }
    let input = input::read_line().map_err(|_| format!("{}: cannot read input", path.display()))?;
    if !input.trim().eq_ignore_ascii_case("y") {
        if original.is_some() {
            log(&format!(
                "{}: --force declined; existing keys file kept",
                path.display()
            ));
            return Ok(());
        }
        return Err(format!(
            "{}: operator declined to create keys file",
            path.display()
        ));
    }
    let contents = input::read_secret("Paste the keys file contents (Ctrl+D to finish):", false)?;
    if contents.trim().is_empty() {
        return Err(format!(
            "{}: keys file contents must not be empty",
            path.display()
        ));
    }
    publish_key_file(
        dir_fd.as_fd(),
        control,
        name,
        contents.as_bytes(),
        original.as_ref().map(|(fd, stat)| (fd.as_fd(), *stat)),
    )
    .map_err(|e| format!("{}: {e}", path.display()))?;
    if original.is_some() {
        log(&format!(
            "{}: keys file contents replaced (--force)",
            path.display()
        ));
    } else {
        log(&format!("{}: keys file created with 0600", path.display()));
    }
    Ok(())
}

/// Verify keychain items exist for the wanted key variables. If they
/// don't exist and we're in interactive mode, offer to seed them.
/// `--force` re-seeds every wanted item, including existing ones. macOS only.
#[cfg(target_os = "macos")]
#[allow(clippy::print_stderr)]
fn ensure_keychain_items(
    service: &str,
    wanted: &[String],
    force: bool,
    unattended: bool,
) -> Result<(), String> {
    let mut missing: Vec<&str> = Vec::new();
    for var in wanted {
        // Existence check via the Security.framework API — no subprocess; retrieved
        // bytes zeroized on drop.
        match security_framework::passwords::get_generic_password(service, var) {
            Ok(bytes) => {
                let _ = zeroize::Zeroizing::new(bytes); // zeroize on drop
            }
            Err(_) => missing.push(var),
        }
    }

    // --force re-seeds every wanted item, present or not; without it only the missing
    // ones are offered.
    let to_seed: Vec<&str> = if force {
        wanted.iter().map(String::as_str).collect()
    } else {
        missing
    };

    if to_seed.is_empty() {
        log(&format!(
            "keychain {service}: all {wanted_len} item(s) verified",
            wanted_len = wanted.len()
        ));
        return Ok(());
    }

    if unattended {
        return Err(format!(
            "keychain {service}: {seed_len} item(s) to seed (unattended mode — cannot prompt)",
            seed_len = to_seed.len()
        ));
    }

    // Interactive: offer to seed
    eprintln!("keychain {service}: items to seed: {}", to_seed.join(", "));
    eprintln!("Seed them now? You will need to paste each key value. [y/N] ");
    let input = input::read_line()?;
    if !input.trim().eq_ignore_ascii_case("y") {
        return Err(format!(
            "keychain {service}: operator declined to seed items"
        ));
    }

    for var in &to_seed {
        let value = input::read_secret(&format!("Paste value for {var}:"), true)?;
        let value = value.trim();
        if value.is_empty() {
            return Err(format!("{var}: empty value, refusing to seed"));
        }
        // Seed via the Security.framework API, not the security CLI:
        // `add-generic-password -w <value>` exposes key material in the subprocess
        // argv, readable by any local process via ps / proc_pidinfo.
        security_framework::passwords::set_generic_password(service, var, value.as_bytes())
            .map_err(|e| format!("keychain {service}: failed to seed {var}: {e}"))?;
        log(&format!("keychain {service}: seeded {var}"));
    }

    Ok(())
}

/// Check access to the selected key source using runtime selection and file custody rules.
fn verify_key_sources(cfg: &ExecConfig, wanted: &[String]) -> Result<(), String> {
    use super::load::{KeyFileSource, open_key_file};

    #[cfg(not(target_os = "macos"))]
    let _ = wanted;
    for spec in &cfg.keys {
        match spec {
            KeySourceSpec::Credential(name) => {
                let Some(path) = super::source::credential_path(name)? else {
                    continue;
                };
                open_key_file(&path, KeyFileSource::Credential)?;
            }
            KeySourceSpec::File(path) => {
                validate_key_file_path(path)?;
                if path.starts_with("/nix/store") {
                    return Err(format!(
                        "{}: refusing plaintext private keys from the world-readable Nix store",
                        path.display()
                    ));
                }
                open_key_file(path, KeyFileSource::File)?;
            }
            KeySourceSpec::Keychain(service) => {
                #[cfg(target_os = "macos")]
                {
                    for var in wanted {
                        // Security.framework API — no subprocess; retrieved bytes
                        // zeroized on drop.
                        match security_framework::passwords::get_generic_password(service, var) {
                            Ok(bytes) => {
                                let _ = zeroize::Zeroizing::new(bytes); // zeroize on drop
                            }
                            Err(_) => {
                                return Err(format!(
                                    "keychain {service}: no item for account {var} (fail closed)"
                                ));
                            }
                        }
                    }
                }
                #[cfg(not(target_os = "macos"))]
                {
                    let _ = service;
                    return Err("keychain source is only available on macOS".into());
                }
            }
            KeySourceSpec::Environment => {
                // Require each adapter namespace with the same exact-prefix predicate
                // as KeyRing::from_env; unrelated keys must not satisfy setup checks.
                for naming in cfg.required_namings() {
                    let prefix = naming.key_prefix();
                    // vars_os: std::env::vars() panics during iteration on non-Unicode
                    // entries — an abort under panic=abort, not a clean verification
                    // failure.
                    if !std::env::vars_os().any(|(k, value)| {
                        let _value = zeroize::Zeroizing::new(value.into_encoded_bytes());
                        k.to_str()
                            .is_some_and(|k| crate::keys::is_key_var_name(prefix, k))
                    }) {
                        return Err(format!("environment: no {prefix}* variables set"));
                    }
                }
            }
        }
        log("setup: selected key source is accessible");
        return Ok(());
    }

    Err("no usable key source (configure keys=[…] or set DOTENV_PRIVATE_KEY*)".into())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)]
mod tests;
