//! Read a public launch config, load keys, decrypt inputs, and project values
//! before replacing the launcher with the target binary through `execvp`.
//! Decrypted values are injected as bytes without shell evaluation. Plaintext
//! dotenv inputs follow `dotenvy` parsing rules, including variable substitution.

use std::collections::{HashMap, HashSet};
use std::ffi::OsString;
use std::os::fd::OwnedFd;
use std::os::unix::ffi::OsStringExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};

#[cfg(target_os = "linux")]
use rustix::runtime_448b8ad740e2a26f as runtime;

use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::adapter::KeyNaming;
use crate::bundle::{parse_bundle, resolve_bundle};
use crate::exec_config::{ExecConfig, ExecMode};
use crate::key_source::load_ring;
use crate::keys::{is_private_key_var_name, resolve_all};
use crate::monitor::{self, STOP_SIGNALS};
use crate::ramdisk::open_verified_ramdisk_dir;
use crate::secret_files::{
    Resolved, SecretFileWriter, cleanup_failed_launch, cleanup_written, env_pairs,
    open_secrets_dir, prune_stale_at,
};
use crate::server::{fetch_bytes_with_options, log, read_regular_capped};
use crate::watchdog::{self, Managed};

/// Guard deferring termination signals across the window where plaintext
/// secret files exist on the ramdisk/tmpfs. A
/// signal landing mid-write would otherwise strand partial plaintext, so
/// the four termination signals (`STOP_SIGNALS`) are *blocked* across the
/// window. The sibling monitor is then forked — it inherits the blocked
/// mask and keeps it for life (see monitor.rs) — and the parent restores
/// the saved mask before execvp so the service starts with a clean
/// signal state.
///
/// The monitor consumes stop signals synchronously. This guard protects
/// the write window with `block` and restores the captured mask through
/// `restore_mask` on Linux and macOS. A block failure is logged and leaves
/// that window unguarded; terminal-input callers refuse to proceed.
#[cfg(target_os = "macos")]
pub(crate) struct TerminationGuard {
    /// `None` only if the block call failed (logged); restore then no-ops
    /// rather than installing an empty mask that would unblock signals the
    /// launcher's parent deliberately blocked — mirrors the Linux leg.
    old: Option<libc::sigset_t>,
}

#[cfg(target_os = "macos")]
impl TerminationGuard {
    pub(crate) fn block() -> Self {
        Self::block_signals(&STOP_SIGNALS)
    }

    pub(crate) fn block_input() -> Self {
        Self::block_signals(&[
            STOP_SIGNALS[0],
            STOP_SIGNALS[1],
            STOP_SIGNALS[2],
            STOP_SIGNALS[3],
            rustix::process::Signal::TSTP,
        ])
    }

    pub(crate) fn active(&self) -> bool {
        self.old.is_some()
    }

    fn block_signals(signals: &[rustix::process::Signal]) -> Self {
        unsafe {
            // SAFETY: zeroed sigset_t is a valid empty set representation;
            // all pointers are valid and outlive the calls.
            let mut set: libc::sigset_t = std::mem::zeroed();
            libc::sigemptyset(&mut set);
            for sig in signals {
                libc::sigaddset(&mut set, sig.as_raw());
            }
            let mut old: libc::sigset_t = std::mem::zeroed();
            // pthread form: correct in single- and multi-threaded processes.
            if libc::pthread_sigmask(libc::SIG_BLOCK, &set, &mut old) != 0 {
                // Cannot realistically fail (bad arguments are impossible
                // here) — but if it ever does, log and run unguarded
                // rather than silently pretend the window is protected.
                log("termination-guard: pthread_sigmask failed");
                return Self { old: None };
            }
            Self { old: Some(old) }
        }
    }

    pub(crate) fn input_pending(&self) -> Result<bool, String> {
        // SAFETY: sigpending initializes valid storage; sigismember receives that set.
        unsafe {
            let mut pending: libc::sigset_t = std::mem::zeroed();
            if libc::sigpending(&mut pending) != 0 {
                return Err("cannot check pending input signals".into());
            }
            Ok(STOP_SIGNALS
                .iter()
                .any(|s| libc::sigismember(&pending, s.as_raw()) == 1)
                || libc::sigismember(&pending, libc::SIGTSTP) == 1)
        }
    }

    /// Restore the saved signal mask. The parent calls this before
    /// execvp — the child must not inherit blocked termination signals.
    pub(crate) fn restore_mask(&self) {
        if let Some(old) = &self.old {
            unsafe {
                // SAFETY: restoring a previously saved valid mask.
                libc::pthread_sigmask(libc::SIG_SETMASK, old, std::ptr::null_mut());
            }
        }
    }
}

#[cfg(target_os = "macos")]
impl Drop for TerminationGuard {
    fn drop(&mut self) {
        self.restore_mask();
    }
}

/// Linux leg of the guard (see the macOS docs above): same block/restore
/// contract via rustix's raw `rt_sigprocmask` — no libc FFI.
#[cfg(target_os = "linux")]
pub(crate) struct TerminationGuard {
    /// `None` only if the block call failed (logged); restore then no-ops
    /// rather than clobbering a mask that was never captured.
    old: Option<runtime::KernelSigSet>,
}

#[cfg(target_os = "linux")]
impl TerminationGuard {
    pub(crate) fn block() -> Self {
        Self::block_signals(&STOP_SIGNALS)
    }

    pub(crate) fn block_input() -> Self {
        Self::block_signals(&[
            STOP_SIGNALS[0],
            STOP_SIGNALS[1],
            STOP_SIGNALS[2],
            STOP_SIGNALS[3],
            rustix::process::Signal::TSTP,
        ])
    }

    pub(crate) fn active(&self) -> bool {
        self.old.is_some()
    }

    fn block_signals(signals: &[rustix::process::Signal]) -> Self {
        let mut set = runtime::KernelSigSet::empty();
        for sig in signals {
            set.insert(*sig);
        }
        // SAFETY: the set holds standard termination signals and, for
        // terminal input, TSTP — none reserved by any libc (glibc
        // reserves 32/33, untouched). The launcher is single-threaded at
        // this point (the exec path spawns no threads; worker threads
        // exist only in serve mode).
        match unsafe { runtime::kernel_sigprocmask(runtime::How::BLOCK, Some(&set)) } {
            Ok(old) => Self { old: Some(old) },
            Err(e) => {
                // rt_sigprocmask cannot realistically fail here (EINVAL/
                // EFAULT cover bad arguments, both impossible) — but if it
                // ever does, log it and run unguarded rather than silently
                // pretend the window is protected.
                log(&format!("termination-guard: sigprocmask failed: {e}"));
                Self { old: None }
            }
        }
    }

    pub(crate) fn input_pending(&self) -> Result<bool, String> {
        let pending = runtime::kernel_sigpending();
        Ok(STOP_SIGNALS.iter().any(|s| pending.contains(*s))
            || pending.contains(rustix::process::Signal::TSTP))
    }

    /// Restore the saved signal mask (see the macOS docs).
    pub(crate) fn restore_mask(&self) {
        if let Some(old) = &self.old {
            // SAFETY: restoring a mask previously returned by the kernel
            // for this thread.
            let _ = unsafe { runtime::kernel_sigprocmask(runtime::How::SETMASK, Some(old)) };
        }
    }
}

#[cfg(target_os = "linux")]
impl Drop for TerminationGuard {
    fn drop(&mut self) {
        self.restore_mask();
    }
}

/// Read and deserialize an exec configuration from a JSON file.
///
/// # Errors
///
/// Returns an error if the configuration cannot be read or parsed.
pub fn parse_exec_config(config_path: &Path) -> Result<ExecConfig, String> {
    load_exec_config(config_path).map(|(config, _)| config)
}

/// Read an exec configuration and hash the exact bytes that were parsed.
///
/// # Errors
///
/// Returns an error if the configuration cannot be read or parsed.
pub(crate) fn read_exec_config(config_path: &Path) -> Result<(ExecConfig, [u8; 32]), String> {
    let (config, raw) = load_exec_config(config_path)?;
    Ok((config, Sha256::digest(&raw).into()))
}

fn load_exec_config(config_path: &Path) -> Result<(ExecConfig, Zeroizing<Vec<u8>>), String> {
    let raw = read_regular_capped(config_path, rustix::fs::OFlags::empty())?;
    let config =
        serde_json::from_slice(&raw).map_err(|e| format!("{}: {e}", config_path.display()))?;
    Ok((config, raw))
}

/// Validate the public shape of an exec config without decrypting,
/// reading key material, or inspecting deployment resources. Only the
/// configuration file is read. This is the `--check` contract for CI.
pub fn check_config(config_path: &Path) -> Result<(), String> {
    let cfg = parse_exec_config(config_path)?;
    cfg.validate_shape()
}

/// Preflight key freshness check: fail if any encrypted env value was
/// skipped during resolution because the key ring could not decrypt it.
/// Under `strict: false`, the failure list recorded by `resolve_all` makes
/// every skipped value visible to `--verify-keys`, including partial rotation.
///
/// Bundle files need no scan here: `resolve_bundle` is all-or-nothing —
/// the first undecryptable entry aborts `decrypt()` regardless of
/// `strict`, so stale bundle keys already fail closed before this check
/// runs.
fn verify_key_freshness(failed: &[(String, String)]) -> Result<(), String> {
    if let Some((k, _)) = failed.first() {
        return Err(format!(
            "--verify-keys failed: key ring could not decrypt {k} (stale keys from a previous rotation?)"
        ));
    }
    Ok(())
}

/// Enforce the global identifier constraint on `credential_keys` up front.
/// These raw JSON strings are later used as filenames (`dir.join(k)`) and as
/// env-var name fragments (`{k}_FILE`); unlike env/files mode they don't pass
/// through `resolve_all`'s `is_ident` check, so without this a key like
/// `"../evil"` or an absolute path could escape the ramdisk-verified
/// `secrets_dir` (path traversal) or inject an arbitrary env var name.
/// Fail closed: validate ALL entries before any file is written or any
/// socket is fetched, so a bad key later in the list can't leave a partial
/// plaintext write behind.
fn validate_credential_keys(keys: &[String]) -> Result<(), String> {
    for k in keys {
        if !crate::keys::is_ident(k) {
            return Err(format!(
                "credential key {k:?}: not a valid identifier (refusing to use as filename/env name)"
            ));
        }
    }
    Ok(())
}

/// Decrypt all configured inputs. Returns the resolved (name, plaintext)
/// pairs plus the `(name, error)` list of encrypted env values skipped
/// under `strict: false` (consumed by `verify_key_freshness`).
fn decrypt(cfg: &ExecConfig) -> Result<(Resolved, Vec<(String, String)>), String> {
    if cfg.env_files.is_empty() && cfg.bundle_files.is_empty() {
        return Err("exec config lists no env_files or bundle_files".into());
    }
    // Build the wanted key list: env files map via Env naming, bundle
    // files map via Bundle naming. Both are needed in the key ring.
    let mut wanted: Vec<String> = Vec::new();
    for f in &cfg.env_files {
        wanted.push(KeyNaming::Env.key_var_for(f)?);
    }
    for f in &cfg.bundle_files {
        wanted.push(KeyNaming::Bundle.key_var_for(f)?);
    }
    let ring = load_ring(&cfg.keys, &wanted, &cfg.required_namings())?;

    // Resolve .env files (if any) via the env adapter. Values skipped under strict:false
    // are recorded in `failed` so --verify-keys can fail closed on a partial key
    // rotation.
    let (mut resolved, failed): (Resolved, Vec<(String, String)>) = if cfg.env_files.is_empty() {
        (Vec::new(), Vec::new())
    } else {
        let r = resolve_all(
            &cfg.env_files,
            &ring,
            cfg.overload,
            cfg.strict,
            &|k| std::env::var_os(k).is_some(),
            KeyNaming::Env,
        )?;
        (r.resolved, r.failed)
    };

    let mut positions: HashMap<String, usize> = resolved
        .iter()
        .enumerate()
        .map(|(i, (name, _))| (name.clone(), i))
        .collect();
    // Bundle files follow env files and use the same first/last-wins contract.
    for bundle_path in &cfg.bundle_files {
        let raw = read_regular_capped(bundle_path, rustix::fs::OFlags::NOFOLLOW)?;
        let bundle = parse_bundle(&raw, bundle_path)?;
        let bundle_resolved = resolve_bundle(&bundle, &ring, bundle_path)?;
        for (name, value, encoding) in bundle_resolved {
            // Check process-env precedence (same as resolve_all)
            if !cfg.overload && std::env::var_os(&name).is_some() {
                continue;
            }
            // NUL check for utf8 entries that would become env vars. One rule for every
            // env-bound value: NUL is a hard error, identical to the .env path in
            // env_pairs — no strict-gated skip.
            if matches!(cfg.mode, ExecMode::Env)
                && encoding == crate::bundle::Encoding::Utf8
                && value.contains(&0)
            {
                return Err(format!(
                    "{name}: value contains a NUL byte; cannot be an environment variable (use files mode)"
                ));
            }
            if let Some(&i) = positions.get(&name) {
                if cfg.overload {
                    resolved[i].1 = value;
                }
            } else {
                positions.insert(name.clone(), resolved.len());
                resolved.push((name, value));
            }
        }
    }

    Ok((resolved, failed))
}

struct FileProjection {
    fd: OwnedFd,
    path: PathBuf,
    managed: Option<Managed>,
}

impl FileProjection {
    fn open(cfg: &ExecConfig, raw_config: &[u8]) -> Result<Self, String> {
        let dir = cfg
            .secrets_dir
            .as_deref()
            .ok_or("file projection requires secrets_dir")?;
        let fd = match &cfg.verify_ramdisk {
            Some(mount) => open_verified_ramdisk_dir(mount, dir)?,
            None => open_secrets_dir(dir)
                .map_err(|e| format!("{}: {e} (refusing to follow a symlink)", dir.display()))?,
        };
        let path = crate::secret_files::validate_projection(&fd, dir)?;
        let managed = if let Some(socket) = &cfg.watchdog_socket {
            let digest = Sha256::digest(raw_config).into();
            Some(Managed::begin(socket, digest, &fd)?)
        } else {
            watchdog::require_legacy(&fd)?;
            None
        };
        Ok(Self { fd, path, managed })
    }

    fn publish<T>(&self, write: impl FnOnce() -> Result<T, String>) -> Result<T, String> {
        if let Some(managed) = &self.managed {
            managed.publish(&self.fd, write)
        } else {
            write()
        }
    }

    fn report_abort(&self, managed: &Managed, written: &[String]) {
        if let Err(error) = managed.abort(&self.fd, written) {
            log(&format!("exec: watchdog abort: {error}"));
        }
    }

    fn abort_launch(&self, written: &[String]) {
        if let Some(managed) = &self.managed {
            self.report_abort(managed, written);
        } else {
            cleanup_written(&self.fd, written);
        }
    }
}

fn materialize_files(
    cfg: &ExecConfig,
    projection: &FileProjection,
    verify_keys: bool,
    extra: &mut Vec<(OsString, OsString)>,
    written: &mut Vec<String>,
) -> Result<(), String> {
    let (resolved, failed) = decrypt(cfg)?;
    if verify_keys {
        verify_key_freshness(&failed)?;
    }
    if projection.managed.is_none() {
        let keep_keys: Vec<String> = resolved.iter().map(|(key, _)| key.clone()).collect();
        prune_stale_at(&projection.fd, &projection.path, &keep_keys)?;
    }
    let result = projection.publish(|| {
        let mut writer = SecretFileWriter::new(&projection.fd, &projection.path);
        written.reserve(resolved.len());
        for (key, value) in &resolved {
            let path = writer.write(key, value)?;
            written.push(key.clone());
            extra.push((OsString::from(format!("{key}_FILE")), path.into_os_string()));
            if cfg.passthrough.iter().any(|name| name == key) {
                if value.contains(&0) {
                    return Err(format!("{key}: passthrough value contains NUL"));
                }
                extra.push((
                    OsString::from(key.clone()),
                    OsString::from_vec(value.to_vec()),
                ));
            }
        }
        let mut env_names = HashSet::with_capacity(extra.len());
        for (name, _) in extra.iter() {
            if !env_names.insert(name) {
                return Err(format!(
                    "{}: duplicate files-mode environment variable",
                    name.to_string_lossy()
                ));
            }
        }
        Ok(())
    });
    if result.is_err() && projection.managed.is_none() {
        cleanup_failed_launch(&projection.fd, &projection.path, written);
    }
    result
}

fn materialize_credentials(
    cfg: &ExecConfig,
    projection: &FileProjection,
    extra: &mut Vec<(OsString, OsString)>,
    written: &mut Vec<String>,
) -> Result<(), String> {
    if projection.managed.is_none() {
        prune_stale_at(&projection.fd, &projection.path, &cfg.credential_keys)?;
    }
    let mut writer = SecretFileWriter::new(&projection.fd, &projection.path);
    written.reserve(cfg.credential_keys.len());
    for key in &cfg.credential_keys {
        let source = cfg
            .sockets
            .get(key)
            .ok_or_else(|| format!("{key}: no socket mapped in exec config"))?;
        // Keep the credential roundtrip outside the lifecycle gate.
        let output =
            fetch_bytes_with_options(&source.path, source.protocol, Some(source.server_uid))
                .and_then(|value| projection.publish(|| writer.write(key, &value)));
        let path = match output {
            Ok(path) => path,
            Err(error) => {
                if projection.managed.is_none() {
                    cleanup_failed_launch(&projection.fd, &projection.path, written);
                }
                return Err(error);
            }
        };
        written.push(key.clone());
        extra.push((OsString::from(format!("{key}_FILE")), path.into_os_string()));
    }
    extra.push((
        OsString::from("CREDENTIALS_DIRECTORY"),
        projection.path.as_os_str().to_os_string(),
    ));
    Ok(())
}

/// Decrypt configured secret inputs, inject them into the child
/// context, and `execvp` the target binary. The process image is
/// replaced — this function never returns on success.
/// An enrolled projection must acquire publication authority and register
/// its monitor before launching the application.
///
/// # Errors
///
/// Return an error if validation, secret resolution or projection, or process
/// launch fails. Files-mode pointers and passthrough variables must have
/// distinct environment names.
pub fn exec(config_path: &Path, argv: &[OsString], verify_keys: bool) -> Result<(), String> {
    let (cfg, raw_config) = load_exec_config(config_path)?;
    cfg.validate_shape()?;

    let program = argv.first().ok_or("exec: empty argv")?;
    // Both the publication window and the fork inherit the blocked stop signals.
    let sig_guard = TerminationGuard::block();
    if cfg.mode == ExecMode::Credentials {
        if cfg.credential_keys.is_empty() {
            return Err("credentials mode requires credential_keys".into());
        }
        validate_credential_keys(&cfg.credential_keys)?;
    }
    let file_projection = cfg.mode == ExecMode::Files
        || (cfg.mode == ExecMode::Credentials && !cfg.sockets.is_empty());
    let projection = if file_projection {
        Some(FileProjection::open(&cfg, &raw_config)?)
    } else {
        None
    };
    drop(raw_config);

    let mut extra: Vec<(OsString, OsString)> = Vec::new();
    let mut written: Vec<String> = Vec::new();
    let materialized = match cfg.mode {
        ExecMode::Env => {
            let (resolved, failed) = decrypt(&cfg)?;
            if verify_keys {
                verify_key_freshness(&failed)?;
            }
            extra = env_pairs(&resolved)?;
            Ok(())
        }
        ExecMode::Files => materialize_files(
            &cfg,
            projection.as_ref().ok_or("missing file projection")?,
            verify_keys,
            &mut extra,
            &mut written,
        ),
        ExecMode::Credentials => {
            if let Some(projection) = &projection {
                materialize_credentials(&cfg, projection, &mut extra, &mut written)
            } else {
                // PID 1 owns these credential files; only project their paths.
                let dir = crate::key_source::credential_directory()?
                    .ok_or("postmaster credentials expected but CREDENTIALS_DIRECTORY is unset")?;
                let dir = crate::secret_files::validate_directory_path(&dir)?;
                let dir_fd =
                    open_secrets_dir(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
                for k in &cfg.credential_keys {
                    let stat = rustix::fs::statat(
                        &dir_fd,
                        k.as_str(),
                        rustix::fs::AtFlags::SYMLINK_NOFOLLOW,
                    )
                    .map_err(|e| format!("{}: credential: {e}", dir.join(k).display()))?;
                    if !rustix::fs::FileType::from_raw_mode(stat.st_mode).is_file() {
                        return Err(format!(
                            "{}: credential is not a regular file",
                            dir.join(k).display()
                        ));
                    }
                    extra.push((
                        OsString::from(format!("{k}_FILE")),
                        dir.join(k).into_os_string(),
                    ));
                }
                Ok(())
            }
        }
    };
    if let Err(error) = materialized {
        if let Some(projection) = &projection
            && let Some(managed) = &projection.managed
        {
            projection.report_abort(managed, &written);
        }
        return Err(error);
    }

    // Zeroization is complete at this point (the key ring dropped inside
    // decrypt(); `resolved` dropped at the end of each arm above): fork
    // the sibling monitor BEFORE exec. The fork-child keeps the guard's
    // blocked mask for life and supervises this process — stop-signal
    // forwarding, bounded grace, SIGKILL escalation, and a cleanup attempt
    // when it observes service death (see monitor.rs). The parent execs the service, so
    // MainPID is unchanged. The monitor runs for ALL exec launches,
    // including env mode (uniform semantics; its cleanup is a no-op
    // there). The pid is captured pre-fork: post-fork the parent IS the
    // service-to-be, so the monitor needs no racy getppid.
    let service_pid = rustix::process::getpid();
    // SAFETY: fork(2) in a single-threaded process (the exec path spawns
    // no threads; the daemon's worker threads exist only in serve mode).
    // The fork-child first SCRUBS the inherited `extra` env pairs in
    // place (monitor::wipe_pair: zeroize, then drop — destructors and
    // free() in the child), then executes only monitor::run's
    // async-signal-safe syscall set (no allocation, no stdio locks, no
    // destructors — documented in monitor.rs) and exits via
    // _exit/exit_group. The scrub's free()s are sound here because the
    // production fork parent is single-threaded at fork, so no malloc
    // lock can be held by another thread; under `cargo test`
    // (multithreaded) test children fork with no `extra` to scrub.
    // rustix deliberately has no fork wrapper; on Linux this is the one
    // libc FFI call on the exec path, flagged in
    // docs/src/unsafe-code/monitor.md.
    match unsafe { libc::fork() } {
        -1 => {
            // No monitor means no stop semantics and no cleanup on
            // abnormal death: fail closed like an exec failure rather
            // than launch unsupervised.
            let err = std::io::Error::last_os_error();
            if let Some(projection) = &projection {
                projection.abort_launch(&written);
            }
            log(&format!("exec {}: fork: {err}", program.to_string_lossy()));
            return Err(format!("exec {}: fork: {err}", program.to_string_lossy()));
        }
        0 => {
            // Fork-child = the monitor (never returns). sig_guard is
            // deliberately NOT dropped here: monitor::run diverges
            // (`-> !`) and the _exit path runs no destructors, so the
            // termination mask stays blocked for the monitor's life
            // (run() re-asserts the block regardless). The inherited
            // `extra` env pairs are SCRUBBED first — they hold plaintext
            // values in env mode (and files-mode passthrough), and
            // free() alone would leave the bytes in the monitor's
            // mapped pages for its whole life (threat model: monitor
            // inherited heap).
            for (k, v) in extra {
                drop(monitor::wipe_pair(k, v));
            }
            let dir_fd = projection.as_ref().map(|projection| &projection.fd);
            let managed = projection
                .as_ref()
                .and_then(|projection| projection.managed.as_ref());
            monitor::run(service_pid, dir_fd, written, managed);
        }
        child => {
            if let Some(projection) = &projection
                && let Some(managed) = &projection.managed
            {
                let armed = u32::try_from(child)
                    .map_err(|_| "exec: invalid monitor pid".to_string())
                    .and_then(|monitor| managed.arm(&projection.fd, monitor));
                if let Err(error) = armed {
                    projection.report_abort(managed, &written);
                    return Err(error);
                }
            }
        }
    }
    // Parent only from here (the fork-child diverged). Restore the
    // pre-guard signal mask so the service starts with a clean signal
    // state, then exec the service.
    sig_guard.restore_mask();
    let mut cmd = std::process::Command::new(program);
    cmd.args(&argv[1..]).envs(extra);
    // Remove after projection so resolved values cannot reintroduce private-key variables.
    let private_key_names: Vec<_> = std::env::vars_os()
        .map(|(name, _)| name)
        .chain(cmd.get_envs().map(|(name, _)| name.to_os_string()))
        .filter(|name| name.to_str().is_some_and(is_private_key_var_name))
        .collect();
    for name in private_key_names {
        cmd.env_remove(name);
    }
    let err = cmd.exec(); // only returns on failure
    // execvp failed: the process image was NOT replaced, so any plaintext secret files
    // written above would otherwise persist (the macOS ramdisk survives process death).
    // Remove them before returning the error. The monitor watching this process fires
    // on the imminent exit and cleans again — unlinkat of already-removed names is a
    // no-op.
    if let Some(projection) = &projection {
        projection.abort_launch(&written);
    }
    log(&format!("exec {}: {err}", program.to_string_lossy()));
    Err(format!("exec {}: {err}", program.to_string_lossy()))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic, unused_qualifications)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn validate_credential_keys_accepts_identifiers() {
        assert!(validate_credential_keys(&["DB_URL".to_string()]).is_ok());
    }

    #[test]
    fn validate_credential_keys_rejects_path_traversal_and_bad_identifiers() {
        for bad in ["../evil", "a/b", "", "A B"] {
            let err = validate_credential_keys(&[bad.to_string()]).unwrap_err();
            assert!(
                err.contains("identifier"),
                "key {bad:?}: expected error mentioning 'identifier', got {err:?}"
            );
        }
    }

    #[test]
    fn exec_rejects_empty_argv_instead_of_panicking() {
        use std::os::unix::fs::PermissionsExt;
        // A config that resolves cleanly in "env" mode (no ramdisk/creds
        // machinery involved) so the empty-argv guard is what's exercised,
        // not an earlier, unrelated failure.
        let d = crate::test_util::temp_dir::TestDir::new("launcher");
        let keys_path = d.join(".env.keys");
        fs::write(
            &keys_path,
            format!("DOTENV_PRIVATE_KEY={}\n", "11".repeat(32)),
        )
        .unwrap();
        // KeyRing::load enforces 0600-or-stricter.
        fs::set_permissions(&keys_path, fs::Permissions::from_mode(0o600)).unwrap();
        let env_path = d.join(".env");
        fs::write(&env_path, "A=hello\n").unwrap();
        let cfg_path = d.join("exec.json");
        fs::write(
            &cfg_path,
            format!(
                r#"{{"mode":"env","keys":[{{"file":"{}"}}],"env_files":["{}"]}}"#,
                keys_path.display(),
                env_path.display()
            ),
        )
        .unwrap();

        let err = exec(&cfg_path, &[], false).unwrap_err();
        assert!(err.contains("empty argv"), "{err}");
    }
}
