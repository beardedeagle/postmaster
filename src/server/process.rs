//! Platform process hardening and trusted peer user lookup.

#[cfg(not(target_os = "macos"))]
use std::fs;
#[cfg(target_os = "macos")]
use std::path::Path;
use std::path::PathBuf;

use super::log;

/// Attempt to disable dumps and peer tracing and lock memory on Linux.
/// Failures are logged. Dumpability and memory locks reset across exec.
#[cfg(target_os = "linux")]
pub fn harden_process() {
    // No core dumps, no ptrace from non-privileged peers. Best-effort by policy, but a
    // failure is security-relevant — log it.
    if let Err(e) =
        rustix::process::set_dumpable_behavior(rustix::process::DumpableBehavior::NotDumpable)
    {
        log(&format!(
            "hardening: set_dumpable(NotDumpable) failed: {e} — core dumps/ptrace not disabled"
        ));
    }
    // Best effort: keep key material off swap even without the unit-level
    // MemorySwapMax=0 belt (may fail under RLIMIT_MEMLOCK; that's fine —
    // but say so).
    if let Err(e) =
        rustix::mm::mlockall(rustix::mm::MlockAllFlags::CURRENT | rustix::mm::MlockAllFlags::FUTURE)
    {
        log(&format!(
            "hardening: mlockall failed: {e} — decrypted secrets may swap to disk (check RLIMIT_MEMLOCK)"
        ));
    }
}

/// Attempt to disable core dumps and, in release builds, peer tracing on macOS.
/// Failures are logged.
#[cfg(target_os = "macos")]
pub fn harden_process() {
    // Closest analog to PR_SET_DUMPABLE for dumps: no core files, ever. Best-effort by
    // policy, but failures are security-relevant — log them.
    if let Err(e) = rustix::process::setrlimit(
        rustix::process::Resource::Core,
        rustix::process::Rlimit {
            current: Some(0),
            maximum: Some(0),
        },
    ) {
        log(&format!(
            "hardening: setrlimit(Core, 0) failed: {e} — core dumps not disabled"
        ));
    }
    // macOS has no mlockall(2); its swap is encrypted by default, so pages
    // that do swap out are ciphertext at rest. Deny debugger attach in
    // release builds (the ptrace-from-peers half of PR_SET_DUMPABLE).
    #[cfg(not(debug_assertions))]
    {
        // SAFETY: PT_DENY_ATTACH takes no pointer arguments; null addr and
        // zero data are the documented invocation.
        let rc = unsafe { libc::ptrace(libc::PT_DENY_ATTACH, 0, std::ptr::null_mut(), 0) };
        if rc != 0 {
            let err = std::io::Error::last_os_error();
            log(&format!(
                "hardening: PT_DENY_ATTACH failed: {err} — debugger attach not denied"
            ));
        }
    }
}

/// Resolve a user name to a UID using the platform's verified `id` command.
///
/// # Errors
///
/// Returns an error if the name is empty or starts with `-`, the command
/// cannot be verified or run successfully, or its output is not a numeric UID.
pub fn uid_of(name: &str) -> Result<u32, String> {
    if name.is_empty() || name.starts_with('-') {
        return Err(format!("peer_user {name:?}: expected a user name"));
    }
    // Trust boundary: a compromised `id` returning a wrong uid would defeat the socket
    // peer-uid ACL. macOS invokes /usr/bin/id by absolute path under SIP, verified via
    // codesign. Linux never uses PATH resolution — a PATH-resolved `id` would inherit a
    // potentially attacker-controlled PATH; instead the first candidate absolute path
    // that verifies (regular file, root-owned, no group/other write bits — checked by
    // fstat on an O_NOFOLLOW|CLOEXEC fd) is invoked, and if none verifies the lookup
    // fails closed.
    #[cfg(target_os = "macos")]
    let id = {
        crate::keys::verify_external_binary(Path::new("/usr/bin/id"))?;
        PathBuf::from("/usr/bin/id")
    };
    #[cfg(not(target_os = "macos"))]
    let id = verified_id_binary()?;
    let mut command = std::process::Command::new(&id);
    #[cfg(not(target_os = "macos"))]
    {
        use std::os::unix::process::CommandExt as _;
        // A multicall target such as NixOS Coreutils dispatches by argv[0].
        command.arg0("id");
    }
    let out = command
        .args(["-u", "--", name])
        .output()
        .map_err(|e| format!("{}: {e}", id.display()))?;
    if !out.status.success() {
        return Err(format!("peer_user {name:?}: no such user"));
    }
    String::from_utf8_lossy(&out.stdout)
        .trim()
        .parse::<u32>()
        .map_err(|_| format!("peer_user {name:?}: `id -u` output not a uid"))
}

/// First `id(1)` candidate that exists and verifies, or a fail-closed
/// error listing why each was rejected (Linux only — see `uid_of`).
/// Candidates are well-known absolute paths in preference order; the
/// NixOS path covers systems without /usr/bin or /bin.
#[cfg(not(target_os = "macos"))]
pub(super) fn verified_id_binary() -> Result<PathBuf, String> {
    const CANDIDATES: [&str; 3] = ["/usr/bin/id", "/bin/id", "/run/current-system/sw/bin/id"];
    let mut failures: Vec<String> = Vec::new();
    for path in CANDIDATES {
        match verify_id_candidate(path) {
            Ok(target) => return Ok(target),
            Err(e) => failures.push(e),
        }
    }
    Err(format!(
        "no trustworthy `id` binary found (refusing PATH resolution; tried {}): {}",
        CANDIDATES.join(", "),
        failures.join("; ")
    ))
}

/// Resolve a system alias, verify its protected target by opened fd, and return
/// that target for invocation. The final open uses O_NOFOLLOW|CLOEXEC.
/// The target must be a regular file owned by root with no group/other write
/// bits. Type, owner and mode are checked on the same opened inode.
#[cfg(not(target_os = "macos"))]
pub(super) fn verify_id_candidate(path: &str) -> Result<PathBuf, String> {
    let target = fs::canonicalize(path).map_err(|e| format!("{path}: resolve: {e}"))?;
    crate::secret_files::validate_directory_path(
        target.parent().ok_or("id requires a parent directory")?,
    )?;
    let fd = rustix::fs::open(
        &target,
        rustix::fs::OFlags::RDONLY | rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::CLOEXEC,
        rustix::fs::Mode::empty(),
    )
    .map_err(|e| format!("{path}: {e}"))?;
    let stat = rustix::fs::fstat(&fd).map_err(|e| format!("{path}: fstat: {e}"))?;
    if !rustix::fs::FileType::from_raw_mode(stat.st_mode).is_file() {
        return Err(format!("{path}: not a regular file"));
    }
    if stat.st_uid != 0 {
        return Err(format!(
            "{path}: owned by uid {} (expected root/0); refusing to trust",
            stat.st_uid
        ));
    }
    if rustix::fs::Mode::from_bits_truncate(stat.st_mode)
        .intersects(rustix::fs::Mode::WGRP | rustix::fs::Mode::WOTH)
    {
        return Err(format!("{path}: group/other writable; refusing to trust"));
    }
    Ok(target)
}
