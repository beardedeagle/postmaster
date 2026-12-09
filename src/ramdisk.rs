//! macOS ramdisk verification — ensures plaintext secret files land only
//! beneath a verified RAM-backed HFS mount: the mount proves RAM-backed
//! via hdiutil, and the pinned `secrets_dir` must use that device and be
//! owned by the service user. The final component cannot be a symlink.
//!
//! The launcher uses this check when `verify_ramdisk` is configured on macOS.
//! Both callers bound helper execution time and collected output.
//! Linux integrations provide and secure their own RAM-backed storage.

use std::ffi::OsStr;
use std::fs;
use std::os::fd::OwnedFd;
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::path::Path;
#[cfg(target_os = "macos")]
pub(crate) use watchdog_probe::WatchdogProbe;

/// Pure parser for /sbin/mount output: is `mp` mounted as HFS?
fn mount_lists_hfs(mount_out: &str, mp: &Path) -> bool {
    // Strip trailing slashes so a mount point like "/foo/" matches
    // "/foo" in mount output (which never includes trailing slashes).
    let mp_str = mp.to_string_lossy();
    let mp_trimmed = mp_str.trim_end_matches('/');
    let needle = format!(" on {mp_trimmed} (hfs");
    mount_out.lines().any(|l| l.contains(&needle))
}

/// Extract the device path for a mount point from `mount` output.
/// Format: `/dev/disk8 on /path (hfs, ...)` → `/dev/disk8`.
fn mount_device_for(mount_out: &str, mp: &Path) -> Option<String> {
    let mp_str = mp.to_string_lossy();
    let mp_trimmed = mp_str.trim_end_matches('/');
    let needle = format!(" on {mp_trimmed} (hfs");
    for line in mount_out.lines() {
        if let Some(idx) = line.find(&needle) {
            // The device is everything before " on "
            let device = &line[..idx].trim();
            if !device.is_empty() {
                return Some(device.to_string());
            }
        }
    }
    None
}

/// Verify that a device is backed by RAM (not a file-backed disk image).
/// Parses `hdiutil info` text output for the device's `image-path`
/// field and checks it starts with `ram://`.
fn device_is_ram_backed(device: &str, hdiutil_out: &str) -> bool {
    // hdiutil info output structure (per image entry):
    //   image-path      : ram://1024
    //   image-type      : read/write
    //   ...
    // /dev/disk8       /Volumes/Postmaster
    //
    // Device rows can include partition types and mount paths. Match the
    // first token, then find image-path within the same image entry.

    let lines: Vec<&str> = hdiutil_out.lines().collect();
    let device_line = device.trim();
    for (idx, line) in lines.iter().enumerate() {
        if line.split_whitespace().next() == Some(device_line) {
            // Scan backwards from the device line to find image-path
            for prev in lines[..idx].iter().rev() {
                let trimmed = prev.trim();
                if let Some((name, value)) = trimmed.split_once(':')
                    && name.trim() == "image-path"
                {
                    return value.trim().starts_with("ram://");
                }
                // Partition rows share image properties; only the image
                // separator ends the search.
                if trimmed.starts_with("====") {
                    break;
                }
            }
            return false;
        }
    }
    false
}

/// True when `dir` names a path lexically beneath `mount_point`
/// (component-wise, with no `..` escape). This lexical filter must be paired
/// with a backing-device check on the opened directory.
fn path_beneath(dir: &Path, mount_point: &Path) -> bool {
    match dir.strip_prefix(mount_point) {
        Ok(rest) => !rest
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir)),
        Err(_) => false,
    }
}

/// Verify a macOS RAM-backed mount and a contained directory owned by this user.
///
/// This verification-only API does not retain the directory handle. The
/// launcher uses `open_verified_ramdisk_dir` to keep the verified inode pinned.
///
/// # Errors
///
/// Fails if the system helpers cannot establish RAM backing within their
/// time and output limits, or the directory fails custody checks.
pub fn verify_ramdisk(mount_point: &Path, secrets_dir: &Path) -> Result<(), String> {
    open_verified_ramdisk_dir(mount_point, secrets_dir).map(drop)
}

/// Verify a system helper's code signature with bounded execution and output.
#[cfg(target_os = "macos")]
pub(crate) fn verify_macos_signature(path: &Path) -> Result<(), String> {
    watchdog_probe::foreground(|probe| {
        watchdog_probe::verify_signature(path, |program, args| {
            probe.capture(program, args, watchdog_probe::deadline())
        })
    })
}

/// Verify the RAM backing and return the pinned directory for plaintext I/O.
///
/// # Errors
/// Fails if the system tools cannot establish RAM backing or the directory
/// cannot be opened and verified as service-owned on that device.
pub(crate) fn open_verified_ramdisk_dir(
    mount_point: &Path,
    secrets_dir: &Path,
) -> Result<OwnedFd, String> {
    watchdog_probe::foreground(|probe| probe.open(mount_point, secrets_dir))
}

fn open_verified_with(
    mount_point: &Path,
    secrets_dir: &Path,
    mut output: impl FnMut(&str, &[&OsStr]) -> Result<Vec<u8>, String>,
) -> Result<OwnedFd, String> {
    // Signature checks share the deadline because their result authorizes plaintext I/O.
    #[cfg(target_os = "macos")]
    for path in ["/sbin/mount", "/usr/bin/hdiutil"] {
        watchdog_probe::verify_signature(Path::new(path), &mut output)?;
    }
    #[cfg(not(target_os = "macos"))]
    for path in ["/sbin/mount", "/usr/bin/hdiutil"] {
        crate::keys::verify_external_binary(Path::new(path))?;
    }
    let out = output("/sbin/mount", &[]).map_err(|e| format!("/sbin/mount: {e}"))?;
    let text = String::from_utf8_lossy(&out);
    if !mount_lists_hfs(&text, mount_point) {
        return Err(format!(
            "{}: not the postmaster ramdisk; refusing to write plaintext to persistent disk",
            mount_point.display()
        ));
    }
    // Verify the mount is RAM-backed, not a file-backed HFS image.
    // Extract the device from mount output, then check hdiutil info
    // for that device's image-path starting with ram://.
    let device = mount_device_for(&text, mount_point).ok_or_else(|| {
        format!(
            "{}: could not determine backing device from mount output",
            mount_point.display()
        )
    })?;
    let hdiutil_out = output("/usr/bin/hdiutil", &[OsStr::new("info")])
        .map_err(|e| format!("hdiutil info: {e}"))?;
    let hdiutil_text = String::from_utf8_lossy(&hdiutil_out);
    if !device_is_ram_backed(&device, &hdiutil_text) {
        return Err(format!(
            "{}: mount device {device} is not RAM-backed (image-path does not start with ram://); refusing to write plaintext to a file-backed disk image",
            mount_point.display()
        ));
    }
    let device_md = fs::metadata(&device).map_err(|e| format!("{device}: {e}"))?;
    if !device_md.file_type().is_block_device() {
        return Err(format!(
            "{device}: ramdisk backing device is not a block device"
        ));
    }
    open_verified_dir(mount_point, secrets_dir, device_md.rdev())
}

/// Pin a contained, service-owned directory on the expected backing device.
fn open_verified_dir(
    mount_point: &Path,
    secrets_dir: &Path,
    device: u64,
) -> Result<OwnedFd, String> {
    if !path_beneath(secrets_dir, mount_point) {
        return Err(format!(
            "{}: secrets_dir is not beneath the verified ramdisk mount {}; refusing to write plaintext outside the ramdisk",
            secrets_dir.display(),
            mount_point.display()
        ));
    }
    let fd = crate::secret_files::open_secrets_dir(secrets_dir).map_err(|e| {
        format!(
            "{}: {e} (refusing a symlinked or non-directory secrets_dir)",
            secrets_dir.display()
        )
    })?;
    let dir = fs::File::from(fd);
    let md = dir.metadata().map_err(|e| {
        format!(
            "{}: {e} (is postmaster-ramdisk healthy?)",
            secrets_dir.display()
        )
    })?;
    if !md.is_dir() || md.uid() != rustix::process::geteuid().as_raw() {
        return Err(format!(
            "{}: missing or not owned by this service user (is postmaster-ramdisk healthy?)",
            secrets_dir.display()
        ));
    }
    // O_NOFOLLOW covers only the final component; an ancestor can redirect
    // the open. Check the pinned inode, then retain it for every plaintext I/O.
    if md.dev() != device {
        return Err(format!(
            "{}: secrets_dir is not on the verified ramdisk device; refusing to write plaintext outside the ramdisk",
            secrets_dir.display()
        ));
    }
    Ok(dir.into())
}

mod watchdog_probe {
    use std::ffi::OsStr;
    use std::io::{ErrorKind, Read as _};
    use std::os::fd::OwnedFd;
    use std::path::Path;
    use std::process::{Child, Command, Stdio};
    use std::time::{Duration, Instant};

    use rustix::event::{PollFd, PollFlags, Timespec, poll};
    use rustix::fs::{OFlags, fcntl_getfl, fcntl_setfl};
    use rustix::io::Errno;

    use super::open_verified_with;

    const PROBE_TIMEOUT: Duration = Duration::from_secs(2);
    const PROBE_OUTPUT_LIMIT: usize = 1024 * 1024;

    pub(super) fn deadline() -> Instant {
        Instant::now() + PROBE_TIMEOUT
    }

    #[cfg(target_os = "macos")]
    pub(super) fn verify_signature(
        path: &Path,
        output: impl FnOnce(&str, &[&OsStr]) -> Result<Vec<u8>, String>,
    ) -> Result<(), String> {
        output(
            "/usr/bin/codesign",
            &[OsStr::new("-v"), OsStr::new("--"), path.as_os_str()],
        )
        .map(drop)
        .map_err(|e| {
            format!(
                "{}: code signature verification failed: {e}",
                path.display()
            )
        })
    }

    pub(super) fn foreground<T>(
        verify: impl FnOnce(&mut WatchdogProbe) -> Result<T, String>,
    ) -> Result<T, String> {
        let mut probe = WatchdogProbe::default();
        let result = verify(&mut probe);
        if let (Err(error), Some(mut child)) = (&result, probe.pending.take()) {
            // A killed helper may still be exiting when the foreground deadline expires.
            if let Err(e) = std::thread::Builder::new().spawn(move || {
                if let Err(e) = child.wait() {
                    crate::server::log(&format!("reap RAM disk helper: {e}"));
                }
            }) {
                return Err(format!("{error}; start RAM disk helper reaper: {e}"));
            }
        }
        result
    }

    /// Verify RAM storage with bounded helper output and execution time.
    #[derive(Debug, Default)]
    pub(crate) struct WatchdogProbe {
        pending: Option<Child>,
    }

    impl WatchdogProbe {
        /// Verify RAM backing under one helper deadline and return a pinned directory.
        ///
        /// # Errors
        /// Fails if a prior helper is still exiting, a helper fails or exceeds a limit,
        /// or the directory cannot be verified.
        pub(crate) fn open(
            &mut self,
            mount_point: &Path,
            secrets_dir: &Path,
        ) -> Result<OwnedFd, String> {
            let deadline = deadline();
            open_verified_with(mount_point, secrets_dir, |program, args| {
                self.capture(program, args, deadline)
            })
        }

        /// Return true when no helper remains, reaping an exited helper first.
        ///
        /// # Errors
        /// Returns an error if the helper's exit status cannot be checked.
        pub(crate) fn reap(&mut self) -> Result<bool, String> {
            if let Some(child) = self.pending.as_mut()
                && child
                    .try_wait()
                    .map_err(|e| format!("reap RAM disk helper: {e}"))?
                    .is_none()
            {
                return Ok(false);
            }
            self.pending = None;
            Ok(true)
        }

        pub(super) fn capture(
            &mut self,
            program: &str,
            args: &[&OsStr],
            deadline: Instant,
        ) -> Result<Vec<u8>, String> {
            if !self.reap()? {
                return Err("previous RAM disk helper is still exiting".into());
            }
            remaining(deadline)?;
            let mut child = Command::new(program)
                .args(args)
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .spawn()
                .map_err(|e| format!("start helper: {e}"))?;
            match bounded_output(&mut child, deadline) {
                Ok(bytes) => Ok(bytes),
                Err(error) => {
                    let killed = child.kill();
                    // A process waiting in the kernel may take time to exit after SIGKILL.
                    self.pending = Some(child);
                    match killed {
                        Ok(()) => Err(error),
                        Err(e) => Err(format!("{error}; stop helper: {e}")),
                    }
                }
            }
        }
    }

    fn remaining(deadline: Instant) -> Result<Duration, String> {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err("RAM disk helper timed out".into());
        }
        Ok(remaining)
    }

    fn bounded_output(child: &mut Child, deadline: Instant) -> Result<Vec<u8>, String> {
        let mut stdout = child.stdout.take().ok_or("helper stdout is missing")?;
        let flags = fcntl_getfl(&stdout).map_err(|e| format!("inspect helper stdout: {e}"))?;
        fcntl_setfl(&stdout, flags | OFlags::NONBLOCK)
            .map_err(|e| format!("set helper stdout nonblocking: {e}"))?;

        let mut bytes = Vec::new();
        let mut buffer = [0; 8192];
        loop {
            let timeout = Timespec::try_from(remaining(deadline)?)
                .map_err(|_| "invalid RAM disk helper timeout")?;
            let mut interest = [PollFd::new(&stdout, PollFlags::IN)];
            match poll(&mut interest, Some(&timeout)) {
                Ok(0) | Err(Errno::INTR) => continue,
                Err(e) => return Err(format!("poll helper stdout: {e}")),
                Ok(_) => {}
            }
            match stdout.read(&mut buffer) {
                Ok(0) => break,
                Ok(n) if bytes.len() + n <= PROBE_OUTPUT_LIMIT => {
                    bytes.extend_from_slice(&buffer[..n])
                }
                Ok(_) => return Err("RAM disk helper output exceeds its size limit".into()),
                Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::Interrupted) => {}
                Err(e) => return Err(format!("read helper stdout: {e}")),
            }
        }
        loop {
            let remaining = remaining(deadline)?;
            match child
                .try_wait()
                .map_err(|e| format!("wait for helper: {e}"))?
            {
                Some(status) if status.success() => return Ok(bytes),
                Some(status) => return Err(format!("exited with {status}")),
                None => std::thread::sleep(remaining.min(Duration::from_millis(5))),
            }
        }
    }

    #[cfg(all(test, target_os = "macos"))]
    #[allow(clippy::unwrap_used, clippy::panic)]
    mod tests {
        use super::*;

        fn reap_stopped_helper(probe: &mut WatchdogProbe) {
            let deadline = Instant::now() + PROBE_TIMEOUT;
            while !probe.reap().unwrap() {
                assert!(Instant::now() < deadline, "terminated helper did not exit");
                std::thread::sleep(Duration::from_millis(5));
            }
        }

        #[test]
        fn watchdog_probe_drains_a_full_pipe_and_caps_output() {
            let mut probe = WatchdogProbe::default();
            let capture = |probe: &mut WatchdogProbe, length: usize| {
                probe.capture(
                    "/usr/bin/head",
                    &[
                        OsStr::new("-c"),
                        OsStr::new(&length.to_string()),
                        OsStr::new("/dev/zero"),
                    ],
                    Instant::now() + PROBE_TIMEOUT,
                )
            };
            assert_eq!(
                capture(&mut probe, PROBE_OUTPUT_LIMIT).unwrap().len(),
                PROBE_OUTPUT_LIMIT
            );
            let error = capture(&mut probe, PROBE_OUTPUT_LIMIT + 1).unwrap_err();
            reap_stopped_helper(&mut probe);
            assert!(error.contains("output exceeds its size limit"), "{error}");
        }

        #[test]
        fn watchdog_probe_times_out_even_if_a_helper_closes_stdout() {
            for command in ["exec /bin/sleep 5", "exec 1>&-; exec /bin/sleep 5"] {
                let mut probe = WatchdogProbe::default();
                let error = probe
                    .capture(
                        "/bin/sh",
                        &[OsStr::new("-c"), OsStr::new(command)],
                        Instant::now() + Duration::from_millis(150),
                    )
                    .unwrap_err();
                assert!(error.contains("helper timed out"), "{error}");
                reap_stopped_helper(&mut probe);
            }
        }

        #[test]
        fn foreground_probe_returns_before_a_stalled_helper_exits() {
            let mut child = Command::new("/bin/cat")
                .stdin(Stdio::piped())
                .stdout(Stdio::null())
                .spawn()
                .unwrap();
            // Keep the child waiting even when Child::wait closes its own stdin.
            let input = child.stdin.take().unwrap();
            let (send, receive) = std::sync::mpsc::channel();
            let foreground_thread = std::thread::spawn(move || {
                let result = foreground::<()>(|probe| {
                    probe.pending = Some(child);
                    Err("helper timed out".into())
                });
                send.send(result).unwrap();
            });
            let result = receive.recv_timeout(PROBE_TIMEOUT);
            drop(input);
            foreground_thread.join().unwrap();
            assert_eq!(result.unwrap().unwrap_err(), "helper timed out");
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)]
mod tests {
    use super::*;
    use std::path::Path;

    #[test]
    fn mount_guard_parses_mount_output() {
        let out = "/dev/disk3 on / (apfs, local)\n/dev/disk7 on /private/var/run/postmaster (hfs, local, nodev, nosuid, noexec)\n";
        assert!(mount_lists_hfs(
            out,
            Path::new("/private/var/run/postmaster")
        ));
        assert!(!mount_lists_hfs(out, Path::new("/private/var/run/other")));
        assert!(!mount_lists_hfs("/dev/disk3 on / (apfs)\n", Path::new("/")));
    }

    #[test]
    fn mount_device_for_extracts_device() {
        let out = "/dev/disk3 on / (apfs, local)\n/dev/disk7 on /private/var/run/postmaster (hfs, local, nodev, nosuid, noexec)\n";
        assert_eq!(
            mount_device_for(out, Path::new("/private/var/run/postmaster")),
            Some("/dev/disk7".to_string())
        );
        assert_eq!(mount_device_for(out, Path::new("/nonexistent")), None);
    }

    #[test]
    fn device_is_ram_backed_detects_ram_prefix() {
        let hdiutil = "\
framework       : 683.100.3
driver          : 683.100.3
================================================
image-path      : ram://1024
shadow-path     : <none>
icon-path       : /System/Library/PrivateFrameworks/DiskImages.framework/Resources/CDiskImage.icns
image-type      : read/write
system-image    : false
blockcount      : 1024
blocksize       : 512
writeable       : TRUE
autodiskmount   : false
removable       : TRUE
--
framework name  : DiskImages
/dev/disk8
";
        assert!(device_is_ram_backed("/dev/disk8", hdiutil));

        let hdiutil_file = "\
================================================
image-path      : /Users/user/image.dmg
shadow-path     : <none>
image-type      : read/write
/dev/disk9
";
        assert!(!device_is_ram_backed("/dev/disk9", hdiutil_file));

        // Device not in hdiutil output at all
        assert!(!device_is_ram_backed("/dev/disk99", hdiutil));
    }

    #[test]
    fn device_is_ram_backed_accepts_mounted_device_columns() {
        let output = "================================================\n\
            image-path      : ram://32768\n\
            /dev/disk5\t\t/Volumes/Postmaster Test\n";
        assert!(device_is_ram_backed("/dev/disk5", output));
        assert!(!device_is_ram_backed("/dev/disk", output));
        assert!(!device_is_ram_backed("/dev/disk50", output));
    }

    #[test]
    fn device_is_ram_backed_keeps_partition_rows_in_their_image() {
        let output = "================================================\n\
            image-path      : ram://32768\n\
            /dev/disk8\tGUID_partition_scheme\n\
            /dev/disk8s1\tApple_HFS\t/Volumes/RAM\n\
            =================================================\n\
            image-path      : /tmp/file-backed.dmg\n\
            /dev/disk9\tGUID_partition_scheme\n\
            /dev/disk9s1\tApple_HFS\t/Volumes/File Image\n\
            =================================================\n\
            image-path-other: ram://32768\n\
            /dev/disk10\t\t/Volumes/Unknown\n";
        for (device, expected) in [
            ("/dev/disk8", true),
            ("/dev/disk8s1", true),
            ("/dev/disk9", false),
            ("/dev/disk9s1", false),
            ("/dev/disk10", false),
        ] {
            assert_eq!(device_is_ram_backed(device, output), expected, "{device}");
        }
    }

    #[test]
    fn path_beneath_enforces_containment() {
        // The guard must relate secrets_dir to the verified mount, not check each
        // independently.
        let mp = Path::new("/private/var/run/postmaster");
        assert!(path_beneath(
            Path::new("/private/var/run/postmaster/myapp"),
            mp
        ));
        assert!(path_beneath(mp, mp), "the mount root itself is contained");
        assert!(!path_beneath(Path::new("/private/var/run/other"), mp));
        // Component-wise: a sibling whose name merely shares a prefix is
        // NOT contained.
        assert!(!path_beneath(
            Path::new("/private/var/run/postmaster-evil"),
            mp
        ));
        // `..` escape after a lexical prefix is rejected.
        assert!(!path_beneath(
            Path::new("/private/var/run/postmaster/../other"),
            mp
        ));
    }

    fn test_dir(tag: &str) -> crate::test_util::temp_dir::TestDir {
        crate::test_util::temp_dir::TestDir::new(tag)
    }

    #[test]
    fn verified_dir_rejects_an_intermediate_link_to_another_device() {
        let root = test_dir("ancestor-link");
        let mount = root.join("mount");
        let outside = root.join("outside");
        fs::create_dir(&mount).unwrap();
        fs::create_dir_all(outside.join("service")).unwrap();
        std::os::unix::fs::symlink(&outside, mount.join("link")).unwrap();
        let candidate = mount.join("link/service");
        assert!(path_beneath(&candidate, &mount));
        assert!(fs::symlink_metadata(&candidate).unwrap().is_dir());
        // Inject a different device ID; /dev can share the build filesystem.
        let expected_device = fs::metadata(&candidate).unwrap().dev() ^ 1;

        let err = open_verified_dir(&mount, &candidate, expected_device).unwrap_err();

        assert!(err.contains("not on the verified ramdisk device"), "{err}");
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn verified_dir_allows_internal_links_but_rejects_a_final_symlink() {
        let root = test_dir("internal-link");
        let service = root.join("nested/service");
        fs::create_dir_all(&service).unwrap();
        std::os::unix::fs::symlink(root.join("nested"), root.join("link")).unwrap();
        let device = fs::metadata(&root).unwrap().dev();
        let fd = open_verified_dir(&root, &root.join("link/service"), device).unwrap();
        assert_eq!(
            fs::File::from(fd).metadata().unwrap().ino(),
            fs::metadata(&service).unwrap().ino()
        );
        std::os::unix::fs::symlink(&service, root.join("final")).unwrap();
        let err = open_verified_dir(&root, &root.join("final"), device).unwrap_err();
        assert!(err.contains("symlinked"), "{err}");
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn verified_handle_pins_prune_write_and_cleanup_across_path_replacement() {
        use crate::secret_files::{cleanup_written, prune_stale_at, write_secret_file};

        let root = test_dir("path-replacement");
        let service = root.join("service");
        let original = root.join("original");
        let outside = root.join("outside");
        fs::create_dir(&service).unwrap();
        fs::create_dir(&outside).unwrap();
        let device = fs::metadata(&root).unwrap().dev();
        let fd = open_verified_dir(&root, &service, device).unwrap();
        write_secret_file(&fd, &service, "OLD", b"stale").unwrap();
        fs::write(outside.join("OLD"), b"foreign-old").unwrap();
        fs::write(outside.join("SECRET"), b"foreign-secret").unwrap();
        fs::rename(&service, &original).unwrap();
        std::os::unix::fs::symlink(&outside, &service).unwrap();

        prune_stale_at(&fd, &service, &[]).unwrap();
        assert!(!original.join("OLD").exists());
        assert_eq!(fs::read(outside.join("OLD")).unwrap(), b"foreign-old");
        write_secret_file(&fd, &service, "SECRET", b"test-secret").unwrap();
        assert_eq!(fs::read(original.join("SECRET")).unwrap(), b"test-secret");
        cleanup_written(&fd, &["SECRET".into()]);
        assert!(!original.join("SECRET").exists());
        assert_eq!(fs::read(outside.join("SECRET")).unwrap(), b"foreign-secret");
        fs::remove_dir_all(root).unwrap();
    }
}
