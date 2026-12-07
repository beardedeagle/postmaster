//! Verify enrollment and restore the persisted watchdog before serving.

use std::io::Read as _;
use std::os::unix::fs::PermissionsExt as _;
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use rustix::fs::{self, FileType, Mode, OFlags};
use rustix::io::Errno;
use serde::Deserialize;

use super::super::model::Record;
use super::super::platform::boot_id;
use super::super::store::Control;
#[cfg(target_os = "linux")]
use super::super::systemd::Manager;
use super::{Daemon, control_error};
#[cfg(target_os = "macos")]
use crate::ramdisk::WatchdogProbe;
use crate::server::log;

const RETRY: Duration = Duration::from_millis(25);
const PLAN_CAP: u64 = 16 * 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Plan {
    version: u32,
    exec_config: PathBuf,
    control_dir: PathBuf,
    service_uid: u32,
    #[cfg(target_os = "linux")]
    systemd_unit: String,
    #[cfg(target_os = "linux")]
    #[serde(default)]
    user_manager: bool,
}

/// Run the watchdog for the service enrolled in the plan.
///
/// # Errors
///
/// Fails if the plan, control directory, or manager identity cannot be verified,
/// or the enrollment record is unavailable or invalid.
pub(crate) fn run(path: &Path) -> Result<(), String> {
    let uid = rustix::process::geteuid().as_raw();
    let plan_bytes = read_plan(path, uid)?;
    let plan: Plan =
        serde_json::from_slice(&plan_bytes).map_err(|e| format!("watchdog plan: {e}"))?;
    if plan.version != 1 || plan.service_uid != uid {
        return Err("watchdog plan version or service UID does not match".into());
    }
    if !plan.exec_config.is_absolute() || !plan.control_dir.is_absolute() {
        return Err("watchdog plan requires absolute exec_config and control_dir paths".into());
    }
    #[cfg(target_os = "linux")]
    let mut manager = Manager::new(&plan.systemd_unit, plan.user_manager)?;
    #[cfg(target_os = "linux")]
    let inherited = manager.take_inherited()?;
    let (config, digest) = crate::launcher::read_exec_config(&plan.exec_config)?;
    config.validate_shape()?;
    let socket_path = config
        .watchdog_socket
        .as_deref()
        .ok_or("watchdog plan requires an enrolled exec config")?;
    let payload_path = config
        .secrets_dir
        .as_deref()
        .ok_or("watchdog plan requires a secrets directory")?;
    let socket_path = socket_path.to_path_buf();
    let control_path = crate::secret_files::validate_directory_path(&plan.control_dir)?;
    let socket_parent = socket_path
        .parent()
        .ok_or("watchdog socket has no parent")?;
    if crate::secret_files::validate_directory_path(socket_parent)? != control_path
        || payload_path.starts_with(&control_path)
        || control_path.starts_with(payload_path)
    {
        return Err("watchdog socket needs a dedicated control_dir outside the payload".into());
    }
    let (control, _singleton) = Control::open(&control_path, uid)?;
    let binding = control
        .bind(&plan_bytes, &digest, &boot_id()?)
        .map_err(|e| format!("watchdog enrollment identity: {e}"))?;
    #[cfg(target_os = "linux")]
    let initial = open_record(&control, binding)?;
    #[cfg(target_os = "macos")]
    open_record(&control, binding)?;
    let mut daemon = Daemon {
        uid,
        digest,
        binding,
        control,
        #[cfg(target_os = "macos")]
        config,
        #[cfg(target_os = "macos")]
        ramdisk_probe: WatchdogProbe::default(),
        #[cfg(target_os = "macos")]
        next_payload_retry: Instant::now(),
        #[cfg(target_os = "linux")]
        manager,
        #[cfg(target_os = "linux")]
        retiring: None,
        capabilities: None,
    };
    #[cfg(target_os = "linux")]
    daemon.restore(initial, inherited)?;
    let listener = bind(&socket_path, uid)?;
    #[cfg(target_os = "linux")]
    daemon.manager.ready()?;
    log("watchdog: ready");
    daemon.serve(&listener)
}

fn read_plan(path: &Path, uid: u32) -> Result<Vec<u8>, String> {
    if !path.is_absolute() {
        return Err("watchdog plan path must be absolute".into());
    }
    let parent = path.parent().ok_or("watchdog plan needs a parent")?;
    let parent = crate::secret_files::validate_directory_path(parent)?;
    let name = path.file_name().ok_or("watchdog plan needs a file name")?;
    let directory = crate::secret_files::open_search_dir(&parent)
        .map_err(|e| format!("watchdog plan directory: {e}"))?;
    crate::secret_files::validate_projection(&directory, &parent)?;
    let fd = fs::openat(
        &directory,
        name,
        OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK | OFlags::RDONLY,
        Mode::empty(),
    )
    .map_err(|e| format!("watchdog plan: {e}"))?;
    let info = fs::fstat(&fd).map_err(|e| format!("watchdog plan: {e}"))?;
    if !FileType::from_raw_mode(info.st_mode).is_file()
        || (info.st_uid != 0 && info.st_uid != uid)
        || info.st_nlink != 1
        || info.st_mode & 0o022 != 0
    {
        return Err("watchdog plan has untrusted custody".into());
    }
    crate::secret_files::validate_private_file_acl(&fd)?;
    let mut bytes = Vec::new();
    std::fs::File::from(fd)
        .take(PLAN_CAP + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| format!("watchdog plan: {e}"))?;
    if bytes.len() as u64 > PLAN_CAP {
        return Err("watchdog plan exceeds its size limit".into());
    }
    Ok(bytes)
}

pub(super) fn open_record(control: &Control, binding: [u8; 32]) -> Result<Record, String> {
    let deadline = Instant::now() + Duration::from_secs(3);
    let gate = loop {
        match control.lock() {
            Err(Errno::AGAIN) if Instant::now() < deadline => std::thread::sleep(RETRY),
            result => break result.map_err(control_error)?,
        }
    };
    let bootstrapping = gate.is_bootstrapping()?;
    let record = match gate.read() {
        Ok(record)
            if record.binding == binding
                && (!bootstrapping || record == Record::new(record.epoch, binding)) =>
        {
            gate.discard_uncommitted()?;
            record
        }
        Ok(_) => {
            return Err(
                "watchdog enrollment changed; refusing to replace existing ownership".into(),
            );
        }
        Err(Errno::NOENT) if bootstrapping => {
            let mut epoch = [0; 16];
            getrandom::fill(&mut epoch)
                .map_err(|e| format!("watchdog enrollment identity: {e}"))?;
            let record = Record::new(epoch, binding);
            gate.write(record, true)?;
            record
        }
        Err(e) => return Err(control_error(e)),
    };
    gate.sync_enrollment(bootstrapping)?;
    Ok(record)
}

fn bind(path: &Path, uid: u32) -> Result<UnixListener, String> {
    match std::fs::symlink_metadata(path) {
        Ok(info) => {
            use std::os::unix::fs::{FileTypeExt as _, MetadataExt as _};
            if !info.file_type().is_socket() || info.uid() != uid || info.nlink() != 1 {
                return Err("watchdog socket path is occupied by an untrusted entry".into());
            }
            std::fs::remove_file(path).map_err(|e| format!("old watchdog socket: {e}"))?;
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(format!("watchdog socket: {e}")),
    }
    let listener = UnixListener::bind(path).map_err(|e| format!("watchdog bind: {e}"))?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
        .map_err(|e| format!("watchdog socket permissions: {e}"))?;
    listener
        .set_nonblocking(true)
        .map_err(|e| format!("watchdog listener: {e}"))?;
    Ok(listener)
}
