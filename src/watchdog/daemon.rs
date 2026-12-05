//! Foreground watchdog, serialized admission, and restart reconciliation.

use std::io::Read as _;
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::fs::PermissionsExt as _;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::fs::{self, FileType, Mode, OFlags};
use rustix::io::Errno;
use serde::Deserialize;

use super::model::{Launch, Phase, Record, Refusal};
use super::platform::{Identity, Watch, storage_id};
use super::store::{Control, Gate};
use super::{Reply, Request, wire};
#[cfg(target_os = "macos")]
use crate::exec_config::ExecConfig;
use crate::server::log;

#[cfg(target_os = "linux")]
use super::systemd::{Kind, Manager, Slot};

const RETRY: Duration = Duration::from_millis(25);
const PLAN_CAP: u64 = 16 * 1024;
#[cfg(target_os = "macos")]
const PAYLOAD_UNAVAILABLE: &str = "cannot restore the enrolled RAM-backed directory";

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

struct Daemon {
    uid: u32,
    digest: [u8; 32],
    binding: [u8; 32],
    control: Control,
    #[cfg(target_os = "macos")]
    config: ExecConfig,
    #[cfg(target_os = "macos")]
    next_payload_retry: Instant,
    #[cfg(target_os = "linux")]
    manager: Manager,
    #[cfg(target_os = "linux")]
    retiring: Option<u64>,
    capabilities: Option<Capabilities>,
}

struct Capabilities {
    launch: Launch,
    payload: OwnedFd,
    owner: Option<Watch>,
    monitor: Option<Watch>,
}

impl Capabilities {
    fn belongs_to(&self, launch: Launch) -> bool {
        self.launch.generation == launch.generation
            && self.launch.admission == launch.admission
            && self.launch.owner == launch.owner
            && self.launch.invocation == launch.invocation
            && self.launch.storage == launch.storage
    }
}

/// Run one independent watchdog for the trusted, explicitly enrolled service.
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
    if !payload_path.is_absolute() {
        return Err("watchdog requires an absolute secrets_dir".into());
    }
    #[cfg(target_os = "macos")]
    if !config
        .verify_ramdisk
        .as_deref()
        .is_some_and(Path::is_absolute)
    {
        return Err("watchdog requires an absolute verify_ramdisk path on macOS".into());
    }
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
        .bind(&plan_bytes, &digest, &super::platform::boot_id()?)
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

fn open_record(control: &Control, binding: [u8; 32]) -> Result<Record, String> {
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

impl Daemon {
    #[cfg(target_os = "linux")]
    fn restore(&mut self, record: Record, inherited: Vec<(Slot, OwnedFd)>) -> Result<(), String> {
        let launch = record.active();
        let mut payload = None;
        let mut owner = None;
        let mut monitor = None;
        for (slot, fd) in inherited {
            if let Some(run) = launch
                && slot.generation == run.generation
            {
                match slot.kind {
                    Kind::Storage if storage_id(fd.as_fd()).ok() == Some(run.storage) => {
                        payload = Some(fd);
                        continue;
                    }
                    Kind::Owner => {
                        owner = Some(Watch::from_retained(run.owner, fd)?);
                        continue;
                    }
                    Kind::Monitor if run.monitor.is_some() => {
                        if let Some(identity) = run.monitor {
                            monitor = Some(Watch::from_retained(identity, fd)?);
                            continue;
                        }
                    }
                    _ => {}
                }
            }
            self.manager.release(slot)?;
        }
        if let (Some(run), Some(payload)) = (launch, payload) {
            let owner = match owner {
                Some(owner) => Some(owner),
                None => Watch::open(run.owner)?,
            };
            self.capabilities = Some(Capabilities {
                launch: run,
                payload,
                owner,
                monitor,
            });
        }
        Ok(())
    }

    #[cfg(target_os = "macos")]
    fn reopen_registered_payload(&mut self) -> Result<OwnedFd, String> {
        if Instant::now() < self.next_payload_retry {
            return Err(PAYLOAD_UNAVAILABLE.into());
        }
        let payload = reopen_payload(&self.config);
        // Socket requests can wake reconciliation before the poll timeout.
        self.next_payload_retry = Instant::now() + Duration::from_secs(1);
        payload.map_err(|_| PAYLOAD_UNAVAILABLE.into())
    }

    fn serve(&mut self, listener: &UnixListener) -> Result<(), String> {
        let mut last_error = None;
        loop {
            let retry = match self.recover() {
                Ok(()) => {
                    last_error = None;
                    false
                }
                Err(e) => {
                    if last_error.as_ref() != Some(&e) {
                        log(&format!("watchdog: {e}"));
                        last_error = Some(e);
                    }
                    true
                }
            };
            let watches = self.capabilities.as_ref().map_or([None; 2], |caps| {
                [caps.owner.as_ref(), caps.monitor.as_ref()]
            });
            match wait_for_activity(listener, watches, retry) {
                Err(Errno::INTR) => continue,
                result => result.map_err(|e| format!("watchdog poll: {e}"))?,
            };
            match listener.accept() {
                Ok((stream, _)) => {
                    if let Err(e) = self.handle(&stream) {
                        log(&format!("watchdog request: {e}"));
                    }
                }
                Err(e)
                    if e.kind() == std::io::ErrorKind::WouldBlock
                        || e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(e) => return Err(format!("watchdog accept: {e}")),
            }
        }
    }

    fn handle(&mut self, stream: &UnixStream) -> Result<(), String> {
        let (uid, pid) = wire::peer(stream)?;
        if uid != self.uid {
            return Err("untrusted watchdog peer UID".into());
        }
        let (request, fds): (Request, _) = wire::recv(stream)?;
        match self.process(stream, pid, request, fds) {
            Ok(reply @ Reply::Grant { .. }) => {
                wire::send(stream, &reply, &self.control.capabilities())
            }
            Ok(reply) => wire::send(stream, &reply, &[]),
            Err(e) => wire::send(stream, &Reply::Rejected { message: e }, &[]),
        }
    }

    fn process(
        &mut self,
        stream: &UnixStream,
        pid: u32,
        request: Request,
        fds: Vec<OwnedFd>,
    ) -> Result<Reply, String> {
        match request {
            Request::Hello { digest } | Request::Cleanup { digest } => {
                if digest != self.digest || !fds.is_empty() {
                    return Err("watchdog request does not match its configuration".into());
                }
                if matches!(request, Request::Cleanup { .. }) {
                    self.recover()?;
                }
                let Some(gate) = lock(&self.control)? else {
                    return Ok(Reply::Busy);
                };
                let record = current(&gate, self.binding)?;
                if matches!(request, Request::Cleanup { .. }) {
                    return if record.active().is_none() {
                        Ok(Reply::Closed)
                    } else {
                        Err("watchdog has not retired this launch".into())
                    };
                }
                return Ok(Reply::Hello {
                    epoch: record.epoch,
                    revision: record.revision,
                });
            }
            _ => {}
        }

        let [payload] = <[OwnedFd; 1]>::try_from(fds)
            .map_err(|_| "watchdog request requires exactly one payload descriptor")?;
        let id = storage_id(payload.as_fd()).map_err(|e| format!("watchdog payload: {e}"))?;
        let owner = Identity::read(pid)?.ok_or("watchdog peer has already exited")?;
        #[cfg(target_os = "linux")]
        let (owner_watch, invocation) = {
            let watch = Watch::from_peer(owner, stream)?;
            (watch, self.manager.authorize(pid)?)
        };
        #[cfg(target_os = "macos")]
        let (owner_watch, invocation) = {
            let _ = stream;
            (
                Watch::open(owner)?.ok_or("watchdog peer has already exited")?,
                [0; 16],
            )
        };
        if owner_watch.dead()? {
            return Err("watchdog peer has already exited".into());
        }

        let arm_watch = if let Request::Ready { monitor, .. } = request {
            let monitor = Identity::read(monitor)?.ok_or("watchdog monitor has already exited")?;
            if !monitor.child_of(owner)? {
                return Err("watchdog monitor is not the launcher's child".into());
            }
            let watch = Watch::open(monitor)?.ok_or("watchdog monitor has already exited")?;
            Some((monitor, watch))
        } else {
            None
        };
        #[cfg(target_os = "macos")]
        if matches!(request, Request::Begin { .. })
            && storage_id(reopen_payload(&self.config)?.as_fd())
                .map_err(|e| format!("watchdog RAM disk: {e}"))?
                != id
        {
            return Err("watchdog received a different RAM-backed directory".into());
        }

        let Some(gate) = lock(&self.control)? else {
            return Ok(Reply::Busy);
        };
        let before = current(&gate, self.binding)?;
        let next = match request {
            Request::Begin { admission, digest } => {
                if digest != self.digest {
                    return Err("watchdog exec config digest mismatch".into());
                }
                let next = before
                    .begin(admission, owner, invocation, id)
                    .map_err(refusal)?;
                if before.phase == Phase::Idle {
                    gate.enroll_payload(&payload, before, id)?;
                    gate.require_clean(&payload)?;
                } else {
                    gate.verify_payload(&payload, before, id)
                        .map_err(control_error)?;
                }
                next
            }
            Request::Ready {
                admission,
                generation,
                ..
            } => {
                let (monitor, _) = arm_watch
                    .as_ref()
                    .ok_or("watchdog monitor watch is missing")?;
                gate.verify_payload(&payload, before, id)
                    .map_err(control_error)?;
                before
                    .ready(admission, generation, owner, invocation, *monitor, id)
                    .map_err(refusal)?
            }
            Request::Abort {
                admission,
                generation,
            } => {
                gate.verify_payload(&payload, before, id)
                    .map_err(control_error)?;
                before
                    .abort(admission, generation, owner, invocation, id)
                    .map_err(refusal)?
            }
            _ => return Err("unexpected watchdog request".into()),
        };
        drop(gate);

        // Manager waits and descriptor retention stay outside the filesystem gate.
        // This executor remains the sole author of the record between these sections.
        if let Some(launch) = next.active() {
            self.retain(
                launch,
                payload,
                owner_watch,
                arm_watch.map(|(_, watch)| watch),
                before.phase == Phase::Idle,
            )?;
        }
        let Some(gate) = lock(&self.control)? else {
            return Ok(Reply::Busy);
        };
        let named = current(&gate, self.binding)?;
        if named != before {
            return Err("watchdog state changed before the request commit".into());
        }
        if let Some(launch) = next.active() {
            let caps = self
                .capabilities
                .as_ref()
                .ok_or("watchdog lost the payload capability")?;
            gate.verify_payload(&caps.payload, next, launch.storage)
                .map_err(control_error)?;
        }
        if next != before {
            gate.write(next, false)?;
        } else {
            gate.sync()?;
        }
        match (request, next.phase) {
            (Request::Begin { .. }, Phase::Preparing) => Ok(Reply::Grant {
                generation: next.revision,
            }),
            (Request::Begin { .. } | Request::Ready { .. }, Phase::Armed) => Ok(Reply::Armed),
            (Request::Abort { .. }, _) => Ok(Reply::Closed),
            _ => Err("watchdog request cannot advance the current state".into()),
        }
    }

    fn retain(
        &mut self,
        launch: Launch,
        payload: OwnedFd,
        owner: Watch,
        monitor: Option<Watch>,
        fresh: bool,
    ) -> Result<(), String> {
        #[cfg(target_os = "linux")]
        self.release_retired()?;
        if let Some(caps) = &self.capabilities
            && !caps.belongs_to(launch)
        {
            if !fresh {
                return Err("watchdog capabilities belong to a different attempt".into());
            }
            #[cfg(target_os = "linux")]
            {
                self.retiring = Some(caps.launch.generation);
                self.release_retired()?;
            }
            self.capabilities = None;
        }
        if let Some(caps) = self.capabilities.as_mut()
            && caps.belongs_to(launch)
        {
            if caps.monitor.is_none()
                && let Some(monitor) = monitor
            {
                #[cfg(target_os = "linux")]
                self.manager.retain(
                    Slot {
                        generation: launch.generation,
                        kind: Kind::Monitor,
                    },
                    &monitor,
                )?;
                caps.monitor = Some(monitor);
            }
            caps.launch = launch;
            return Ok(());
        }
        #[cfg(target_os = "linux")]
        {
            let store = (|| -> Result<(), String> {
                self.manager.retain(
                    Slot {
                        generation: launch.generation,
                        kind: Kind::Storage,
                    },
                    &payload,
                )?;
                self.manager.retain(
                    Slot {
                        generation: launch.generation,
                        kind: Kind::Owner,
                    },
                    &owner,
                )?;
                if let Some(monitor) = &monitor {
                    self.manager.retain(
                        Slot {
                            generation: launch.generation,
                            kind: Kind::Monitor,
                        },
                        monitor,
                    )?;
                }
                Ok(())
            })();
            if fresh && store.is_err() {
                self.retiring = Some(launch.generation);
            }
            store?;
        }
        self.capabilities = Some(Capabilities {
            launch,
            payload,
            owner: Some(owner),
            monitor,
        });
        Ok(())
    }

    fn recover(&mut self) -> Result<(), String> {
        #[cfg(target_os = "linux")]
        self.release_retired()?;
        let Some(gate) = lock(&self.control)? else {
            return Err("lifecycle gate is busy".into());
        };
        let mut record = current(&gate, self.binding)?;
        let Some(launch) = record.active() else {
            if let Some(caps) = &self.capabilities
                && (record.launch.is_some_and(|launch| caps.belongs_to(launch))
                    || caps
                        .owner
                        .as_ref()
                        .map(Watch::dead)
                        .transpose()?
                        .unwrap_or(true))
            {
                // Keep pre-commit capabilities only while their launcher can retry.
                drop(gate);
                self.drop_capabilities()?;
            }
            return Ok(());
        };
        #[cfg(target_os = "macos")]
        let gate = if self.capabilities.is_none() {
            drop(gate);
            let payload = self.reopen_registered_payload()?;
            let owner = Watch::open(launch.owner)?;
            let monitor = launch.monitor.map(Watch::open).transpose()?.flatten();

            let gate = lock(&self.control)?.ok_or("lifecycle gate is busy")?;
            if current(&gate, self.binding)? != record {
                return Err(
                    "watchdog state changed while reopening the RAM-backed directory".into(),
                );
            }
            gate.verify_payload(&payload, record, launch.storage)
                .map_err(|_| PAYLOAD_UNAVAILABLE)?;
            self.capabilities = Some(Capabilities {
                launch,
                payload,
                owner,
                monitor,
            });
            gate
        } else {
            gate
        };
        let caps = self
            .capabilities
            .as_mut()
            .filter(|caps| caps.belongs_to(launch))
            .ok_or("registered payload capability is unavailable")?;
        if matches!(record.phase, Phase::Preparing | Phase::Armed) {
            let dead = caps
                .owner
                .as_ref()
                .map(Watch::dead)
                .transpose()?
                .unwrap_or(true);
            if !dead {
                if caps
                    .monitor
                    .as_ref()
                    .map(Watch::dead)
                    .transpose()?
                    .unwrap_or(false)
                {
                    caps.monitor = None;
                    log("watchdog: launch monitor exited while the application is still running");
                }
                return Ok(());
            }
            gate.verify_payload(&caps.payload, record, launch.storage)
                .map_err(control_error)?;
            record = record
                .owner_exited(launch.owner, launch.generation)
                .map_err(refusal)?;
            gate.write(record, false)?;
        }
        gate.reconcile(&caps.payload, record, launch.storage)?;
        gate.write(record.retire().map_err(refusal)?, false)?;
        drop(gate);
        self.drop_capabilities()?;
        log("watchdog: retired a cleaned launch");
        Ok(())
    }

    fn drop_capabilities(&mut self) -> Result<(), String> {
        #[cfg(target_os = "linux")]
        if let Some(caps) = self.capabilities.take() {
            self.retiring = Some(caps.launch.generation);
            self.release_retired()?;
        }
        #[cfg(target_os = "macos")]
        {
            self.capabilities = None;
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    fn release_retired(&mut self) -> Result<(), String> {
        if let Some(generation) = self.retiring {
            for kind in [Kind::Storage, Kind::Owner, Kind::Monitor] {
                self.manager.release(Slot { generation, kind })?;
            }
            self.retiring = None;
        }
        Ok(())
    }
}

fn wait_for_activity(
    listener: &UnixListener,
    watches: [Option<&Watch>; 2],
    retry: bool,
) -> Result<usize, Errno> {
    let listen = PollFd::new(listener, PollFlags::IN);
    if retry {
        // A dead process may stay readable until cleanup succeeds.
        let timeout = Timespec {
            tv_sec: 0,
            tv_nsec: 200_000_000,
        };
        return poll(&mut [listen], Some(&timeout));
    }
    let mut fds = vec![listen];
    fds.extend(
        watches
            .into_iter()
            .flatten()
            .map(|watch| PollFd::new(watch, PollFlags::IN)),
    );
    poll(&mut fds, None)
}

#[cfg(target_os = "macos")]
fn reopen_payload(config: &ExecConfig) -> Result<OwnedFd, String> {
    let mount = config
        .verify_ramdisk
        .as_deref()
        .ok_or("watchdog requires verified RAM storage")?;
    let path = config
        .secrets_dir
        .as_deref()
        .ok_or("watchdog requires a secrets directory")?;
    let fd = crate::ramdisk::open_verified_ramdisk_dir(mount, path)?;
    crate::secret_files::validate_projection(&fd, path)?;
    Ok(fd)
}

fn current(gate: &Gate<'_>, binding: [u8; 32]) -> Result<Record, String> {
    let record = gate.read().map_err(control_error)?;
    if record.binding != binding {
        return Err("watchdog enrollment no longer matches the trusted plan".into());
    }
    Ok(record)
}

fn lock(control: &Control) -> Result<Option<Gate<'_>>, String> {
    match control.lock() {
        Ok(gate) => Ok(Some(gate)),
        Err(Errno::AGAIN) => Ok(None),
        Err(e) => Err(control_error(e)),
    }
}

fn control_error(error: Errno) -> String {
    format!("watchdog control or payload custody: {error}")
}

fn refusal(error: Refusal) -> String {
    error.message().to_owned()
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::test_util::temp_dir::TestDir;

    fn open_test_control(dir: &Path) -> (Control, OwnedFd) {
        let pinned = crate::secret_files::open_secrets_dir(dir).unwrap();
        Control::open_pinned(pinned, rustix::process::geteuid().as_raw()).unwrap()
    }

    #[test]
    fn an_exited_owner_wakes_normal_polling_but_not_recovery_backoff() {
        let dir = TestDir::new("watchdog retry");
        let listener = UnixListener::bind(dir.join("sock")).unwrap();
        let mut child = std::process::Command::new("/bin/sh")
            .args(["-c", "read -r line"])
            .stdin(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let identity = Identity::read(child.id()).unwrap().unwrap();
        let watch = Watch::open(identity).unwrap().unwrap();
        child.kill().unwrap();
        child.wait().unwrap();

        let mut watched = [PollFd::new(&watch, PollFlags::IN)];
        let deadline = Timespec {
            tv_sec: 1,
            tv_nsec: 0,
        };
        assert_eq!(poll(&mut watched, Some(&deadline)).unwrap(), 1);
        assert_eq!(
            wait_for_activity(&listener, [Some(&watch), None], true),
            Ok(0)
        );
    }

    #[test]
    fn restart_discards_an_interrupted_write_and_preserves_the_named_record() {
        let dir = TestDir::new("watchdog state");
        let (control, _singleton) = open_test_control(&dir);
        let binding = [1; 32];
        let initial = open_record(&control, binding).unwrap();
        let next = dir.join(".pm-state-next");
        std::fs::write(&next, b"partial record").unwrap();
        std::fs::set_permissions(&next, std::fs::Permissions::from_mode(0o600)).unwrap();

        assert_eq!(open_record(&control, binding).unwrap(), initial);
        assert!(!next.exists());

        let state = dir.join("state");
        std::os::unix::fs::symlink(&state, &next).unwrap();
        assert!(open_record(&control, binding).is_err());
        assert_eq!(std::fs::read_link(next).unwrap(), state);
        assert_eq!(std::fs::read(state).unwrap(), initial.encode());
    }

    #[test]
    fn bootstrap_recovers_interrupted_writes_but_refuses_missing_established_state() {
        let dir = TestDir::new("watchdog bootstrap");
        let candidate = dir.join(".pm-state-next");
        std::fs::write(&candidate, b"unfinished gate").unwrap();
        std::fs::set_permissions(&candidate, std::fs::Permissions::from_mode(0o600)).unwrap();
        let instance = open_test_control(&dir);
        let inode = fs::fstat(instance.0.capabilities()[1]).unwrap().st_ino;
        assert!(!candidate.exists());
        drop(instance);

        std::fs::write(&candidate, b"partial initial state").unwrap();
        std::fs::set_permissions(&candidate, std::fs::Permissions::from_mode(0o600)).unwrap();
        let binding = [1; 32];
        let (control, singleton) = open_test_control(&dir);
        let record = open_record(&control, binding).unwrap();
        assert_eq!(record, Record::new(record.epoch, binding));
        assert_eq!(fs::fstat(control.capabilities()[1]).unwrap().st_ino, inode);
        assert!(!candidate.exists());
        drop((control, singleton));

        let state = dir.join("state");
        std::fs::remove_file(&state).unwrap();
        let (control, _singleton) = open_test_control(&dir);
        assert!(open_record(&control, binding).is_err());
        assert!(!state.exists());
    }

    #[test]
    fn bootstrap_completes_an_already_published_initial_record() {
        let dir = TestDir::new("watchdog initial record");
        let binding = [1; 32];
        let expected = Record::new([2; 16], binding);
        let (control, singleton) = open_test_control(&dir);
        control.lock().unwrap().write(expected, true).unwrap();
        drop((control, singleton));

        let (control, _singleton) = open_test_control(&dir);
        assert_eq!(open_record(&control, binding).unwrap(), expected);
        assert!(!control.lock().unwrap().is_bootstrapping().unwrap());
    }
}
