//! Linux systemd process enrollment and capability retention.

use std::cell::{Cell, RefCell};
use std::collections::BTreeSet;
use std::io::{IoSlice, Read};
use std::mem::MaybeUninit;
use std::os::fd::{AsFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::fs::{FileTypeExt as _, MetadataExt as _};
use std::os::unix::net::UnixDatagram;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::fs::{OFlags, fcntl_getfl, fcntl_setfl};
use rustix::io::Errno;
use rustix::net::{SendAncillaryBuffer, SendAncillaryMessage, SendFlags, sendmsg};
use serde::Deserialize;
use serde::de::DeserializeOwned;

const DESTINATION: &str = "org.freedesktop.systemd1";
const MANAGER_PATH: &str = "/org/freedesktop/systemd1";
const MANAGER_INTERFACE: &str = "org.freedesktop.systemd1.Manager";
const UNIT_INTERFACE: &str = "org.freedesktop.systemd1.Unit";
const SERVICE_INTERFACE: &str = "org.freedesktop.systemd1.Service";
const CAPACITY: usize = 3;
const IO_LIMIT: Duration = Duration::from_secs(2);
const OUTPUT_LIMIT: u64 = 4096;

/// The purpose of one kernel capability retained by systemd.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Kind {
    /// The verified payload directory descriptor.
    Storage,
    /// A pidfd for the registered launcher/application.
    Owner,
    /// A pidfd for its per-launch cleanup monitor.
    Monitor,
}

/// A descriptor-store name bound to one cleanup generation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct Slot {
    /// The generation authorized to use the capability.
    pub(super) generation: u64,
    /// Which capability the descriptor represents.
    pub(super) kind: Kind,
}

impl Slot {
    fn name(self) -> String {
        let kind = match self.kind {
            Kind::Storage => "storage",
            Kind::Owner => "owner",
            Kind::Monitor => "monitor",
        };
        format!("postmaster-{}-{kind}", self.generation)
    }

    fn parse(name: &str) -> Result<Self, String> {
        let (generation, kind) = name
            .strip_prefix("postmaster-")
            .and_then(|tail| tail.split_once('-'))
            .ok_or("invalid systemd watchdog descriptor name")?;
        if generation.starts_with('0') || !generation.bytes().all(|b| b.is_ascii_digit()) {
            return Err("invalid systemd watchdog generation".into());
        }
        let generation = generation
            .parse::<u64>()
            .map_err(|_| "invalid systemd watchdog generation")?;
        let kind = match kind {
            "storage" => Kind::Storage,
            "owner" => Kind::Owner,
            "monitor" => Kind::Monitor,
            _ => return Err("invalid systemd watchdog descriptor kind".into()),
        };
        Ok(Self { generation, kind })
    }
}

/// A service's authenticated systemd manager and descriptor store.
#[derive(Debug)]
pub(super) struct Manager {
    app_unit: String,
    watchdog_path: String,
    bus: Bus,
    notify: UnixDatagram,
    inherited: Option<Vec<(Slot, OwnedFd)>>,
    slots: RefCell<BTreeSet<Slot>>,
    pending: Cell<Option<StoreChange>>,
}

#[derive(Debug, Clone, Copy)]
enum StoreChange {
    Retain(Slot),
    Release(Slot),
}

impl Manager {
    /// Verify the native service and rehome its inherited activation descriptors.
    ///
    /// Call from the watchdog process before spawning any child. systemd starts
    /// activation descriptors without close-on-exec.
    ///
    /// # Errors
    /// Fails if the service or notification destination cannot be verified, or
    /// if its descriptor store lacks capacity, preservation, or valid descriptors.
    pub(super) fn new(unit: &str, user: bool) -> Result<Self, String> {
        let inherited = inherited_slots()?;
        let bus = Bus::new(user)?;
        let own_pid = std::process::id();
        let watchdog_path = bus.unit_by_pid(own_pid)?;
        let watchdog_unit = bus.unit_name(&watchdog_path)?;
        if !service_unit(unit) || !service_unit(&watchdog_unit) || unit == watchdog_unit {
            return Err("configure a separate systemd application service for the watchdog".into());
        }
        let properties = bus.properties(&watchdog_path, &["MainPID", "NotifyAccess"])?;
        let [main, access] = property_lines(&properties)?;
        if bus_value::<u32>(main, "u")? != own_pid || bus_value::<String>(access, "s")? != "main" {
            return Err(
                "watchdog must be the systemd service MainPID with NotifyAccess=main".into(),
            );
        }
        if bus.store_count(&watchdog_path)? != inherited.len() {
            return Err("systemd watchdog descriptor store does not match activation".into());
        }
        let notify = notify_socket(user)?;
        let inherited: Vec<_> = inherited
            .into_iter()
            .map(|(slot, raw)| {
                // SAFETY: systemd handed the validated, unique activation descriptor
                // to this process; no descriptor in this list has been adopted before.
                (slot, unsafe { OwnedFd::from_raw_fd(raw) })
            })
            .collect();
        let slots = inherited.iter().map(|(slot, _)| *slot).collect();
        Ok(Self {
            app_unit: unit.into(),
            watchdog_path,
            bus,
            notify,
            inherited: Some(inherited),
            slots: RefCell::new(slots),
            pending: Cell::new(None),
        })
    }

    /// Verify the authenticated peer's service and return its invocation ID.
    ///
    /// # Errors
    /// Fails if the unit or current invocation cannot be authenticated.
    pub(super) fn authorize(&self, pid: u32) -> Result<[u8; 16], String> {
        let path = self.bus.unit_by_pid(pid)?;
        if self.bus.unit_name(&path)? != self.app_unit {
            return Err("watchdog peer does not belong to the enrolled systemd unit".into());
        }
        let result = self.bus.query(&[
            "get-property",
            DESTINATION,
            &path,
            UNIT_INTERFACE,
            "InvocationID",
        ])?;
        let invocation = bus_value(&result, "ay")?;
        if invocation == [0; 16] {
            return Err("systemd service has no active invocation".into());
        }
        Ok(invocation)
    }

    /// Hand off the verified descriptors once after daemon startup.
    ///
    /// # Errors
    /// Fails if the descriptors have already been taken.
    pub(super) fn take_inherited(&mut self) -> Result<Vec<(Slot, OwnedFd)>, String> {
        self.inherited
            .take()
            .ok_or_else(|| "systemd activation descriptors already taken".into())
    }

    /// Notify systemd when the watchdog can accept requests.
    ///
    /// # Errors
    /// Fails if the notification cannot be sent or synchronized.
    pub(super) fn ready(&self) -> Result<(), String> {
        self.send("READY=1", None)?;
        self.barrier()
    }

    /// Retain a verified descriptor in a named slot across watchdog restarts.
    ///
    /// A repeated retain for an existing name keeps the prior capability. The
    /// caller verifies that each generation and kind denote the same object.
    ///
    /// # Errors
    /// Fails if the slot exceeds store capacity or systemd does not accept it.
    pub(super) fn retain(&self, slot: Slot, fd: impl AsFd) -> Result<(), String> {
        let mut slots = self.slots.borrow_mut();
        self.settle(&mut slots)?;
        if slots.contains(&slot) {
            return Ok(());
        }
        if slots.len() == CAPACITY || slot.generation == 0 {
            return Err("invalid or full watchdog descriptor store".into());
        }
        self.send(
            &format!("FDSTORE=1\nFDPOLL=0\nFDNAME={}", slot.name()),
            Some(fd.as_fd()),
        )?;
        self.pending.set(Some(StoreChange::Retain(slot)));
        self.settle(&mut slots)
    }

    /// Release all store references for a verified slot.
    ///
    /// # Errors
    /// Fails if the manager cannot confirm removal.
    pub(super) fn release(&self, slot: Slot) -> Result<(), String> {
        let mut slots = self.slots.borrow_mut();
        self.settle(&mut slots)?;
        if !slots.contains(&slot) {
            return Ok(());
        }
        self.send(&format!("FDSTOREREMOVE=1\nFDNAME={}", slot.name()), None)?;
        self.pending.set(Some(StoreChange::Release(slot)));
        self.settle(&mut slots)
    }

    fn settle(&self, slots: &mut BTreeSet<Slot>) -> Result<(), String> {
        let before = slots.len();
        let Some(change) = self.pending.get() else {
            return if self.bus.store_count(&self.watchdog_path)? == before {
                Ok(())
            } else {
                Err("systemd watchdog descriptor store count does not match verified slots".into())
            };
        };
        // Keep the outstanding change across a barrier or lookup failure.
        // Nothing else is submitted until the manager's receipt is resolved.
        self.barrier()?;
        let actual = self.bus.store_count(&self.watchdog_path)?;
        let expected = match change {
            StoreChange::Retain(_) => before + 1,
            StoreChange::Release(_) => before - 1,
        };
        if actual == before {
            self.pending.set(None);
            return Err("systemd refused the watchdog descriptor store change".into());
        }
        if actual != expected {
            return Err(
                "systemd watchdog descriptor store count does not match verified slots".into(),
            );
        }
        match change {
            StoreChange::Retain(slot) => {
                slots.insert(slot);
            }
            StoreChange::Release(slot) => {
                slots.remove(&slot);
            }
        }
        self.pending.set(None);
        Ok(())
    }

    fn send(&self, message: &str, fd: Option<std::os::fd::BorrowedFd<'_>>) -> Result<(), String> {
        let mut buffer = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
        let mut ancillary = SendAncillaryBuffer::new(&mut buffer);
        let descriptor = fd.map(|fd| [fd]);
        if let Some(ref descriptor) = descriptor
            && !ancillary.push(SendAncillaryMessage::ScmRights(descriptor))
        {
            return Err("cannot attach watchdog systemd descriptor".into());
        }
        let size = sendmsg(
            &self.notify,
            &[IoSlice::new(message.as_bytes())],
            &mut ancillary,
            SendFlags::NOSIGNAL,
        )
        .map_err(|e| format!("send systemd watchdog notification: {e}"))?;
        if size != message.len() {
            return Err("short systemd watchdog notification".into());
        }
        Ok(())
    }

    fn barrier(&self) -> Result<(), String> {
        let mut fds = [-1; 2];
        // SAFETY: pipe2 writes two fds to the live, correctly sized array on success.
        if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC | libc::O_NONBLOCK) } != 0 {
            return Err(format!(
                "create systemd barrier pipe: {}",
                std::io::Error::last_os_error()
            ));
        }
        // SAFETY: both fds were freshly created by the successful pipe2 call above.
        let (read_end, write_end) =
            unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) };
        self.send("BARRIER=1", Some(write_end.as_fd()))?;
        drop(write_end);
        let deadline = Instant::now() + IO_LIMIT;
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err("systemd barrier timed out".into());
            }
            let time =
                Timespec::try_from(remaining).map_err(|_| "invalid systemd barrier timeout")?;
            let mut interest = [PollFd::new(&read_end, PollFlags::IN)];
            match poll(&mut interest, Some(&time)) {
                Ok(0) | Err(Errno::INTR) => continue,
                Ok(_) if interest[0].revents() == PollFlags::HUP => return Ok(()),
                Ok(_) => return Err("unexpected systemd barrier pipe event".into()),
                Err(e) => return Err(format!("wait for systemd barrier: {e}")),
            }
        }
    }
}

fn notify_socket(user: bool) -> Result<UnixDatagram, String> {
    let uid = rustix::process::geteuid().as_raw();
    let path = if user {
        PathBuf::from(format!("/run/user/{uid}/systemd/notify"))
    } else {
        PathBuf::from("/run/systemd/notify")
    };
    if std::env::var_os("NOTIFY_SOCKET").as_deref() != Some(path.as_os_str()) {
        return Err("expected systemd manager notification socket in NOTIFY_SOCKET".into());
    }
    let parent = path
        .parent()
        .ok_or("systemd notification socket lacks a parent")?;
    crate::secret_files::validate_directory_path(parent)?;
    let meta = std::fs::symlink_metadata(&path)
        .map_err(|e| format!("inspect systemd notification socket: {e}"))?;
    if !meta.file_type().is_socket() || meta.uid() != if user { uid } else { 0 } {
        return Err("systemd notification socket has unexpected type or owner".into());
    }
    let socket =
        UnixDatagram::unbound().map_err(|e| format!("create systemd notification socket: {e}"))?;
    socket
        .connect(&path)
        .map_err(|e| format!("connect systemd notification socket: {e}"))?;
    socket
        .set_write_timeout(Some(IO_LIMIT))
        .map_err(|e| format!("set systemd notification timeout: {e}"))?;
    Ok(socket)
}

fn inherited_slots() -> Result<Vec<(Slot, RawFd)>, String> {
    let (pid, count, names) = (
        std::env::var_os("LISTEN_PID"),
        std::env::var_os("LISTEN_FDS"),
        std::env::var_os("LISTEN_FDNAMES"),
    );
    if pid.is_none() && count.is_none() && names.is_none() {
        return Ok(Vec::new());
    }
    let pid = pid
        .and_then(|v| v.into_string().ok())
        .and_then(|v| v.parse::<u32>().ok());
    if pid != Some(std::process::id()) {
        return Err("systemd activation descriptors name a different PID".into());
    }
    let count = count
        .and_then(|v| v.into_string().ok())
        .and_then(|v| v.parse::<usize>().ok())
        .filter(|n| (1..=CAPACITY).contains(n))
        .ok_or("invalid systemd activation descriptor count")?;
    let names = names
        .and_then(|v| v.into_string().ok())
        .filter(|v| v.len() <= CAPACITY * 42)
        .ok_or("invalid systemd activation descriptor names")?;
    let slots = names
        .split(':')
        .map(Slot::parse)
        .collect::<Result<Vec<_>, _>>()?;
    if slots.len() != count || slots.iter().collect::<BTreeSet<_>>().len() != count {
        return Err("systemd activation descriptor names do not match the store".into());
    }
    let mut descriptors = Vec::with_capacity(count);
    for (slot, raw) in slots.into_iter().zip(3..) {
        // SAFETY: F_GETFD and F_SETFD only use the inherited fd number. Neither
        // takes ownership; mark it close-on-exec before spawning a manager query.
        let marked = unsafe {
            let flags = libc::fcntl(raw, libc::F_GETFD);
            flags >= 0 && libc::fcntl(raw, libc::F_SETFD, flags | libc::FD_CLOEXEC) == 0
        };
        if !marked {
            return Err(format!(
                "invalid inherited systemd descriptor: {}",
                std::io::Error::last_os_error()
            ));
        }
        descriptors.push((slot, raw));
    }
    Ok(descriptors)
}

fn service_unit(value: &str) -> bool {
    value.len() <= 255
        && value.strip_suffix(".service").is_some_and(|name| {
            !name.is_empty()
                && name
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"_.-:@\\".contains(&byte))
        })
}

#[derive(Debug)]
struct Bus {
    program: PathBuf,
    runtime: Option<String>,
    pending: RefCell<Option<Child>>,
}

impl Bus {
    fn new(user: bool) -> Result<Self, String> {
        let mut program = None;
        for candidate in [
            "/run/current-system/sw/bin/busctl",
            "/usr/bin/busctl",
            "/bin/busctl",
        ] {
            let Ok(resolved) = Path::new(candidate).canonicalize() else {
                continue;
            };
            let Some(parent) = resolved.parent() else {
                continue;
            };
            crate::secret_files::validate_directory_path(parent)?;
            crate::keys::verify_external_binary(&resolved)?;
            program = Some(resolved);
            break;
        }
        let program = program.ok_or("no verified systemd busctl binary")?;
        let runtime = user.then(|| format!("/run/user/{}", rustix::process::geteuid().as_raw()));
        Ok(Self {
            program,
            runtime,
            pending: RefCell::new(None),
        })
    }

    fn unit_by_pid(&self, pid: u32) -> Result<String, String> {
        if pid == 0 {
            return Err("cannot authorize an empty systemd peer PID".into());
        }
        let result = self.query(&[
            "call",
            DESTINATION,
            MANAGER_PATH,
            MANAGER_INTERFACE,
            "GetUnitByPID",
            "u",
            &pid.to_string(),
        ])?;
        let [path]: [String; 1] = bus_value(&result, "o")?;
        if !path
            .strip_prefix("/org/freedesktop/systemd1/unit/")
            .is_some_and(|component| {
                !component.is_empty()
                    && component
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
            })
        {
            return Err("invalid systemd unit object path".into());
        }
        Ok(path)
    }

    fn unit_name(&self, path: &str) -> Result<String, String> {
        let result = self.query(&["get-property", DESTINATION, path, UNIT_INTERFACE, "Id"])?;
        bus_value(&result, "s")
    }

    fn properties(&self, path: &str, fields: &[&str]) -> Result<String, String> {
        let mut command = vec!["get-property", DESTINATION, path, SERVICE_INTERFACE];
        command.extend_from_slice(fields);
        self.query(&command)
    }

    fn store_count(&self, path: &str) -> Result<usize, String> {
        let result = self.properties(
            path,
            &[
                "FileDescriptorStoreMax",
                "FileDescriptorStorePreserve",
                "NFileDescriptorStore",
            ],
        )?;
        let [max, preserve, count] = property_lines(&result)?;
        let max = bus_value::<usize>(max, "u")?;
        let preserve: String = bus_value(preserve, "s")?;
        if max < CAPACITY || preserve != "yes" {
            return Err("watchdog requires FileDescriptorStoreMax=3 or more and FileDescriptorStorePreserve=yes".into());
        }
        bus_value(count, "u")
    }

    fn query(&self, arguments: &[&str]) -> Result<String, String> {
        let mut pending = self.pending.borrow_mut();
        if let Some(child) = pending.as_mut()
            && child
                .try_wait()
                .map_err(|e| format!("reap systemd lookup: {e}"))?
                .is_none()
        {
            return Err("a timed-out systemd lookup has not exited".into());
        }
        drop(pending.take());
        let mut command = Command::new(&self.program);
        command
            .env_clear()
            .arg("--timeout=1s")
            .arg("--no-pager")
            .arg("--allow-interactive-authorization=no")
            .arg("--json=short");
        if let Some(runtime) = self.runtime.as_deref() {
            command.arg("--user").env("XDG_RUNTIME_DIR", runtime);
        }
        let mut child = command
            .args(arguments)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| format!("start verified systemd lookup: {e}"))?;
        let deadline = Instant::now() + IO_LIMIT;
        loop {
            match child.try_wait() {
                Ok(Some(status)) if status.success() => break,
                Ok(Some(status)) => return Err(format!("systemd lookup exited with {status}")),
                Ok(None) if Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(5))
                }
                result => {
                    let error = match result {
                        Err(e) => format!("wait for systemd lookup: {e}"),
                        _ => "systemd lookup timed out".into(),
                    };
                    let killed = child.kill();
                    *pending = Some(child);
                    return Err(match killed {
                        Ok(()) => error,
                        Err(e) => format!("{error}; cannot stop query: {e}"),
                    });
                }
            }
        }
        let stdout = child
            .stdout
            .take()
            .ok_or("systemd query stdout is missing")?;
        let flags = fcntl_getfl(&stdout).map_err(|e| format!("inspect systemd output: {e}"))?;
        fcntl_setfl(&stdout, flags | OFlags::NONBLOCK)
            .map_err(|e| format!("make systemd output nonblocking: {e}"))?;
        let mut text = String::new();
        stdout
            .take(OUTPUT_LIMIT + 1)
            .read_to_string(&mut text)
            .map_err(|e| format!("read bounded systemd output: {e}"))?;
        if text.len() as u64 > OUTPUT_LIMIT {
            return Err("systemd query output is too large".into());
        }
        Ok(text)
    }
}

fn property_lines<const N: usize>(text: &str) -> Result<[&str; N], String> {
    text.lines()
        .collect::<Vec<_>>()
        .try_into()
        .map_err(|_| "systemd replied with the wrong number of properties".into())
}

fn bus_value<T: DeserializeOwned>(text: &str, expected: &str) -> Result<T, String> {
    #[derive(Deserialize)]
    struct Reply<T> {
        #[serde(rename = "type")]
        signature: String,
        data: T,
    }
    let reply =
        serde_json::from_str::<Reply<T>>(text).map_err(|_| "invalid JSON from systemd query")?;
    if reply.signature != expected {
        return Err("unexpected systemd property type".into());
    }
    Ok(reply.data)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn descriptor_slots_round_trip_and_reject_noncanonical_names() {
        for kind in [Kind::Storage, Kind::Owner, Kind::Monitor] {
            let slot = Slot {
                generation: u64::MAX,
                kind,
            };
            assert_eq!(Slot::parse(&slot.name()).unwrap(), slot);
        }
        for invalid in [
            "unknown",
            "postmaster-0-owner",
            "postmaster-01-owner",
            "postmaster-1-owner:bad",
            "postmaster-1-terminal",
        ] {
            assert!(Slot::parse(invalid).is_err());
        }
    }
}
