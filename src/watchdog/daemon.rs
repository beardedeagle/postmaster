//! Foreground watchdog supervision and launch reconciliation.

#[cfg(target_os = "linux")]
use std::os::fd::AsFd as _;
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixListener;
#[cfg(target_os = "macos")]
use std::time::{Duration, Instant};

use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::io::Errno;

use super::model::{Launch, Phase, Record, Refusal};
use super::platform::Watch;
#[cfg(target_os = "linux")]
use super::platform::storage_id;
use super::store::{Control, Gate};
#[cfg(target_os = "macos")]
use crate::exec_config::ExecConfig;
#[cfg(target_os = "macos")]
use crate::ramdisk::WatchdogProbe;
use crate::server::log;

#[cfg(target_os = "linux")]
use super::systemd::{Kind, Manager, Slot};

mod requests;
mod startup;

pub(crate) use startup::run;

#[cfg(target_os = "macos")]
const PAYLOAD_UNAVAILABLE: &str = "cannot restore the enrolled RAM-backed directory";

struct Daemon {
    uid: u32,
    digest: [u8; 32],
    binding: [u8; 32],
    control: Control,
    #[cfg(target_os = "macos")]
    config: ExecConfig,
    #[cfg(target_os = "macos")]
    ramdisk_probe: WatchdogProbe,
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
        let payload = reopen_payload(&self.config, &mut self.ramdisk_probe);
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
            #[cfg(target_os = "macos")]
            let retry = !self.ramdisk_probe.reap()? || retry;
            let watches = self.capabilities.as_ref().map_or([None; 2], |caps| {
                [caps.owner.as_ref(), caps.monitor.as_ref()]
            });
            match wait_for_activity(listener, watches, retry) {
                Err(Errno::INTR) => continue,
                result => result.map_err(|e| format!("watchdog poll: {e}"))?,
            };
            match listener.accept() {
                Ok((stream, _)) => {
                    if let Err(e) = requests::handle(self, &stream) {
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
fn reopen_payload(config: &ExecConfig, probe: &mut WatchdogProbe) -> Result<OwnedFd, String> {
    let mount = config
        .verify_ramdisk
        .as_deref()
        .ok_or("watchdog requires verified RAM storage")?;
    let path = config
        .secrets_dir
        .as_deref()
        .ok_or("watchdog requires a secrets directory")?;
    let fd = probe.open(mount, path)?;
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
mod tests;
