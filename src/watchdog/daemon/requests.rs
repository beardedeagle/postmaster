//! Authenticate watchdog requests and commit their admission transitions.

use std::os::fd::{AsFd as _, OwnedFd};
use std::os::unix::net::UnixStream;

use super::super::model::Phase;
use super::super::platform::{Identity, Watch, storage_id};
use super::super::{Reply, Request, wire};
#[cfg(target_os = "macos")]
use super::reopen_payload;
use super::{Daemon, control_error, current, lock, refusal};

pub(super) fn handle(daemon: &mut Daemon, stream: &UnixStream) -> Result<(), String> {
    let (uid, pid) = wire::peer(stream)?;
    if uid != daemon.uid {
        return Err("untrusted watchdog peer UID".into());
    }
    let (request, fds): (Request, _) = wire::recv(stream)?;
    match process(daemon, stream, pid, request, fds) {
        Ok(reply @ Reply::Grant { .. }) => {
            wire::send(stream, &reply, &daemon.control.capabilities())
        }
        Ok(reply) => wire::send(stream, &reply, &[]),
        Err(e) => wire::send(stream, &Reply::Rejected { message: e }, &[]),
    }
}

fn process(
    daemon: &mut Daemon,
    stream: &UnixStream,
    pid: u32,
    request: Request,
    fds: Vec<OwnedFd>,
) -> Result<Reply, String> {
    match request {
        Request::Hello { digest } | Request::Cleanup { digest } => {
            if digest != daemon.digest || !fds.is_empty() {
                return Err("watchdog request does not match its configuration".into());
            }
            if matches!(request, Request::Cleanup { .. }) {
                daemon.recover()?;
            }
            let Some(gate) = lock(&daemon.control)? else {
                return Ok(Reply::Busy);
            };
            let record = current(&gate, daemon.binding)?;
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
        (watch, daemon.manager.authorize(pid)?)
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
        && storage_id(reopen_payload(&daemon.config, &mut daemon.ramdisk_probe)?.as_fd())
            .map_err(|e| format!("watchdog RAM disk: {e}"))?
            != id
    {
        return Err("watchdog received a different RAM-backed directory".into());
    }

    let Some(gate) = lock(&daemon.control)? else {
        return Ok(Reply::Busy);
    };
    let before = current(&gate, daemon.binding)?;
    let next = match request {
        Request::Begin { admission, digest } => {
            if digest != daemon.digest {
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
        daemon.retain(
            launch,
            payload,
            owner_watch,
            arm_watch.map(|(_, watch)| watch),
            before.phase == Phase::Idle,
        )?;
    }
    let Some(gate) = lock(&daemon.control)? else {
        return Ok(Reply::Busy);
    };
    let named = current(&gate, daemon.binding)?;
    if named != before {
        return Err("watchdog state changed before the request commit".into());
    }
    if let Some(launch) = next.active() {
        let caps = daemon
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
