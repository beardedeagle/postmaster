//! Credential daemon startup and serving-worker coordination.

use std::os::fd::OwnedFd;
use std::sync::Arc;
use std::thread;

use crate::adapter::KeyNaming;
use crate::config::{Args, Config, KeysSource};
use crate::keys::KeyRing;

mod activation;
mod binding;
mod credentials;
mod process;
mod protocol;

use activation::prepare_bound_listeners;
use credentials::{preflight_credentials, validate_absolute_key_path};

pub use activation::acquire_listeners;
pub use credentials::keys_path;
pub(crate) use credentials::{read_capped, read_regular_capped};
pub use process::{harden_process, uid_of};
pub use protocol::{fetch, fetch_bytes, fetch_bytes_with_options, fetch_with_options, serve};

// stderr IS the daemon's log transport (journald on Linux, launchd
// StandardErrorPath on darwin) — this is the one sanctioned print site.
/// Log a message to stderr (journald on Linux, launchd on macOS).
#[allow(clippy::print_stderr)]
pub fn log(msg: &str) {
    eprintln!("postmaster: {msg}");
}

/// Load keys under the configured source's custody rules, bind sockets, and serve credential requests.
///
/// The caller applies process hardening. Normally runs until process termination.
/// For socket activation, the daemon serves through its own copies of the
/// inherited descriptors. The caller retains ownership of the originals.
/// A single socket is served on the calling thread. Serving workers wait for
/// the socket transaction to commit before reading credentials.
///
/// # Errors
/// Returns startup failures and unwinding panics observed while serving a single
/// socket or joining workers. Builds with abort-on-panic terminate on a panic.
pub fn run(args: &Args) -> Result<(), String> {
    run_with_listeners(args, None)
}

/// Serve with the listening descriptors owned by the Linux executable.
///
/// `args` selects the credential configuration and peer policy.
/// `listeners` must hold the original, close-on-exec descriptors. The daemon
/// takes ownership of them and hardens the process before loading secrets.
///
/// # Errors
///
/// Returns an error if self-binding is requested, any descriptor is not
/// close-on-exec, or the daemon cannot verify its listeners or start serving.
#[cfg(target_os = "linux")]
#[doc(hidden)]
pub fn run_activated(args: &Args, listeners: Vec<OwnedFd>) -> Result<(), String> {
    use std::os::fd::AsRawFd as _;

    if args.bind {
        return Err("activated listeners cannot be used with --bind".into());
    }
    for listener in &listeners {
        let fd = listener.as_raw_fd();
        let flags = rustix::io::fcntl_getfd(listener)
            .map_err(|e| format!("fd {fd}: inherited socket: {e}"))?;
        if !flags.contains(rustix::io::FdFlags::CLOEXEC) {
            return Err(format!("fd {fd}: inherited socket must be close-on-exec"));
        }
    }
    harden_process();
    run_with_listeners(args, Some(listeners))
}

fn run_with_listeners(args: &Args, inherited: Option<Vec<OwnedFd>>) -> Result<(), String> {
    let raw = read_regular_capped(&args.config, rustix::fs::OFlags::empty())?;
    let cfg: Config =
        serde_json::from_slice(&raw).map_err(|e| format!("{}: {e}", args.config.display()))?;
    if cfg.credentials.is_empty() {
        return Err("config maps no credentials; nothing to do".into());
    }
    validate_absolute_key_path(&cfg.keys)?;

    // The daemon's fetch contract is dotenvx-style env entries only; the
    // bundle adapter is an exec-mode surface, so the ring requires Env
    // naming alone here.
    let path = keys_path(&cfg.keys)?;
    let namings = &[KeyNaming::Env];
    let ring = Arc::new(match cfg.keys {
        KeysSource::Credential(_) => crate::key_source::load_credential(&path, namings)?,
        KeysSource::File(_) => KeyRing::load(&path, namings)?,
    });

    let peer_uids = preflight_credentials(&cfg, &ring)?;
    log(&format!(
        "preflight ok: {} credential(s) decryptable",
        cfg.credentials.len()
    ));
    // --allow-nonroot never overrides a configured peer_user; say so once at startup
    // when both are present.
    if args.allow_nonroot && peer_uids.values().any(Option::is_some) {
        log(
            "note: --allow-nonroot does not override configured peer_user ACLs — peer_user sockets still verify the connecting uid",
        );
    }

    let (mut pending, listeners) = if args.bind {
        let (pending, listeners) = prepare_bound_listeners(&cfg, &peer_uids)?;
        (Some(pending), listeners)
    } else {
        (
            None,
            activation::prepare_activated_listeners(&cfg, inherited)?,
        )
    };
    let single_socket = listeners.len() == 1;
    let mut workers = Vec::with_capacity(listeners.len());
    let prepared = (|| {
        for (listener, path) in listeners {
            let entry = cfg
                .credentials
                .get(&path)
                .ok_or_else(|| {
                    format!(
                        "{}: internal: listener path missing from config",
                        path.display()
                    )
                })?
                .clone();
            let peer_uid = peer_uids.get(&path).copied().flatten();
            let ring = Arc::clone(&ring);
            let allow = args.allow_nonroot;
            let label = path.clone();
            let serve_socket = move || serve(listener, path, entry, peer_uid, ring, allow);
            if single_socket {
                if let Some(pending) = &mut pending {
                    pending.commit()?;
                }
                // A dedicated worker would allocate another stack within the memory-lock budget.
                log("serving 1 socket(s)");
                return std::panic::catch_unwind(serve_socket)
                    .map_err(|_| "credential server thread panicked".into());
            }
            let (start, gate) = std::sync::mpsc::channel();
            let handle = thread::Builder::new()
                .name(format!("serve:{}", label.display()))
                .spawn(move || {
                    if gate.recv().is_ok() {
                        serve_socket();
                    }
                })
                .map_err(|e| format!("spawn: {e}"))?;
            workers.push((start, handle));
        }
        if let Some(pending) = &mut pending {
            pending.commit()?;
        }
        Ok(())
    })();
    if let Err(error) = prepared {
        for (start, worker) in workers {
            drop(start);
            if worker.join().is_err() {
                log("credential server thread panicked during startup");
            }
        }
        return Err(error);
    }
    if !workers.is_empty() {
        log(&format!("serving {} socket(s)", workers.len()));
    }
    for (start, _) in &workers {
        start
            .send(())
            .map_err(|_| "credential server worker exited before serving".to_owned())?;
    }
    for (_, worker) in workers {
        worker
            .join()
            .map_err(|_| "credential server thread panicked")?;
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)]
mod tests;
