//! CLI parsing (`Invocation`, `parse_args`, help text) and the
//! configuration data structures for postmaster's daemon and exec modes.
//!
//! Deployment tools provide JSON configuration containing public paths,
//! key-source names, and projection settings.

use std::collections::{HashMap, hash_map};
use std::ffi::OsString;
use std::os::unix::net::SocketAddr;
use std::path::PathBuf;

use serde::Deserialize;

use crate::config_input::{deserialize_string_map, validate_socket_filename};

mod help;

/// CLI help text, also available through the `crate::config` alias.
pub use help::{HELP_CLEANUP, HELP_EXEC, HELP_FETCH, HELP_SETUP, HELP_TOP, HELP_WATCHDOG};

/// Daemon configuration loaded from JSON. Unknown fields are rejected.
#[derive(Deserialize, Debug)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// Where the .env.keys material comes from.
    pub keys: KeysSource,
    /// Distinct absolute Unix socket paths mapped to the credentials they serve.
    #[serde(deserialize_with = "deserialize_credentials")]
    pub credentials: HashMap<PathBuf, Entry>,
}

fn deserialize_credentials<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<HashMap<PathBuf, Entry>, D::Error> {
    deserialize_string_map(
        deserializer,
        |credentials: &mut HashMap<_, _>, name, entry| {
            let path = PathBuf::from(name);
            if !path.is_absolute() {
                return Err(format!("{path:?}: socket path must be absolute"));
            }
            validate_socket_filename(&path).map_err(|error| format!("{path:?}: {error}"))?;
            SocketAddr::from_pathname(&path)
                .map_err(|error| format!("{path:?}: invalid socket address: {error}"))?;
            match credentials.entry(path) {
                hash_map::Entry::Vacant(slot) => {
                    slot.insert(entry);
                    Ok(())
                }
                hash_map::Entry::Occupied(slot) => {
                    Err(format!("duplicate credential endpoint {:?}", slot.key()))
                }
            }
        },
    )
}

#[derive(Deserialize, Debug)]
#[serde(rename_all = "snake_case")]
/// Where postmaster should obtain its own private keys.
pub enum KeysSource {
    /// Name under $CREDENTIALS_DIRECTORY (the daemon's own LoadCredential).
    Credential(String),
    /// Absolute filesystem path (must not live in the Nix store).
    File(PathBuf),
}

/// Protocol selected independently by a credential listener and its clients.
#[derive(Deserialize, Debug, Clone, Copy, Default, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum SocketProtocol {
    /// Write the credential bytes unchanged, ending at EOF (including systemd clients).
    #[default]
    Raw,
    /// Send a versioned length frame so clients can reject incomplete responses.
    Framed,
}

#[derive(Deserialize, Clone, Debug)]
#[serde(deny_unknown_fields)]
/// A single credential mapping served by postmaster. Unknown fields are
/// rejected — same strictness as `Config`.
pub struct Entry {
    /// Dotenv input containing encrypted values, plaintext entries, or both.
    /// Relative paths resolve against the daemon's working directory.
    pub env_file: PathBuf,
    /// Which key inside it to serve.
    pub key: String,
    /// Trusted SHA-256 hashes of the exact dotenv file bytes, as 64-digit hex strings.
    /// A hash must match before parsing, interpolation or decryption.
    #[serde(deserialize_with = "deserialize_env_file_hashes")]
    pub env_file_sha256: Vec<[u8; 32]>,
    /// Allow this user as well as root to fetch the credential.
    /// Enforced even when `--allow-nonroot` is set.
    #[serde(default)]
    pub peer_user: Option<String>,
    /// Wire protocol for this listener; raw bytes remain the default for systemd.
    #[serde(default)]
    pub protocol: SocketProtocol,
}

fn deserialize_env_file_hashes<'de, D>(deserializer: D) -> Result<Vec<[u8; 32]>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Vec::<String>::deserialize(deserializer)?
        .into_iter()
        .map(|value| {
            let mut hash = [0; 32];
            hex::decode_to_slice(value, &mut hash).map_err(|_| {
                serde::de::Error::custom("env_file_sha256 requires 64-digit hex hashes")
            })?;
            Ok(hash)
        })
        .collect()
}

/// Parsed command-line arguments for the `serve` invocation.
#[derive(Debug)]
pub struct Args {
    /// Path to the daemon config JSON file.
    pub config: PathBuf,
    /// Bind listener sockets even when not socket-activated.
    pub bind: bool,
    /// Allow non-root peers to connect (dev escape hatch; never overrides
    /// a configured `peer_user` ACL).
    pub allow_nonroot: bool,
}

/// The parsed top-level invocation selected from CLI arguments.
#[derive(Debug)]
pub enum Invocation {
    /// `postmaster --config <file.json> [--bind] [--allow-nonroot]`:
    /// run the credential daemon (socket-activated on Linux, bind on macOS).
    Serve(Args),
    /// Connect to a credential listener and write only the credential bytes to stdout.
    Fetch {
        /// Relative or absolute Unix socket path.
        path: PathBuf,
        /// Explicit wire protocol; defaults to unchanged raw bytes.
        protocol: SocketProtocol,
        /// Expected server UID; required for framed fetches.
        server_uid: Option<u32>,
    },
    /// `postmaster exec --config <exec.json> [--check] [--verify-keys]`
    /// `-- <argv…>`: decrypt + inject per the launcher contract, then
    /// execvp argv. See launcher.rs.
    Exec {
        /// Path to the exec config JSON.
        config: PathBuf,
        /// Validate config shape only — no decryption, no exec.
        check: bool,
        /// Reject a selected dotenv value that fails to decrypt, even under
        /// `strict: false`. Dotenv precedence determines which values are selected.
        verify_keys: bool,
        /// Child argv — everything after `--` on the command line.
        argv: Vec<OsString>,
    },
    /// `postmaster setup --config <exec.json> [--recheck] [--unattended]
    /// [--force] [--keys-dir <path>]`: create a private keys directory,
    /// optionally seed keychain items, and check key source access. Idempotent — skips
    /// steps that are already correct. `--recheck` re-verifies without
    /// creating or modifying anything.
    Setup {
        /// Path to the exec config JSON.
        config: PathBuf,
        /// Verification only — no creation or modification.
        recheck: bool,
        /// Non-interactive mode for automation (fail closed, no prompts).
        unattended: bool,
        /// Re-create or re-seed even if already correct.
        force: bool,
        /// Override the default keys directory path.
        keys_dir: Option<PathBuf>,
    },
    /// `postmaster cleanup --config <exec.json>`: remove all secret files
    /// from the secrets_dir configured in the exec config. Intended for
    /// `ExecStopPost` in systemd or equivalent lifecycle hooks in other
    /// service managers. Does not decrypt — only removes files that
    /// postmaster would have written. Bulk removal is refused for a
    /// non-empty directory lacking the `.postmaster-managed` sentinel.
    Cleanup {
        /// Path to the exec config JSON.
        config: PathBuf,
    },
    /// Coordinate publication and cleanup for an enrolled service.
    Watchdog {
        /// Path to the trusted watchdog plan JSON.
        config: PathBuf,
    },
    /// Print help text and exit successfully.
    Help(Option<String>),
    /// Print version and exit successfully.
    Version,
}

/// Crate version, resolved at compile time from `CARGO_PKG_VERSION`.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Consume the value of a single-use option. Reject a repeat or another
/// flag in place of the value.
fn option_value(
    it: &mut std::iter::Peekable<impl Iterator<Item = OsString>>,
    flag: &str,
    already_set: bool,
) -> Result<OsString, String> {
    if already_set {
        return Err(format!("error: {flag} may only be specified once"));
    }
    match it.next() {
        None => Err(format!("error: {flag} requires a value")),
        Some(v) if v.as_encoded_bytes().starts_with(b"-") => Err(format!(
            "error: {flag} requires a value, got flag `{}` (missing value?)",
            v.to_string_lossy()
        )),
        Some(v) => Ok(v),
    }
}

fn help_invocation(topic: Option<&str>, trailing: Option<OsString>) -> Result<Invocation, String> {
    if trailing.is_some() {
        return Err("error: --help does not take arguments".into());
    }
    Ok(Invocation::Help(topic.map(str::to_owned)))
}

/// Parse Unix paths and child arguments without requiring valid UTF-8.
pub fn parse_args() -> Result<Invocation, String> {
    parse_args_from(std::env::args_os().skip(1))
}

/// Parse command-line arguments, preserving Unix paths and application arguments.
///
/// # Errors
///
/// Returns an error for unknown options, invalid arguments, or missing required fields.
pub fn parse_args_from(
    args: impl IntoIterator<Item = impl Into<OsString>>,
) -> Result<Invocation, String> {
    let mut it = args.into_iter().map(Into::into).peekable();

    // No args: print help and fail
    if it.peek().is_none() {
        return Err(format!(
            "error: no subcommand or --config provided\n\n{HELP_TOP}"
        ));
    }

    match it.peek().and_then(|arg| arg.to_str()).unwrap_or("") {
        // Global flags that work before any subcommand
        "--help" | "-h" => {
            it.next();
            help_invocation(None, it.next())
        }
        "--version" | "-V" => {
            it.next();
            if it.next().is_some() {
                return Err("error: --version does not take arguments".into());
            }
            Ok(Invocation::Version)
        }
        "help" => {
            it.next();
            let sub = it
                .next()
                .map(|arg| {
                    arg.into_string()
                        .map_err(|_| "error: help requires a UTF-8 subcommand name")
                })
                .transpose()?;
            if it.next().is_some() {
                return Err(
                    "error: `help` takes at most one argument (the subcommand name)".into(),
                );
            }
            Ok(Invocation::Help(sub))
        }
        "fetch" => {
            it.next();
            let mut path = None;
            let mut protocol = None;
            let mut server_uid = None;
            while let Some(arg) = it.next() {
                match arg.to_str() {
                    Some("--help" | "-h") => return help_invocation(Some("fetch"), it.next()),
                    Some("--protocol") => {
                        let value = option_value(&mut it, "--protocol", protocol.is_some())?;
                        protocol = Some(match value.to_str() {
                            Some("raw") => SocketProtocol::Raw,
                            Some("framed") => SocketProtocol::Framed,
                            _ => return Err("error: --protocol must be raw or framed".into()),
                        });
                    }
                    Some("--server-uid") => {
                        let value = option_value(&mut it, "--server-uid", server_uid.is_some())?;
                        server_uid = Some(
                            value
                                .to_str()
                                .and_then(|value| value.parse::<u32>().ok())
                                .ok_or("error: --server-uid requires a numeric UID")?,
                        );
                    }
                    Some("--") => {
                        if path.is_some() {
                            return Err("error: fetch takes exactly one socket path".into());
                        }
                        path = it.next().map(PathBuf::from);
                        if it.next().is_some() {
                            return Err("error: fetch takes exactly one socket path".into());
                        }
                        break;
                    }
                    _ if arg.as_encoded_bytes().starts_with(b"--") => {
                        return Err(format!(
                            "error: fetch: unknown option `{}`\n\n{HELP_FETCH}",
                            arg.to_string_lossy()
                        ));
                    }
                    _ if path.is_none() => path = Some(PathBuf::from(arg)),
                    _ => {
                        return Err(
                            "error: fetch takes exactly one argument (the socket path)".into()
                        );
                    }
                }
            }
            let protocol = protocol.unwrap_or_default();
            if protocol == SocketProtocol::Framed && server_uid.is_none() {
                return Err("error: framed fetch requires --server-uid".into());
            }
            Ok(Invocation::Fetch {
                path: path.ok_or("error: fetch requires a socket path")?,
                protocol,
                server_uid,
            })
        }
        "exec" => {
            it.next();
            let mut config = None;
            let mut check = false;
            let mut verify_keys = false;
            let mut argv: Vec<OsString> = Vec::new();
            while let Some(a) = it.next() {
                match a.to_str().unwrap_or("") {
                    "--config" => {
                        config = Some(PathBuf::from(option_value(
                            &mut it,
                            "--config",
                            config.is_some(),
                        )?));
                    }
                    "--check" => check = true,
                    "--verify-keys" => verify_keys = true,
                    "--help" | "-h" => return help_invocation(Some("exec"), it.next()),
                    "--" => {
                        argv = it.collect();
                        break;
                    }
                    _ => {
                        return Err(format!(
                            "error: exec: unknown option `{}`\n\n{HELP_EXEC}",
                            a.to_string_lossy()
                        ));
                    }
                }
            }
            if check && verify_keys {
                return Err("error: exec: --check conflicts with --verify-keys".into());
            }
            if check {
                if !argv.is_empty() {
                    return Err("error: exec --check does not accept a command after `--`".into());
                }
            } else if argv.is_empty() {
                return Err(format!(
                    "error: exec: missing command after `--`\n\n{HELP_EXEC}"
                ));
            }
            Ok(Invocation::Exec {
                config: config.ok_or("error: exec: missing required --config <exec.json>")?,
                check,
                verify_keys,
                argv,
            })
        }
        "setup" => {
            it.next();
            let mut config = None;
            let mut recheck = false;
            let mut unattended = false;
            let mut force = false;
            let mut keys_dir = None;
            while let Some(a) = it.next() {
                match a.to_str().unwrap_or("") {
                    "--config" => {
                        config = Some(PathBuf::from(option_value(
                            &mut it,
                            "--config",
                            config.is_some(),
                        )?));
                    }
                    "--recheck" => recheck = true,
                    "--unattended" | "--non-interactive" => unattended = true,
                    "--force" => force = true,
                    "--keys-dir" => {
                        keys_dir = Some(PathBuf::from(option_value(
                            &mut it,
                            "--keys-dir",
                            keys_dir.is_some(),
                        )?));
                    }
                    "--help" | "-h" => return help_invocation(Some("setup"), it.next()),
                    _ => {
                        return Err(format!(
                            "error: setup: unknown option `{}`\n\n{HELP_SETUP}",
                            a.to_string_lossy()
                        ));
                    }
                }
            }
            if recheck && force {
                return Err("error: setup: --recheck conflicts with --force".into());
            }
            let config = config.ok_or("error: setup: missing required --config <exec.json>")?;
            Ok(Invocation::Setup {
                config,
                recheck,
                unattended,
                force,
                keys_dir,
            })
        }
        "cleanup" | "watchdog" => {
            let watchdog = it.next().is_some_and(|arg| arg == "watchdog");
            let (command, help, config_name) = if watchdog {
                ("watchdog", HELP_WATCHDOG, "watchdog.json")
            } else {
                ("cleanup", HELP_CLEANUP, "exec.json")
            };
            let mut config = None;
            while let Some(a) = it.next() {
                match a.to_str().unwrap_or("") {
                    "--config" => {
                        config = Some(PathBuf::from(option_value(
                            &mut it,
                            "--config",
                            config.is_some(),
                        )?));
                    }
                    "--help" | "-h" => return help_invocation(Some(command), it.next()),
                    _ => {
                        return Err(format!(
                            "error: {command}: unknown option `{}`\n\n{help}",
                            a.to_string_lossy()
                        ));
                    }
                }
            }
            let config = config.ok_or_else(|| {
                format!("error: {command}: missing required --config <{config_name}>")
            })?;
            Ok(if watchdog {
                Invocation::Watchdog { config }
            } else {
                Invocation::Cleanup { config }
            })
        }
        // Serve mode (default, no subcommand keyword)
        "--config" | "--bind" | "--allow-nonroot" => {
            let mut config = None;
            let mut bind = false;
            let mut allow_nonroot = false;
            while let Some(a) = it.next() {
                match a.to_str().unwrap_or("") {
                    "--config" => {
                        config = Some(PathBuf::from(option_value(
                            &mut it,
                            "--config",
                            config.is_some(),
                        )?));
                    }
                    "--bind" => bind = true,
                    "--allow-nonroot" => allow_nonroot = true,
                    "--help" | "-h" => return Ok(Invocation::Help(None)),
                    _ => {
                        return Err(format!(
                            "error: unknown option `{}`\n\n{HELP_TOP}",
                            a.to_string_lossy()
                        ));
                    }
                }
            }
            Ok(Invocation::Serve(Args {
                config: config.ok_or("error: missing required --config <file.json>")?,
                bind,
                allow_nonroot,
            }))
        }
        _ => Err(format!(
            "error: unknown subcommand `{}`\n\nTry `postmaster help` for usage.\n",
            it.next().unwrap_or_default().to_string_lossy()
        )),
    }
}

#[cfg(test)]
#[allow(unused_qualifications, clippy::panic, clippy::unwrap_used)]
/// Tests for CLI argument parsing.
mod tests;
