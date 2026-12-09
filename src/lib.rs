//! CLI dispatch and secret handling for Postmaster.
//!
//! Submodules expose key loading, resolution, argument parsing, and serving
//! logic to tests without launching the binary entry point.

mod aad;
#[cfg(target_os = "linux")]
mod activation_fds;
pub mod adapter;
pub mod cli;
mod config_input;
pub mod exec_config;
pub mod keys;
pub mod launcher;
pub(crate) mod monitor;
pub mod ramdisk;
pub mod secret_files;
pub mod server;
#[cfg(test)]
pub(crate) mod test_util;
mod watchdog;

/// Public alias for the bundle adapter.
pub use adapter::bundle;
/// Public alias for CLI parsing and daemon configuration.
pub use cli as config;
pub use cli::{Invocation, parse_args, parse_args_from};
pub use keys::provisioning::{cleanup, setup};
/// Public alias for ordered key-source selection.
pub use keys::source as key_source;
pub use server::{fetch, harden_process, run};

/// Dispatch a parsed invocation from the binary or tests.
pub fn main() -> std::process::ExitCode {
    // Keep help, version, and shape checks quiet. Runtime commands harden
    // the process before handling secrets or opening managed directories.
    let result = match parse_args() {
        Ok(Invocation::Serve(args)) => {
            harden_process();
            run(&args)
        }
        Ok(Invocation::Fetch {
            path,
            protocol,
            server_uid,
        }) => {
            harden_process();
            server::fetch_with_options(&path, protocol, server_uid)
        }
        Ok(Invocation::Exec {
            config,
            check: true,
            ..
        }) => launcher::check_config(&config),
        Ok(Invocation::Exec {
            config,
            check: false,
            verify_keys,
            argv,
        }) => {
            harden_process();
            launcher::exec(&config, &argv, verify_keys)
        }
        Ok(Invocation::Setup {
            config,
            recheck,
            unattended,
            force,
            keys_dir,
        }) => {
            harden_process();
            setup(&config, recheck, unattended, force, keys_dir)
        }
        Ok(Invocation::Cleanup { config }) => {
            harden_process();
            cleanup(&config)
        }
        Ok(Invocation::Watchdog { config }) => {
            harden_process();
            watchdog::run(&config)
        }
        #[allow(clippy::print_stdout, clippy::print_stderr)]
        Ok(Invocation::Help(sub)) => {
            let text = match sub.as_deref() {
                Some("exec") => config::HELP_EXEC,
                Some("fetch") => config::HELP_FETCH,
                Some("setup") => config::HELP_SETUP,
                Some("cleanup") => config::HELP_CLEANUP,
                Some("watchdog") => config::HELP_WATCHDOG,
                None | Some("help") => config::HELP_TOP,
                Some(unknown) => {
                    eprintln!("error: unknown subcommand `{unknown}` for help");
                    eprintln!("\nAvailable subcommands: exec, fetch, setup, cleanup, watchdog");
                    return std::process::ExitCode::FAILURE;
                }
            };
            print!("{text}");
            return std::process::ExitCode::SUCCESS;
        }
        #[allow(clippy::print_stdout)]
        Ok(Invocation::Version) => {
            println!("postmaster {}", config::VERSION);
            return std::process::ExitCode::SUCCESS;
        }
        Err(e) => Err(e),
    };
    match result {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(e) => {
            server::log(&e);
            std::process::ExitCode::FAILURE
        }
    }
}
