//! Exercise launch input boundaries through the real CLI.

#![allow(clippy::unwrap_used, clippy::panic)]

mod common;

use std::fs;
use std::os::unix::ffi::OsStringExt as _;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use common::bounded_output;

#[test]
fn command_capture_drains_both_pipes() {
    let mut command = Command::new("/bin/sh");
    command.args(["-c", "printf '%096000d' 0; printf '%096000d' 1 >&2"]);
    let output = bounded_output(command);
    assert!(output.status.success());
    assert_eq!(output.stdout.len(), 96_000);
    assert_eq!(output.stderr.len(), 96_000);
}

#[test]
fn command_capture_times_out_with_a_pipe_held_open_after_child_exit() {
    let mut child = Command::new("/bin/sh")
        .args(["-c", "exec 3<&0; read -r stop <&3 &"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // Keep the reader alive until the test drops the input pipe.
    let _input = child.stdin.take().unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            assert!(status.success());
            break;
        }
        assert!(Instant::now() < deadline, "shell did not exit");
        std::thread::sleep(Duration::from_millis(5));
    }
    let error = common::capture_output(&mut child, Instant::now() + Duration::from_millis(150))
        .unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::TimedOut);
}

#[test]
fn help_help_prints_top_level_help() {
    let mut command = Command::new(env!("CARGO_BIN_EXE_postmaster"));
    command.args(["help", "help"]);
    let output = bounded_output(command);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(output.stdout, postmaster::config::HELP_TOP.as_bytes());
    assert!(output.stderr.is_empty());
    assert!(String::from_utf8_lossy(&output.stdout).contains("--non-interactive"));
}

#[test]
fn help_usage_errors_describe_the_supported_invocations() {
    let postmaster = env!("CARGO_BIN_EXE_postmaster");
    for (args, expected) in [
        (&[][..], "error: no subcommand or --config provided"),
        (&["help", "bogus"], "exec, fetch, setup, cleanup, watchdog"),
    ] {
        let mut command = Command::new(postmaster);
        command.args(args);
        let output = bounded_output(command);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            !output.status.success() && output.stdout.is_empty(),
            "{args:?}"
        );
        assert!(stderr.contains(expected), "{stderr}");
        assert!(!stderr.contains("postmaster: postmaster"), "{stderr}");
    }
}

#[test]
fn ordinary_key_sources_refuse_hard_links() {
    let dir = common::tmpdir("hard-linked-key");
    let keys = common::write_keys_file(&dir, "", &[common::TEST_SK_HEX]);
    let env = common::write_env_file(&dir, ".env", &["LABEL=fixture".into()]);
    let config = dir.join("exec.json");
    fs::write(
        &config,
        serde_json::json!({"mode":"env", "keys":[{"file":keys}], "env_files":[env]}).to_string(),
    )
    .unwrap();
    fs::hard_link(&keys, dir.join("link")).unwrap();
    let postmaster = env!("CARGO_BIN_EXE_postmaster");
    for (subcommand, options) in [
        ("setup", &["--recheck"][..]),
        ("exec", &["--", postmaster, "help"][..]),
    ] {
        let mut command = Command::new(postmaster);
        command
            .args([subcommand, "--config"])
            .arg(&config)
            .args(options);
        let output = bounded_output(command);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            !output.status.success() && stderr.contains("hard-linked keys file"),
            "{stderr}"
        );
    }
}

#[test]
fn setup_publishes_complete_key_input_and_preserves_files_after_blank_input() {
    let dir = common::tmpdir("blank-key-input");
    let keys = dir.join(".env.keys");
    let env = common::write_env_file(&dir, ".env", &["LABEL=fixture".into()]);
    let config = dir.join("exec.json");
    fs::write(
        &config,
        serde_json::json!({"mode":"env", "keys":[{"file":keys}], "env_files":[env]}).to_string(),
    )
    .unwrap();
    let contents = format!("DOTENV_PRIVATE_KEY={}\n", common::TEST_SK_HEX);
    let create = format!("y\n{contents}");
    for (input, force, succeeds) in [
        ("y\n", false, false),
        (create.as_str(), false, true),
        ("y\n \n", true, false),
    ] {
        let mut command = Command::new(env!("CARGO_BIN_EXE_postmaster"));
        command
            .args(["setup", "--config"])
            .arg(&config)
            .arg("--keys-dir")
            .arg(dir.join("managed"));
        if force {
            command.arg("--force");
        }
        let input_path = dir.join("input");
        fs::write(&input_path, input).unwrap();
        command.stdin(fs::File::open(&input_path).unwrap());
        let output = bounded_output(command);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.success(), succeeds, "{stderr}");
        if !succeeds {
            assert!(
                stderr.contains("keys file contents must not be empty"),
                "{stderr}"
            );
        }
        if succeeds || force {
            assert_eq!(fs::read_to_string(&keys).unwrap(), contents);
        } else {
            assert!(!keys.exists());
        }
    }
}

#[test]
fn private_key_interpolation_fails_before_launch() {
    let dir = common::tmpdir("private-substitution");
    let keys = common::write_keys_file(&dir, "", &[common::TEST_SK_HEX]);
    let env = dir.join(".env");
    let config = dir.join("exec.json");
    fs::write(
        &config,
        serde_json::json!({"mode":"env", "keys":[{"file":keys}], "env_files":[env]}).to_string(),
    )
    .unwrap();
    for name in [
        "DOTENV_PRIVATE_KEY",
        "DOTENV_PRIVATE_KEY_PRODUCTION",
        "POSTMASTER_KEY",
        "POSTMASTER_KEY_FILE",
    ] {
        fs::write(&env, format!("LEAK=${{{name}}}\n")).unwrap();
        let mut command = Command::new(env!("CARGO_BIN_EXE_postmaster"));
        command
            .args(["exec", "--config"])
            .arg(&config)
            .args(["--", "/bin/sh", "-c", "printf launched"])
            .env(name, "PRIVATE_SENTINEL");
        let output = bounded_output(command);
        assert!(!output.status.success(), "{name} reached the application");
        assert!(output.stdout.is_empty());
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains("cannot be interpolated"), "{stderr}");
        assert!(!stderr.contains("PRIVATE_SENTINEL"));
    }
}

#[test]
fn dotenv_private_key_output_names_fail_explicitly() {
    let dir = common::tmpdir("reserved-dotenv-output");
    let keys = common::write_keys_file(&dir, "", &[common::TEST_SK_HEX]);
    let env = dir.join(".env");
    let config = dir.join("exec.json");
    fs::write(
        &config,
        serde_json::json!({"mode":"env", "keys":[{"file":keys}], "env_files":[env]}).to_string(),
    )
    .unwrap();
    for name in [
        "DOTENV_PRIVATE_KEY",
        "POSTMASTER_KEY",
        "POSTMASTER_KEY_PRODUCTION",
    ] {
        fs::write(&env, format!("{name}=private-output\n")).unwrap();
        let mut command = Command::new(env!("CARGO_BIN_EXE_postmaster"));
        command
            .args(["exec", "--config"])
            .arg(&config)
            .args(["--", "/usr/bin/true"]);
        let output = bounded_output(command);
        assert!(
            !output.status.success(),
            "reserved output {name} was accepted"
        );
        assert!(String::from_utf8_lossy(&output.stderr).contains("reserved"));
    }
}

#[test]
fn launch_input_fifos_fail_without_waiting_for_a_writer() {
    let dir = common::tmpdir("regular-launch-inputs");
    let fifo = dir.join("fifo");
    assert!(
        Command::new("mkfifo")
            .arg(&fifo)
            .env("PATH", common::system_tool_path())
            .status()
            .unwrap()
            .success()
    );
    let keys = common::write_keys_file(&dir, "", &[common::TEST_SK_HEX]);
    fs::write(
        &keys,
        format!(
            "DOTENV_PRIVATE_KEY={}\nPOSTMASTER_KEY={}\n",
            common::TEST_SK_HEX,
            common::TEST_SK_HEX
        ),
    )
    .unwrap();
    let config = dir.join("exec.json");
    fs::write(
        &config,
        serde_json::json!({"mode":"env", "keys":[{"file":keys}], "bundle_files":[fifo]})
            .to_string(),
    )
    .unwrap();
    let keys_config = dir.join("keys-fifo.json");
    let env = common::write_env_file(&dir, ".env", &["LABEL=fixture".into()]);
    fs::write(
        &keys_config,
        serde_json::json!({"mode":"env", "keys":[{"file":fifo}], "env_files":[env]}).to_string(),
    )
    .unwrap();
    let postmaster = env!("CARGO_BIN_EXE_postmaster");
    for path in [&fifo, &config, &keys_config] {
        let mut command = Command::new(postmaster);
        command
            .args(["exec", "--config"])
            .arg(path)
            .args(["--", postmaster, "help"]);
        let output = bounded_output(command);
        assert!(!output.status.success());
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains("not a regular file"), "{stderr}");
        if path == &keys_config {
            assert!(stderr.contains("keys file "), "{stderr}");
        }
    }
}

#[test]
fn file_key_sources_require_trusted_ancestry() {
    use std::os::unix::fs::PermissionsExt as _;

    let dir = common::tmpdir("key-ancestry");
    let parent = dir.join("parent");
    fs::create_dir(&parent).unwrap();
    common::write_keys_file(&parent, "", &[common::TEST_SK_HEX]);
    std::os::unix::fs::symlink("parent", dir.join("alias")).unwrap();
    common::write_env_file(&dir, ".env", &["LABEL=fixture".into()]);
    let config = dir.join("exec.json");
    fs::write(
        &config,
        r#"{"mode":"env","keys":[{"file":"alias/.env.keys"}],"env_files":[".env"]}"#,
    )
    .unwrap();
    let postmaster = env!("CARGO_BIN_EXE_postmaster");
    for (mode, error) in [
        (0o700, None),
        (0o100, None),
        (0o600, Some("Permission denied")),
        (0o777, Some("permits untrusted replacement")),
        (0o1777, None),
    ] {
        if mode == 0o600 && rustix::process::geteuid().is_root() {
            continue;
        }
        for (command, options) in [
            ("setup", &["--unattended", "--keys-dir", "managed"][..]),
            ("setup", &["--recheck"][..]),
            ("exec", &["--", postmaster, "help"][..]),
        ] {
            let mut child = Command::new(postmaster);
            child
                .args([command, "--config"])
                .arg(&config)
                .args(options)
                .current_dir(dir.as_path());
            fs::set_permissions(&parent, fs::Permissions::from_mode(mode)).unwrap();
            let out = bounded_output(child);
            fs::set_permissions(&parent, fs::Permissions::from_mode(0o700)).unwrap();
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert_eq!(
                out.status.success(),
                error.is_none(),
                "{command} {mode:o}: {stderr}"
            );
            if let Some(error) = error {
                assert!(stderr.contains(error), "{command} {mode:o}: {stderr}");
            }
        }
    }
}

#[test]
fn unix_child_arguments_preserve_non_utf8_bytes() {
    let dir = common::tmpdir("unix-argv");
    let keys = common::write_keys_file(&dir, "", &[common::TEST_SK_HEX]);
    let env = common::write_env_file(&dir, ".env", &["A=hello".into()]);
    let config = dir.join("exec.json");
    fs::write(
        &config,
        serde_json::json!({"mode":"env", "keys":[{"file":keys}], "env_files":[env]}).to_string(),
    )
    .unwrap();
    let argument = std::ffi::OsString::from_vec(b"argument-\xff".to_vec());
    let mut command = Command::new(env!("CARGO_BIN_EXE_postmaster"));
    command
        .args(["exec", "--config"])
        .arg(config)
        .args(["--", "/bin/sh", "-c", "printf '%s' \"$1\"", "sh"])
        .arg(argument);
    let output = bounded_output(command);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(output.stdout, b"argument-\xff");
}

#[test]
fn systemd_credentials_require_regular_existing_files_without_reading_values() {
    let dir = common::tmpdir("systemd-credential-inputs");
    let config = dir.join("exec.json");
    fs::write(
        &config,
        r#"{"mode":"credentials","credential_keys":["DB"]}"#,
    )
    .unwrap();
    let credentials = dir.join("credentials");
    fs::create_dir(&credentials).unwrap();
    let credential = credentials.join("DB");
    let postmaster = env!("CARGO_BIN_EXE_postmaster");
    for kind in ["missing", "directory", "symlink", "empty-file"] {
        match kind {
            "directory" => fs::create_dir(&credential).unwrap(),
            "symlink" => {
                fs::remove_dir(&credential).unwrap();
                let target = credentials.join("DB.target");
                fs::write(&target, b"").unwrap();
                std::os::unix::fs::symlink(target, &credential).unwrap();
            }
            "empty-file" => {
                fs::remove_file(&credential).unwrap();
                fs::write(&credential, b"").unwrap();
            }
            _ => {}
        }
        let mut command = Command::new(postmaster);
        command
            .args(["exec", "--config"])
            .arg(&config)
            .args(["--", postmaster, "help"])
            .env("CREDENTIALS_DIRECTORY", &credentials);
        let output = bounded_output(command);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(
            output.status.success(),
            kind == "empty-file",
            "{kind}: {stderr}"
        );
        if kind == "symlink" {
            assert!(
                stderr.contains("credential is not a regular file"),
                "{stderr}"
            );
        }
    }
}
