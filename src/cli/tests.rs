use super::*;

fn parse(v: &[&str]) -> Result<Invocation, String> {
    parse_args_from(v.iter().map(ToString::to_string))
}

#[test]
fn parse_exec() {
    match parse(&[
        "exec", "--config", "/e.json", "--", "/bin/app", "--flag", "x",
    ]) {
        Ok(Invocation::Exec {
            config,
            check,
            verify_keys,
            argv,
        }) => {
            assert_eq!(config, PathBuf::from("/e.json"));
            assert!(!check);
            assert!(!verify_keys);
            assert_eq!(argv, vec!["/bin/app", "--flag", "x"]);
        }
        other => panic!("expected Exec, got {other:?}"),
    }
}

#[test]
fn parse_exec_check() {
    match parse(&["exec", "--config", "/e.json", "--check"]) {
        Ok(Invocation::Exec {
            config,
            check,
            argv,
            ..
        }) => {
            assert_eq!(config, PathBuf::from("/e.json"));
            assert!(check);
            assert!(argv.is_empty());
        }
        other => panic!("expected Exec check, got {other:?}"),
    }
}

#[test]
fn parse_exec_verify_keys() {
    match parse(&[
        "exec",
        "--config",
        "/e.json",
        "--verify-keys",
        "--",
        "/bin/app",
    ]) {
        Ok(Invocation::Exec {
            config,
            check,
            verify_keys,
            argv,
        }) => {
            assert_eq!(config, PathBuf::from("/e.json"));
            assert!(!check);
            assert!(verify_keys);
            assert_eq!(argv, vec!["/bin/app"]);
        }
        other => panic!("expected Exec with --verify-keys, got {other:?}"),
    }
}

#[test]
fn parse_exec_requires_command() {
    assert!(parse(&["exec", "--config", "/e.json"]).is_err());
    assert!(parse(&["exec", "--config", "/e.json", "--"]).is_err());
    assert!(parse(&["exec", "--config", "/e.json", "--check", "--", "/bin/app"]).is_err());
}

#[test]
fn contradictory_verification_and_mutation_flags_are_rejected() {
    assert!(
        parse(&["exec", "--config", "/e.json", "--check", "--verify-keys"])
            .unwrap_err()
            .contains("conflicts")
    );
    assert!(
        parse(&["setup", "--config", "/e.json", "--recheck", "--force"])
            .unwrap_err()
            .contains("conflicts")
    );
}

#[test]
fn paths_and_child_arguments_preserve_non_utf8_bytes() {
    use std::os::unix::ffi::OsStringExt as _;

    let path = OsString::from_vec(b"/tmp/config-\xff".to_vec());
    let child_arg = OsString::from_vec(b"arg-\xfe".to_vec());
    let invocation = parse_args_from([
        OsString::from("exec"),
        OsString::from("--config"),
        path.clone(),
        OsString::from("--"),
        OsString::from("/bin/app"),
        child_arg.clone(),
    ])
    .unwrap();
    match invocation {
        Invocation::Exec { config, argv, .. } => {
            assert_eq!(config.as_os_str(), path);
            assert_eq!(argv[1], child_arg);
        }
        other => panic!("expected Exec, got {other:?}"),
    }
    assert!(matches!(
        parse_args_from([OsString::from("fetch"), path.clone()]).unwrap(),
        Invocation::Fetch { path: parsed, .. } if parsed.as_os_str() == path
    ));
    assert!(parse_args_from([child_arg]).is_err());
}

#[test]
fn parse_fetch_and_serve_still_work() {
    assert!(matches!(
        parse(&["fetch", "/s.sock"]),
        Ok(Invocation::Fetch { .. })
    ));
    assert!(matches!(
        parse(&["--config", "/c.json", "--bind"]),
        Ok(Invocation::Serve(Args { bind: true, .. }))
    ));
}

#[test]
fn fetch_protocol_and_server_identity_are_explicit() {
    assert!(matches!(
        parse(&["fetch", "socket"]),
        Ok(Invocation::Fetch {
            protocol: SocketProtocol::Raw,
            server_uid: None,
            ..
        })
    ));
    for protocol in ["raw", "framed"] {
        assert!(matches!(
            parse(&["fetch", "--protocol", protocol, "socket", "--server-uid", "42"]),
            Ok(Invocation::Fetch { protocol: parsed, server_uid: Some(42), .. })
                if parsed == if protocol == "raw" { SocketProtocol::Raw } else { SocketProtocol::Framed }
        ));
    }
    for args in [
        vec!["fetch", "--protocol", "framed", "socket"],
        vec!["fetch", "--protocol", "auto", "socket"],
        vec!["fetch", "--protocol"],
        vec!["fetch", "--server-uid", "user", "socket"],
        vec!["fetch", "--server-uid", "4294967296", "socket"],
        vec!["fetch", "--server-uid", "-1", "socket"],
        vec!["fetch", "--server-uid"],
        vec!["fetch", "first", "second"],
    ] {
        assert!(
            parse(&args).is_err(),
            "accepted invalid arguments: {args:?}"
        );
    }
    assert!(matches!(
        parse(&["fetch", "--", "--protocol"]),
        Ok(Invocation::Fetch { path, protocol: SocketProtocol::Raw, .. }) if path.as_os_str() == "--protocol"
    ));
}

#[test]
fn parse_help_top_level() {
    assert!(matches!(parse(&["--help"]), Ok(Invocation::Help(None))));
    assert!(matches!(parse(&["-h"]), Ok(Invocation::Help(None))));
}

#[test]
fn parse_help_subcommand() {
    assert!(matches!(parse(&["help"]), Ok(Invocation::Help(None))));
    assert!(matches!(
        parse(&["help", "exec"]),
        Ok(Invocation::Help(Some(s))) if s == "exec"
    ));
    assert!(matches!(
        parse(&["help", "setup"]),
        Ok(Invocation::Help(Some(s))) if s == "setup"
    ));
}

#[test]
fn parse_version() {
    assert!(matches!(parse(&["--version"]), Ok(Invocation::Version)));
    assert!(matches!(parse(&["-V"]), Ok(Invocation::Version)));
}

#[test]
fn parse_no_args_fails() {
    assert!(parse(&[]).is_err());
}

#[test]
fn config_rejects_unknown_fields_in_nested_entry() {
    // The nested credential Entry is as strict as the top-level Config — an unknown
    // field is a binding bug, not something to silently ignore.
    let raw = serde_json::json!({
        "keys": {"file": "/run/postmaster/.env.keys"},
        "credentials": {
            "/run/cred.sock": {"env_file": "/nix/store/x/.env", "key": "DB_URL", "bogus": 1}
        }
    });
    let err = serde_json::from_value::<Config>(raw).unwrap_err();
    assert!(err.to_string().contains("unknown field"), "{err}");

    // A well-formed config still parses.
    let raw = serde_json::json!({
        "keys": {"credential": "postmaster-keys"},
        "credentials": {
            "/run/cred.sock": {"env_file": "/nix/store/x/.env", "key": "DB_URL", "env_file_sha256": ["0000000000000000000000000000000000000000000000000000000000000000"], "peer_user": "_www"}
        }
    });
    let config = serde_json::from_value::<Config>(raw).unwrap();
    assert_eq!(
        config.credentials.values().next().unwrap().protocol,
        SocketProtocol::Raw
    );
}

#[test]
fn config_rejects_duplicate_credential_endpoints() {
    let entry = r#"{"env_file":".env","key":"DB","env_file_sha256":[]}"#;
    for duplicate in [
        r#""/run/db.sock""#,
        r#""/run/db\u002esock""#,
        r#""/run/./db.sock""#,
    ] {
        let raw = format!(
            r#"{{"keys":{{"credential":"keys"}},"credentials":{{"/run/db.sock":{entry},{duplicate}:{entry}}}}}"#
        );
        let error = serde_json::from_str::<Config>(&raw).unwrap_err();
        assert!(
            error.to_string().contains("duplicate credential endpoint"),
            "{error}"
        );
    }
}

#[test]
fn config_checks_raw_credential_endpoint_paths() {
    for (path, expected) in [
        ("db.sock".to_owned(), Some("absolute")),
        ("/run/db.sock/".to_owned(), Some("socket file name")),
        ("/run/db.sock/.".to_owned(), Some("socket file name")),
        ("/run/..".to_owned(), Some("socket file name")),
        ("/run/db\0.sock".to_owned(), Some("invalid socket address")),
        (
            format!("/{}", "a".repeat(128)),
            Some("invalid socket address"),
        ),
        ("/var/run/../run/db.sock".to_owned(), None),
    ] {
        let raw = serde_json::json!({
            "keys": {"credential": "keys"},
            "credentials": {&path: {"env_file": ".env", "key": "DB", "env_file_sha256": []}}
        })
        .to_string();
        let parsed = serde_json::from_str::<Config>(&raw);
        if let Some(message) = expected {
            let error = parsed.unwrap_err();
            assert!(error.to_string().contains(message), "{path:?}: {error}");
        } else {
            let config = parsed.unwrap();
            assert_eq!(
                config.credentials.keys().next().unwrap().as_os_str(),
                &*path
            );
        }
    }
}

#[test]
fn parse_unknown_subcommand_fails() {
    let err = parse(&["bogus"]).unwrap_err();
    assert!(err.contains("unknown subcommand"), "{err}");
    assert!(err.contains("Try `postmaster help`"), "{err}");
}

#[test]
fn parse_help_in_exec_subcommand() {
    assert!(matches!(
        parse(&["exec", "--help"]),
        Ok(Invocation::Help(Some(s))) if s == "exec"
    ));
}

#[test]
fn parse_help_in_setup_subcommand() {
    assert!(matches!(
        parse(&["setup", "--help"]),
        Ok(Invocation::Help(Some(s))) if s == "setup"
    ));
}

#[test]
fn parse_setup_flags() {
    assert!(matches!(
        parse(&["setup", "--config", "/e.json", "--recheck"]),
        Ok(Invocation::Setup { recheck: true, .. })
    ));
    assert!(matches!(
        parse(&["setup", "--config", "/e.json", "--unattended"]),
        Ok(Invocation::Setup {
            unattended: true,
            ..
        })
    ));
    assert!(matches!(
        parse(&["setup", "--config", "/e.json", "--force"]),
        Ok(Invocation::Setup { force: true, .. })
    ));
    assert!(matches!(
        parse(&["setup", "--config", "/e.json", "--keys-dir", "/custom"]),
        Ok(Invocation::Setup { keys_dir: Some(p), .. }) if &*p == std::path::Path::new("/custom")
    ));
}

#[test]
fn parse_cleanup() {
    assert!(matches!(
        parse(&["cleanup", "--config", "/e.json"]),
        Ok(Invocation::Cleanup { config }) if &*config == std::path::Path::new("/e.json")
    ));
    assert!(parse(&["cleanup"]).is_err());
    assert!(parse(&["cleanup", "--config"]).is_err());
}

#[test]
fn parse_watchdog_requires_exactly_one_config() {
    assert!(matches!(
        parse(&["watchdog", "--config", "/run/postmaster/watchdog.json"]),
        Ok(Invocation::Watchdog { config })
            if config.as_os_str() == "/run/postmaster/watchdog.json"
    ));
    for args in [
        &["watchdog"][..],
        &["watchdog", "--config"],
        &["watchdog", "--config", "a.json", "--config", "b.json"],
        &["watchdog", "--config", "a.json", "--bind"],
    ] {
        assert!(parse(args).is_err(), "accepted {args:?}");
    }
    assert!(matches!(
        parse(&["watchdog", "--help"]),
        Ok(Invocation::Help(Some(command))) if command == "watchdog"
    ));
}

#[test]
fn parse_help_in_cleanup_subcommand() {
    assert!(matches!(
        parse(&["cleanup", "--help"]),
        Ok(Invocation::Help(Some(s))) if s == "cleanup"
    ));
}

#[test]
fn parse_help_in_fetch_subcommand() {
    // Fetch accepts --help/-h without treating either flag as a socket path.
    assert!(matches!(
        parse(&["fetch", "--help"]),
        Ok(Invocation::Help(Some(s))) if s == "fetch"
    ));
    assert!(matches!(
        parse(&["fetch", "-h"]),
        Ok(Invocation::Help(Some(s))) if s == "fetch"
    ));
    // The real path still parses.
    assert!(matches!(
        parse(&["fetch", "/run/pm/s.sock"]),
        Ok(Invocation::Fetch { path, .. }) if &*path == std::path::Path::new("/run/pm/s.sock")
    ));
}

#[test]
fn help_rejects_trailing_arguments() {
    for command in ["exec", "fetch", "setup", "cleanup", "watchdog"] {
        for flag in ["--help", "-h"] {
            let error = parse(&[command, flag, "extra"]).unwrap_err();
            assert!(error.contains("does not take arguments"), "{error}");
        }
    }
}

#[test]
fn fetch_distinguishes_unknown_flags_from_literal_paths() {
    assert!(
        parse(&["fetch", "--unknown"])
            .unwrap_err()
            .contains("unknown option")
    );
    assert!(matches!(
        parse(&["fetch", "--", "--unknown"]),
        Ok(Invocation::Fetch { path, .. }) if path == std::path::Path::new("--unknown")
    ));
}

#[test]
fn parse_rejects_flag_as_option_value() {
    // A value-taking option must not swallow the following flag as its value.
    let err = parse(&["exec", "--config", "--check"]).unwrap_err();
    assert!(err.contains("--config"), "{err}");
    assert!(err.contains("--check"), "{err}");
    let err = parse(&["setup", "--keys-dir", "--force", "--config", "/e.json"]).unwrap_err();
    assert!(err.contains("--keys-dir"), "{err}");
    assert!(parse(&["exec", "--config"]).is_err());
}

#[test]
fn parse_rejects_repeated_value_options() {
    let cases: &[(&[&str], &str)] = &[
        (
            &["exec", "--check", "--config", "a", "--config", "b"],
            "--config",
        ),
        (&["setup", "--config", "a", "--config", "b"], "--config"),
        (&["cleanup", "--config", "a", "--config", "b"], "--config"),
        (&["--config", "a", "--config", "b"], "--config"),
        (
            &[
                "setup",
                "--config",
                "a",
                "--keys-dir",
                "a",
                "--keys-dir",
                "b",
            ],
            "--keys-dir",
        ),
        (
            &["fetch", "--server-uid", "1", "--server-uid", "2", "socket"],
            "--server-uid",
        ),
        (
            &[
                "fetch",
                "--protocol",
                "framed",
                "--protocol",
                "raw",
                "socket",
            ],
            "--protocol",
        ),
        (
            &[
                "fetch",
                "--protocol",
                "raw",
                "--protocol",
                "framed",
                "socket",
            ],
            "--protocol",
        ),
    ];
    for (args, flag) in cases {
        assert_eq!(
            parse(args).unwrap_err(),
            format!("error: {flag} may only be specified once"),
            "{args:?}"
        );
    }
}
