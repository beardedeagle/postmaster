use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;

use rustix::fs;

use super::super::platform::Identity;
use super::startup::open_record;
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
