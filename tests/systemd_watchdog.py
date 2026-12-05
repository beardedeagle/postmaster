"""Exercise managed cleanup with a packaged Postmaster binary and real systemd."""

import array
import errno
import json
import os
import pwd
import select
import shutil
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import time
from contextlib import ExitStack
from pathlib import Path

VALUE = b"postmaster-watchdog-fixture"
REPLACEMENT = b"postmaster-watchdog-replacement"
SHADOW = b"host shadow"
KEY = f"{1:064x}"
LABEL = "LABEL"
SLEEP = Path("/usr/bin/sleep")
APPLICATION = """
launch() {
    "$1" exec --config "$2" -- /bin/sh -ec "$3" sh "$4" "$5" &
    wait "$!" || :
}
launch "$@"
read -r next < "$6"
launch "$@"
"""


def _run(*args, timeout=10, check=True, **options):
    return subprocess.run(
        args, capture_output=True, text=True, timeout=timeout, check=check, **options
    )


def _wait(description, probe):
    deadline = time.monotonic() + 12
    while True:
        result = probe()
        if result:
            return result
        if time.monotonic() >= deadline:
            raise RuntimeError(f"timed out waiting for {description}")
        time.sleep(0.05)


def _systemctl(*args, check=True):
    return _run("/usr/bin/systemctl", *args, check=check)


def _properties(unit, *names):
    args = [f"--property={name}" for name in names]
    output = _systemctl("show", unit, *args).stdout
    return dict(line.split("=", 1) for line in output.splitlines())


def _active_pid(unit):
    values = _properties(unit, "ActiveState", "MainPID")
    return int(values.get("MainPID", "0")) if values["ActiveState"] == "active" else 0


def _store_count(unit):
    return int(_properties(unit, "NFileDescriptorStore")["NFileDescriptorStore"])


def _kill(unit, sig, *, check=True):
    _systemctl("kill", "--kill-whom=main", f"--signal={sig}", unit, check=check)


def _read(directory, name):
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=directory)
    with os.fdopen(fd, "rb") as file:
        return os.fstat(file.fileno()), file.read()


def _require_exit(pidfd, description):
    poller = select.poll()
    poller.register(pidfd, select.POLLIN)
    if not any(events & select.POLLIN for _, events in poller.poll(3000)):
        raise RuntimeError(f"{description} did not exit")


def _children(pid):
    try:
        children = Path(f"/proc/{pid}/task/{pid}/children").read_text()
        return [int(child) for child in children.split()]
    except FileNotFoundError:
        return []


def _application_owner(app):
    for pid in _children(_active_pid(app)):
        try:
            if Path(f"/proc/{pid}/exe").samefile(SLEEP):
                return pid
        except FileNotFoundError:
            continue
    return None


def _monitor(owner):
    children = _children(owner)
    if len(children) != 1:
        raise RuntimeError("application owner does not have exactly one monitor")
    return children[0]


def _pidfd(descriptors, pid):
    fd = os.pidfd_open(pid)
    descriptors.callback(os.close, fd)
    return fd


def _directory(descriptors, path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    descriptors.callback(os.close, fd)
    return fd


def _stopped(pid):
    state = Path(f"/proc/{pid}/stat").read_text().rpartition(") ")[2]
    return state.startswith("T ")


def _write_env(path, value):
    path.write_bytes(f"{LABEL}=".encode() + value + b"\n")


def _start_replacement(trigger):
    def writer():
        try:
            return os.fdopen(os.open(trigger, os.O_WRONLY | os.O_NONBLOCK), "wb")
        except OSError as error:
            if error.errno == errno.ENXIO:
                return None
            raise

    with _wait("application supervisor's replacement request", writer) as pipe:
        pipe.write(b"go\n")


def _prepare(fixture, user, app):
    control, payload = fixture / "control", fixture / "payload"
    for directory in (control, payload):
        directory.mkdir(mode=0o700)
        directory.chmod(0o700)
        os.chown(directory, user.pw_uid, user.pw_gid)

    shadow = payload / LABEL
    shadow.write_bytes(SHADOW)
    shadow.chmod(0o600)
    os.chown(shadow, user.pw_uid, user.pw_gid)
    keyring = fixture / "keys"
    keyring.write_text(f"DOTENV_PRIVATE_KEY={KEY}\n", encoding="utf-8")
    keyring.chmod(0o400)
    os.chown(keyring, user.pw_uid, user.pw_gid)
    env = fixture / ".env"
    _write_env(env, VALUE)
    env.chmod(0o400)
    os.chown(env, user.pw_uid, user.pw_gid)
    config = fixture / "exec.json"
    config.write_text(
        json.dumps(
            {
                "mode": "files",
                "keys": [{"file": str(keyring)}],
                "env_files": [str(env)],
                "secrets_dir": str(payload),
                "watchdog_socket": str(control / "socket"),
            }
        ),
        encoding="utf-8",
    )
    config.chmod(0o644)
    plan = fixture / "watchdog.json"
    plan.write_text(
        json.dumps(
            {
                "version": 1,
                "service_uid": user.pw_uid,
                "control_dir": str(control),
                "exec_config": str(config),
                "systemd_unit": app,
            }
        ),
        encoding="utf-8",
    )
    plan.chmod(0o644)
    return config, plan, payload


def _start(unit, user, properties, *command):
    _run(
        "/usr/bin/systemd-run",
        "--quiet",
        "--collect",
        "--expand-environment=no",
        f"--unit={unit}",
        f"--uid={user.pw_uid}",
        f"--gid={user.pw_gid}",
        "--property=TimeoutStartSec=12s",
        "--property=TimeoutStopSec=3s",
        *(f"--property={value}" for value in properties),
        *command,
        timeout=15,
    )


def _expect_payload(directory, user, expected, original=None):
    metadata, value = _read(directory, LABEL)
    identity = (metadata.st_dev, metadata.st_ino)
    if (
        value != expected
        or metadata.st_uid != user.pw_uid
        or stat.S_IMODE(metadata.st_mode) != 0o600
        or (original is not None and identity != original)
    ):
        raise RuntimeError("published file contents, custody, or inode changed")
    return identity


def _start_watchdog(binary, plan, user, watchdog, *, drop_payload=False):
    command = (binary, "watchdog", "--config", plan)
    if drop_payload:
        probe = plan.with_name("watchdog-fixture.py")
        shutil.copyfile(__file__, probe)
        probe.chmod(0o644)
        command = (
            "/usr/bin/python3", "-I", probe, "--drop-payload", binary, plan,
        )
    _start(
        watchdog,
        user,
        (
            "Type=notify",
            "NotifyAccess=main",
            "FileDescriptorStoreMax=3",
            "FileDescriptorStorePreserve=yes",
            "Restart=on-failure",
            "RestartSec=250ms",
        ),
        *command,
    )


def _drop_payload(binary, plan):
    # Only the watchdog MainPID may alter its store. Keep that PID across exec.
    names = os.environ.get("LISTEN_FDNAMES", "").split(":")
    for index, name in enumerate(names):
        if name.endswith("-storage"):
            if len(names) != 3 or int(os.environ["LISTEN_PID"]) != os.getpid():
                raise RuntimeError("expected the watchdog's three retained descriptors")
            with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as notify:
                notify.settimeout(3)
                notify.connect(os.environ["NOTIFY_SOCKET"])
                notify.sendall(f"FDSTOREREMOVE=1\nFDNAME={name}".encode())
                read_fd, write_fd = os.pipe()
                with os.fdopen(read_fd, "rb") as reader:
                    with os.fdopen(write_fd, "wb") as writer:
                        rights = array.array("i", [writer.fileno()])
                        notify.sendmsg([b"BARRIER=1"], [(socket.SOL_SOCKET, socket.SCM_RIGHTS, rights)])
                    poller = select.poll()
                    poller.register(reader, select.POLLHUP)
                    if poller.poll(3000) != [(reader.fileno(), select.POLLHUP)]:
                        raise RuntimeError("systemd did not acknowledge descriptor removal")
            for fd in range(3 + index, 3 + len(names) - 1):
                os.dup2(fd + 1, fd)
            os.close(3 + len(names) - 1)
            del names[index]
            os.environ["LISTEN_FDNAMES"] = ":".join(names)
            os.environ["LISTEN_FDS"] = str(len(names))
            break
    os.execv(binary, [binary, "watchdog", "--config", plan])


def _discard_store(binary, plan, user, watchdog):
    _systemctl("stop", watchdog)
    clean = _systemctl("clean", "--what=fdstore", watchdog, check=False)
    if clean.returncode and _properties(watchdog, "LoadState")["LoadState"] != "not-found":
        clean.check_returncode()
    # An empty descriptor store no longer keeps the stopped transient unit loaded.
    _wait(
        "watchdog transient unit to unload",
        lambda: _properties(watchdog, "LoadState")["LoadState"] == "not-found",
    )
    _start_watchdog(binary, plan, user, watchdog)
    if _store_count(watchdog) != 0:
        raise RuntimeError("could not discard the watchdog's retained descriptors")


def _exercise(binary, config, plan, payload, user, watchdog, app, *, descriptor_loss):
    _start_watchdog(binary, plan, user, watchdog, drop_payload=descriptor_loss == "payload")
    first = _wait("watchdog readiness", lambda: _active_pid(watchdog))
    trigger = config.with_name("replacement")
    os.mkfifo(trigger, 0o644)
    trigger.chmod(0o644)
    mount_options = f"mode=0700,uid={user.pw_uid},gid={user.pw_gid}"
    _start(
        app,
        user,
        (
            "Type=exec",
            f"TemporaryFileSystem={payload}:{mount_options}",
        ),
        "/bin/sh",
        "-ec",
        APPLICATION,
        "sh",
        binary,
        config,
        'test "$LABEL_FILE" = "$1"; exec "$2" infinity',
        payload / LABEL,
        SLEEP,
        trigger,
    )

    def replacement(previous):
        pid = _active_pid(watchdog)
        return pid if pid != previous else None

    def running():
        return _application_owner(app)

    owner = _wait("application exec", running)
    if _store_count(watchdog) != 3:
        raise RuntimeError("systemd did not retain the payload, owner, and monitor")
    with ExitStack() as descriptors:
        supervisor = _pidfd(descriptors, _active_pid(app))
        owner_fd = _pidfd(descriptors, owner)
        monitor_pid = _monitor(owner)
        monitor = _pidfd(descriptors, monitor_pid)
        payload_fd = _directory(descriptors, f"/proc/{owner}/root{payload}")
        shadow_fd = _directory(descriptors, payload)
        if os.fstat(payload_fd).st_dev == os.fstat(shadow_fd).st_dev:
            raise RuntimeError("application and host paths resolve to the same mount")
        original = _expect_payload(payload_fd, user, VALUE)
        shadow_file = _expect_payload(shadow_fd, user, SHADOW)
        original_fd = os.open(LABEL, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=payload_fd)
        descriptors.callback(os.close, original_fd)
        marker = ".postmaster-watchdog"
        _, marker_bytes = _read(payload_fd, marker)
        shadow_marker = payload / marker
        shadow_marker.write_bytes(marker_bytes)
        shadow_marker.chmod(0o600)
        os.chown(shadow_marker, user.pw_uid, user.pw_gid)

        if descriptor_loss:
            if descriptor_loss == "payload":
                _kill(watchdog, "SIGKILL")
            else:
                _discard_store(binary, plan, user, watchdog)
            _wait("watchdog restart after descriptor loss", lambda: replacement(first))
            expected_slots = 2 if descriptor_loss == "payload" else 0
            if _store_count(watchdog) != expected_slots:
                raise RuntimeError("unexpected descriptor count after restart")
            if running() != owner:
                raise RuntimeError("descriptor store loss interrupted the live owner")
            _expect_payload(payload_fd, user, VALUE, original)

            signal.pidfd_send_signal(monitor, signal.SIGKILL)
            _require_exit(monitor, "monitor")
            signal.pidfd_send_signal(owner_fd, signal.SIGKILL)
            _require_exit(owner_fd, "owner")
            result = _run(
                binary,
                "cleanup",
                "--config",
                config,
                check=False,
                user=user.pw_uid,
                group=user.pw_gid,
                extra_groups=(),
            )
            if result.returncode != 1 or (
                "registered payload capability is unavailable" not in result.stderr
            ):
                raise RuntimeError("cleanup did not refuse missing payload custody")
            _write_env(config.with_name(".env"), REPLACEMENT)
            _start_replacement(trigger)
            _wait(
                "successor admission refusal",
                lambda: (
                    "another launch owns the secrets directory"
                    in _journal(app, watchdog)
                ),
            )
            _wait("successor exit", lambda: not _active_pid(app))
            _expect_payload(payload_fd, user, VALUE, original)
            _expect_payload(shadow_fd, user, SHADOW, shadow_file)
            if shadow_marker.read_bytes() != marker_bytes:
                raise RuntimeError("watchdog modified the host shadow enrollment")
            print(
                f"{descriptor_loss} descriptor loss preserved bytes and refused a successor",
                flush=True,
            )
            return

        _kill(watchdog, "SIGKILL")
        second = _wait("automatic watchdog restart", lambda: replacement(first))
        if running() != owner or _store_count(watchdog) != 3:
            raise RuntimeError("watchdog restart did not retain the live launch")
        _expect_payload(payload_fd, user, VALUE, original)
        print("watchdog restart preserved a live owner's published inode", flush=True)

        # Preserve the stopped monitor and its directory descriptor across retirement.
        signal.pidfd_send_signal(monitor, signal.SIGSTOP)
        _wait("first monitor to stop", lambda: _stopped(monitor_pid))
        signal.pidfd_send_signal(owner_fd, signal.SIGKILL)
        _require_exit(owner_fd, "first owner")
        _wait("retirement of the first launch", lambda: _store_count(watchdog) == 0)
        if LABEL in os.listdir(payload_fd):
            raise RuntimeError(
                "first launch's published file remained after retirement"
            )
        _write_env(config.with_name(".env"), REPLACEMENT)
        _start_replacement(trigger)
        new_owner = _wait("replacement exec", running)
        new_owner_fd = _pidfd(descriptors, new_owner)
        new_monitor = _pidfd(descriptors, _monitor(new_owner))
        new_file = _expect_payload(payload_fd, user, REPLACEMENT)
        if new_file == original or _store_count(watchdog) != 3:
            raise RuntimeError("replacement did not publish a new inode in the mount")

        _systemctl("restart", watchdog)
        third = _wait("manager restart of the watchdog", lambda: replacement(second))
        if running() != new_owner or _store_count(watchdog) != 3:
            raise RuntimeError("manager restart did not retain the replacement launch")
        signal.pidfd_send_signal(monitor, signal.SIGCONT)
        _require_exit(monitor, "retired monitor")
        _expect_payload(payload_fd, user, REPLACEMENT, new_file)
        print("retired monitor preserved the replacement's published inode", flush=True)

        # Freeze reconciliation, then remove the sibling monitor before the owner.
        # The next watchdog must clean a dead launch using systemd's retained inode.
        _kill(watchdog, "SIGSTOP")
        _wait("watchdog to stop", lambda: _stopped(third))
        signal.pidfd_send_signal(new_monitor, signal.SIGKILL)
        _require_exit(new_monitor, "replacement monitor")
        _systemctl("kill", "--kill-whom=all", "--signal=SIGKILL", app)
        _require_exit(new_owner_fd, "replacement owner")
        _require_exit(supervisor, "application supervisor")
        _wait("application unit death", lambda: not _active_pid(app))
        _expect_payload(payload_fd, user, REPLACEMENT, new_file)

        _kill(watchdog, "SIGKILL")
        _wait("watchdog restart after owner death", lambda: replacement(third))
        _wait("retirement of retained descriptors", lambda: _store_count(watchdog) == 0)
        if LABEL in os.listdir(payload_fd):
            raise RuntimeError("dead owner's file remained in the private mount")
        _expect_payload(shadow_fd, user, SHADOW, shadow_file)
        if shadow_marker.read_bytes() != marker_bytes:
            raise RuntimeError("watchdog modified the host shadow enrollment")
        print(
            "watchdog reaped the dead launch and preserved the host shadow", flush=True
        )


def _journal(app, watchdog):
    journal = _run(
        "/usr/bin/journalctl",
        "--no-pager",
        "-o",
        "cat",
        "-u",
        watchdog,
        "-u",
        app,
    ).stdout
    if VALUE.decode() in journal or REPLACEMENT.decode() in journal or KEY in journal:
        raise RuntimeError("a fixture secret appeared in the service journal")
    return journal


def _scenario(binary, user, *, descriptor_loss=None):
    with tempfile.TemporaryDirectory(prefix="pm-watch-", dir="/run") as directory:
        fixture = Path(directory)
        fixture.chmod(0o755)
        app = f"{fixture.name}-app.service"
        watchdog = f"{fixture.name}-watchdog.service"
        config, plan, payload = _prepare(fixture, user, app)
        try:
            _exercise(
                binary,
                config,
                plan,
                payload,
                user,
                watchdog,
                app,
                descriptor_loss=descriptor_loss,
            )
        except Exception:
            print(_journal(app, watchdog), end="", file=sys.stderr)
            raise
        finally:
            _kill(watchdog, "SIGCONT", check=False)
            stopped = _systemctl("stop", app, watchdog, check=False)
            for unit in (app, watchdog):
                state = _properties(unit, "ActiveState")["ActiveState"]
                if state not in ("inactive", "failed"):
                    raise RuntimeError(f"fixture did not stop {unit}: {stopped.stderr}")
        _journal(app, watchdog)


def _main(binary):
    if sys.platform != "linux" or os.geteuid() != 0:
        raise SystemExit("Run this test as root on Linux with systemd")
    binary = binary.resolve(strict=True)
    if not binary.is_file() or not os.access(binary, os.X_OK):
        raise SystemExit(f"{binary}: expected an executable file")
    user = pwd.getpwnam("nobody")
    if user.pw_uid == 0:
        raise RuntimeError("fixture service must run unprivileged")
    _scenario(binary, user)
    _scenario(binary, user, descriptor_loss="store")
    _scenario(binary, user, descriptor_loss="payload")


if __name__ == "__main__":
    if len(sys.argv) == 4 and sys.argv[1] == "--drop-payload":
        _drop_payload(*map(Path, sys.argv[2:]))
    elif len(sys.argv) == 2:
        _main(Path(sys.argv[1]))
    else:
        raise SystemExit(f"Usage: {sys.argv[0]} <postmaster-binary>")
