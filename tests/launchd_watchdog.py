"""Exercise the Postmaster watchdog with launchd and disposable HFS+ RAM disks."""

import ctypes
import errno
import fcntl
import json
import os
import plistlib
import re
import shutil
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import time
from contextlib import contextmanager, nullcontext
from pathlib import Path

LAUNCHCTL = "/bin/launchctl"
DISKUTIL = "/usr/sbin/diskutil"
HDIUTIL = "/usr/bin/hdiutil"
RAM = "ram://32768"
UID = os.geteuid()
DOMAIN = f"gui/{UID}"
SECRET = "DUMMY_SECRET"
VALUE = b"postmaster-watchdog-fixture"


def _run(*args, check=True):
    result = subprocess.run(args, capture_output=True, timeout=25, check=False)
    if check and result.returncode:
        detail = (result.stderr or result.stdout).decode(errors="replace").strip()
        raise RuntimeError(f"{args!r}: exit {result.returncode}: {detail}")
    return result


def _until(description, predicate, *, timeout=20):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if result := predicate():
            return result
        time.sleep(0.05)
    raise TimeoutError(description)


def _disk_info(device):
    return plistlib.loads(_run(DISKUTIL, "info", "-plist", device).stdout)


def _ram_devices():
    images = plistlib.loads(_run(HDIUTIL, "info", "-plist").stdout)["images"]
    return {
        entity["dev-entry"]
        for image in images
        if image.get("image-path") == RAM
        for entity in image["system-entities"]
    }


def _verify_device(device, volume=None):
    if device not in _ram_devices():
        raise RuntimeError(f"{device}: fixture RAM image is unavailable")
    info = _disk_info(device)
    if info["VirtualOrPhysical"] != "Virtual" or (
        volume is not None and info.get("VolumeUUID") != volume
    ):
        raise RuntimeError(f"{device}: unexpected fixture device identity")
    return info


@contextmanager
def _ram_disk(name):
    existing = _ram_devices()
    result = plistlib.loads(
        _run(DISKUTIL, "image", "attach", "--plist", "--noMount", RAM).stdout
    )
    (entity,) = result["system-entities"]
    device = f"/dev/{entity['dev-entry']}"
    if not re.fullmatch(r"/dev/disk[0-9]+", device) or device in existing:
        raise RuntimeError(f"{device}: expected a new disposable whole RAM device")
    _verify_device(device)
    volume = None
    try:
        _run(DISKUTIL, "eraseVolume", "HFS+", name, device)
        volume = _verify_device(device)["VolumeUUID"]
        _run(DISKUTIL, "unmount", device)
        yield device, volume
    finally:
        _verify_device(device, volume)
        _run(DISKUTIL, "eject", device)
        if device in _ram_devices():
            raise RuntimeError(f"{device}: fixture RAM image is still attached")


def _mount_disk(disk, mount):
    device, volume = disk
    _verify_device(device, volume)
    # The new volume root is root-owned. Create the service directory before
    # enabling ownership, then verify its recorded owner with enforcement on.
    for owners in ("noowners", "owners"):
        _run(
            DISKUTIL,
            "mount",
            "nobrowse",
            "-mountOptions",
            owners,
            "-mountPoint",
            mount,
            device,
        )
        info = _verify_device(device, volume)
        if info.get("MountPoint") != str(mount):
            raise RuntimeError(f"{device}: fixture mounted at an unexpected path")
        if owners == "noowners":
            mount.chmod(0o755)
            (mount / "secrets").mkdir(mode=0o700)
            _run(DISKUTIL, "unmount", device)
    metadata = (mount / "secrets").stat()
    if (
        not info.get("GlobalPermissionsEnabled")
        or metadata.st_uid != UID
        or stat.S_IMODE(metadata.st_mode) != 0o700
    ):
        raise RuntimeError(f"{device}: fixture mounted without private service custody")


class _ProcessUsage(ctypes.Structure):
    """Darwin rusage_info_v0 from sys/resource.h."""

    _fields_ = [
        ("uuid", ctypes.c_ubyte * 16),
        ("counters", ctypes.c_uint64 * 8),
        ("start", ctypes.c_uint64),
        ("exit", ctypes.c_uint64),
    ]


def _process_start(pid):
    usage = _ProcessUsage()
    if _rusage(pid, 0, ctypes.byref(usage)) != 0:
        error = ctypes.get_errno()
        if error == errno.ESRCH:
            return None
        raise OSError(error, os.strerror(error))
    if not usage.start:
        raise RuntimeError(f"{pid}: process start identity is empty")
    return usage.start


def _alive(process):
    pid, start = process
    return _process_start(pid) == start


def _signal(process, sig):
    if not _alive(process):
        raise RuntimeError(f"{process[0]}: fixture process exited before {sig.name}")
    os.kill(process[0], sig)


@contextmanager
def _hold_gate(case):
    # launchd can resume a stopped monitor as it tears down the process group.
    # Hold the real lock until that monitor has exited to isolate recovery.
    with (case / "control/gate").open("r+b") as gate:
        fcntl.lockf(gate, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield


def _process_status(pid):
    result = _run("/bin/ps", "-o", "uid=,pgid=,state=", "-p", str(pid), check=False)
    if result.returncode == 1 and not result.stdout:
        return None
    if result.returncode:
        raise RuntimeError(f"{pid}: cannot inspect process status: {result.stderr!r}")
    uid, group, state = result.stdout.decode().split()
    return int(uid), int(group), state


def _is_stopped(process):
    status = _process_status(process[0])
    return _alive(process) and status and status[2].startswith("T")


@contextmanager
def _stopped_monitor(process):
    _signal(process, signal.SIGSTOP)
    try:
        _until("fixture monitor did not stop", lambda: _is_stopped(process))
        yield
    finally:
        if _alive(process):
            _signal(process, signal.SIGKILL)
            _until(
                "fixture monitor did not exit on teardown", lambda: not _alive(process)
            )


def _job_pid(target):
    result = _run(LAUNCHCTL, "print", target)
    match = re.search(rb"^\s*pid = ([0-9]+)\s*$", result.stdout, re.MULTILINE)
    return int(match[1]) if match else None


def _bootout(target):
    bootout = _run(LAUNCHCTL, "bootout", target, check=False)

    def unloaded():
        result = _run(LAUNCHCTL, "print", target, check=False)
        if result.returncode == 0:
            return False
        if result.returncode == 113 and b"Could not find service" in result.stderr:
            return True
        raise RuntimeError(f"{target}: cannot inspect fixture job: {result.stderr!r}")

    _until(f"{target}: fixture job is still loaded after bootout {bootout.stderr!r}", unloaded)


@contextmanager
def _job(case, role, command, *, keep_alive=False, abandon_group=False):
    label = f"local.postmaster.test.{case.parent.name}.{case.name}.{role}"
    target = f"{DOMAIN}/{label}"
    plist = case / f"{role}.plist"
    stderr = case / f"{role}.err"
    settings = {
        "Label": label,
        "ProgramArguments": [str(argument) for argument in command],
        "RunAtLoad": True,
        "KeepAlive": keep_alive,
        "ThrottleInterval": 1,
        "StandardErrorPath": str(stderr),
        "Umask": 0o077,
    }
    if abandon_group:
        settings["AbandonProcessGroup"] = True
    with plist.open("xb") as file:
        plistlib.dump(settings, file)
    if _run(LAUNCHCTL, "print", target, check=False).returncode == 0:
        raise RuntimeError(f"{target}: fixture label is already loaded")
    try:
        _run(LAUNCHCTL, "bootstrap", DOMAIN, plist)
        yield target, stderr
    except Exception:
        if stderr.exists():
            print(stderr.read_text(errors="replace"), file=sys.stderr, end="")
        raise
    finally:
        _bootout(target)


def _snapshot(path):
    metadata = path.lstat()
    if (
        not stat.S_ISREG(metadata.st_mode)
        or metadata.st_uid != UID
        or stat.S_IMODE(metadata.st_mode) != 0o600
    ):
        raise RuntimeError(f"{path}: expected an owner-only payload")
    return metadata.st_dev, metadata.st_ino, metadata.st_mode, path.read_bytes()


def _log_count(path, message):
    try:
        return path.read_text().splitlines().count(f"postmaster: watchdog: {message}")
    except FileNotFoundError:
        return 0


def _watchdog_ready(target, stderr, *, previous=None, count=0):
    def ready():
        pid = _job_pid(target)
        if (
            pid
            and _log_count(stderr, "ready") > count
            and (start := _process_start(pid))
        ):
            process = (pid, start)
            if process != previous:
                status = _process_status(pid)
                if status and status[:2] == (UID, pid):
                    return process
        return None

    return _until("launchd watchdog did not become ready", ready)


def _actors(case, role, target):
    marker = case / f"{role}.pid"
    _until("Postmaster did not launch the fixture application", marker.exists)
    pid = int(marker.read_text())
    if pid != _job_pid(target):
        raise RuntimeError("Postmaster did not preserve the launchd application PID")
    result = _run("/usr/bin/pgrep", "-P", str(pid))
    (monitor,) = (
        child
        for child in map(int, result.stdout.split())
        if (status := _process_status(child)) and status[:2] == (UID, pid)
    )
    processes = []
    for actor in (pid, monitor):
        status = _process_status(actor)
        start = _process_start(actor)
        if not status or status[:2] != (UID, pid) or not start:
            raise RuntimeError(
                "application and monitor must share the fixture process group"
            )
        processes.append((actor, start))
    return processes


def _record(path, value):
    temporary = path.with_suffix(".tmp")
    temporary.write_text(value)
    temporary.replace(path)


def _keep_group(record, group):
    # Preserve a parent link across groups within this session. Darwin otherwise
    # resumes a stopped monitor when the application leaves its group orphaned.
    with subprocess.Popen(
        (sys.executable, "-I", "-c", "import sys; sys.stdin.buffer.read(1)"),
        stdin=subprocess.PIPE,
        process_group=group,
    ) as child:
        _record(record, f"{os.getpid()} {child.pid}")
        _until(
            "fixture application did not release its process group helper",
            record.with_suffix(".stop").exists,
            timeout=90,
        )
        child.stdin.close()
        child.wait(timeout=5)


@contextmanager
def _release_keeper(record):
    try:
        yield
    finally:
        pids = map(int, record.read_text().split()) if record.exists() else ()
        processes = [(pid, start) for pid in pids if (start := _process_start(pid))]
        record.with_suffix(".stop").touch()
        _until(
            "process group helpers survived teardown",
            lambda: all(not _alive(process) for process in processes),
        )


def _worker(marker, payload, record=None):
    if (
        os.environ.get(f"{SECRET}_FILE") != str(payload)
        or _snapshot(payload)[-1] != VALUE
    ):
        raise RuntimeError("Postmaster did not project the fixture payload")
    if record:
        child = subprocess.Popen(
            (sys.executable, "-I", __file__, "--keep-group", record, str(os.getpgrp())),
            process_group=0,
        )
        _until("process group helper did not start", record.exists)
        keeper, member = map(int, record.read_text().split())
        keeper_status = _process_status(keeper)
        member_status = _process_status(member)
        if (
            keeper != child.pid
            or not keeper_status
            or keeper_status[:2] != (UID, keeper)
            or not member_status
            or member_status[:2] != (UID, os.getpgrp())
        ):
            raise RuntimeError("unexpected fixture process group helper identity")
    _record(marker, str(os.getpid()))
    while True:
        signal.pause()


def _prepare(case, mount, *, credential_sockets=None):
    control = case / "control"
    control.mkdir(mode=0o700)
    projection = {
        "secrets_dir": str(mount / "secrets"),
        "verify_ramdisk": str(mount),
        "watchdog_socket": str(control / "sock"),
    }
    if credential_sockets is None:
        keys = case / "keys"
        keys.write_text(f"DOTENV_PRIVATE_KEY={1:064x}\n", encoding="utf-8")
        dotenv = case / ".env"
        dotenv.write_bytes(SECRET.encode() + b"=" + VALUE + b"\n")
        projection.update(
            mode="files",
            keys=[{"file": str(keys)}],
            env_files=[str(dotenv)],
        )
    else:
        projection.update(
            mode="credentials",
            credential_keys=list(credential_sockets),
            sockets={
                name: {"path": str(path), "protocol": "raw", "server_uid": UID}
                for name, path in credential_sockets.items()
            },
        )
    config = case / "exec.json"
    config.write_text(json.dumps(projection), encoding="utf-8")
    plan = case / "plan.json"
    plan.write_text(
        json.dumps(
            {
                "version": 1,
                "service_uid": UID,
                "control_dir": str(control),
                "exec_config": str(config),
            }
        ),
        encoding="utf-8",
    )
    return plan, config


def _application(case, binary, config, payload, role, *, abandon_group=False):
    python = Path(sys.executable).resolve()
    command = [
        binary,
        "exec",
        "--config",
        config,
        "--",
        python,
        "-I",
        case.parent / "probe.py",
        "--worker",
        case / f"{role}.pid",
        payload,
    ]
    if abandon_group:
        command.append(case / "group.ready")
    return _job(case, role, command, abandon_group=abandon_group)


def _kill(target):
    _run(LAUNCHCTL, "kill", "SIGKILL", target)


def _wait_cleanup(stderr, payload, *, after=0):
    _until(
        "watchdog did not retire the launch and remove the payload",
        lambda: (
            _log_count(stderr, "retired a cleaned launch") > after
            and not payload.exists()
        ),
    )


def _recover_original_directory(payload, restart):
    directory = payload.parent
    mode = stat.S_IMODE(directory.stat().st_mode)
    try:
        directory.chmod(0)
        with restart as (target, stderr):
            watchdog = _watchdog_ready(target, stderr)
            _until(
                "watchdog did not report the inaccessible RAM directory",
                lambda: _log_count(
                    stderr, "cannot restore the enrolled RAM-backed directory"
                ),
            )
            directory.chmod(mode)
            _wait_cleanup(stderr, payload)
            if _job_pid(target) != watchdog[0] or not _alive(watchdog):
                raise RuntimeError("watchdog restarted before finishing cleanup")
    finally:
        directory.chmod(mode)


def _replacement(case, mount, original, payload, restart):
    directory = payload.parent
    markers = {
        name: (directory / name).read_bytes()
        for name in (".postmaster-watchdog", ".postmaster-managed")
    }
    device, volume = original
    with _ram_disk(f"PmSwap{case.parent.name[-8:]}") as replacement:
        _verify_device(device, volume)
        _run(DISKUTIL, "unmount", device)
        _mount_disk(replacement, mount)
        for name, content in markers.items():
            (directory / name).write_bytes(content)
        payload.write_bytes(b"replacement-volume-fixture")
        before = _snapshot(payload)
        with restart as (target, stderr):
            _watchdog_ready(target, stderr)
            _until(
                "watchdog did not refuse the replacement RAM volume",
                lambda: _log_count(
                    stderr, "cannot restore the enrolled RAM-backed directory"
                ),
            )
            if _snapshot(payload) != before:
                raise RuntimeError("watchdog changed the replacement volume payload")
            for name, content in markers.items():
                if (directory / name).read_bytes() != content:
                    raise RuntimeError(
                        f"watchdog changed the replacement marker {name}"
                    )


def _credentials(case, binary, mount):
    paths = {"FIRST": case / "first.sock", "SECOND": case / "second.sock"}
    plan, config = _prepare(case, mount, credential_sockets=paths)
    directory = mount / "secrets"
    first, second = directory / "FIRST", directory / "SECOND"
    command = (
        binary,
        "exec",
        "--config",
        config,
        "--",
        "/bin/sh",
        "-ec",
        (
            'test "$CREDENTIALS_DIRECTORY" = "$1"\n'
            'test "$FIRST_FILE" = "$1/FIRST"\n'
            'test "$SECOND_FILE" = "$1/SECOND"\n'
            'test "$(/bin/cat "$FIRST_FILE")" = "$2"\n'
            'test "$(/bin/cat "$SECOND_FILE")" = "$3"'
        ),
        "sh",
        directory,
        VALUE.decode(),
        "second-value",
    )
    with (
        socket.socket(socket.AF_UNIX) as first_socket,
        socket.socket(socket.AF_UNIX) as second_socket,
        _job(case, "watchdog", (binary, "watchdog", "--config", plan)) as (job, log),
    ):
        _watchdog_ready(job, log)
        for path, listener in zip(
            paths.values(), (first_socket, second_socket), strict=True
        ):
            listener.bind(str(path))
            listener.listen()
            listener.settimeout(10)
        for attempt, value in enumerate((b"", b"second-value")):
            with subprocess.Popen(command, stderr=subprocess.PIPE) as launcher:
                try:
                    with first_socket.accept()[0] as connection:
                        connection.sendall(VALUE)
                    with second_socket.accept()[0] as connection:
                        if _snapshot(first)[-1] != VALUE or second.exists():
                            raise RuntimeError(
                                "credential fetch did not reach partial publication"
                            )
                        if value:
                            connection.sendall(value)
                    _, stderr = launcher.communicate(timeout=10)
                finally:
                    if launcher.poll() is None:
                        launcher.kill()
            if not value:
                if (
                    launcher.returncode != 1
                    or os.fsencode(paths["SECOND"]) not in stderr
                    or b"server sent zero bytes" not in stderr
                ):
                    raise RuntimeError(
                        f"launcher did not reject the empty credential: {stderr!r}"
                    )
            elif launcher.returncode:
                raise RuntimeError(
                    f"successor did not receive both credentials: {stderr!r}"
                )
            _wait_cleanup(log, first, after=attempt)
            if second.exists():
                raise RuntimeError(
                    "watchdog left the second credential after retirement"
                )


def _scenario(case, binary, mount, disk):
    plan, config = _prepare(case, mount)
    payload = mount / "secrets" / SECRET
    command = (binary, "watchdog", "--config", plan)
    live = case.name == "live"
    late = case.name == "late"
    with _job(case, "watchdog", command, keep_alive=live) as (watchdog, stderr):
        first = _watchdog_ready(watchdog, stderr)
        retired = 0
        if live:
            missing = case / "no-such-application"
            failed = _run(
                binary, "exec", "--config", config, "--", missing, check=False
            )
            if (
                failed.returncode != 1
                or f"exec {missing}:".encode() not in failed.stderr
            ):
                raise RuntimeError(
                    "the fixture did not reach the application exec failure"
                )
            _wait_cleanup(stderr, payload)
            retired = _log_count(stderr, "retired a cleaned launch")
        keeper = _release_keeper(case / "group.ready") if late else nullcontext()
        with (
            keeper,
            _application(case, binary, config, payload, "app", abandon_group=late) as (
                app,
                _,
            ),
        ):
            owner, monitor = _actors(case, "app", app)
            before = _snapshot(payload)
            if live:
                count = _log_count(stderr, "ready")
                _kill(watchdog)
                _watchdog_ready(watchdog, stderr, previous=first, count=count)
                if (
                    not _alive(owner)
                    or not _alive(monitor)
                    or _snapshot(payload) != before
                ):
                    raise RuntimeError("watchdog restart disturbed the live launch")
            elif not late:
                # The watchdog must be gone before its peer and monitor exit.
                _bootout(watchdog)
                _until("watchdog survived bootout", lambda: not _alive(first))
            if late:
                with _stopped_monitor(monitor):
                    _signal(owner, signal.SIGKILL)
                    _until(
                        "fixture application survived SIGKILL",
                        lambda: not _alive(owner),
                    )
                    _wait_cleanup(stderr, payload)
                    with _application(case, binary, config, payload, "next") as (
                        next_app,
                        _,
                    ):
                        _actors(case, "next", next_app)
                        successor = _snapshot(payload)
                        if not _is_stopped(monitor):
                            raise RuntimeError("old monitor did not remain suspended")
                        _signal(monitor, signal.SIGCONT)
                        _until("old monitor did not exit", lambda: not _alive(monitor))
                        if _snapshot(payload) != successor:
                            raise RuntimeError(
                                "old monitor changed the successor's payload"
                            )
            else:
                with _hold_gate(case):
                    with _stopped_monitor(monitor):
                        _kill(app)
                        _until(
                            "launchd did not kill the application process group",
                            lambda: not _alive(owner) and not _alive(monitor),
                        )
                    if live:
                        blocked = _run(
                            binary,
                            "exec",
                            "--config",
                            config,
                            "--",
                            "/usr/bin/true",
                            check=False,
                        )
                        if (
                            blocked.returncode != 1
                            or b"watchdog lifecycle gate is busy" not in blocked.stderr
                            or not _log_count(stderr, "lifecycle gate is busy")
                            or _snapshot(payload) != before
                        ):
                            raise RuntimeError(
                                "the held gate allowed publication or cleanup"
                            )
        if live:
            _wait_cleanup(stderr, payload, after=retired)
            with _application(case, binary, config, payload, "next") as (next_app, _):
                _actors(case, "next", next_app)
        elif not late:
            if _snapshot(payload) != before:
                raise RuntimeError(
                    "payload changed before the independent watchdog returned"
                )
            restart = _job(case, "restart", command)
            if case.name == "swap":
                _replacement(case, mount, disk, payload, restart)
            elif case.name == "reopen":
                _recover_original_directory(payload, restart)
            else:
                with restart as (target, restart_log):
                    _watchdog_ready(target, restart_log)
                    _wait_cleanup(restart_log, payload)
    print(f"{case.name}: watchdog behavior verified", flush=True)


def _main(binary):
    if sys.platform != "darwin" or UID == 0:
        raise SystemExit(
            "Run this test as a non-root macOS user with a GUI launchd domain"
        )
    global _rusage
    libproc = ctypes.CDLL("/usr/lib/libproc.dylib", use_errno=True)
    _rusage = libproc.proc_pid_rusage
    _rusage.argtypes = (ctypes.c_int, ctypes.c_int, ctypes.POINTER(_ProcessUsage))
    _rusage.restype = ctypes.c_int
    binary = binary.resolve(strict=True)
    if not binary.is_file() or not os.access(binary, os.X_OK):
        raise SystemExit(f"{binary}: expected an executable Postmaster binary")
    _run(LAUNCHCTL, "print", DOMAIN)
    os.umask(0o077)
    root = Path(tempfile.mkdtemp(prefix="pm-wd-", dir="/private/var/tmp"))
    mount = root / "volume"
    mount.mkdir()
    try:
        shutil.copyfile(__file__, root / "probe.py")
        for name in ("live", "offline", "reopen", "swap", "late", "credentials"):
            case = root / name
            case.mkdir()
            with _ram_disk(f"Pm{name}{root.name[-8:]}") as disk:
                _mount_disk(disk, mount)
                if name == "credentials":
                    _credentials(case, binary, mount)
                    print(
                        "credentials: partial failure and successor verified",
                        flush=True,
                    )
                else:
                    _scenario(case, binary, mount, disk)
    finally:
        if mount.stat().st_dev != root.stat().st_dev:
            raise RuntimeError(f"fixture volume is still mounted at {mount}")
        shutil.rmtree(root)


if __name__ == "__main__":
    if len(sys.argv) in (4, 5) and sys.argv[1] == "--worker":
        _worker(*map(Path, sys.argv[2:]))
    elif len(sys.argv) == 4 and sys.argv[1] == "--keep-group":
        _keep_group(Path(sys.argv[2]), int(sys.argv[3]))
    elif len(sys.argv) == 2:
        _main(Path(sys.argv[1]))
    else:
        raise SystemExit(f"Usage: {sys.argv[0]} <postmaster-binary>")
