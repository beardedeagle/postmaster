"""Verify a packaged Postmaster binary with Linux systemd credentials."""

import hashlib
import json
import os
import pwd
import shutil
import socket as unix_socket
import stat
import struct
import subprocess
import sys
import tempfile
import time
from contextlib import ExitStack
from pathlib import Path

VALUE = "postmaster-systemd-fixture"
KEYRING = f"DOTENV_PRIVATE_KEY={1:064x}\n"
ACL = "system.posix_acl_access"


def _run(*args, timeout=10, check=True, **kwargs):
    return subprocess.run(args, text=True, timeout=timeout, check=check, **kwargs)


def _set_access_acl(path, entries):
    acl = struct.pack("<I", 2) + b"".join(
        struct.pack("<HHI", *entry) for entry in entries
    )
    os.setxattr(path, ACL, acl)
    return acl


def _write_keyring(path, entries=None):
    path.write_text(KEYRING, encoding="utf-8")
    path.chmod(0o400)
    if entries is not None:
        # Linux encodes the access mask and named principals in this inode ACL.
        acl = _set_access_acl(path, entries)
        metadata = path.stat()
        if metadata.st_uid != 0 or os.getxattr(path, ACL) != acl:
            raise RuntimeError(
                f"{path}: kernel did not install the root-owned ACL fixture"
            )


def _prepare(fixture, uid, gid):
    (fixture / "work").mkdir(mode=0o700)
    os.chown(fixture / "work", uid, gid)
    _write_keyring(fixture / "source.keys")
    no_id = (1 << 32) - 1
    other_uid = 1 if uid != 1 else 2
    for name, service_access, extra, other_access in (
        ("private", 4, (), 0),
        ("shared-user", 4, ((2, 4, other_uid),), 0),
        ("shared-group", 4, ((8, 4, gid),), 0),
        ("writable", 6, (), 0),
        ("public", 4, (), 4),
    ):
        directory = fixture / name
        directory.mkdir(mode=0o755)
        entries = sorted(
            (
                (1, 4, no_id),
                (2, service_access, uid),
                (4, 0, no_id),
                (16, service_access, no_id),
                (32, other_access, no_id),
                *extra,
            ),
            key=lambda entry: (entry[0], entry[2]),
        )
        _write_keyring(directory / "keyring", entries)
    if stat.S_IMODE((fixture / "private/keyring").stat().st_mode) != 0o440:
        raise RuntimeError("ACL fixture did not produce mode 0440")

    env_file = fixture / ".env"
    env_file.write_text(f"LABEL={VALUE}\n", encoding="utf-8")
    entry = {
        "env_file": str(env_file),
        "key": "LABEL",
        "protocol": "raw",
        "env_file_sha256": [hashlib.sha256(env_file.read_bytes()).hexdigest()],
    }
    for kind, source in (
        ("credential", {"credential": "keyring"}),
        ("file", {"file": str(fixture / "private/keyring")}),
    ):
        (fixture / f"{kind}-exec.json").write_text(
            json.dumps({"mode": "env", "keys": [source], "env_files": [str(env_file)]}),
            encoding="utf-8",
        )
        (fixture / f"{kind}-daemon.json").write_text(
            json.dumps(
                {
                    "keys": source,
                    "credentials": {str(fixture / "work/label.sock"): entry},
                }
            ),
            encoding="utf-8",
        )


def _check(
    fixture, label, credential_dir, *, kind="credential", rejection=None,
    require_locked_server=False,
):
    binary = fixture / "postmaster"
    socket = fixture / "work/label.sock"
    env = {**os.environ, "CREDENTIALS_DIRECTORY": str(credential_dir)}
    env.pop("LABEL", None)
    exec_config = fixture / f"{kind}-exec.json"
    commands = (
        (binary, "setup", "--config", exec_config, "--recheck"),
        (
            binary,
            "exec",
            "--config",
            exec_config,
            "--",
            "/bin/sh",
            "-ec",
            f'test "$LABEL" = {VALUE}',
        ),
        (
            binary,
            "--config",
            fixture / f"{kind}-daemon.json",
            "--bind",
            "--allow-nonroot",
        ),
    )
    if rejection is not None:
        for operation, command in zip(
            ("recheck", "exec", "daemon"), commands, strict=True
        ):
            result = _run(*command, env=env, capture_output=True, check=False)
            if (
                result.returncode != 1
                or rejection not in result.stderr
                or socket.exists()
            ):
                raise RuntimeError(
                    f"{label}/{operation}: expected refusal, "
                    f"got exit {result.returncode}: {result.stderr!r}"
                )
        print(f"{label}: recheck, exec and daemon reject the keyring", flush=True)
        return

    for command in commands[:2]:
        _run(*command, env=env)
    if require_locked_server:
        # Leave room for the server's startup mappings and too little for a new worker stack.
        env["RUST_MIN_STACK"] = str(64 * 1024 * 1024)
    with subprocess.Popen(commands[2], env=env) as daemon:
        try:
            deadline = time.monotonic() + 5
            while not socket.is_socket():
                if daemon.poll() is not None or time.monotonic() >= deadline:
                    raise RuntimeError(f"{label}: daemon did not bind its socket")
                time.sleep(0.05)
            if require_locked_server:
                status = Path(f"/proc/{daemon.pid}/status").read_text(encoding="utf-8")
                locked = next(
                    (
                        int(line.split()[1])
                        for line in status.splitlines()
                        if line.startswith("VmLck:")
                    ),
                    0,
                )
                if locked <= 0:
                    raise RuntimeError(f"{label}: server memory locking is inactive")
            result = _run(binary, "fetch", socket, env=env, capture_output=True)
            if result.stdout != VALUE:
                raise RuntimeError(f"{label}: fetch returned an unexpected value")
        finally:
            daemon.kill()
            daemon.wait(timeout=5)
            socket.unlink(missing_ok=True)
    memory = " with memory locking active" if require_locked_server else ""
    print(f"{label}: recheck, exec and daemon fetch passed{memory}", flush=True)


def _service(fixture, uid):
    if uid == 0 or os.geteuid() != uid:
        raise RuntimeError("systemd must run the test as the non-root service user")
    credential_dir = os.environ.get("CREDENTIALS_DIRECTORY")
    if not credential_dir or not Path(credential_dir).is_absolute():
        raise RuntimeError("systemd did not supply an absolute credential directory")
    _check(fixture, "systemd LoadCredential", credential_dir, require_locked_server=True)
    _check(fixture, "root-owned 0440 credential", fixture / "private")
    for name in ("shared-user", "shared-group", "public"):
        _check(
            fixture,
            name,
            fixture / name,
            rejection="credential ACL grants untrusted access",
        )
    _check(fixture, "writable", fixture / "writable", rejection="read-only access")
    _check(
        fixture,
        "ordinary file",
        fixture / "private",
        kind="file",
        rejection="group/world accessible",
    )


def _check_socket_activation(fixture, user):
    binary = fixture / "postmaster"
    socket = fixture / "work/label.sock"
    native = fixture.name + "-activation"
    service_unit = f"{native}.service"
    socket_unit = f"{native}.socket"
    systemctl = "/usr/bin/systemctl"
    units = {
        service_unit: (
            "[Service]\nType=exec\nTimeoutStartSec=10s\nTimeoutStopSec=5s\n"
            f"User={user}\nLoadCredential=keyring:{fixture / 'source.keys'}\n"
            f"ExecStart={binary} --config {fixture / 'credential-daemon.json'}\n"
        ),
        socket_unit: (
            f"[Socket]\nListenStream={socket}\nSocketMode=0600\nRemoveOnStop=yes\n"
        ),
    }
    with ExitStack() as cleanup:
        cleanup.callback(_run, systemctl, "daemon-reload")
        for unit, contents in units.items():
            path = Path("/run/systemd/system") / unit
            with path.open("x", encoding="utf-8") as handle:
                cleanup.callback(path.unlink)
                handle.write(contents)
        _run(systemctl, "daemon-reload")
        cleanup.callback(_run, systemctl, "stop", socket_unit, service_unit)
        _run(systemctl, "start", socket_unit)
        before = socket.stat()
        state = _run(
            systemctl, "show", "--property=ActiveState", "--value", service_unit,
            capture_output=True,
        )
        if state.stdout.strip() != "inactive":
            raise RuntimeError("the daemon started before any socket connection")
        result = _run(binary, "fetch", "--server-uid", "0", socket, capture_output=True, check=False)
        if result.returncode or result.stdout != VALUE:
            raise RuntimeError(f"socket-activated daemon could not serve: {result.stderr!r}")
        _run(systemctl, "is-active", service_unit)
        after = socket.stat()
        if (after.st_dev, after.st_ino) != (before.st_dev, before.st_ino):
            raise RuntimeError("socket activation replaced the systemd listener")
        pid = int(_run(
            systemctl, "show", "--property=MainPID", "--value", service_unit,
            capture_output=True,
        ).stdout)
        descriptors = Path(f"/proc/{pid}/fd")
        listener = (descriptors / "3").readlink()
        matching = []
        for fd in descriptors.iterdir():
            try:
                if fd.readlink() == listener:
                    matching.append(fd.name)
            except FileNotFoundError:
                # The daemon can close an accepted connection during enumeration.
                continue
        if not str(listener).startswith("socket:[") or matching != ["3"]:
            raise RuntimeError(f"expected one inherited listener at fd 3, found {matching}")
        info = Path(f"/proc/{pid}/fdinfo/3").read_text(encoding="utf-8")
        flags = next(
            int(line.split()[1], 8) for line in info.splitlines() if line.startswith("flags:")
        )
        if not flags & os.O_CLOEXEC:
            raise RuntimeError("the inherited listener is not close-on-exec")
    print("systemd socket activation: fetch used a single close-on-exec listener", flush=True)


def _bind_config(fixture, sockets):
    env_file = fixture / ".env"
    digest = hashlib.sha256(env_file.read_bytes()).hexdigest()
    config = fixture / "bind.json"
    config.write_text(
        json.dumps(
            {
                "keys": {"file": str(fixture / "source.keys")},
                "credentials": {
                    str(path): {
                        "env_file": env_file.name,
                        "key": "LABEL",
                        "peer_user": peer,
                        "env_file_sha256": [digest],
                    }
                    for path, peer in sockets
                },
            }
        ),
        encoding="utf-8",
    )
    return config


def _fetch_when_ready(daemon, binary, socket):
    deadline = time.monotonic() + 5
    while True:
        result = _run(binary, "fetch", socket, timeout=2, capture_output=True, check=False)
        if result.returncode == 0 and result.stdout == VALUE:
            return
        if daemon.poll() is not None or time.monotonic() >= deadline:
            raise RuntimeError(f"{socket}: daemon did not serve the credential: {result.stderr!r}")
        time.sleep(0.05)


def _check_bound_peer(fixture, identity, ancestor, existing_mode=None, existing_acl=None):
    binary = fixture / "postmaster"
    parent = ancestor / "peer"
    socket = parent / "label.sock"
    root_socket = ancestor / "root.sock" if existing_mode is not None else ancestor / "root/root.sock"
    endpoints = [(socket, identity.pw_name), (root_socket, "root")]
    config = _bind_config(fixture, endpoints)
    with subprocess.Popen(
        [binary, "--config", config, "--bind", "--allow-nonroot"],
        cwd=fixture,
        umask=0o077,
        env={**os.environ, "RUST_MIN_STACK": str(512 * 1024)},
    ) as daemon:
        try:
            _fetch_when_ready(daemon, binary, root_socket)
            for directory, owner, mode in (
                (ancestor, 0, existing_mode if existing_mode is not None else 0o711),
                (parent, identity.pw_uid, 0o500),
            ):
                info = directory.stat()
                if (info.st_uid, stat.S_IMODE(info.st_mode)) != (owner, mode):
                    raise RuntimeError(f"{directory}: unexpected socket directory custody")
            allowed = _run(
                binary, "fetch", socket, user=identity.pw_uid, group=identity.pw_gid,
                extra_groups=[], capture_output=True,
            )
            if allowed.stdout != VALUE:
                raise RuntimeError("configured peer did not receive the raw credential")
            if set(parent.iterdir()) != {socket}:
                raise RuntimeError("startup left a saved entry in the peer directory")

            if existing_acl is not None and os.getxattr(ancestor, ACL) != existing_acl:
                raise RuntimeError("socket startup changed an existing search ACL")
            if existing_mode is not None:
                return

            # Remove the filesystem restriction so the connection reaches the peer UID check.
            parent.chmod(0o511)
            stranger = pwd.getpwnam("nobody")
            denied = _run(
                sys.executable, "-I", "-c",
                "import socket, sys; "
                "s = socket.socket(socket.AF_UNIX); s.settimeout(2); "
                "s.connect(sys.argv[1]); sys.stdout.buffer.write(s.recv(1024))",
                socket, user=stranger.pw_uid, group=stranger.pw_gid,
                extra_groups=[], capture_output=True,
            )
            if denied.stdout:
                raise RuntimeError("unconfigured peer received bytes from the raw socket")
            parent.chmod(0o500)
        finally:
            daemon.kill()
            daemon.wait(timeout=5)
    print("mixed sockets: root and configured peer served, other peer refused", flush=True)


def _check_existing_search_access(fixture, identity):
    grouped = fixture / "group-search"
    grouped.mkdir()
    os.chown(grouped, 0, identity.pw_gid)
    grouped.chmod(0o710)
    _check_bound_peer(fixture, identity, grouped, existing_mode=0o710)

    named = fixture / "named-search"
    named.mkdir(mode=0o700)
    no_id = (1 << 32) - 1
    acl = _set_access_acl(
        named,
        ((1, 7, no_id), (2, 1, identity.pw_uid), (4, 0, no_id),
         (16, 1, no_id), (32, 0, no_id)),
    )
    _check_bound_peer(fixture, identity, named, existing_mode=0o710, existing_acl=acl)
    print("mixed sockets: existing group and named ACL search access preserved", flush=True)


def _check_bind_custody(fixture, identity):
    binary = fixture / "postmaster"
    shared = fixture / "shared"
    shared.mkdir()
    shared.chmod(0o1777)
    socket = shared / "label.sock"
    with unix_socket.socket(unix_socket.AF_UNIX) as stale:
        stale.bind(str(socket))
    os.chown(socket, identity.pw_uid, identity.pw_gid)
    original = socket.stat()
    config = _bind_config(fixture, [(socket, None)])
    result = _run(binary, "--config", config, "--bind", cwd=fixture, capture_output=True, check=False)
    if result.returncode != 1 or "foreign-owned socket in a shared directory" not in result.stderr:
        raise RuntimeError(f"daemon did not refuse the foreign socket: {result.stderr!r}")
    if socket.stat().st_ino != original.st_ino or stat.S_IMODE(shared.stat().st_mode) != 0o1777:
        raise RuntimeError("failed bind changed the socket or the shared directory")

    os.chown(socket, 0, 0)
    with subprocess.Popen([binary, "--config", config, "--bind"], cwd=fixture) as daemon:
        try:
            _fetch_when_ready(daemon, binary, socket)
        finally:
            daemon.kill()
            daemon.wait(timeout=5)
    if stat.S_IMODE(shared.stat().st_mode) != 0o1777:
        raise RuntimeError("successful bind changed the shared directory mode")

    parent = fixture / "owned"
    parent.mkdir()
    occupied = parent / "label.sock"
    contents = b"existing file"
    occupied.write_bytes(contents)
    os.chown(parent, identity.pw_uid, identity.pw_gid)
    parent.chmod(0o700)
    config = _bind_config(fixture, [(occupied, identity.pw_name)])
    result = _run(binary, "--config", config, "--bind", cwd=fixture, capture_output=True, check=False)
    if result.returncode != 1 or "refusing to replace a non-socket" not in result.stderr:
        raise RuntimeError(f"daemon did not refuse the regular file: {result.stderr!r}")
    info = parent.stat()
    if (info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode)) != (
        identity.pw_uid, identity.pw_gid, 0o700,
    ):
        raise RuntimeError("failed bind did not restore the peer directory custody")
    if occupied.read_bytes() != contents:
        raise RuntimeError("failed bind changed the existing file")
    print("bind custody: shared socket policy and failed bind restoration verified", flush=True)


def _main(binary):
    if sys.platform != "linux" or os.geteuid() != 0:
        raise SystemExit("Run this test as root on Linux with systemd")
    binary = binary.resolve(strict=True)
    if not binary.is_file() or not os.access(binary, os.X_OK):
        raise SystemExit(f"{binary}: expected an executable file")
    os.umask(0o022)
    with ExitStack() as cleanup:
        fixture = Path(
            cleanup.enter_context(
                tempfile.TemporaryDirectory(prefix="pm-test-", dir="/var/tmp")
            )
        )
        fixture.chmod(0o755)
        user = fixture.name
        _run(
            "/usr/sbin/useradd",
            "--system",
            "--user-group",
            "--no-create-home",
            "--shell",
            "/usr/sbin/nologin",
            user,
            check=True,
        )
        cleanup.callback(_run, "/usr/sbin/userdel", user, check=True)
        identity = pwd.getpwnam(user)
        _prepare(fixture, identity.pw_uid, identity.pw_gid)
        (fixture / "postmaster").symlink_to(binary)
        script = fixture / "probe.py"
        shutil.copyfile(__file__, script)

        unit = f"{user}.service"
        unit_file = Path("/run/systemd/system") / unit
        with unit_file.open("x", encoding="utf-8") as handle:
            cleanup.callback(_run, "/usr/bin/systemctl", "daemon-reload", check=True)
            cleanup.callback(unit_file.unlink)
            handle.write(
                "[Service]\nType=oneshot\nTimeoutStartSec=45s\nTimeoutStopSec=5s\n"
                "LimitMEMLOCK=16M\n"
                f"User={user}\nLoadCredential=keyring:{fixture / 'source.keys'}\n"
                f"ExecStart=/usr/bin/python3 -I {script} --service {identity.pw_uid}\n"
            )
        _run("/usr/bin/systemctl", "daemon-reload", check=True)
        cleanup.callback(_run, "/usr/bin/systemctl", "stop", unit, check=True)
        try:
            _run("/usr/bin/systemctl", "start", unit, timeout=55, check=True)
        finally:
            _run(
                "/usr/bin/journalctl", "--no-pager", "-o", "cat", "-u", unit, check=True
            )
        _check_socket_activation(fixture, user)
        _check_bound_peer(fixture, identity, fixture / "fresh-parent")
        _check_bound_peer(fixture, identity, fixture / "fresh-parent", existing_mode=0o711)
        _check_existing_search_access(fixture, identity)
        _check_bind_custody(fixture, identity)


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "--service":
        _service(Path(__file__).resolve().parent, int(sys.argv[2]))
    elif len(sys.argv) == 2:
        _main(Path(sys.argv[1]))
    else:
        raise SystemExit(f"Usage: {sys.argv[0]} <postmaster-binary>")
