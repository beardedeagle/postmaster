"""Verify a packaged Postmaster binary with Linux systemd credentials."""

import hashlib
import json
import os
import pwd
import shutil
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


def _write_keyring(path, entries=None):
    path.write_text(KEYRING, encoding="utf-8")
    path.chmod(0o400)
    if entries is not None:
        # Linux encodes the access mask and named principals in this inode ACL.
        acl = struct.pack("<I", 2) + b"".join(
            struct.pack("<HHI", *entry) for entry in entries
        )
        os.setxattr(path, ACL, acl)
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


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "--service":
        _service(Path(__file__).resolve().parent, int(sys.argv[2]))
    elif len(sys.argv) == 2:
        _main(Path(sys.argv[1]))
    else:
        raise SystemExit(f"Usage: {sys.argv[0]} <postmaster-binary>")
