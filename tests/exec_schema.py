"""Check key sources, identifiers, and storage paths in the exec schema."""

import json
import re
from pathlib import Path


test_dir = Path(__file__).resolve().parent
schema = json.loads(
    (test_dir.parent / "docs/schema/exec.schema.json").read_text(encoding="utf-8")
)
key_sources = schema["properties"]["keys"]
source_ref = key_sources["items"]["$ref"]
sources = schema["$defs"][source_ref.removeprefix("#/$defs/")]["oneOf"]
file_schema = next(
    source["properties"]["file"]
    for source in sources
    if "file" in source.get("properties", {})
)
excluded = re.compile(file_schema["not"]["pattern"])

cases = json.loads((test_dir / "fixtures/key-file-paths.json").read_text(encoding="utf-8"))
if {in_store for _, in_store in cases} != {True, False}:
    raise AssertionError("Key-file fixtures must include accepted and rejected paths")
for path, in_store in cases:
    if bool(excluded.search(path)) != in_store:
        action = "reject" if in_store else "accept"
        raise AssertionError(f"Exec schema must {action} key-file path {path!r}")

primary = key_sources["prefixItems"][0]
if primary["$ref"] != source_ref or len(key_sources["prefixItems"]) != 1:
    raise AssertionError("Only the first key source has additional path rules")
primary_path = primary["properties"]["file"]
contains_nul = re.compile(primary_path["not"]["pattern"])
primary_cases = [("", False), ("keys\0file", False), ("relative\n", True)]
for path, expected in primary_cases:
    allowed = len(path) >= primary_path["minLength"] and not contains_nul.search(path)
    if allowed != expected:
        raise AssertionError(f"Unexpected schema result for first key-file path {path!r}")

print(f"Exec schema: {len(cases) + len(primary_cases)} key-file path cases pass")

identifier_schema = schema["$defs"]["identifier"]
identifier_pattern = re.compile(identifier_schema["pattern"], re.ASCII)
reserved_pattern = re.compile(identifier_schema["not"]["pattern"], re.ASCII)
identifier_cases = [
    ("_", True),
    ("Db_key9", True),
    ("", False),
    ("9KEY", False),
    ("KEY-", False),
    ("KEY NAME", False),
    ("KEY\n", False),
    ("Démo", False),
    ("DOTENV_PRIVATE_KEY", False),
    ("DOTENV_PRIVATE_KEY_PRODUCTION", False),
    ("POSTMASTER_KEY", False),
    ("POSTMASTER_KEY_STAGING", False),
    ("POSTMASTER_KEYBOARD", True),
]
for identifier, expected in identifier_cases:
    allowed = bool(identifier_pattern.search(identifier)) and not reserved_pattern.search(identifier)
    if allowed != expected:
        raise AssertionError(f"Unexpected schema result for identifier {identifier!r}")

print(f"Exec schema: {len(identifier_cases)} identifier cases pass")

credential_schema = schema["$defs"]["credential_name"]
credential_pattern = re.compile(credential_schema["pattern"])
credential_cases = [
    ("service.keys", True),
    ("DOTENV_PRIVATE_KEY", True),
    ("", False),
    (".", False),
    ("..", False),
    ("dir/keys", False),
    ("keys/", False),
    ("keys/.", False),
    ("keys\0file", False),
]
for credential, expected in credential_cases:
    allowed = (
        len(credential) >= credential_schema["minLength"]
        and credential not in credential_schema["not"]["enum"]
        and bool(credential_pattern.search(credential))
    )
    if allowed != expected:
        raise AssertionError(f"Unexpected schema result for credential name {credential!r}")

print(f"Exec schema: {len(credential_cases)} credential name cases pass")

watchdog_schema = schema["properties"]["watchdog_socket"]
if watchdog_schema["not"].get("type") != "string" or "null" not in watchdog_schema["type"]:
    raise AssertionError("Exec schema must allow null to leave watchdog_socket unset")
absolute_socket = re.compile(watchdog_schema["pattern"])
invalid_socket = re.compile(watchdog_schema["not"]["pattern"])
socket_cases = [
    ("/watchdog.sock", True),
    ("/run/.watchdog.sock", True),
    ("/run/watchdog.sock\n", True),
    ("watchdog.sock", False),
    ("/", False),
    ("/run/", False),
    ("/run/.", False),
    ("/run/..", False),
    ("/run/watchdog\0.sock", False),
]
for path, expected in socket_cases:
    allowed = bool(absolute_socket.search(path)) and not invalid_socket.search(path)
    if allowed != expected:
        raise AssertionError(f"Unexpected schema result for watchdog socket path {path!r}")

print(f"Exec schema: {len(socket_cases)} watchdog socket path cases pass")

properties = schema["properties"]
if properties["credential_keys"].get("uniqueItems") is not True:
    raise AssertionError("Credential keys must be distinct")

storage = next(
    rule for rule in schema["allOf"]
    if rule["if"]["properties"].get("watchdog_socket") == {"type": "string"}
)
if "watchdog_socket" not in storage["if"]["required"]:
    raise AssertionError("Only a configured watchdog requires absolute storage paths")
if "secrets_dir" not in storage["then"]["required"]:
    raise AssertionError("A watchdog requires secrets_dir")
secrets_dir = storage["then"]["properties"]["secrets_dir"]
absolute_storage = re.compile(secrets_dir["pattern"])
storage_cases = [("/run/secrets", True), ("relative", False), ("", False), (None, False)]
for path, expected in storage_cases:
    allowed = secrets_dir["type"] == "string" and isinstance(path, str) and bool(
        absolute_storage.search(path)
    )
    if allowed != expected:
        raise AssertionError(f"Unexpected watchdog storage path result for {path!r}")

ramdisk = properties["verify_ramdisk"]
if set(ramdisk["type"]) != {"string", "null"}:
    raise AssertionError("verify_ramdisk must accept a path or null")

socket_ref = properties["sockets"]["additionalProperties"]["$ref"]
socket_path = schema["$defs"][socket_ref.removeprefix("#/$defs/")]["properties"]["path"]
invalid_credential_path = re.compile(socket_path["not"]["pattern"])
credential_paths = [
    ("db.sock", True),
    ("/run/db.sock", True),
    ("./db.sock", True),
    ("/run/db.sock\n", True),
    ("", False),
    (".", False),
    ("..", False),
    ("/run/", False),
    ("/run/db.sock/.", False),
    ("/run/..", False),
    ("db\0.sock", False),
]
for path, expected in credential_paths:
    allowed = (
        socket_path["type"] == "string"
        and len(path) >= socket_path["minLength"]
        and not invalid_credential_path.search(path)
    )
    if allowed != expected:
        raise AssertionError(f"Unexpected credential socket path result for {path!r}")

print(f"Exec schema: {len(storage_cases) + len(credential_paths)} storage path cases pass")
