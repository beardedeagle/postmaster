"""Check the exec schema's key-file path and identifier rules."""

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

identifier_pattern = re.compile(schema["$defs"]["identifier"]["pattern"], re.ASCII)
identifier_cases = [
    ("_", True),
    ("Db_key9", True),
    ("", False),
    ("9KEY", False),
    ("KEY-", False),
    ("KEY NAME", False),
    ("Démo", False),
]
for identifier, expected in identifier_cases:
    if bool(identifier_pattern.search(identifier)) != expected:
        raise AssertionError(f"Unexpected schema result for identifier {identifier!r}")

print(f"Exec schema: {len(identifier_cases)} identifier cases pass")
