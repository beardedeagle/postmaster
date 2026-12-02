"""Check the exec schema's Nix-store rule with the CLI's key-file path fixtures."""

import json
import re
from pathlib import Path


test_dir = Path(__file__).resolve().parent
schema = json.loads(
    (test_dir.parent / "docs/schema/exec.schema.json").read_text(encoding="utf-8")
)
source_ref = schema["properties"]["keys"]["items"]["$ref"]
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

print(f"Exec schema: {len(cases)} key-file path cases pass")
