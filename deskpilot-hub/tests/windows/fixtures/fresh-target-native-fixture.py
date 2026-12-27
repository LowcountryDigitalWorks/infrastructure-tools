#!/usr/bin/env python3
import json
import os
import pathlib
import sys

assert os.environ.get("DESKPILOT_SYNTHETIC_FIXTURE") == "1"
args = sys.argv[1:]
assert (
    len(args) == 8
    and args[0] == "init-target"
    and args[-1] == "--fresh-bundle"
    and args[1::2][:-1] == ["--config-dir", "--sandbox-dir", "--token-out"]
)
r, s, t = map(pathlib.Path, args[2:7:2])
assert s == r / "sandbox" and t == r / "token"
marker = pathlib.Path(os.environ["DESKPILOT_SYNTHETIC_MARKER"])
assert marker == r.parent / "fixture-called" and not marker.exists()
marker.write_text("called")
v = os.environ["DESKPILOT_SYNTHETIC_VARIANT"]
if v == "nonzero":
    sys.exit(37)
if v == "empty":
    sys.exit(0)
if v == "malformed":
    print("{bad")
    sys.exit(0)
if v != "missing":
    r.mkdir()
    if v == "wrongtype":
        s.write_text("fictional")
    else:
        s.mkdir()
    t.write_text("SYNTHETIC")
    (r / "target.json").write_text("{}")
out = {
    "state": "TARGET_INITIALIZED",
    "config_dir": str(r),
    "sandbox_dir": str(s),
    "token_file": str(t),
}
if v == "wrongstate":
    out["state"] = "UNKNOWN"
if v == "wrongpath":
    out["token_file"] = str(r / "other")
if v == "extra":
    out["extra"] = True
if v == "wrongcase":
    out["State"] = out.pop("state")
print(json.dumps([out] if v == "array" else out))
if v == "multiline":
    print("unrelated")