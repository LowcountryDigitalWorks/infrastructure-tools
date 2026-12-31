"""Explicit local reference with no upstream content evaluation or dispatch."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys

from check import unique, verify

PIN = "9d778d857b2ac437544ad642cc21658e6f473a73b0b630b7e3687b81828817d7"


def compact(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"))


def load():
    items = [json.loads(Path(__file__).with_name(name).read_text(encoding="utf8"),
                        object_pairs_hook=unique) for name in ("manifest.json", "reference.json")]
    if hashlib.sha256(compact(items).encode()).hexdigest() != PIN:
        raise ValueError
    manifest, policy = items
    if (policy["schema"] != "ldw.reference.v1" or policy["commit"] != manifest["commit"]
            or policy["authority"].keys() != manifest["roles"].keys()
            or policy["guidance"].keys() != {s for group in manifest["roles"].values() for s in group}):
        raise ValueError
    return items


def select(repo, revision, role, skill, surface):
    if surface not in ("work-text", "local-json"):
        raise ValueError
    manifest, policy = load()
    locator = verify(manifest, repo, revision, (role, skill))
    one = dict(schema=policy["schema"], role=role, skill=skill, source=locator,
               guidance=policy["guidance"][skill], authority=policy["authority"][role],
               limits="Reference only. No dispatch, fallback, execution, new access or release.")
    if surface == "local-json":
        return compact(one)
    return "\n".join((f"{role} / {skill}", one["guidance"], one["authority"], one["limits"], locator))


def main(args):
    try:
        repo, revision, role, skill, surface = args
        print(select(Path(repo).resolve(), revision, role, skill, surface))
        return 0
    except (KeyError, ValueError, TypeError, AttributeError, OSError, subprocess.SubprocessError):
        print("HOLD / unavailable selection")
        return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
