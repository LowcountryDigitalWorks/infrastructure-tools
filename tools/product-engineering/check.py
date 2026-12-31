"""Inspect Git objects in a locally created bare mirror. Never load upstream code."""
import json
from pathlib import Path
import re
import subprocess
import sys


def unique(pairs):
    if len(dict(pairs)) != len(pairs):
        raise ValueError
    return dict(pairs)


def git(repo, *args):
    return subprocess.check_output(
        ["git", "--no-replace-objects", "--no-lazy-fetch", "--git-dir", str(repo), *args],
        stderr=subprocess.DEVNULL, timeout=15).decode("utf-8").strip()


def verify(m, repo, revision, selection=()):
    if (m["schema"] != "ldw.product-engineering.v1" or
            m["upstream"] != "https://github.com/phuryn/product-engineering" or
            m["mode"] != "explicit-reference-only" or m["permissions"] != [] or
            not re.fullmatch("[0-9a-f]{40}", revision) or revision != m["commit"]):
        raise ValueError
    if git(repo, "rev-parse", "--is-bare-repository") != "true":
        raise ValueError
    if (git(repo, "cat-file", "-t", revision) != "commit" or
            git(repo, "rev-parse", "--verify", revision + "^{tree}") != m["tree"]):
        raise ValueError

    skills, quarantine = set(), set()
    for entry in git(repo, "ls-tree", "-rz", revision).rstrip("\0").split("\0"):
        header, path = entry.split("\t", 1)
        mode = header.split()[0]
        if mode not in ("100644", "100755"):
            raise ValueError
        if path.endswith("/SKILL.md"):
            pack, kind, name, _ = path.split("/")
            if kind != "skills" or not all(re.fullmatch("[a-z]+(-[a-z]+)*", x) for x in (pack, name)):
                raise ValueError
            skills.add(pack + ":" + name)
        if mode == "100755" or Path(path).suffix not in (".md", ".png", ".txt") and path not in (
                ".gitattributes", ".gitignore"):
            quarantine.add(path)
    roles = m["roles"]
    if type(roles) is not dict or not all(
            isinstance(role, str) and re.fullmatch("[a-z]+(-[a-z]+)*", role)
            and type(group) is list and group and all(type(skill) is str for skill in group)
            for role, group in roles.items()):
        raise ValueError
    assigned = [skill for group in roles.values() for skill in group]
    if (len(skills) != 39 or len(assigned) != 39 or set(assigned) != skills or
            sorted(quarantine) != m["quarantine"]):
        raise ValueError
    if selection:
        role, skill = selection
        if not isinstance(role, str) or skill not in roles.get(role, ()):
            raise ValueError
        pack, name = skill.split(":")
        path = f"{pack}/skills/{name}/SKILL.md"
        if path in quarantine:
            raise ValueError
        return f"{revision}:{path}"
    return "MATCH 39 references / no execution"


def main(args):
    try:
        repo, revision, *selection = args
        path = Path(__file__).with_name("manifest.json")
        manifest = json.loads(path.read_text(encoding="utf8"), object_pairs_hook=unique)
        print(verify(manifest, Path(repo).resolve(), revision, selection))
        return 0
    except (KeyError, ValueError, TypeError, AttributeError, OSError, subprocess.SubprocessError):
        print("BLOCK / review required")
        return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
