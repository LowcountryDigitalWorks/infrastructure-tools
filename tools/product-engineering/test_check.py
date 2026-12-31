"""Offline tests using a disposable, entirely fictional bare repository."""
import subprocess
import tempfile
import unittest
from pathlib import Path

from check import verify


class TestPin(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.repo = Path(tmp.name) / "fiction.git"
        subprocess.run(["git", "init", "-q", "--bare", self.repo], check=True)
        # Assemble trees via Git plumbing. No checkout, hooks or executable fixtures.
        def obj(*args, raw=b""):
            return subprocess.check_output(
                ["git", "--git-dir", self.repo, *args], input=raw).decode().strip()
        blob = obj("hash-object", "-w", "--stdin", raw=b"fixture")
        def tree(entries):
            return obj("mktree", raw=entries.encode())
        leaf = tree(f"100644 blob {blob}\tSKILL.md\n")
        names = ["skill-" + chr(97 + i // 26) + chr(97 + i % 26) for i in range(39)]
        skills = tree("".join(f"040000 tree {leaf}\t{name}\n" for name in names))
        pack = tree(f"040000 tree {skills}\tskills\n")
        root = tree(f"040000 tree {pack}\tfiction\n100644 blob {blob}\ttool.py\n")
        self.rev = obj("-c", "user.name=Fixture", "-c", "user.email=test@example.invalid",
                       "commit-tree", root, "-m", "fixture")
        self.m = dict(schema="ldw.product-engineering.v1", mode="explicit-reference-only",
                      upstream="https://github.com/phuryn/product-engineering", permissions=[],
                      commit=self.rev, tree=root, quarantine=["tool.py"],
                      roles={"qa": ["fiction:" + n for n in names]})

    def test_select(self):
        self.assertIn("/skill-aa/SKILL.md", verify(self.m, self.repo, self.rev, ["qa", "fiction:skill-aa"]))
        self.assertRaises(ValueError, verify, self.m, self.repo, self.rev, ["qa", "fiction:unknown"])

    def test_pin_and_privilege_drift(self):
        for key, value in [("permissions", ["execute"]), ("mode", "auto"), ("tree", "a"*40),
                           ("commit", "b"*40), ("quarantine", [])]:
            with self.subTest(key=key):
                self.assertRaises(ValueError, verify, {**self.m, key: value}, self.repo, self.rev)

    def test_missing_or_duplicate(self):
        self.m["roles"]["qa"].pop()
        self.assertRaises(ValueError, verify, self.m, self.repo, self.rev)
        self.m["roles"]["qa"].append("fiction:skill-aa")
        self.assertRaises(ValueError, verify, self.m, self.repo, self.rev)


if __name__ == "__main__":
    unittest.main()
