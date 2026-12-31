"""Offline tests using a disposable, entirely fictional bare repository."""
import json
import subprocess
import tempfile
import unittest
from pathlib import Path

from check import unique, verify


class Catalog(unittest.TestCase):
    def test_published_counts(self):
        root = Path(__file__).parent
        manifest = json.loads((root / "manifest.json").read_text(encoding="utf8"), object_pairs_hook=unique)
        roles = manifest["roles"]
        assigned = [skill for skills in roles.values() for skill in skills]
        self.assertEqual((len(roles), len(assigned), len(set(assigned))), (13, 39, 39))
        self.assertIn(f"across {len(roles)} roles", (root / "README.md").read_text(encoding="utf8"))
        self.assertEqual(len(set(manifest["quarantine"])), 78)
        self.assertEqual(manifest["commit"], "4ab262f89183eb571e04ed7e46df9a743639fe8c")
        self.assertEqual(manifest["tree"], "3d056841d8c20b16a61d85a94144c50caf9e956a")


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
        self.build(obj, tree, blob, "100644")
        self.executable = lambda: self.build(obj, tree, blob, "100755")

    def build(self, obj, tree, blob, mode):
        leaf = tree(f"{mode} blob {blob}\tSKILL.md\n")
        normal = tree(f"100644 blob {blob}\tSKILL.md\n")
        names = ["skill-" + chr(97 + i // 26) + chr(97 + i % 26) for i in range(39)]
        skills = tree("".join(f"040000 tree {leaf if i == 0 else normal}\t{name}\n"
                              for i, name in enumerate(names)))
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

    def test_quarantined_skill_is_never_selectable(self):
        self.executable()
        self.m["quarantine"].insert(0, "fiction/skills/skill-aa/SKILL.md")
        self.assertIn("MATCH", verify(self.m, self.repo, self.rev))
        self.assertRaises(ValueError, verify, self.m, self.repo, self.rev, ["qa", "fiction:skill-aa"])
        self.assertIn("/skill-ab/", verify(self.m, self.repo, self.rev, ["qa", "fiction:skill-ab"]))

    def test_malformed_roles(self):
        group = self.m["roles"]["qa"]
        for roles in ({"": group}, {"QA ": group}, {"qa": dict.fromkeys(group)},
                      {"qa": group, "empty": []}, {"qa": group, "other": group[:1]},
                      {"qa": [None] + group[1:]}, [], None):
            self.assertRaises(ValueError, verify, dict(self.m, roles=roles), self.repo, self.rev)
        self.assertRaises(ValueError, json.loads, '{"qa":[],"qa":[]}', object_pairs_hook=unique)
        self.assertRaises(ValueError, verify, self.m, self.repo, self.rev, ["other", group[0]])
        self.assertRaises(ValueError, verify, self.m, self.repo, "main")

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
