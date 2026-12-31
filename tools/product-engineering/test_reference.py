"""Fictional compatibility cases. Never read or execute an upstream body."""
import json
import unittest
from unittest.mock import patch

import reference
import test_check


class Reference(unittest.TestCase):
    def setUp(self):
        self.fixture = test_check.TestPin()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.policy = dict(schema="ldw.reference.v1", authority={"qa": "Synthetic evidence only."},
                           guidance={"fiction:skill-aa": "Compare expected outputs.",
                                     "fiction:skill-ab": "UNREQUESTED"})
        self.args = [self.fixture.repo, self.fixture.rev, "qa", "fiction:skill-aa"]

    def test_pinned_guidance(self):
        manifest, policy = reference.load()
        self.assertEqual(len(policy["guidance"]), 39)
        self.assertEqual(len(policy["authority"]), len(manifest["roles"]))

    def test_only_requested_card(self):
        calls = []
        real = reference.subprocess.check_output

        def capture(cmd, **kw):
            calls.append(cmd)
            return real(cmd, **kw)

        with patch.object(reference, "load", return_value=(self.fixture.m, self.policy)), \
                patch.object(reference.subprocess, "check_output", side_effect=capture):
            data = reference.select(*self.args, "local-json")
            text = reference.select(*self.args, "work-text")
        self.assertEqual(json.loads(data)["skill"], self.args[-1])
        for output in (text, data):
            self.assertIn("Compare expected outputs.", output)
            self.assertIn("Synthetic evidence only.", output)
            for absent in ("UNREQUESTED", "skill-ab", "tool.py", "fixture\n"):
                self.assertNotIn(absent, output)
        self.assertTrue(calls)
        for cmd in calls:
            self.assertEqual(cmd[0], "git")
            self.assertIn(cmd[5], ("rev-parse", "cat-file", "ls-tree"))
            if cmd[5] == "cat-file":
                self.assertEqual(cmd[6], "-t")

    def test_wrong_role_revision_surface(self):
        with patch.object(reference, "load", return_value=(self.fixture.m, self.policy)):
            for index, value in ((2, "other"), (1, "a"*40), (3, "*")):
                args = self.args.copy()
                args[index] = value
                self.assertRaises(ValueError, reference.select, *args, "local-json")
            for surface in ("rerun", "grokbot", "native", "install"):
                self.assertRaises(ValueError, reference.select, *self.args, surface)

    def test_quarantine_at_adapter_boundary(self):
        self.fixture.executable()
        self.fixture.m["quarantine"].insert(0, "fiction/skills/skill-aa/SKILL.md")
        self.args[1] = self.fixture.rev
        with patch.object(reference, "load", return_value=(self.fixture.m, self.policy)):
            self.assertRaises(ValueError, reference.select, *self.args, "work-text")


if __name__ == "__main__":
    unittest.main()
