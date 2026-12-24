"""Actual fresh-only CLI subprocess contract on disposable Linux paths.

These tests require the three reviewed storage/CLI changes; they do not
start a target, contact a hub, or operate on an existing installation.
"""
from __future__ import annotations

import concurrent.futures
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import unittest

PACKAGE_ROOT = Path(__file__).resolve().parents[1]


@unittest.skipUnless(sys.platform.startswith("linux") and os.geteuid() != 0,
                     "native nonroot Linux private-directory test")
class FreshBundleCLI(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="deskpilot-cli-fixture-")
        self.addCleanup(self.temp.cleanup)
        self.parent = Path(self.temp.name)
        if os.name != "nt":
            os.chmod(self.parent, 0o700)
        self.target = self.parent / "fixture target"

    def invoke(self, target=None, sandbox=None, token=None):
        target = self.target if target is None else target
        sandbox = target / "sandbox" if sandbox is None else sandbox
        token = target / "token" if token is None else token
        env = {"HOME": str(self.parent), "PATH": os.defpath,
               "PYTHONPATH": str(PACKAGE_ROOT), "PYTHONDONTWRITEBYTECODE": "1"}
        result = subprocess.run(
            [sys.executable, "-m", "deskpilot_hub.cli", "init-target",
             "--fresh-bundle", "--config-dir", str(target), "--sandbox-dir",
             str(sandbox), "--token-out", str(token)],
            cwd=PACKAGE_ROOT, env=env, capture_output=True, text=True,
            timeout=25, check=False,
        )
        return result

    def assert_success(self, result):
        self.assertEqual(result.returncode, 0, "fresh CLI returned nonzero")
        self.assertEqual(result.stderr, "")
        self.assertEqual(len(result.stdout.strip().splitlines()), 1)
        self.assertEqual(json.loads(result.stdout), {
            "state": "TARGET_INITIALIZED",
            "config_dir": str(self.target),
            "sandbox_dir": str(self.target / "sandbox"),
            "token_file": str(self.target / "token"),
        })

    def assert_refusal(self, result, code):
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stdout, "")
        self.assertEqual(len(result.stderr.strip().splitlines()), 1)
        self.assertEqual(json.loads(result.stderr)["error"], code)

    def snapshot(self):
        return {p.name: (stat.S_IMODE(p.stat().st_mode), p.stat().st_ino,
                         None if p.is_dir() else hashlib.sha256(p.read_bytes()).hexdigest())
                for p in self.target.iterdir()}

    def assert_complete(self):
        self.assertEqual({p.name for p in self.target.iterdir()},
                         {"sandbox", "target.json", "token"})
        for p in (self.target, self.target / "sandbox"):
            self.assertTrue(p.is_dir())
            self.assertEqual(stat.S_IMODE(p.stat().st_mode), 0o700)
        for p in (self.target / "token", self.target / "target.json"):
            self.assertTrue(p.is_file())
            self.assertEqual(stat.S_IMODE(p.stat().st_mode), 0o600)
        self.assertGreater((self.target / "token").stat().st_size, 0)
        self.assertEqual(json.loads((self.target / "target.json").read_text()),
                         {"sandbox_dir": str(self.target / "sandbox"),
                          "token_file": str(self.target / "token")})
        self.assertEqual({p.name for p in self.parent.iterdir()}, {self.target.name})

    def test_fresh_real_command_and_reentry(self):
        result = self.invoke()
        self.assert_success(result)
        self.assert_complete()
        snapshot = self.snapshot()
        self.assert_refusal(self.invoke(), "TARGET_ALREADY_EXISTS")
        self.assertEqual(self.snapshot(), snapshot)
        self.assert_complete()

    def test_empty_occupied_target_not_replaced(self):
        self.target.mkdir(mode=0o700)
        identity = self.target.stat().st_ino
        self.assert_refusal(self.invoke(), "TARGET_ALREADY_EXISTS")
        self.assertEqual(list(self.target.iterdir()), [])
        self.assertEqual(self.target.stat().st_ino, identity)
        self.assertEqual({p.name for p in self.parent.iterdir()}, {self.target.name})

    def test_split_layout_refused(self):
        self.assert_refusal(self.invoke(sandbox=self.parent / "other sandbox"),
                            "TARGET_SETUP_REFUSED")
        self.assertEqual(list(self.parent.iterdir()), [])

    def test_missing_parent_not_created(self):
        missing = self.parent / "missing" / "target"
        self.assert_refusal(self.invoke(target=missing), "TARGET_SETUP_REFUSED")
        self.assertEqual(list(self.parent.iterdir()), [])

    def test_nonprivate_parent_refused(self):
        self.parent.chmod(0o755)
        try:
            self.assert_refusal(self.invoke(), "TARGET_SETUP_REFUSED")
            self.assertEqual(list(self.parent.iterdir()), [])
        finally:
            self.parent.chmod(0o700)

    def test_concurrent_fixture_initialization(self):
        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            results = [f.result() for f in (pool.submit(self.invoke), pool.submit(self.invoke))]
        self.assertEqual(sorted(r.returncode for r in results), [0, 1])
        self.assert_success(next(r for r in results if r.returncode == 0))
        self.assert_refusal(next(r for r in results if r.returncode == 1),
                            "TARGET_ALREADY_EXISTS")
        self.assert_complete()


if __name__ == "__main__":
    unittest.main()