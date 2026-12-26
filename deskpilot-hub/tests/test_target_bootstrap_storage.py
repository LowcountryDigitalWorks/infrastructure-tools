"""Filesystem-only bootstrap checks; never serve a target."""
import errno
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from deskpilot_hub import target_bootstrap_storage as bundle
from deskpilot_hub.crypto_util import _path_is_private, chmod_private_dir


class BundleTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.parent = Path(self.temp.name) / "fixture"
        chmod_private_dir(self.parent)
        self.root = self.parent / "target"

    def call(self, sandbox=None, token=None):
        return bundle.create_target_bundle(
            self.root, sandbox or self.root / "sandbox", token or self.root / "token", "SYNTHETIC\n"
        )

    def test_native_rename_publishes_full_private_bundle(self):
        rename = bundle._commit_directory

        def capture(stage, destination):
            self.assertFalse(destination.exists())
            self.assertEqual({p.name for p in stage.iterdir()}, {"sandbox", "token", "target.json"})
            rename(stage, destination)

        with patch.object(bundle, "_commit_directory", side_effect=capture):
            result = self.call()
        self.assertEqual(self.snapshot(), {"sandbox", "token", "target.json"})
        self.assertEqual(
            json.loads((self.root / "target.json").read_bytes()),
            {k: result[k] for k in ("sandbox_dir", "token_file")},
        )
        self.assertEqual((self.root / "token").read_bytes(), b"SYNTHETIC\n")
        for path in (self.root, *self.root.iterdir()):
            self.assertTrue(_path_is_private(path))
        self.assertEqual(list(self.parent.iterdir()), [self.root])

    def snapshot(self):
        return {p.name for p in self.root.iterdir()}

    def test_refuses_occupied_empty_even_before_staging(self):
        self.root.mkdir()
        identity = self.root.stat()
        with patch.object(bundle, "chmod_private_dir") as harden:
            with self.assertRaises(FileExistsError):
                self.call()
        harden.assert_not_called()
        self.assertEqual(self.snapshot(), set())
        later = self.root.stat()
        for name in ("st_dev", "st_ino", "st_mode", "st_mtime_ns"):
            self.assertEqual(getattr(later, name), getattr(identity, name))

    def test_existing_bundle_content_preserved(self):
        self.call()
        old = {p.name: p.read_bytes() for p in self.root.iterdir() if p.is_file()}
        with self.assertRaises(FileExistsError):
            self.call()
        self.assertEqual(old, {p.name: p.read_bytes() for p in self.root.iterdir() if p.is_file()})

    def test_native_late_empty_destination_is_not_replaced(self):
        rename = bundle._commit_directory

        def late(stage, target):
            target.mkdir()
            rename(stage, target)

        with patch.object(bundle, "_commit_directory", side_effect=late):
            with self.assertRaises(FileExistsError):
                self.call()
        self.assertEqual(self.snapshot(), set())
        self.assertEqual(list(self.parent.iterdir()), [self.root])

    def test_metadata_error_does_not_publish_first_file(self):
        write = bundle.write_private_file

        def fail_metadata(path, data):
            if path.name == "target.json":
                raise OSError("synthetic fixture write refusal")
            write(path, data)

        with patch.object(bundle, "write_private_file", side_effect=fail_metadata):
            with self.assertRaises(OSError):
                self.call()
        self.assertEqual(list(self.parent.iterdir()), [])

    def test_split_path_refused_without_writes(self):
        with self.assertRaises(ValueError):
            self.call(token=self.parent / "elsewhere")
        self.assertEqual(list(self.parent.iterdir()), [])

    def test_nonprivate_parent_refused_without_mutation(self):
        with patch.object(bundle, "_path_is_private", return_value=False):
            with self.assertRaises(PermissionError):
                self.call()
        self.assertEqual(list(self.parent.iterdir()), [])

    def test_unsupported_commit_refuses_without_fallback(self):
        with patch.object(bundle, "_commit_directory", side_effect=OSError(errno.ENOTSUP, "fixture")):
            with self.assertRaises(OSError) as raised:
                self.call()
        self.assertEqual(raised.exception.errno, errno.ENOTSUP)
        self.assertEqual(list(self.parent.iterdir()), [])

    def test_postpublication_flush_error_reports_hold(self):
        def flush(path):
            if path == self.parent:
                raise OSError("synthetic flush refusal")

        with patch.object(bundle, "_sync_linux_dir", side_effect=flush):
            with self.assertRaises(bundle.CommitUnconfirmed):
                self.call()
        self.assertEqual(self.snapshot(), {"sandbox", "token", "target.json"})
        with self.assertRaises(FileExistsError):
            self.call()


if __name__ == "__main__":
    unittest.main()