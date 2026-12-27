"""Deterministic private-write publication tests against inert scratch files."""
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase, main
from unittest.mock import patch

from deskpilot_hub import crypto_util as storage


class _Ops:
    """Inject a single storage operation without patching process-global os."""

    def __init__(self, **overrides):
        self.overrides = overrides

    def __getattr__(self, name):
        if name in self.overrides:
            return self.overrides[name]
        return getattr(_NATIVE, name)


_NATIVE = storage.os
OLD = b"fictional previous bytes\n"
NEW = b"fictional replacement bytes\n"


class PrivateWriteCommitTests(TestCase):
    def setUp(self):
        self.scratch = TemporaryDirectory()
        self.addCleanup(self.scratch.cleanup)
        self.dir = Path(self.scratch.name) / "private-fixture"
        storage.chmod_private_dir(self.dir)
        storage._path_is_private(self.dir)
        self.dest = self.dir / "fixture-record"
        storage.write_private_file(self.dest, OLD)

    def assert_old(self):
        self.assertEqual(self.dest.read_bytes(), OLD)
        self.assertEqual({p.name for p in self.dir.iterdir()}, {self.dest.name})
        storage.require_private_file(self.dest)

    def test_completed_replacement_is_private(self):
        storage.write_private_file(self.dest, NEW)
        self.assertEqual(self.dest.read_bytes(), NEW)
        storage.require_private_file(self.dest)

    def test_first_creation_is_private(self):
        new_path = self.dir / "fictional-first-record"
        storage.write_private_file(new_path, "sample")
        self.assertEqual(new_path.read_bytes(), b"sample")
        storage.require_private_file(new_path)

    def test_partial_writes_are_completed_before_replace(self):
        lengths = []

        def short_write(fd, data):
            lengths.append(len(data))
            return _NATIVE.write(fd, data[:3])

        with patch.object(storage, "os", _Ops(write=short_write)):
            storage.write_private_file(self.dest, NEW)
        self.assertGreater(len(lengths), 1)
        self.assertGreater(lengths[0], lengths[-1])
        self.assertEqual(self.dest.read_bytes(), NEW)
        storage.require_private_file(self.dest)

    def test_zero_progress_preserves_old_bytes(self):
        def stalled_write(fd, data):
            return 0

        with patch.object(storage, "os", _Ops(write=stalled_write)):
            with self.assertRaisesRegex(OSError, "PRIVATE_FILE_WRITE_INCOMPLETE"):
                storage.write_private_file(self.dest, NEW)
        self.assert_old()

    def test_write_failure_after_one_short_write_preserves_old_bytes(self):
        writes = 0

        def fail_second(fd, data):
            nonlocal writes
            writes += 1
            if writes > 1:
                raise OSError("fixture write refused")
            return _NATIVE.write(fd, data[:2])

        with patch.object(storage, "os", _Ops(write=fail_second)):
            with self.assertRaisesRegex(OSError, "fixture write refused"):
                storage.write_private_file(self.dest, NEW)
        self.assertEqual(writes, 2)
        self.assert_old()

    def test_flush_failure_preserves_old_bytes(self):
        def fail_flush(_fd):
            raise OSError("fixture flush refused")

        with patch.object(storage, "os", _Ops(fsync=fail_flush)):
            with self.assertRaisesRegex(OSError, "fixture flush refused"):
                storage.write_private_file(self.dest, NEW)
        self.assert_old()

    def test_replace_refusal_preserves_old_bytes(self):
        def fail_replace(_stage, _dest):
            raise PermissionError("fixture replace refused")

        with patch.object(storage, "os", _Ops(replace=fail_replace)):
            with self.assertRaisesRegex(PermissionError, "fixture replace refused"):
                storage.write_private_file(self.dest, NEW)
        self.assert_old()

    def test_unverified_stage_refuses_before_first_write(self):
        calls = []
        real_require = storage.require_private_file

        def fail_stage(path):
            if path == self.dest:
                return real_require(path)
            raise PermissionError("fixture stage protection unconfirmed")

        def record_write(fd, data):
            calls.append(len(data))
            return _NATIVE.write(fd, data)

        with patch.object(storage, "require_private_file", fail_stage), patch.object(
            storage, "os", _Ops(write=record_write)
        ):
            with self.assertRaisesRegex(PermissionError, "fixture stage protection unconfirmed"):
                storage.write_private_file(self.dest, NEW)
        self.assertEqual(calls, [])
        self.assert_old()

    def test_actual_stage_is_private_before_first_write(self):
        writes = []

        def observe_write(fd, data):
            paths = [p for p in self.dir.iterdir() if p != self.dest]
            self.assertEqual(len(paths), 1)
            storage.require_private_file(paths[0])
            self.assertEqual(paths[0].stat().st_size, 0)
            self.assertEqual(self.dest.read_bytes(), OLD)
            writes.append(len(data))
            return _NATIVE.write(fd, data)

        with patch.object(storage, "os", _Ops(write=observe_write)):
            storage.write_private_file(self.dest, NEW)
        self.assertEqual(writes, [len(NEW)])
        self.assertEqual(self.dest.read_bytes(), NEW)

    def test_no_policy_change_after_publication(self):
        calls = []

        def mark_replace(stage, destination):
            storage.require_private_file(stage)
            self.assertEqual(stage.read_bytes(), NEW)
            self.assertEqual(destination.read_bytes(), OLD)
            calls.append("publish")
            return _NATIVE.replace(stage, destination)

        def before_metadata(*args):
            self.assertNotIn("publish", calls, "No metadata operation may follow publication")
            calls.append("metadata")
            return original_metadata(*args)

        if _NATIVE.name == "nt":
            original_metadata = storage._windows_owner_only_acl
            metadata = patch.object(storage, "_windows_owner_only_acl", before_metadata)
            operations = patch.object(storage, "os", _Ops(replace=mark_replace))
        else:
            original_metadata = _NATIVE.fchmod
            metadata = patch.object(storage, "os", _Ops(replace=mark_replace, fchmod=before_metadata))
            from contextlib import nullcontext

            operations = nullcontext()
        with metadata, operations:
            storage.write_private_file(self.dest, NEW)
        self.assertEqual(calls, ["metadata", "publish"])
        storage.require_private_file(self.dest)

    def test_parent_is_revalidated_after_native_creation(self):
        destination = self.dir / "private-child" / "fixture"
        storage.write_private_file(destination, NEW)
        self.assertTrue(storage._path_is_private(destination.parent))
        storage.require_private_file(destination)


if __name__ == "__main__":
    main(verbosity=2)