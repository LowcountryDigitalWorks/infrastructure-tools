"""Unit tests for POSIX O_NOFOLLOW + dir_fd safe-open helper."""
from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path

from posix_open_safe import open_safe_relative, supports_posix_nofollow
from relay import RelayError


@unittest.skipUnless(supports_posix_nofollow(), "POSIX O_NOFOLLOW + dir_fd required")
class PosixOpenSafeTests(unittest.TestCase):
    def test_reads_regular_private_file_and_refuses_escape_and_symlink(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp) / "root"
            base.mkdir(mode=0o700)
            sub = base / "sub"
            sub.mkdir(mode=0o700)
            data_file = sub / "item.txt"
            data_file.write_text("ok-synthetic", encoding="utf-8")
            os.chmod(data_file, 0o600)

            fd = open_safe_relative(base, "sub/item.txt", flags=os.O_RDONLY)
            try:
                content = os.read(fd, 64).decode("utf-8")
            finally:
                os.close(fd)
            self.assertEqual(content, "ok-synthetic")

            # Leaf symlink refused
            leaf_link = sub / "link.txt"
            leaf_link.symlink_to(data_file)
            with self.assertRaises(RelayError) as ctx_leaf:
                open_safe_relative(base, "sub/link.txt")
            self.assertEqual(ctx_leaf.exception.code, "SYMLINK_REFUSED")

            # Parent symlink refused
            dir_link = base / "dir_link"
            dir_link.symlink_to(sub)
            with self.assertRaises(RelayError) as ctx_dir:
                open_safe_relative(base, "dir_link/item.txt")
            self.assertEqual(ctx_dir.exception.code, "SYMLINK_REFUSED")

            # Path traversal refused
            with self.assertRaises(RelayError) as ctx_esc:
                open_safe_relative(base, "../escape.txt")
            self.assertEqual(ctx_esc.exception.code, "PATH_ESCAPE_REFUSED")

            # Group/other readable file refused when require_private_mode=True
            wide_file = sub / "wide.txt"
            wide_file.write_text("wide", encoding="utf-8")
            os.chmod(wide_file, 0o644)
            with self.assertRaises(RelayError) as ctx_mode:
                open_safe_relative(base, "sub/wide.txt", require_private_mode=True)
            self.assertEqual(ctx_mode.exception.code, "WIDENED_PERMISSIONS_REFUSED")

            # Succeeds if caller explicitly disables private mode check
            fd2 = open_safe_relative(base, "sub/wide.txt", require_private_mode=False)
            os.close(fd2)



class AtomicWriteBytesTests(unittest.TestCase):
    def test_atomic_write_and_overwrite_permissions(self) -> None:
        import stat
        from posix_open_safe import atomic_write_bytes, fsync_directory

        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            target = base / "state.json"
            atomic_write_bytes(target, b'{"seq":1}\n', mode=0o600)
            self.assertEqual(target.read_bytes(), b'{"seq":1}\n')
            if os.name == "posix":
                self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o600)
            atomic_write_bytes(target, b'{"seq":2}\n', mode=0o644)
            self.assertEqual(target.read_bytes(), b'{"seq":2}\n')
            if os.name == "posix":
                self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o644)
                self.assertTrue(fsync_directory(base))

    @unittest.skipUnless(os.name == "posix", "POSIX symlink test")
    def test_atomic_write_refuses_symlink_target(self) -> None:
        from posix_open_safe import atomic_write_bytes

        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            victim = base / "victim.txt"
            victim.write_bytes(b"keep-me")
            link = base / "signal.json"
            link.symlink_to(victim)
            with self.assertRaises(RelayError) as ctx:
                atomic_write_bytes(link, b"overwrite", mode=0o644)
            self.assertEqual(ctx.exception.status, 403)
            self.assertEqual(victim.read_bytes(), b"keep-me")

    def test_advisory_file_lock_rejects_nonfinite_timing(self):
        import math
        from posix_open_safe import advisory_file_lock
        with tempfile.TemporaryDirectory() as tmp:
            lp = Path(tmp) / "t.lock"
            for bad_timeout in (math.nan, math.inf, -math.inf):
                with self.assertRaises(RelayError) as ctx:
                    with advisory_file_lock(lp, timeout_s=bad_timeout):
                        pass
                self.assertEqual(ctx.exception.code, "INVALID_LOCK_TIMEOUT")
            for bad_poll in (math.nan, math.inf, -math.inf):
                with self.assertRaises(RelayError) as ctx:
                    with advisory_file_lock(lp, poll_interval_s=bad_poll):
                        pass
                self.assertEqual(ctx.exception.code, "INVALID_LOCK_POLL_INTERVAL")

if __name__ == "__main__":
    unittest.main()


class TestAdvisoryFileLockReleaseP(unittest.TestCase):
    def test_advisory_lock_no_trunc_and_mutual_exclusion(self):
        import os
        import stat
        import tempfile
        from pathlib import Path
        from posix_open_safe import advisory_file_lock

        if os.name != "posix":
            self.skipTest("POSIX flock test")
        with tempfile.TemporaryDirectory() as tmp:
            lock_file = Path(tmp) / "relay.lock"
            lock_file.write_bytes(b"keep-me")
            with advisory_file_lock(lock_file, timeout_s=0.5) as info:
                self.assertTrue(info["locked"])
                self.assertEqual(info["backend"], "fcntl.flock")
                # Must never truncate pre-existing lockfile content
                self.assertEqual(lock_file.read_bytes(), b"keep-me")
                self.assertEqual(stat.S_IMODE(os.lstat(lock_file).st_mode), 0o600)
                # Second exclusive lock attempt must time out with 423
                with self.assertRaises(RelayError) as ctx:
                    with advisory_file_lock(lock_file, timeout_s=0.05, poll_interval_s=0.01):
                        pass
                self.assertEqual(ctx.exception.status, 423)
            # Lockfile retained after release (no unlink race)
            self.assertTrue(lock_file.exists())

    def test_advisory_lock_refuses_symlink(self):
        import os
        import tempfile
        from pathlib import Path
        from posix_open_safe import advisory_file_lock

        if os.name != "posix":
            self.skipTest("POSIX symlink test")
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "real.txt"
            target.write_text("victim", encoding="ascii")
            link = Path(tmp) / "evil.lock"
            link.symlink_to(target)
            with self.assertRaises(RelayError) as ctx:
                with advisory_file_lock(link):
                    pass
            self.assertEqual(ctx.exception.code, "SYMLINK_REFUSED")
            self.assertEqual(target.read_text(encoding="ascii"), "victim")
