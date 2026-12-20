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


if __name__ == "__main__":
    unittest.main()
