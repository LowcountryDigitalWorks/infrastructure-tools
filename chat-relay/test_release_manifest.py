"""Unit tests for release_manifest.py (deterministic SHA-256 manifest & safe tar)."""
from __future__ import annotations

import io
import json
import os
import tarfile
import tempfile
import unittest
from pathlib import Path

from release_manifest import (
    MANIFEST_SCHEMA,
    ManifestError,
    extract_tar_safely,
    generate_manifest,
    inspect_tar_archive,
    load_manifest_file,
    verify_manifest,
    write_manifest_file,
)


class TestReleaseManifest(unittest.TestCase):
    def _make_sample_tree(self, root: Path) -> None:
        (root / "sub").mkdir(parents=True, exist_ok=True)
        (root / "a.py").write_bytes(b"print('alpha')\n")
        (root / "sub" / "b.txt").write_bytes(b"beta\n")
        # Excluded artifacts should be ignored cleanly.
        pycache = root / "__pycache__"
        pycache.mkdir()
        (pycache / "a.cpython-311.pyc").write_bytes(b"\x00\x01")
        (root / "state.lock").write_bytes(b"")

    def test_generate_is_deterministic_and_verifies_clean(self) -> None:
        with tempfile.TemporaryDirectory() as td1, tempfile.TemporaryDirectory() as td2:
            r1, r2 = Path(td1) / "pkg", Path(td2) / "pkg"
            self._make_sample_tree(r1)
            self._make_sample_tree(r2)

            m1 = generate_manifest(r1)
            m2 = generate_manifest(r2)
            self.assertEqual(m1, m2)
            self.assertEqual(m1["schema"], MANIFEST_SCHEMA)
            self.assertEqual(m1["file_count"], 2)
            self.assertEqual(sorted(m1["files"].keys()), ["a.py", "sub/b.txt"])

            manifest_path = Path(td1) / "manifest.json"
            write_manifest_file(manifest_path, m1)
            loaded = load_manifest_file(manifest_path)
            report = verify_manifest(r1, loaded)
            self.assertTrue(report["ok"])
            self.assertEqual(report["missing"], [])
            self.assertEqual(report["modified"], [])
            self.assertEqual(report["unexpected"], [])
            self.assertEqual(report["symlinks"], [])

    def test_detects_missing_modified_extra_and_symlink(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "pkg"
            self._make_sample_tree(root)
            manifest = generate_manifest(root)

            # Modify one file, remove another, add an extra file.
            (root / "a.py").write_bytes(b"print('tampered')\n")
            (root / "sub" / "b.txt").unlink()
            (root / "extra.py").write_bytes(b"# unlisted\n")

            report = verify_manifest(root, manifest, strict_extra=True)
            self.assertFalse(report["ok"])
            self.assertEqual(report["modified"], ["a.py"])
            self.assertEqual(report["missing"], ["sub/b.txt"])
            self.assertEqual(report["unexpected"], ["extra.py"])

            # Symlink must be refused during generate and flagged during verify.
            if hasattr(os, "symlink"):
                os.symlink(root / "a.py", root / "link.py")
                report_sym = verify_manifest(root, manifest, strict_extra=False)
                self.assertFalse(report_sym["ok"])
                self.assertIn("link.py", report_sym["symlinks"])
                with self.assertRaises(ManifestError):
                    generate_manifest(root)

    def test_rejects_duplicate_json_keys_and_root_digest_mismatch(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "pkg"
            self._make_sample_tree(root)
            manifest = generate_manifest(root)
            manifest["manifest_sha256"] = "0" * 64
            with self.assertRaises(ManifestError):
                verify_manifest(root, manifest)

            dup_path = Path(td) / "dup.json"
            dup_path.write_text(
                '{"schema": "ldw-relay-release-manifest-v1", "schema": "x"}',
                encoding="utf-8",
            )
            with self.assertRaises(ManifestError):
                load_manifest_file(dup_path)

            good = generate_manifest(root)
            # Duplicate-free path check rejects traversal entries.
            bad_rel = dict(good)
            bad_rel["files"] = {"../escape.py": {"size": 1, "sha256": "a" * 64}}
            with self.assertRaises(ManifestError):
                verify_manifest(root, bad_rel)

    def test_safe_tar_blocks_traversal_and_symlinks(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tpath = Path(td) / "ok.tar"
            with tarfile.open(tpath, "w") as tf:
                payload = b"hello safe tar\n"
                info = tarfile.TarInfo(name="pkg/hello.txt")
                info.size = len(payload)
                tf.addfile(info, io.BytesIO(payload))
            dest = Path(td) / "out"
            res = extract_tar_safely(tpath, dest)
            self.assertTrue(res["ok"])
            self.assertEqual((dest / "pkg" / "hello.txt").read_bytes(), b"hello safe tar\n")

            bad_trav = Path(td) / "trav.tar"
            with tarfile.open(bad_trav, "w") as tf:
                info = tarfile.TarInfo(name="../evil.txt")
                info.size = 1
                tf.addfile(info, io.BytesIO(b"x"))
            with self.assertRaises(ManifestError):
                inspect_tar_archive(bad_trav)

            bad_sym = Path(td) / "sym.tar"
            with tarfile.open(bad_sym, "w") as tf:
                info = tarfile.TarInfo(name="pkg/slink")
                info.type = tarfile.SYMTYPE
                info.linkname = "/etc/passwd"
                tf.addfile(info)
            with self.assertRaises(ManifestError):
                inspect_tar_archive(bad_sym)

    def test_main_cli_roundtrip(self) -> None:
        from release_manifest import main

        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "pkg"
            self._make_sample_tree(root)
            out = Path(td) / "m.json"
            self.assertEqual(main(["generate", "--root", str(root), "--out", str(out)]), 0)
            self.assertEqual(main(["verify", "--root", str(root), "--manifest", str(out)]), 0)
            (root / "extra.txt").write_text("drift", encoding="utf-8")
            self.assertEqual(main(["verify", "--root", str(root), "--manifest", str(out)]), 1)
            self.assertEqual(
                main(["verify", "--root", str(root), "--manifest", str(out), "--allow-extra"]),
                0,
            )


    def test_cli_format_table_generate_and_verify(self) -> None:
        import io
        import release_manifest
        from contextlib import redirect_stdout

        with tempfile.TemporaryDirectory() as tmp:
            root_dir = Path(tmp) / "src"
            root_dir.mkdir(mode=0o700)
            (root_dir / "a.txt").write_text("hello", encoding="utf-8")
            mpath = Path(tmp) / "manifest.json"

            buf_g = io.StringIO()
            with redirect_stdout(buf_g):
                rc_g = release_manifest.main(
                    ["--format", "table", "generate", "--root", str(root_dir), "--out", str(mpath)]
                )
            self.assertEqual(rc_g, 0)
            self.assertIn("[OK]", buf_g.getvalue())
            self.assertIn("Root SHA-256", buf_g.getvalue())

            buf_v = io.StringIO()
            with redirect_stdout(buf_v):
                rc_v = release_manifest.main(
                    ["--format", "table", "verify", "--root", str(root_dir), "--manifest", str(mpath)]
                )
            self.assertEqual(rc_v, 0)
            self.assertIn("[OK]", buf_v.getvalue())
            self.assertIn("Expected", buf_v.getvalue())


    def test_broken_root_symlink_and_negative_tar_size_refused(self):
        import io
        import release_manifest
        with tempfile.TemporaryDirectory() as tmp:
            if os.name == "posix":
                broken = Path(tmp) / "broken_root"
                broken.symlink_to(Path(tmp) / "does_not_exist")
                with self.assertRaises(release_manifest.ManifestError) as ctx:
                    release_manifest.generate_manifest(broken)
                self.assertIn("symlink", str(ctx.exception).lower())

            # Validate negative tar member size is refused by _inspect_tarfile.
            fake_tar = Path(tmp) / "neg.tar"
            with tarfile.open(fake_tar, "w") as tf:
                info = tarfile.TarInfo("a.txt")
                info.size = 1
                tf.addfile(info, io.BytesIO(b"x"))
            with tarfile.open(fake_tar, "r") as tf:
                orig_getmembers = tf.getmembers
                def _neg_members():
                    ms = orig_getmembers()
                    ms[0].size = -1
                    return ms
                tf.getmembers = _neg_members
                with self.assertRaises(release_manifest.ManifestError) as ctx:
                    release_manifest._inspect_tarfile(tf)
                self.assertIn("Negative", str(ctx.exception))

if __name__ == "__main__":
    unittest.main()
