"""Unit tests for the Commander Windows bundle builder and manifest verifier."""
from __future__ import annotations

import json
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

WINDOWS = Path(__file__).resolve().parents[1]
REPO = WINDOWS.parents[1]
sys.path.insert(0, str(WINDOWS))

from bundle_builder import build_bundle  # noqa: E402
from manifest import (  # noqa: E402
    ManifestError,
    sha256_file,
    verify_bundle_sidecar,
    verify_manifest,
)
from smoke_stdio_mcp import run_smoke  # noqa: E402


class BundleBuilderTests(unittest.TestCase):
    def test_skip_wheels_bundle_is_reproducible_and_verified(self):
        with tempfile.TemporaryDirectory() as tmp:
            first = Path(tmp) / "a"
            second = Path(tmp) / "b"
            one = build_bundle(first, "0.1.0", skip_wheels=True)
            two = build_bundle(second, "0.1.0", skip_wheels=True)
            self.assertEqual(one["sha256"], two["sha256"])
            self.assertEqual(sha256_file(Path(one["zip"])), one["sha256"])
            verify_bundle_sidecar(Path(one["zip"]))
            extract = Path(tmp) / "extract"
            with zipfile.ZipFile(one["zip"]) as archive:
                archive.extractall(extract)
            root = extract if (extract / "manifest.json").is_file() else next(
                path for path in extract.iterdir() if path.is_dir()
            )
            manifest = verify_manifest(root)
            self.assertEqual(manifest["version"], "0.1.0")
            self.assertEqual(manifest["entrypoint"], "runtime/commander_stdio_mcp.py")
            self.assertTrue((root / "runtime" / "commander_stdio_mcp.py").is_file())
            self.assertTrue((root / "windows" / "scripts" / "Install-Commander.ps1").is_file())
            self.assertFalse(any(path.name.startswith("test_") for path in (root / "runtime").glob("*.py")))

    def test_tampered_runtime_fails_manifest(self):
        with tempfile.TemporaryDirectory() as tmp:
            built = build_bundle(Path(tmp) / "dist", "0.1.0", skip_wheels=True)
            extract = Path(tmp) / "extract"
            with zipfile.ZipFile(built["zip"]) as archive:
                archive.extractall(extract)
            root = extract if (extract / "manifest.json").is_file() else next(
                path for path in extract.iterdir() if path.is_dir()
            )
            target = root / "runtime" / "commander_stdio_mcp.py"
            target.write_bytes(target.read_bytes() + b"\n# tamper\n")
            with self.assertRaises(ManifestError) as raised:
                verify_manifest(root)
            self.assertIn("MANIFEST_", str(raised.exception))

    def test_sidecar_mismatch_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            built = build_bundle(Path(tmp) / "dist", "0.1.0", skip_wheels=True)
            sidecar = Path(built["sidecar"])
            sidecar.write_text("0" * 64 + "  commander-windows-0.1.0.zip\n", encoding="utf-8")
            with self.assertRaises(ManifestError) as raised:
                verify_bundle_sidecar(Path(built["zip"]))
            self.assertEqual(str(raised.exception), "BUNDLE_SHA256_MISMATCH")

    def test_manifest_lists_every_payload_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            built = build_bundle(Path(tmp) / "dist", "9.9.9", skip_wheels=True)
            sidecar_manifest = json.loads(Path(built["manifest"]).read_text(encoding="utf-8"))
            paths = [item["path"] for item in sidecar_manifest["files"]]
            self.assertIn("bundle.json", paths)
            self.assertIn("runtime/requirements.txt", paths)
            self.assertIn("windows/smoke_stdio_mcp.py", paths)
            self.assertNotIn("manifest.json", paths)
            self.assertEqual(sidecar_manifest["version"], "9.9.9")

    def test_stdio_smoke_against_prototype_entrypoint(self):
        entry = REPO / "commander" / "prototype" / "commander_stdio_mcp.py"
        result = run_smoke(Path(sys.executable), entry)
        self.assertTrue(result["ok"])
        self.assertEqual(result["status"]["scope"], "LOCAL_SYNTHETIC_ONLY")
        self.assertFalse(result["status"]["privileged"])


if __name__ == "__main__":
    unittest.main()
