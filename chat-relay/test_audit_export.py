"""Unit tests for SHA-256-verified audit-receipt bundle exporter."""
from __future__ import annotations

import copy
import unittest

from audit_export import (
    AuditSection,
    dumps_audit_bundle,
    export_audit_bundle,
    verify_audit_bundle,
)
from dead_letter import DeadLetterQueue
from durable_mailbox import STATUS_NOTICE, DurableRefused
from relay import RelayError
from snapshot_witness import MonotonicSnapshotWitness, WitnessCheckpoint, digest_state_mac


class AuditExportTests(unittest.TestCase):
    def test_export_and_verify_bundle_with_witness(self) -> None:
        secret = b"synthetic-audit-secret-0001"
        dlq = DeadLetterQueue(master_secret=secret)
        dlq.record_failure("msg-1", "gemini", "timeout")
        snap = dlq.snapshot()
        mac = dlq.seal_snapshot(snap)

        witness = MonotonicSnapshotWitness()
        cp = WitnessCheckpoint(
            epoch=1, seq=1, state_mac_digest=digest_state_mac(mac), wall_high_ms=1000
        )
        witness.commit(None, cp)

        bundle = export_audit_bundle(
            bundle_id="audit-20261220-01",
            repo_commit="35bff20ff988594933c535e31f9111d2244dd66b",
            sections=[
                AuditSection(
                    name="dead_letter",
                    snapshot=snap,
                    mac=mac,
                    verifier=dlq.verify_snapshot,
                )
            ],
            witness=witness,
            expected_witness_checkpoint=cp,
            extra_metadata={"note": "synthetic reconciliation"},
            forbidden_secrets=("synthetic-audit-secret-0001",),
        )
        verify_audit_bundle(bundle)
        self.assertEqual(bundle["payload"]["delivery_status"], STATUS_NOTICE)
        self.assertTrue(bundle["payload"]["witness"]["present"])
        text = dumps_audit_bundle(bundle)
        self.assertNotIn("synthetic-audit-secret-0001", text)
        self.assertNotIn(mac, text)  # only SHA-256 of MAC is stored

        tampered = copy.deepcopy(bundle)
        tampered["payload"]["metadata"]["note"] = "altered"
        with self.assertRaises(DurableRefused):
            verify_audit_bundle(tampered)

    def test_bad_seal_and_secret_leak_refused(self) -> None:
        dlq = DeadLetterQueue(master_secret=b"audit-secret-2")
        snap = dlq.snapshot()
        with self.assertRaises(DurableRefused):
            export_audit_bundle(
                bundle_id="audit-bad-mac",
                repo_commit="35bff20ff988594933c535e31f9111d2244dd66b",
                sections=[
                    AuditSection(
                        name="dead_letter",
                        snapshot=snap,
                        mac="deadbeef",
                        verifier=dlq.verify_snapshot,
                    )
                ],
            )

        good_mac = dlq.seal_snapshot(snap)
        with self.assertRaises(RelayError) as ctx:
            export_audit_bundle(
                bundle_id="audit-leak",
                repo_commit="35bff20ff988594933c535e31f9111d2244dd66b",
                sections=[
                    AuditSection(
                        name="dead_letter",
                        snapshot=snap,
                        mac=good_mac,
                        verifier=dlq.verify_snapshot,
                    )
                ],
                extra_metadata={"leak": "Bearer supersecret"},
            )
        self.assertEqual(ctx.exception.code, "SECRET_LEAK_REFUSED")


    def test_verify_audit_bundle_file_refuses_symlink_and_non_ascii(self):
        import os
        import tempfile
        from pathlib import Path
        from audit_export import verify_audit_bundle_file
        from relay import RelayError

        with tempfile.TemporaryDirectory() as tmp:
            missing = Path(tmp) / "missing.json"
            with self.assertRaises(RelayError) as ctx:
                verify_audit_bundle_file(missing)
            self.assertEqual(ctx.exception.status, 404)

            non_ascii = Path(tmp) / "bad.json"
            non_ascii.write_bytes(b"\xff\xfe")
            with self.assertRaises(DurableRefused):
                verify_audit_bundle_file(non_ascii)

            bad_json = Path(tmp) / "bad_json.json"
            bad_json.write_text("{not-json", encoding="ascii")
            with self.assertRaises(DurableRefused):
                verify_audit_bundle_file(bad_json)

            if os.name == "posix":
                real_f = Path(tmp) / "real.json"
                real_f.write_text("{}", encoding="ascii")
                link = Path(tmp) / "link.json"
                link.symlink_to(real_f)
                with self.assertRaises(RelayError) as ctx:
                    verify_audit_bundle_file(link)
                self.assertEqual(ctx.exception.status, 403)
                self.assertEqual(ctx.exception.code, "SYMLINK_OR_NON_REGULAR_BUNDLE_REFUSED")

if __name__ == "__main__":
    unittest.main()


class TestAuditBundleFileReleaseP(unittest.TestCase):
    def test_export_and_verify_bundle_file_and_tamper(self):
        import os
        import stat
        import tempfile
        from pathlib import Path
        from audit_export import export_audit_bundle_file, verify_audit_bundle_file

        secret = b"synthetic-audit-file-secret-01"
        dlq = DeadLetterQueue(master_secret=secret)
        dlq.record_failure("msg-p", "gemini", "timeout")
        snap = dlq.snapshot()
        mac = dlq.seal_snapshot(snap)

        with tempfile.TemporaryDirectory() as tmp:
            bpath = Path(tmp) / "bundle.json"
            out = export_audit_bundle_file(
                bpath,
                bundle_id="audit-p-01",
                repo_commit="dfe00e22bfc99beadf6057286fc7ccb5d67e229b",
                sections=[
                    AuditSection(
                        name="dead_letter",
                        snapshot=snap,
                        mac=mac,
                        verifier=dlq.verify_snapshot,
                    )
                ],
                forbidden_secrets=("synthetic-audit-file-secret-01",),
            )
            self.assertTrue(bpath.exists())
            if os.name == "posix":
                self.assertEqual(stat.S_IMODE(os.lstat(bpath).st_mode), 0o600)
            verified = verify_audit_bundle_file(bpath)
            self.assertTrue(verified["verified"])
            self.assertEqual(verified["bundle_sha256"], out["bundle_sha256"])
            self.assertIn("dead_letter", verified["section_digests"])

            bpath.write_text(
                bpath.read_text(encoding="ascii").replace("msg-p", "msg-x"),
                encoding="ascii",
            )
            with self.assertRaises(DurableRefused):
                verify_audit_bundle_file(bpath)

    def test_release_manifest_metadata_tamper_rejected(self):
        dlq = DeadLetterQueue(master_secret=b"synthetic-audit-manifest-01")
        snap = dlq.snapshot()
        mac = dlq.seal_snapshot(snap)
        bundle = export_audit_bundle(
            bundle_id="audit-manifest-01",
            repo_commit="7403e56fcef60512e2dd3460eda3d57ef952edf0",
            sections=[AuditSection(name="dead_letter", snapshot=snap, mac=mac, verifier=dlq.verify_snapshot)],
            extra_metadata={
                "release_manifest": {
                    "schema": "ldw-relay-release-manifest-v1",
                    "file_count": 2,
                    "total_bytes": 42,
                    "manifest_sha256": "a" * 64,
                }
            },
        )
        verify_audit_bundle(bundle)
        tampered = copy.deepcopy(bundle)
        tampered["payload"]["metadata"]["release_manifest"]["manifest_sha256"] = "b" * 64
        with self.assertRaises(DurableRefused):
            verify_audit_bundle(tampered)

    def test_non_finite_metadata_rejected(self):
        dlq = DeadLetterQueue(master_secret=b"synthetic-audit-nan-01")
        snap = dlq.snapshot()
        mac = dlq.seal_snapshot(snap)
        with self.assertRaises(ValueError):
            export_audit_bundle(
                bundle_id="audit-nan-01",
                repo_commit="7403e56fcef60512e2dd3460eda3d57ef952edf0",
                sections=[AuditSection(name="dead_letter", snapshot=snap, mac=mac, verifier=dlq.verify_snapshot)],
                extra_metadata={"metric": float("nan")},
            )
