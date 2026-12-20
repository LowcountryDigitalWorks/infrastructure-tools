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


if __name__ == "__main__":
    unittest.main()
