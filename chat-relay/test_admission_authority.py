"""Unit and end-to-end integration tests for AdmissionAuthority seam."""
from __future__ import annotations

import json
import os
from pathlib import Path
import stat
import sys
import tempfile
import unittest
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

from admission_authority import (
    ADMISSION_SCHEMA,
    AdmissionAuthority,
    AdmissionProof,
)
import grokbot_webhook as gw
from receiver_correlation import (
    CORRELATION_SCHEMA,
    RECOVERY_HISTORY_EXHAUSTED_HOLD,
    RECOVERY_POST_DISPATCH_TERMINAL,
    RECOVERY_TOMBSTONED_HOLD,
    STAGE_ACK,
    STAGE_RECEIVED,
    STAGE_REPLY,
    STAGE_START,
    STAGE_TERMINAL,
    ReceiverCorrelationStore,
)
from relay_common import RelayError
from webhook_dedupe import hash_event_id


class TestAdmissionAuthority(unittest.TestCase):
    _SECRET = b"synth-admission-master-secret-32b"

    def _complete_event(
        self,
        store: ReceiverCorrelationStore,
        auth: AdmissionAuthority,
        room: str,
        eid: str,
    ) -> None:
        proof = auth.issue_admission(room_id=room, event_id=eid, ttl_s=600.0)
        r = auth.admit_receipt(store, room_id=room, event_id=eid, proof=proof)
        self.assertFalse(r.duplicate)
        store.advance_stage(eid, STAGE_ACK)
        store.advance_stage(eid, STAGE_START)
        store.advance_stage(eid, STAGE_TERMINAL, terminal_status="COMPLETED")
        store.advance_stage(eid, STAGE_REPLY)

    def test_permissions_digest_only_tamper_and_symlink_refusal(self) -> None:
        now = [1_798_400_000.0]
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "admission.json"
            corr_tmp = ReceiverCorrelationStore(Path(tmp) / "corr.json", clock=lambda: now[0])
            auth = AdmissionAuthority(path, master_secret=self._SECRET, ledger_id=corr_tmp.ledger_id, clock=lambda: now[0])
            proof = auth.issue_admission(room_id="pilot-room", event_id="evt-secret-id-1")
            self.assertNotIn(proof.mac, repr(proof))

            raw = path.read_text(encoding="utf-8")
            self.assertNotIn("evt-secret-id-1", raw)
            self.assertNotIn(self._SECRET.decode("ascii"), raw)
            if os.name == "posix":
                self.assertEqual(stat.S_IMODE(os.lstat(path).st_mode), 0o600)

            # Duplicate issuance refused.
            with self.assertRaises(RelayError) as ctx:
                auth.issue_admission(room_id="pilot-room", event_id="evt-secret-id-1")
            self.assertEqual(ctx.exception.code, "ADMISSION_ALREADY_ISSUED")

            # Tampered disk record fails closed.
            doc = json.loads(raw)
            doc["records"][hash_event_id("evt-secret-id-1")]["room_id"] = "other-room"
            path.write_text(json.dumps(doc), encoding="utf-8")
            os.chmod(path, 0o600)
            with self.assertRaises(RelayError) as ctx:
                AdmissionAuthority(path, master_secret=self._SECRET, clock=lambda: now[0])
            self.assertEqual(ctx.exception.code, "ADMISSION_STORE_TAMPERED")

            # Wrong secret fails closed.
            path.write_text(raw, encoding="utf-8")
            os.chmod(path, 0o600)
            with self.assertRaises(RelayError) as ctx:
                AdmissionAuthority(path, master_secret=b"wrong-master-secret-32-bytes!!!!", clock=lambda: now[0])
            self.assertEqual(ctx.exception.code, "ADMISSION_STORE_TAMPERED")

            # Widened permissions and symlink refused on POSIX.
            if os.name == "posix":
                os.chmod(path, 0o644)
                with self.assertRaises(RelayError) as ctx:
                    AdmissionAuthority(path, master_secret=self._SECRET, clock=lambda: now[0])
                self.assertEqual(ctx.exception.code, "WIDENED_PERMISSIONS_REFUSED")

                link = Path(tmp) / "admission_link.json"
                link.symlink_to(path)
                with self.assertRaises(RelayError) as ctx:
                    AdmissionAuthority(link, master_secret=self._SECRET, clock=lambda: now[0])
                self.assertEqual(ctx.exception.code, "SYMLINK_REFUSED")

    def test_initial_pre_prune_receipt_requires_proof_and_records_evidence(self) -> None:
        now = [1_798_400_500.0]

        def clock() -> float:
            now[0] += 1.0
            return now[0]

        with tempfile.TemporaryDirectory() as tmp:
            adm_path = Path(tmp) / "admission.json"
            corr_path = Path(tmp) / "correlation.json"
            auth = AdmissionAuthority(adm_path, master_secret=self._SECRET, lineage_epoch="lin-init", clock=clock)
            store = ReceiverCorrelationStore(corr_path, clock=clock)

            # First receipt WITHOUT proof must fail closed (never record_count == 0).
            with self.assertRaises(RelayError) as ctx:
                auth.admit_receipt(store, room_id="pilot-room", event_id="evt-no-proof")
            self.assertEqual(ctx.exception.code, "ADMISSION_PROOF_REQUIRED")
            self.assertEqual(auth.summary()["record_count"], 0)
            self.assertEqual(store.summary()["record_count"], 0)

            # With valid proof, receipt succeeds AND authority positively records it.
            proof = auth.issue_admission(room_id="pilot-room", event_id="evt-with-proof")
            receipt = auth.admit_receipt(store, room_id="pilot-room", event_id="evt-with-proof", proof=proof)
            self.assertFalse(receipt.duplicate)
            self.assertEqual(receipt.stage, STAGE_RECEIVED)
            summary = auth.summary()
            self.assertEqual(summary["schema"], ADMISSION_SCHEMA)
            self.assertEqual(summary["record_count"], 1)
            self.assertEqual(summary["prepared_count"], 0)
            self.assertEqual(summary["consumed_count"], 1)
            self.assertIsNotNone(summary["ledger_id"])

            # Binding to a DIFFERENT receiver ledger path fails closed.
            other_corr = ReceiverCorrelationStore(Path(tmp) / "other_correlation.json", clock=clock)
            other_proof = auth.issue_admission(room_id="pilot-room", event_id="evt-other-ledger")
            with self.assertRaises(RelayError) as ctx:
                auth.admit_receipt(other_corr, room_id="pilot-room", event_id="evt-other-ledger", proof=other_proof)
            self.assertEqual(ctx.exception.code, "ADMISSION_LINEAGE_MISMATCH")

            # Unpersisted in-memory receiver store refused.
            mem_store = ReceiverCorrelationStore(None, clock=clock)
            with self.assertRaises(RelayError) as ctx:
                auth.admit_receipt(mem_store, room_id="pilot-room", event_id="evt-mem", proof=other_proof)
            self.assertEqual(ctx.exception.code, "ADMISSION_LEDGER_UNPERSISTED")

    def test_prepared_consumed_recovery_across_crash_and_restart(self) -> None:
        now = [1_798_400_800.0]

        def clock() -> float:
            now[0] += 1.0
            return now[0]

        with tempfile.TemporaryDirectory() as tmp:
            adm_path = Path(tmp) / "admission.json"
            corr_path = Path(tmp) / "correlation.json"
            store = ReceiverCorrelationStore(corr_path, clock=clock)
            auth = AdmissionAuthority(adm_path, master_secret=self._SECRET, lineage_epoch="lin-rec", ledger_id=store.ledger_id, clock=clock)

            # Case A: crash BEFORE record_receipt commits -> stays PREPARED, recovers cleanly after restart.
            proof_a = auth.issue_admission(room_id="pilot-room", event_id="evt-crash-before")
            with patch.object(store, "record_receipt", side_effect=RuntimeError("simulated disk crash")):
                with self.assertRaises(RuntimeError):
                    auth.admit_receipt(store, room_id="pilot-room", event_id="evt-crash-before", proof=proof_a)

            auth_r = AdmissionAuthority(adm_path, master_secret=self._SECRET, lineage_epoch="lin-rec", clock=clock)
            s_prep = auth_r.summary()
            self.assertEqual(s_prep["prepared_count"], 1)
            self.assertEqual(s_prep["consumed_count"], 0)
            with self.assertRaises(RelayError) as ctx:
                auth_r.verify_proof(proof_a, room_id="pilot-room", event_id="evt-crash-before", require_unconsumed=True)
            self.assertEqual(ctx.exception.code, "ADMISSION_PROOF_PREPARED_PENDING_RECOVERY")

            # Retry after restart completes RECEIVED and finalizes CONSUMED.
            r_a = auth_r.admit_receipt(store, room_id="pilot-room", event_id="evt-crash-before", proof=proof_a)
            self.assertEqual(r_a.stage, STAGE_RECEIVED)
            self.assertFalse(r_a.duplicate)
            s_done = auth_r.summary()
            self.assertEqual(s_done["prepared_count"], 0)
            self.assertEqual(s_done["consumed_count"], 1)

            # Case B: crash AFTER record_receipt commits but BEFORE CONSUMED saved -> reconciles forward.
            proof_b = auth_r.issue_admission(room_id="pilot-room", event_id="evt-crash-after")
            orig_mark = auth_r._mark_consumed_unlocked
            with patch.object(auth_r, "_mark_consumed_unlocked", side_effect=RuntimeError("simulated crash after receive")):
                with self.assertRaises(RuntimeError):
                    auth_r.admit_receipt(store, room_id="pilot-room", event_id="evt-crash-after", proof=proof_b)
            self.assertEqual(auth_r.summary()["prepared_count"], 1)
            self.assertEqual(auth_r.summary()["consumed_count"], 1)

            # On restart/replay, receiver already has evt-crash-after; authority reconciles forward to CONSUMED.
            auth_r2 = AdmissionAuthority(adm_path, master_secret=self._SECRET, lineage_epoch="lin-rec", clock=clock)
            dup_b = auth_r2.admit_receipt(store, room_id="pilot-room", event_id="evt-crash-after")
            self.assertTrue(dup_b.duplicate)
            self.assertEqual(auth_r2.summary()["prepared_count"], 0)
            self.assertEqual(auth_r2.summary()["consumed_count"], 2)
            _ = orig_mark

    def test_missing_previously_initialized_authority_store_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            adm_path = Path(tmp) / "admission.json"
            corr_m = ReceiverCorrelationStore(Path(tmp) / "corr.json", clock=lambda: 1000.0)
            auth = AdmissionAuthority(adm_path, master_secret=self._SECRET, ledger_id=corr_m.ledger_id, clock=lambda: 1000.0)
            auth.issue_admission(room_id="pilot-room", event_id="evt-1")
            adm_path.unlink()
            with self.assertRaises(RelayError) as ctx:
                AdmissionAuthority(adm_path, master_secret=self._SECRET, clock=lambda: 1001.0)
            self.assertEqual(ctx.exception.code, "ADMISSION_STORE_MISSING")

    def test_rejects_unchecked_external_known_new_and_legacy_pruned_history(self) -> None:
        now = [1_798_401_000.0]

        def clock() -> float:
            now[0] += 1.0
            return now[0]

        with tempfile.TemporaryDirectory() as tmp:
            adm_path = Path(tmp) / "admission.json"
            corr_path = Path(tmp) / "correlation.json"
            auth = AdmissionAuthority(adm_path, master_secret=self._SECRET, clock=clock)
            store = ReceiverCorrelationStore(corr_path, clock=clock)

            # Unchecked external known_new ALWAYS refused.
            for val in (True, False, "true", 1):
                with self.assertRaises(RelayError) as ctx:
                    auth.admit_receipt(store, room_id="pilot-room", event_id="evt-ext-1", known_new=val)
                self.assertEqual(ctx.exception.code, "EXTERNAL_KNOWN_NEW_REFUSED")

            # Write an old-format previously-pruned correlation store (unknown legacy duplicate count).
            legacy_doc = {
                "schema": CORRELATION_SCHEMA,
                "updated_at": 1_798_400_500.0,
                "max_records": 10,
                "max_tombstones": 10,
                "tombstone_ttl_s": 60.0,
                "history_pruned_through": 1_798_400_400.0,
                "pruned_tombstone_count": 1,
                "pruned_duplicate_total": 0,
                "pruned_duplicate_count_unknown": 1,
                "records": {},
                "tombstones": {},
            }
            corr_path.write_text(json.dumps(legacy_doc), encoding="utf-8")
            os.chmod(corr_path, 0o600)
            legacy_store = ReceiverCorrelationStore(corr_path, clock=clock)
            auth.bind_ledger(legacy_store)

            proof = auth.issue_admission(room_id="pilot-room", event_id="evt-post-legacy")
            with self.assertRaises(RelayError) as ctx:
                auth.admit_receipt(
                    legacy_store,
                    room_id="pilot-room",
                    event_id="evt-post-legacy",
                    proof=proof,
                )
            self.assertEqual(ctx.exception.code, "ADMISSION_LEGACY_HISTORY_REFUSED")

    def test_e2e_dispatch_admission_lifecycle_restart_tombstone_and_post_horizon_recovery(self) -> None:
        now = [1_798_402_000.0]

        def clock() -> float:
            now[0] += 1.0
            return now[0]

        with tempfile.TemporaryDirectory() as tmp:
            cursor_file = Path(tmp) / "cursor.json"
            adm_file = Path(tmp) / "admission.json"
            corr_file = Path(tmp) / "correlation.json"

            cursor_store = gw.CursorStateStore(cursor_file)
            auth = AdmissionAuthority(adm_file, master_secret=self._SECRET, lineage_epoch="lin-1", clock=clock)
            corr = ReceiverCorrelationStore(
                corr_file,
                max_records=1,
                max_tombstones=1,
                tombstone_ttl_s=10.0,
                clock=clock,
            )
            auth.bind_ledger(corr)

            sent_count = [0]

            def transport(_url: str, raw_body: bytes, _headers: dict[str, str], _timeout: float) -> int:
                sent_count[0] += 1
                payload = json.loads(raw_body.decode("utf-8"))
                eid = payload["eventId"]
                proof = auth.issue_admission(room_id="pilot-room", event_id=eid)
                receipt = auth.admit_receipt(corr, room_id="pilot-room", event_id=eid, proof=proof)
                self.assertEqual(receipt.stage, STAGE_RECEIVED)
                return 200

            cfg = gw.GrokbotWebhookConfig(
                url="https://receiver.example.invalid/webhook",
                auth_header_name="Authorization",
                auth_header_value="Bearer synth-only",
                enabled=True,
                hmac_secret="synth-hmac-key",
                max_retries=0,
                backoff_base_s=0.0,
            )
            pusher = gw.GrokbotWebhookPusher(cfg, state_store=cursor_store, transport=transport, clock=clock)

            env1 = gw.build_wake_envelope(
                seq=1,
                message_id="msg-adm-1",
                sender="relay-synth",
                summary="admission e2e 1",
                timestamp="2026-12-26T22:55:00Z",
                conversation_id="pilot-room",
                thread_id="thread-adm",
            )
            eid1 = env1["eventId"]
            res1 = pusher.push_if_advanced(env1)
            self.assertEqual(res1.decision, gw.DECISION_SENT)
            self.assertEqual(sent_count[0], 1)

            # Restart all stores before completing ACK -> START -> TERMINAL -> REPLY.
            cursor_r = gw.CursorStateStore(cursor_file)
            auth_r = AdmissionAuthority(adm_file, master_secret=self._SECRET, lineage_epoch="lin-1", clock=clock)
            corr_r = ReceiverCorrelationStore(
                corr_file,
                max_records=1,
                max_tombstones=1,
                tombstone_ttl_s=10.0,
                clock=clock,
            )

            # Sender replay suppressed; receiver duplicate replay counted cleanly.
            pusher_r = gw.GrokbotWebhookPusher(cfg, state_store=cursor_r, transport=transport, clock=clock)
            self.assertEqual(pusher_r.push_if_advanced(env1).decision, gw.DECISION_NOOP_UNCHANGED)
            self.assertEqual(sent_count[0], 1)
            dup = auth_r.admit_receipt(corr_r, room_id="pilot-room", event_id=eid1)
            self.assertTrue(dup.duplicate)
            self.assertEqual(dup.duplicate_count, 1)

            # Advance through REPLY.
            corr_r.advance_stage(eid1, STAGE_ACK)
            corr_r.advance_stage(eid1, STAGE_START)
            corr_r.advance_stage(eid1, STAGE_TERMINAL, terminal_status="COMPLETED")
            corr_r.advance_stage(eid1, STAGE_REPLY)
            state1 = corr_r.evaluate_recovery_state(eid1, sender_dispatched=True)
            self.assertEqual(state1["classification"], RECOVERY_POST_DISPATCH_TERMINAL)
            self.assertEqual(state1["duplicate_count"], 1)

            # Complete event 2 -> evicts event 1 into durable tombstone.
            self._complete_event(corr_r, auth_r, "pilot-room", "eid-2")
            tomb_state = corr_r.evaluate_recovery_state(eid1, sender_dispatched=True)
            self.assertEqual(tomb_state["classification"], RECOVERY_TOMBSTONED_HOLD)
            self.assertEqual(tomb_state["duplicate_count"], 1)
            with self.assertRaises(RelayError) as ctx:
                auth_r.admit_receipt(corr_r, room_id="pilot-room", event_id=eid1)
            self.assertEqual(ctx.exception.code, "CORRELATION_REPLAY_TOMBSTONED")

            # Advance past tombstone TTL and complete event 3 -> prunes event 1 tombstone,
            # setting history_pruned_through watermark.
            now[0] += 30.0
            self._complete_event(corr_r, auth_r, "pilot-room", "eid-3")
            exh_state = corr_r.evaluate_recovery_state(eid1, sender_dispatched=False)
            self.assertEqual(exh_state["classification"], RECOVERY_HISTORY_EXHAUSTED_HOLD)
            self.assertFalse(exh_state["safe_to_rollback"])
            self.assertFalse(exh_state["safe_to_blind_retry"])
            self.assertIsNone(exh_state["duplicate_count"])

            # Without proof, absent event fails closed with 409.
            with self.assertRaises(RelayError) as ctx:
                auth_r.admit_receipt(corr_r, room_id="pilot-room", event_id="eid-unknown")
            self.assertEqual(ctx.exception.code, "CORRELATION_HISTORY_EXHAUSTED")

            # Pre-horizon proof issued BEFORE pruning horizon is refused.
            pre_proof = auth_r.issue_admission(room_id="pilot-room", event_id="eid-pre-horizon", ttl_s=600.0)
            now[0] += 30.0
            # Complete eid-5 with a fresh post-horizon proof to push history_pruned_through forward.
            post_proof_5 = auth_r.issue_admission(room_id="pilot-room", event_id="eid-5", ttl_s=600.0)
            r5 = auth_r.admit_receipt(corr_r, room_id="pilot-room", event_id="eid-5", proof=post_proof_5)
            self.assertEqual(r5.stage, STAGE_RECEIVED)
            corr_r.advance_stage("eid-5", STAGE_ACK)
            corr_r.advance_stage("eid-5", STAGE_START)
            corr_r.advance_stage("eid-5", STAGE_TERMINAL, terminal_status="COMPLETED")
            corr_r.advance_stage("eid-5", STAGE_REPLY)

            # Now eid-pre-horizon has issued_at <= history_pruned_through -> refused.
            with self.assertRaises(RelayError) as ctx:
                auth_r.admit_receipt(
                    corr_r,
                    room_id="pilot-room",
                    event_id="eid-pre-horizon",
                    proof=pre_proof,
                )
            self.assertEqual(ctx.exception.code, "ADMISSION_PRE_HORIZON_REFUSED")

            # Fresh post-horizon admission proof succeeds once, then refuses replay after restart.
            fresh_proof = auth_r.issue_admission(room_id="pilot-room", event_id="eid-fresh-6", ttl_s=600.0)
            # Tampered proof rejected.
            tampered = AdmissionProof(
                proof_id=fresh_proof.proof_id,
                room_id=fresh_proof.room_id,
                event_digest=fresh_proof.event_digest,
                lineage_epoch=fresh_proof.lineage_epoch,
                issued_at=fresh_proof.issued_at,
                expires_at=fresh_proof.expires_at,
                mac="0" * 64,
                ledger_id=fresh_proof.ledger_id,
            )
            with self.assertRaises(RelayError) as ctx:
                auth_r.admit_receipt(corr_r, room_id="pilot-room", event_id="eid-fresh-6", proof=tampered)
            self.assertEqual(ctx.exception.code, "ADMISSION_PROOF_TAMPERED")

            # Genuine proof admits eid-fresh-6 cleanly.
            r6 = auth_r.admit_receipt(corr_r, room_id="pilot-room", event_id="eid-fresh-6", proof=fresh_proof)
            self.assertFalse(r6.duplicate)
            self.assertEqual(r6.stage, STAGE_RECEIVED)

            # Restart and verify proof is marked consumed (single-use).
            auth_r2 = AdmissionAuthority(adm_file, master_secret=self._SECRET, lineage_epoch="lin-1", clock=clock)
            self.assertGreaterEqual(auth_r2.summary()["consumed_count"], 5)
            with self.assertRaises(RelayError) as ctx:
                auth_r2.verify_proof(fresh_proof, room_id="pilot-room", event_id="eid-fresh-6", require_unconsumed=True)
            self.assertEqual(ctx.exception.code, "ADMISSION_PROOF_ALREADY_CONSUMED")

            # Advance eid-fresh-6 to REPLY.
            corr_r.advance_stage("eid-fresh-6", STAGE_ACK)
            corr_r.advance_stage("eid-fresh-6", STAGE_START)
            corr_r.advance_stage("eid-fresh-6", STAGE_TERMINAL, terminal_status="COMPLETED")
            corr_r.advance_stage("eid-fresh-6", STAGE_REPLY)
            final_state = corr_r.evaluate_recovery_state("eid-fresh-6", sender_dispatched=True)
            self.assertEqual(final_state["classification"], RECOVERY_POST_DISPATCH_TERMINAL)



    def test_refuses_unbound_issuance_and_same_path_ledger_reset(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            adm_path = Path(tmp) / "admission.json"
            adm_unbound_path = Path(tmp) / "admission_unbound.json"
            corr_path = Path(tmp) / "correlation.json"
            unbound = AdmissionAuthority(adm_unbound_path, master_secret=self._SECRET, clock=lambda: 1000.0)
            with self.assertRaises(RelayError) as ctx:
                unbound.issue_admission(room_id="pilot-room", event_id="evt-unbound")
            self.assertEqual(ctx.exception.code, "ADMISSION_LEDGER_UNBOUND")

            store1 = ReceiverCorrelationStore(corr_path, clock=lambda: 1000.0)
            auth = AdmissionAuthority(
                adm_path,
                master_secret=self._SECRET,
                ledger_id=store1.ledger_id,
                clock=lambda: 1000.0,
            )
            p1 = auth.issue_admission(room_id="pilot-room", event_id="evt-orig")
            r1 = auth.admit_receipt(store1, room_id="pilot-room", event_id="evt-orig", proof=p1)
            self.assertFalse(r1.duplicate)

            # Simulate deleting & recreating the ledger file at the SAME path.
            corr_path.unlink()
            store2 = ReceiverCorrelationStore(corr_path, clock=lambda: 1001.0)
            self.assertNotEqual(store1.ledger_id, store2.ledger_id)
            with self.assertRaises(RelayError) as ctx2:
                auth.admit_receipt(store2, room_id="pilot-room", event_id="evt-new")
            self.assertEqual(ctx2.exception.code, "ADMISSION_LINEAGE_MISMATCH")


    def test_bind_ledger_persists_initialized_generation_before_first_receipt(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            corr_path = root / "corr.json"
            adm_path = root / "adm.json"
            secret = b"test-master-secret-32-bytes-long!"

            store_1 = ReceiverCorrelationStore(corr_path)
            auth_1 = AdmissionAuthority(adm_path, master_secret=secret, lineage_epoch="v1")
            bound_id = auth_1.bind_ledger(store_1)
            self.assertTrue(corr_path.exists())
            proof = auth_1.issue_admission(room_id="room-1", event_id="evt-pre-crash")

            # Restart both stores before any receipt was written.
            store_2 = ReceiverCorrelationStore(corr_path)
            auth_2 = AdmissionAuthority(adm_path, master_secret=secret, lineage_epoch="v1")
            self.assertEqual(store_2.ledger_id, bound_id)
            self.assertEqual(auth_2.ledger_id, bound_id)

            receipt = auth_2.admit_receipt(store_2, room_id="room-1", event_id="evt-pre-crash", proof=proof)
            self.assertEqual(receipt.stage, "RECEIVED")


if __name__ == "__main__":
    unittest.main()
