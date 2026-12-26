import io
import json
import sqlite3
import tempfile
import unittest
from pathlib import Path

import audit_export
import grokbot_webhook
import group_relay
import mcp_local
import relay
import relay_observability
import relay_server
import relay_tokens
import release_manifest
import stage4_triggers
import unified_store
from relay_common import RelayError


class StrictJsonTests(unittest.TestCase):
    def test_mcp_local_serve_rejects_nonfinite_constants(self) -> None:
        server = mcp_local.StdioMcpBridge(object())
        for literal in ("NaN", "Infinity", "-Infinity"):
            with self.subTest(literal=literal):
                src = io.StringIO(
                    f'{{"jsonrpc":"2.0","id":1,"method":"ping","params":{{"x":{literal}}}}}\n'
                )
                sink = io.StringIO()
                server.serve(src, sink)
                resp = json.loads(sink.getvalue())
                self.assertEqual(resp["error"]["code"], -32700)

    def test_relay_tokens_load_rejects_nonfinite_constants(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "tokens.json"
            for literal in ("NaN", "Infinity", "-Infinity"):
                with self.subTest(literal=literal):
                    path.write_text(f'{{"bindings": [{{"x": {literal}}}]}}', encoding="utf-8")
                    with self.assertRaises(RelayError) as ctx:
                        relay_tokens._load_doc_unlocked(path)
                    self.assertEqual(ctx.exception.code, "INVALID_TOKENS_JSON")

    def test_relay_tokens_save_rejects_nan(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "tokens.json"
            with self.assertRaises(ValueError):
                relay_tokens._save_doc_unlocked(path, {"bad": float("nan")})

    def test_relay_server_load_tokens_rejects_nonfinite_constants(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "tokens.json"
            for literal in ("NaN", "Infinity", "-Infinity"):
                with self.subTest(literal=literal):
                    path.write_text(f'{{"bindings": [{{"x": {literal}}}]}}', encoding="utf-8")
                    with self.assertRaises(RelayError) as ctx:
                        relay_server.load_token_bindings(path)
                    self.assertEqual(ctx.exception.code, "INVALID_TOKENS_JSON")

    def test_grokbot_cursor_store_rejects_nonfinite_constants(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "cursor.json"
            store = grokbot_webhook.CursorStateStore(path)
            for literal in ("NaN", "Infinity", "-Infinity"):
                with self.subTest(literal=literal):
                    path.write_text(f'{{"lastSeq": {literal}}}', encoding="utf-8")
                    with self.assertRaises(RelayError) as ctx:
                        store.read_last_seq()
                    self.assertEqual(ctx.exception.code, "CORRUPT_CURSOR_STATE")

    def test_audit_export_verify_rejects_nonfinite_constants(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "bundle.json"
            for literal in ("NaN", "Infinity", "-Infinity"):
                with self.subTest(literal=literal):
                    path.write_text(f'{{"payload": {literal}}}', encoding="utf-8")
                    with self.assertRaises(audit_export.DurableRefused):
                        audit_export.verify_audit_bundle_file(path)

    def test_relay_json_wire_rejects_nonfinite(self) -> None:
        for val in (float("nan"), float("inf"), float("-inf")):
            with self.subTest(val=val):
                with self.assertRaises(ValueError):
                    relay._json_wire({"x": val})

    def test_relay_reject_json_constant_helper(self) -> None:
        for literal in ("NaN", "Infinity", "-Infinity"):
            with self.subTest(literal=literal):
                with self.assertRaises(ValueError):
                    json.loads(f'[{literal}]', parse_constant=relay.reject_json_constant)

    def test_group_relay_parse_room_config_rejects_nonfinite(self) -> None:
        for literal in ("NaN", "Infinity", "-Infinity"):
            with self.subTest(literal=literal):
                with self.assertRaises(ValueError):
                    group_relay.parse_room_config(f'{{"room1": {{"cap": {literal}}}}}')

    def test_release_manifest_rejects_nonfinite(self) -> None:
        with self.assertRaises(ValueError):
            release_manifest.compute_manifest_digest({"a.py": {"size": float("nan")}})
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "manifest.json"
            for literal in ("NaN", "Infinity", "-Infinity"):
                with self.subTest(literal=literal):
                    path.write_text(f'{{"version": {literal}}}', encoding="utf-8")
                    with self.assertRaises(ValueError):
                        release_manifest.load_manifest_file(path)

    def test_stage4_triggers_rejects_nonfinite(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            reg = stage4_triggers.Stage4TriggerCoordinator(
                master_secret=b"k" * 32,
                clock=lambda: 1700000000.0,
            )
            with self.assertRaises(ValueError):
                reg.seal_snapshot({"bad": float("nan")})
            path = Path(tmp) / "dedupe.json"
            for literal in ("NaN", "Infinity", "-Infinity"):
                with self.subTest(literal=literal):
                    path.write_text(
                        f'{{"schema":"stage4-dedupe-v1","entries":{{"e1":{{"ingested_at":{literal}}}}}}}',
                        encoding="ascii",
                    )
                    with self.assertRaises(ValueError):
                        reg.load_dedupe_state(path)

    def test_unified_store_rejects_nonfinite_rows(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "unified.sqlite3"
            store = unified_store.UnifiedRelayStore(
                db_path,
                master_secret=b"m" * 32,
                opt_in=unified_store.UNIFIED_STORE_OPT_IN,
                clock=lambda: 1700000000.0,
            )
            try:
                store.apply_batch([("s2_messages", "m1", {"message_id": "m1", "body": "ok"})])
                for literal in ("NaN", "Infinity", "-Infinity"):
                    store._conn.execute(
                        "UPDATE s2_messages SET payload_json=? WHERE record_id='m1'",
                        (f'{{"x": {literal}}}',),
                    )
                    store._conn.commit()
                    with self.subTest(literal=literal):
                        with self.assertRaises(ValueError):
                            store.get_record("s2_messages", "m1")
                        with self.assertRaises(ValueError):
                            store.snapshot()
            finally:
                store.close()

    def test_relay_observability_snapshot_rejects_nonfinite(self) -> None:
        sink = relay_observability.JsonlEventSink()
        for literal in ("NaN", "Infinity", "-Infinity"):
            with self.subTest(literal=literal):
                sink.clear()
                sink._buf.append(f'{{"event":"test","val":{literal}}}')
                with self.assertRaises(ValueError):
                    sink.snapshot()

    def test_grokbot_webhook_cursor_write_rejects_nonfinite(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store = grokbot_webhook.CursorStateStore(Path(tmp) / "cursor.json")
            with self.assertRaises(ValueError):
                store.write_last_seq(seq=float("nan"), event_id="e1", pushed_at="2026-01-01T00:00:00Z")  # type: ignore[arg-type]


    def test_stage3_and_stage5_seal_reject_nonfinite(self) -> None:
        import stage3_adapters
        import stage5_continuity

        harness = stage3_adapters.Stage3AdapterHarness(
            messenger=None,  # type: ignore[arg-type]
            master_secret=b"k" * 32,
        )
        for bad in (float("nan"), float("inf"), float("-inf")):
            with self.subTest(stage="stage3", bad=bad):
                with self.assertRaises(ValueError):
                    harness.seal_ledger({"bad": bad})

        coord = stage5_continuity.Stage5ContinuityCoordinator(master_secret=b"k" * 32)
        for bad in (float("nan"), float("inf"), float("-inf")):
            with self.subTest(stage="stage5", bad=bad):
                with self.assertRaises(ValueError):
                    coord.seal_snapshot({"bad": bad})

if __name__ == "__main__":
    unittest.main()
