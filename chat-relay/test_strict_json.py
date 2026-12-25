import io
import json
import tempfile
import unittest
from pathlib import Path

import audit_export
import grokbot_webhook
import mcp_local
import relay_server
import relay_tokens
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


if __name__ == "__main__":
    unittest.main()
