"""Unit & integration tests for relay_tokens.py (Release AE)."""
from __future__ import annotations

import io
import json
import os
import stat
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from durable_mailbox import OPT_IN as STAGE2_OPT_IN
from relay import RelayError
from relay_server import RelayServerApp, load_token_bindings
from relay_tokens import issue_token, list_tokens, main as tokens_main, revoke_token, rotate_token
from stage2_messenger import Stage2Messenger


class TestRelayTokens(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)
        self.tokens_path = self.root / "tokens.json"

    def test_issue_writes_0600_digest_only_and_refuses_duplicate(self) -> None:
        raw, summary = issue_token(self.tokens_path, role="gm-dot", rooms=["pilot-room"], now=1000.0)
        self.assertEqual(summary["role"], "gm-dot")
        self.assertTrue(summary["active"])
        raw_json = self.tokens_path.read_text(encoding="utf-8")
        self.assertNotIn(raw, raw_json)
        data = json.loads(raw_json)
        self.assertEqual(data["schema_version"], "ldw-relay-tokens-v1")
        self.assertEqual(len(data["bindings"][0]["token_sha256"]), 64)
        if os.name == "posix":
            mode = stat.S_IMODE(self.tokens_path.stat().st_mode)
            self.assertEqual(mode, 0o600)
        with self.assertRaises(RelayError) as ctx:
            issue_token(self.tokens_path, role="gm-dot", rooms=["pilot-room"], now=1001.0)
        self.assertEqual(ctx.exception.code, "ROLE_ALREADY_EXISTS")

    def test_rotate_with_grace_overlap_works_end_to_end_with_relay_server(self) -> None:
        old_tok, _ = issue_token(self.tokens_path, role="gemini", rooms=["pilot-room"], now=1000.0)
        new_tok, summary = rotate_token(self.tokens_path, role="gemini", grace_seconds=300, now=1100.0)
        self.assertNotEqual(old_tok, new_tok)
        self.assertEqual(summary["grace_tokens_active"], 1)

        disk = self.tokens_path.read_text(encoding="utf-8")
        self.assertNotIn(old_tok, disk)
        self.assertNotIn(new_tok, disk)

        store_dir = self.root / "store"
        store_dir.mkdir(mode=0o700)
        messenger = Stage2Messenger(
            b"synthetic-master-secret-32-bytes!",
            store_dir,
            opt_in=STAGE2_OPT_IN,
            allowed_roles=("gemini", "gm-dot"),
        )
        self.addCleanup(messenger.close)

        clock_val = [1200.0]
        bindings = load_token_bindings(self.tokens_path)
        app = RelayServerApp(messenger=messenger, bindings=bindings, clock=lambda: clock_val[0])

        self.assertEqual(app.authenticate_header(f"Bearer {new_tok}").principal_id, "gemini")
        self.assertEqual(app.authenticate_header(f"Bearer {old_tok}").principal_id, "gemini")

        clock_val[0] = 1401.0
        self.assertEqual(app.authenticate_header(f"Bearer {new_tok}").principal_id, "gemini")
        with self.assertRaises(RelayError) as ctx:
            app.authenticate_header(f"Bearer {old_tok}")
        self.assertEqual(ctx.exception.code, "TOKEN_EXPIRED")

    def test_revoke_clears_active_and_grace_digests(self) -> None:
        old_tok, _ = issue_token(self.tokens_path, role="muse", rooms=["pilot-room"], now=1000.0)
        new_tok, _ = rotate_token(self.tokens_path, role="muse", grace_seconds=600, now=1100.0)
        summary = revoke_token(self.tokens_path, role="muse", now=1200.0)
        self.assertFalse(summary["active"])
        self.assertEqual(summary["grace_tokens_active"], 0)
        raw = json.loads(self.tokens_path.read_text(encoding="utf-8"))
        self.assertNotIn("previous_tokens", raw["bindings"][0])

        bindings = load_token_bindings(self.tokens_path)
        store_dir = self.root / "store_rev"
        store_dir.mkdir(mode=0o700)
        messenger = Stage2Messenger(
            b"synthetic-master-secret-32-bytes!",
            store_dir,
            opt_in=STAGE2_OPT_IN,
            allowed_roles=("muse", "gm-dot"),
        )
        self.addCleanup(messenger.close)
        app = RelayServerApp(messenger=messenger, bindings=bindings, clock=lambda: 1200.0)
        with self.assertRaises(RelayError) as ctx1:
            app.authenticate_header(f"Bearer {new_tok}")
        self.assertEqual(ctx1.exception.code, "TOKEN_REVOKED")
        with self.assertRaises(RelayError) as ctx2:
            app.authenticate_header(f"Bearer {old_tok}")
        self.assertEqual(ctx2.exception.code, "INVALID_BEARER_TOKEN")

    def test_cli_default_never_emits_secret_and_list_formats(self) -> None:
        secret_out = self.root / "handoff.txt"
        buf_out = io.StringIO()
        with redirect_stdout(buf_out):
            rc = tokens_main([
                "issue",
                "--tokens-file", str(self.tokens_path),
                "--role", "vesper",
                "--room", "pilot-room",
                "--out-secret-file", str(secret_out),
            ])
        self.assertEqual(rc, 0)
        handoff_text = secret_out.read_text(encoding="utf-8")
        self.assertIn("vesper=", handoff_text)
        secret_val = [ln.split("=", 1)[1].strip() for ln in handoff_text.splitlines() if ln.startswith("vesper=")][0]
        self.assertNotIn(secret_val, buf_out.getvalue())

        tbl_out = io.StringIO()
        with redirect_stdout(tbl_out):
            rc = tokens_main(["list", "--tokens-file", str(self.tokens_path), "--format", "table"])
        self.assertEqual(rc, 0)
        self.assertIn("vesper", tbl_out.getvalue())
        self.assertNotIn(secret_val, tbl_out.getvalue())

        js_out = io.StringIO()
        with redirect_stdout(js_out):
            rc = tokens_main(["list", "--tokens-file", str(self.tokens_path), "--json"])
        self.assertEqual(rc, 0)
        parsed = json.loads(js_out.getvalue())
        self.assertTrue(parsed["ok"])
        self.assertEqual(parsed["bindings"][0]["role"], "vesper")

    def test_symlink_tokens_file_refused(self) -> None:
        if os.name != "posix":
            self.skipTest("symlink test requires POSIX")
        real_file = self.root / "real.json"
        real_file.write_text('{"schema_version":"ldw-relay-tokens-v1","bindings":[]}', encoding="utf-8")
        link = self.root / "link.json"
        link.symlink_to(real_file)
        err_out = io.StringIO()
        with redirect_stderr(err_out):
            rc = tokens_main(["list", "--tokens-file", str(link), "--format", "json"])
        self.assertEqual(rc, 2)
        self.assertIn("TOKENS_SYMLINK_REFUSED", err_out.getvalue())

    def test_list_empty_and_invalid_grace_seconds(self) -> None:
        self.assertEqual(list_tokens(self.tokens_path), [])
        issue_token(self.tokens_path, role="gm-dot", rooms=["pilot-room"], now=1000.0)
        for bad_grace in (-1, True, 10.5, "60", float("nan")):
            with self.assertRaises(RelayError) as ctx:
                rotate_token(self.tokens_path, role="gm-dot", grace_seconds=bad_grace, now=1001.0)  # type: ignore[arg-type]
            self.assertEqual(ctx.exception.code, "INVALID_GRACE_SECONDS")


if __name__ == "__main__":
    unittest.main()
