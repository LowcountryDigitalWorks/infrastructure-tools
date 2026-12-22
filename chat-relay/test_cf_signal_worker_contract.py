"""Contract tests for the ready-to-deploy Cloudflare Worker signal relay.

Verifies parity between `chat-relay/deploy/cf-signal-worker/worker.js` and
`chat-relay/event_signal.py` (stdlib only, zero network, zero live deploy).
"""
from __future__ import annotations

import shutil
import subprocess
import unittest
from pathlib import Path

from event_signal import (
    ALLOWED_POKE_KEYS,
    EVENT_SIGNAL_CONTRACT_VERSION,
    SIGNAL_EVENT_TYPES,
    _ROOM_ID_RE,
)

CF_DIR = Path(__file__).resolve().parent / "deploy" / "cf-signal-worker"
WORKER_JS = CF_DIR / "worker.js"
WRANGLER_EXAMPLE = CF_DIR / "wrangler.toml.example"
CF_README = CF_DIR / "README.md"


class CfSignalWorkerContractTests(unittest.TestCase):
    def test_package_files_exist(self) -> None:
        self.assertTrue(WORKER_JS.is_file())
        self.assertTrue(WRANGLER_EXAMPLE.is_file())
        self.assertTrue(CF_README.is_file())

    def test_worker_js_matches_event_signal_contract(self) -> None:
        src = WORKER_JS.read_text(encoding="utf-8")
        self.assertIn(f'EVENT_SIGNAL_CONTRACT_VERSION = "{EVENT_SIGNAL_CONTRACT_VERSION}"', src)
        self.assertIn(_ROOM_ID_RE.pattern, src)
        for key in ALLOWED_POKE_KEYS:
            self.assertIn(f'"{key}"', src)
        for event_type in SIGNAL_EVENT_TYPES:
            self.assertIn(f'"{event_type}"', src)

    def test_worker_js_security_and_monotonic_guards(self) -> None:
        src = WORKER_JS.read_text(encoding="utf-8")
        self.assertIn("crypto.subtle.timingSafeEqual", src)
        self.assertIn("SHA-256", src)
        self.assertIn("POKE_PAYLOAD_FORBIDDEN", src)
        self.assertIn("SIGNAL_SEQ_REGRESSION", src)
        self.assertIn("SIGNAL_CONFLICT", src)
        self.assertIn("DUPLICATE_NOOP", src)
        self.assertIn("If-None-Match", src)
        self.assertIn("status: 304", src)
        self.assertIn("Cache-Control", src)
        self.assertIn("public, max-age=5", src)
        self.assertIn("default-src 'none'", src)
        self.assertIn("wake_authority: \"NONE\"", src)
        self.assertNotIn("Access-Control-Allow-Origin", src)
        self.assertIn("function buildSnapshot(roomId, entry, etag)", src)
        self.assertIn("const rooms = entry ? { [roomId]: entry } : {};", src)

    def test_wrangler_example_has_no_secrets(self) -> None:
        cfg = WRANGLER_EXAMPLE.read_text(encoding="utf-8")
        self.assertIn("REPLACE_WITH_KV_NAMESPACE_ID", cfg)
        self.assertIn("workers_dev = true", cfg)
        self.assertNotIn("whsec_", cfg)
        self.assertNotIn("SIGNAL_WRITE_TOKEN =", cfg)

    def test_node_syntax_check_if_available(self) -> None:
        node = shutil.which("node")
        if not node:
            self.skipTest("node binary not available")
        proc = subprocess.run(
            [node, "--check", str(WORKER_JS)],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stderr or proc.stdout)


if __name__ == "__main__":
    unittest.main()
