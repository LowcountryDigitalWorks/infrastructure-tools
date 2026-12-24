"""Unit tests for strict zero-dependency config loader (`relay_config.py`)."""
from __future__ import annotations

import unittest

from relay_config import ConfigError, RelayConfig, load_relay_config


class RelayConfigTests(unittest.TestCase):
    def test_defaults_when_env_empty(self) -> None:
        cfg = load_relay_config({})
        self.assertEqual(cfg, RelayConfig())
        safe = cfg.to_safe_dict()
        self.assertEqual(safe["poll_floor_s"], 300)
        self.assertEqual(safe["timezone"], "America/New_York")
        self.assertFalse(safe["standing_listener_enabled"])
        self.assertFalse(safe["store_dir_set"])

    def test_valid_overrides_and_safe_dict(self) -> None:
        cfg = load_relay_config(
            {
                "LDW_RELAY_POLL_FLOOR_S": "600",
                "LDW_RELAY_HTTP_TIMEOUT_S": "15",
                "LDW_RELAY_MAX_BODY_BYTES": "8192",
                "LDW_RELAY_DEDUPE_TTL_S": "3600",
                "LDW_RELAY_DEDUPE_MAX_EVENTS": "1000",
                "LDW_RELAY_LOG_MAX_BYTES": "65536",
                "LDW_RELAY_LOG_BACKUP_COUNT": "3",
                "LDW_RELAY_WEBHOOK_SKEW_S": "120",
                "LDW_RELAY_TIMEZONE": "UTC",
                "LDW_RELAY_UNIFIED_STORE_OPT_IN": "yes",
                "LDW_RELAY_STANDING_LISTENER_ENABLED": "false",
                "LDW_RELAY_STORE_DIR": "/var/lib/ldw-relay",
                "UNRELATED_ENV": "ignored",
            }
        )
        self.assertEqual(cfg.poll_floor_s, 600)
        self.assertEqual(cfg.http_timeout_s, 15)
        self.assertEqual(cfg.max_body_bytes, 8192)
        self.assertEqual(cfg.dedupe_ttl_s, 3600)
        self.assertEqual(cfg.dedupe_max_events, 1000)
        self.assertEqual(cfg.log_max_bytes, 65536)
        self.assertEqual(cfg.log_backup_count, 3)
        self.assertEqual(cfg.webhook_skew_s, 120)
        self.assertEqual(cfg.timezone, "UTC")
        self.assertTrue(cfg.unified_store_opt_in)
        self.assertFalse(cfg.standing_listener_enabled)
        self.assertEqual(cfg.store_dir, "/var/lib/ldw-relay")
        safe = cfg.to_safe_dict()
        self.assertTrue(safe["store_dir_set"])
        self.assertNotIn("/var/lib/ldw-relay", repr(safe))

    def test_rejects_secret_like_keys_without_echoing_value(self) -> None:
        sentinel = "super-sensitive-do-not-leak-999"
        for key in (
            "LDW_RELAY_API_KEY",
            "LDW_RELAY_TOKEN",
            "LDW_RELAY_HMAC_SECRET",
            "LDW_RELAY_MASTER_SECRET",
            "LDW_RELAY_WEBHOOK_KEY",
            "LDW_RELAY_PASSWORD",
        ):
            with self.assertRaises(ConfigError) as ctx:
                load_relay_config({key: sentinel})
            self.assertNotIn(sentinel, str(ctx.exception))

    def test_allows_relay_master_secret_outside_ldw_relay_prefix(self) -> None:
        sentinel = "synthetic-master-secret-not-in-prefix"
        cfg = load_relay_config({"RELAY_MASTER_SECRET": sentinel})
        self.assertEqual(cfg, RelayConfig())
        self.assertNotIn(sentinel, repr(cfg.to_safe_dict()))

    def test_rejects_unknown_keys_fail_closed(self) -> None:
        with self.assertRaises(ConfigError):
            load_relay_config({"LDW_RELAY_TYPO_FIELD": "123"})
        # Opt-out of fail_closed allows ignoring unknown non-secret keys.
        cfg = load_relay_config({"LDW_RELAY_TYPO_FIELD": "123"}, fail_closed=False)
        self.assertEqual(cfg.poll_floor_s, 300)

    def test_rejects_out_of_bounds_and_bad_types(self) -> None:
        with self.assertRaises(ConfigError):
            load_relay_config({"LDW_RELAY_POLL_FLOOR_S": "5"})
        with self.assertRaises(ConfigError):
            load_relay_config({"LDW_RELAY_HTTP_TIMEOUT_S": "999"})
        with self.assertRaises(ConfigError):
            load_relay_config({"LDW_RELAY_LOG_BACKUP_COUNT": "0"})
        with self.assertRaises(ConfigError):
            load_relay_config({"LDW_RELAY_POLL_FLOOR_S": "not-an-int"})
        with self.assertRaises(ConfigError):
            load_relay_config({"LDW_RELAY_UNIFIED_STORE_OPT_IN": "maybe"})

    def test_rejects_standing_listener_enable_and_traversal_and_bad_tz(self) -> None:
        with self.assertRaises(ConfigError):
            load_relay_config({"LDW_RELAY_STANDING_LISTENER_ENABLED": "true"})
        with self.assertRaises(ConfigError):
            load_relay_config({"LDW_RELAY_STORE_DIR": "/tmp/../etc"})
        with self.assertRaises(ConfigError):
            load_relay_config({"LDW_RELAY_STORE_DIR": "bad\x00dir"})
        with self.assertRaises(ConfigError):
            load_relay_config({"LDW_RELAY_TIMEZONE": "Mars/Olympus_Mons"})


    def test_rejects_unicode_digits_and_malformed_timezone(self):
        with self.assertRaises(ConfigError):
            load_relay_config({"LDW_RELAY_POLL_FLOOR_S": "٣٠٠"})
        with self.assertRaises(ConfigError):
            load_relay_config({"LDW_RELAY_TIMEZONE": "/etc/passwd"})
        with self.assertRaises(ConfigError):
            load_relay_config({"LDW_RELAY_TIMEZONE": "UTC\x00bad"})

if __name__ == "__main__":
    unittest.main()
