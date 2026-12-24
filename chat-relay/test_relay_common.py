"""Direct unit tests for shared zero-dependency primitives in relay_common.py."""
from __future__ import annotations

import hashlib
import math
import unittest

from durable_mailbox import DurableRefused
from relay import RelayError
from relay_common import (
    _FORBIDDEN_SECRET_MARKERS,
    assert_no_secret_markers,
    canonical_json,
    derive_mac_key,
    non_empty_id,
    seal_snapshot,
    sha256_hex,
    verify_snapshot,
)


class NonEmptyIdTests(unittest.TestCase):
    def test_accepts_valid_ascii_and_trims_outer_whitespace(self) -> None:
        self.assertEqual(non_empty_id("role-alpha_1", "BAD_ID"), "role-alpha_1")
        self.assertEqual(non_empty_id("  vesper  ", "BAD_ID"), "vesper")
        self.assertEqual(non_empty_id("a" * 128, "BAD_ID"), "a" * 128)

    def test_rejects_invalid_types_and_shapes(self) -> None:
        bad_values: list[object] = [
            None,
            123,
            True,
            b"abc",
            ["abc"],
            "",
            "   \t\n",
            "has space",
            "has\ttab",
            "caf\u00e9",
            "a" * 129,
        ]
        for val in bad_values:
            with self.subTest(value=val):
                with self.assertRaises(RelayError) as ctx:
                    non_empty_id(val, "CUSTOM_ID_ERR")
                self.assertEqual(ctx.exception.status, 400)
                self.assertEqual(ctx.exception.code, "CUSTOM_ID_ERR")

    def test_respects_custom_max_len(self) -> None:
        self.assertEqual(non_empty_id("abcd", "TOO_LONG", max_len=4), "abcd")
        with self.assertRaises(RelayError) as ctx:
            non_empty_id("abcde", "TOO_LONG", max_len=4)
        self.assertEqual(ctx.exception.code, "TOO_LONG")


class CanonicalJsonTests(unittest.TestCase):
    def test_deterministic_compact_ascii_output(self) -> None:
        out_a = canonical_json({"b": 2, "a": "caf\u00e9", "c": [3, 1]})
        out_b = canonical_json({"c": [3, 1], "a": "caf\u00e9", "b": 2})
        self.assertEqual(out_a, out_b)
        self.assertEqual(out_a, '{"a":"caf\\u00e9","b":2,"c":[3,1]}')
        self.assertTrue(out_a.isascii())

    def test_rejects_non_finite_floats(self) -> None:
        for bad in (math.nan, math.inf, -math.inf, {"nested": [math.nan]}):
            with self.subTest(value=bad):
                with self.assertRaises(ValueError):
                    canonical_json(bad)


class Sha256HexTests(unittest.TestCase):
    def test_matches_stdlib_sha256_utf8(self) -> None:
        sample = "ldw-relay-\u2713"
        expected = hashlib.sha256(sample.encode("utf-8")).hexdigest()
        self.assertEqual(sha256_hex(sample), expected)

    def test_rejects_non_str(self) -> None:
        for bad in (b"bytes", None, 42):
            with self.subTest(value=bad):
                with self.assertRaises(RelayError) as ctx:
                    sha256_hex(bad)  # type: ignore[arg-type]
                self.assertEqual(ctx.exception.status, 400)
                self.assertEqual(ctx.exception.code, "INVALID_DIGEST_INPUT")


class DeriveMacKeyTests(unittest.TestCase):
    def test_domain_and_secret_separation(self) -> None:
        k1 = derive_mac_key(b"secret-a", b"domain-1")
        k2 = derive_mac_key(b"secret-a", b"domain-2")
        k3 = derive_mac_key(b"secret-b", b"domain-1")
        k1_bytearray = derive_mac_key(bytearray(b"secret-a"), bytearray(b"domain-1"))
        self.assertEqual(len(k1), 32)
        self.assertEqual(k1, k1_bytearray)
        self.assertNotEqual(k1, k2)
        self.assertNotEqual(k1, k3)

    def test_rejects_empty_or_wrong_type(self) -> None:
        for bad_secret in (b"", bytearray(), "str", None):
            with self.subTest(secret=bad_secret):
                with self.assertRaises(RelayError) as ctx:
                    derive_mac_key(bad_secret, b"domain")  # type: ignore[arg-type]
                self.assertEqual(ctx.exception.code, "INVALID_SECRET")
        for bad_domain in (b"", bytearray(), "str", None):
            with self.subTest(domain=bad_domain):
                with self.assertRaises(RelayError) as ctx:
                    derive_mac_key(b"secret", bad_domain)  # type: ignore[arg-type]
                self.assertEqual(ctx.exception.code, "INVALID_DOMAIN")


class SnapshotMacTests(unittest.TestCase):
    def test_seal_and_verify_round_trip_is_key_order_invariant(self) -> None:
        key = derive_mac_key(b"test-master-secret", b"snapshot-test")
        snap_a = {"b": 2, "a": 1}
        snap_b = {"a": 1, "b": 2}
        mac = seal_snapshot(key, "audit-v1", snap_a)
        verify_snapshot(key, "audit-v1", mac, snap_b)

    def test_verify_fails_closed_on_tamper_or_bad_mac(self) -> None:
        key = derive_mac_key(b"test-master-secret", b"snapshot-test")
        other_key = derive_mac_key(b"other-master-secret", b"snapshot-test")
        snap = {"count": 1}
        mac = seal_snapshot(key, "audit-v1", snap)

        cases = [
            (key, "audit-v1", mac, {"count": 2}),
            (key, "audit-v2", mac, snap),
            (other_key, "audit-v1", mac, snap),
            (key, "audit-v1", "", snap),
            (key, "audit-v1", "0" * 64, snap),
            (key, "audit-v1", None, snap),
        ]
        for k, dom, expected, data in cases:
            with self.subTest(domain=dom, expected=expected, data=data):
                with self.assertRaises(DurableRefused) as ctx:
                    verify_snapshot(k, dom, expected, data)  # type: ignore[arg-type]
                self.assertEqual(str(ctx.exception), "DURABLE_TAMPER")

    def test_seal_rejects_non_finite_float(self) -> None:
        key = derive_mac_key(b"test-master-secret", b"snapshot-test")
        with self.assertRaises(ValueError):
            seal_snapshot(key, "audit-v1", {"bad": math.nan})


class SecretMarkerTests(unittest.TestCase):
    def test_accepts_clean_nested_structures(self) -> None:
        assert_no_secret_markers(
            {
                "ok": True,
                "count": 3,
                "items": ["hello", ("world", None, 1.5)],
                "note": "synthetic payload only",
            }
        )

    def test_rejects_every_marker_case_insensitively_across_containers(self) -> None:
        for marker in _FORBIDDEN_SECRET_MARKERS:
            upper_val = f"prefix {marker.upper()} suffix"
            for payload in (
                upper_val,
                {upper_val: "value"},
                {"key": upper_val},
                [{"nested": (upper_val,)}],
            ):
                with self.subTest(marker=marker, payload=payload):
                    with self.assertRaises(RelayError) as ctx:
                        assert_no_secret_markers(payload, error_code="LEAK_TEST")
                    self.assertEqual(ctx.exception.status, 400)
                    self.assertEqual(ctx.exception.code, "LEAK_TEST")


if __name__ == "__main__":
    unittest.main()
