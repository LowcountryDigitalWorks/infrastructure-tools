"""Zero-dependency latency sanity benchmark for hot LDW Relay paths.

Measures p50 / p95 / max latency (ms) and throughput (ops/sec) using
``time.perf_counter()`` in an isolated temporary directory so it never touches
live state or starts a listener. Designed to confirm headroom on low-power
``ldw-beats-01`` hardware.
"""
from __future__ import annotations

import argparse
import base64
import json
import math
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

from event_signal import EventSignaler
from unified_store import UNIFIED_STORE_OPT_IN, UnifiedRelayStore
from webhook_dedupe import WebhookDedupeStore
from webhook_pipeline import process_standard_webhook
from webhook_verify import sign_standard_webhook


def _summarize(samples_ms: list[float]) -> dict[str, float]:
    if not all(isinstance(s, (int, float)) and not isinstance(s, bool) and math.isfinite(s) for s in samples_ms):
        raise ValueError("benchmark samples must be finite numbers")
    ordered = sorted(samples_ms)
    n = len(ordered)
    if n == 0:
        return {"count": 0, "p50_ms": 0.0, "p95_ms": 0.0, "max_ms": 0.0, "ops_per_s": 0.0}
    p50 = ordered[int(0.50 * (n - 1))]
    p95 = ordered[int(0.95 * (n - 1))]
    total_s = sum(ordered) / 1000.0
    ops = (n / total_s) if total_s > 0 else 0.0
    return {
        "count": n,
        "p50_ms": round(p50, 3),
        "p95_ms": round(p95, 3),
        "max_ms": round(ordered[-1], 3),
        "ops_per_s": round(ops, 1),
    }


def run_benchmarks(*, iterations: int = 25) -> dict[str, Any]:
    """Run synthetic micro-benchmarks for hot relay durability paths."""
    if type(iterations) is not int or iterations < 5 or iterations > 500:
        raise ValueError("iterations must be an integer between 5 and 500")

    results: dict[str, Any] = {}
    with tempfile.TemporaryDirectory(prefix="ldw-relay-bench-") as tmp:
        root = Path(tmp)

        # 1. EventSignaler emit + atomic write_signal_snapshot (0644 + flock + fsync)
        sig = EventSignaler()
        sig_path = root / "signal.json"
        sig_samples: list[float] = []
        for i in range(1, iterations + 1):
            t0 = time.perf_counter()
            sig.emit("muse", room_id="bench-room", seq=i, min_interval_override_s=0)
            sig.write_signal_snapshot(sig_path)
            sig_samples.append((time.perf_counter() - t0) * 1000.0)
        results["event_signal_write"] = _summarize(sig_samples)

        # 2. WebhookDedupeStore check_and_record (digest-only atomic 0600 + flock)
        dedupe_path = root / "webhook_dedupe.json"
        store = WebhookDedupeStore(dedupe_path, ttl_s=3600, max_entries=1000)
        dedupe_samples: list[float] = []
        for i in range(iterations):
            t0 = time.perf_counter()
            store.check_and_record(f"evt-bench-{i}")
            dedupe_samples.append((time.perf_counter() - t0) * 1000.0)
        results["webhook_dedupe_record"] = _summarize(dedupe_samples)

        # 3. End-to-end offline webhook_pipeline (verify + dedupe + signal)
        pipe_dedupe = WebhookDedupeStore(root / "pipe_dedupe.json", ttl_s=3600, max_entries=1000)
        pipe_sig = EventSignaler()
        pipe_sig_path = root / "pipe_signal.json"
        secret = "whsec_" + base64.b64encode(b"bench-synthetic-key-material-32b").decode("ascii")
        now_ts = int(time.time())
        body = b'{"event":"ping"}'
        pipe_samples: list[float] = []
        for i in range(1, iterations + 1):
            wid = f"msg-bench-{i}"
            sig_hdr = sign_standard_webhook(
                webhook_id=wid,
                webhook_timestamp=now_ts,
                raw_body=body,
                secret=secret,
            )
            headers = {
                "webhook-id": wid,
                "webhook-timestamp": str(now_ts),
                "webhook-signature": sig_hdr,
            }
            t0 = time.perf_counter()
            res = process_standard_webhook(
                headers=headers,
                raw_body=body,
                secret=secret,
                dedupe_store=pipe_dedupe,
                signaler=pipe_sig,
                target_principal="grokbot",
                room_id="bench-pipe",
                seq=i,
                signal_path=pipe_sig_path,
                now=float(now_ts),
            )
            pipe_samples.append((time.perf_counter() - t0) * 1000.0)
            assert res["accepted"] and not res["duplicate"]
        results["webhook_pipeline_e2e"] = _summarize(pipe_samples)

        # 4. UnifiedRelayStore SQLite writes (DELETE + EXTRA + secure_delete)
        sql_dir = root / "sql"
        ustore = UnifiedRelayStore(sql_dir, b"B" * 32, opt_in=UNIFIED_STORE_OPT_IN)
        try:
            sql_samples: list[float] = []
            for i in range(iterations):
                t0 = time.perf_counter()
                ustore.apply_batch([("s2_messages", f"m-{i}", {"seq": i, "room": "bench"})])
                sql_samples.append((time.perf_counter() - t0) * 1000.0)
            results["unified_store_write"] = _summarize(sql_samples)
        finally:
            ustore.close()

    return {
        "schema_version": "ldw-relay-bench-v1",
        "iterations": iterations,
        "isolated_temp_dir": True,
        "standing_listener_started": False,
        "benchmarks": results,
    }


def _format_table(report: dict[str, Any]) -> str:
    """Render a NO_COLOR-safe aligned ASCII table for hot-path benchmarks."""
    lines = [
        f"[OK] LDW Relay Hot-Path Benchmark (iterations={report['iterations']}, isolated temp dir)",
        f"{'BENCHMARK':<24} {'P50 (ms)':>10} {'P95 (ms)':>10} {'MAX (ms)':>10} {'OPS/S':>10}",
        f"{'-' * 24} {'-' * 10} {'-' * 10} {'-' * 10} {'-' * 10}",
    ]
    for name, stats in report["benchmarks"].items():
        lines.append(
            f"{name:<24} {stats['p50_ms']:>10.3f} {stats['p95_ms']:>10.3f} "
            f"{stats['max_ms']:>10.3f} {stats['ops_per_s']:>10.1f}"
        )
    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="bench_hot_paths",
        description="Zero-dependency latency sanity benchmark for LDW Chat Relay.",
        epilog="Exit codes: 0=OK, 1=benchmark error, 2=usage/config error.",
    )
    parser.add_argument("--iterations", type=int, default=25, help="Iterations per benchmark (5..500).")
    parser.add_argument(
        "--format",
        choices=("table", "json"),
        default="table",
        help="Output format (default: table).",
    )
    parser.add_argument("--json", action="store_true", help="Alias for --format json.")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    fmt = "json" if args.json else args.format
    try:
        report = run_benchmarks(iterations=args.iterations)
    except ValueError as exc:
        if fmt == "json":
            print(json.dumps({"ok": False, "error": str(exc)}, sort_keys=True, ensure_ascii=True, allow_nan=False))
        else:
            print(f"[ERR] {exc}", file=sys.stderr)
        return 2
    if fmt == "json":
        print(json.dumps(report, sort_keys=True, ensure_ascii=True, allow_nan=False))
    else:
        print(_format_table(report))
    return 0


if __name__ == "__main__":
    sys.exit(main())
