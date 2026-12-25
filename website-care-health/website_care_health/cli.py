"""Offline CLI for the Website Care health pipeline."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .pipeline import run_pipeline
from .schemas import SchemaError, normalize_input_text
from .strict_json import StrictJsonError


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Deterministic Website Care & Domain/SEO health monitor"
    )
    parser.add_argument("--input", required=True, help="Path to normalized input JSON")
    parser.add_argument("--out-dir", required=True, help="Directory for report artifacts")
    args = parser.parse_args(argv)

    input_path = Path(args.input)
    out_dir = Path(args.out_dir)
    try:
        snapshot = normalize_input_text(input_path.read_text(encoding="utf-8"))
        result = run_pipeline(snapshot)
    except (OSError, SchemaError, StrictJsonError, json.JSONDecodeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "health-report.json").write_text(
        json.dumps(result["report"], indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    (out_dir / "health-summary.md").write_text(result["markdown"], encoding="utf-8")
    (out_dir / "health-event.json").write_text(
        json.dumps(result["webhook"], indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    (out_dir / "next-alert-keys.json").write_text(
        json.dumps(result["next_alert_keys"], indent=2) + "\n",
        encoding="utf-8",
    )
    print(result["report"]["digest"])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
