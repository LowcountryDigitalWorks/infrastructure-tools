"""CLI entry for DeskPilot commercial foundations."""
from __future__ import annotations

import argparse
import json
import os
import sys

from deskpilot.commercial.entitlements import EntitlementEngine, load_entitlement_store
from deskpilot.commercial.plans import load_plan_catalog
from deskpilot.crawler.tool import run_crawl_tool
from deskpilot.errors import DeskPilotError
from deskpilot.identity_providers.adapter import IdentityAdapter
from deskpilot.identity_providers.config import load_identity_config
from deskpilot.pilot_server import serve_pilot


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="deskpilot")
    sub = parser.add_subparsers(dest="command", required=True)

    crawl_parser = sub.add_parser("crawl", help="Run a bounded public crawl")
    crawl_parser.add_argument("--url", required=True)
    crawl_parser.add_argument("--max-pages", type=int, default=5)
    crawl_parser.add_argument("--max-depth", type=int, default=1)
    crawl_parser.add_argument("--allow-domain", action="append", default=[])
    crawl_parser.add_argument("--ignore-robots", action="store_true")

    identity_parser = sub.add_parser("identity-start", help="Start an identity login")
    identity_parser.add_argument("--config", required=True)
    identity_parser.add_argument("--redirect-uri", required=True)
    identity_parser.add_argument("--provider")

    pilot_parser = sub.add_parser("serve-pilot", help="Serve the commercial pilot HTTP surface")
    pilot_parser.add_argument("--host", default=os.environ.get("DESKPILOT_PILOT_HOST", "127.0.0.1"))
    pilot_parser.add_argument("--port", type=int, default=int(os.environ.get("DESKPILOT_PILOT_PORT", "8080")))

    entitlements_parser = sub.add_parser(
        "entitlements-check",
        help="Read-only entitlement inspection and dry-run quota check",
    )
    entitlements_parser.add_argument("--plans", default=os.environ.get("DESKPILOT_PLANS_CONFIG", "config/plans.example.json"))
    entitlements_parser.add_argument(
        "--entitlements",
        default=os.environ.get("DESKPILOT_ENTITLEMENTS_CONFIG", "config/entitlements.example.json"),
    )
    entitlements_parser.add_argument("--workspace-id", required=True)
    entitlements_parser.add_argument(
        "--mode",
        choices=("commercial", "self-hosted"),
        default="commercial" if os.environ.get("DESKPILOT_DEPLOYMENT_MODE", "").strip().lower() in {"commercial", "hosted"} else "self-hosted",
    )
    entitlements_parser.add_argument("--connected-targets", type=int)
    entitlements_parser.add_argument("--concurrent-sessions", type=int)
    entitlements_parser.add_argument("--now", type=int)
    entitlements_parser.add_argument("--grace-seconds", type=int)

    args = parser.parse_args(argv)
    try:
        if args.command == "crawl":
            payload = run_crawl_tool({
                "url": args.url,
                "max_pages": args.max_pages,
                "max_depth": args.max_depth,
                "domain_allowlist": args.allow_domain,
                "respect_robots": not args.ignore_robots,
            })
            json.dump(payload, sys.stdout, indent=2, sort_keys=True)
            sys.stdout.write("\n")
            return 0
        if args.command == "identity-start":
            adapter = IdentityAdapter(load_identity_config(args.config))
            payload = adapter.start_login(redirect_uri=args.redirect_uri, provider_id=args.provider)
            json.dump(payload, sys.stdout, indent=2, sort_keys=True)
            sys.stdout.write("\n")
            return 0
        if args.command == "serve-pilot":
            serve_pilot(args.host, args.port)
            return 0
        if args.command == "entitlements-check":
            catalog = load_plan_catalog(args.plans)
            store = load_entitlement_store(args.entitlements)
            clock = (lambda: args.now) if args.now is not None else None
            engine = EntitlementEngine(
                catalog=catalog,
                store=store,
                mode=args.mode if args.mode in {"commercial", "self-hosted"} else "self-hosted",
                clock=clock,
                grace_period_seconds=args.grace_seconds,
            )
            payload = engine.inspect(
                args.workspace_id,
                connected_targets=args.connected_targets,
                concurrent_sessions=args.concurrent_sessions,
            )
            json.dump(payload, sys.stdout, indent=2, sort_keys=True)
            sys.stdout.write("\n")
            return 0 if payload.get("allowed") else 3
    except DeskPilotError as exc:
        json.dump(exc.as_dict(), sys.stderr, indent=2, sort_keys=True)
        sys.stderr.write("\n")
        return 2
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
