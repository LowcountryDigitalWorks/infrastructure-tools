"""deskpilot-hub CLI: owner setup, hub serve, and Linux target agent."""
from __future__ import annotations

import argparse
import getpass
import json
import os
import sys
from pathlib import Path

from deskpilot_hub.config import (
    DEFAULT_HOST,
    DEFAULT_PORT,
    HUB_FILE,
    OWNER_FILE,
    SIGNING_KEY_FILE,
    TARGETS_FILE,
    load_config,
    normalize_issuer,
)
from deskpilot_hub.crypto_util import (
    chmod_private_dir,
    generate_passphrase,
    generate_signing_key,
    hash_passphrase,
    write_private_file,
)
from deskpilot_hub.errors import HubError
from deskpilot_hub.http_server import serve
from deskpilot_hub.owner_auth import mint_setup_link, set_passphrase_from_cli
from deskpilot_hub.target_agent import generate_target_token, init_target, parse_csv_list, serve_target

STARTER_TARGETS = {
    "targets": [
        {
            "name": "pc-office-2023",
            "tailscale_host": "pc-office-2023",
            "base_url": "http://pc-office-2023:8741",
            "enabled": False,
            "auth_token_env": "DESKPILOT_TARGET_PC_OFFICE_2023_TOKEN",
            "capabilities": ["health", "typed_tools"],
        },
        {
            "name": "plex-htpc",
            "tailscale_host": "plex-htpc",
            "base_url": "http://plex-htpc:8741",
            "enabled": False,
            "auth_token_env": "DESKPILOT_TARGET_PLEX_HTPC_TOKEN",
            "capabilities": ["health", "typed_tools"],
        },
        {
            "name": "ldw-beats-01",
            "tailscale_host": "ldw-beats-01",
            "base_url": "http://ldw-beats-01:8741",
            "enabled": False,
            "auth_token_env": "DESKPILOT_TARGET_LDW_BEATS_01_TOKEN",
            "capabilities": ["health", "typed_tools"],
        },
    ]
}


def init_owner(config_dir: Path, issuer: str, passphrase_out: Path | None) -> dict[str, str]:
    issuer = normalize_issuer(issuer)
    chmod_private_dir(config_dir)
    passphrase = generate_passphrase()
    owner = hash_passphrase(passphrase)
    write_private_file(config_dir / OWNER_FILE, json.dumps(owner, indent=2, sort_keys=True) + "\n")
    write_private_file(config_dir / SIGNING_KEY_FILE, generate_signing_key().hex() + "\n")
    write_private_file(
        config_dir / HUB_FILE,
        json.dumps({"issuer": issuer, "host": DEFAULT_HOST, "port": DEFAULT_PORT}, indent=2, sort_keys=True) + "\n",
    )
    targets_path = config_dir / TARGETS_FILE
    if not targets_path.exists():
        write_private_file(targets_path, json.dumps(STARTER_TARGETS, indent=2, sort_keys=True) + "\n")
    else:
        os.chmod(targets_path, 0o600)
    out_path = passphrase_out if passphrase_out is not None else config_dir / "owner.passphrase"
    write_private_file(out_path, passphrase + "\n")
    return {
        "config_dir": str(config_dir),
        "issuer": issuer,
        "passphrase_file": str(out_path),
        "targets_file": str(targets_path),
    }


def _read_passphrase(passphrase_file: str | None) -> str:
    if passphrase_file:
        return Path(passphrase_file).expanduser().read_text(encoding="utf-8").strip()
    if sys.stdin.isatty():
        return getpass.getpass("New owner passphrase: ")
    return sys.stdin.read().strip()


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="deskpilot-hub", description="DeskPilot Remote MCP Hub")
    sub = parser.add_subparsers(dest="command", required=True)

    init_cmd = sub.add_parser("init-owner", help="generate owner secrets and starter config")
    init_cmd.add_argument("--config-dir", required=True)
    init_cmd.add_argument("--issuer", required=True)
    init_cmd.add_argument("--passphrase-out")

    serve_cmd = sub.add_parser("serve", help="serve the hub on loopback by default")
    serve_cmd.add_argument("--config-dir", default=os.environ.get("DESKPILOT_HUB_CONFIG_DIR"))
    serve_cmd.add_argument("--host", default=os.environ.get("DESKPILOT_HUB_HOST", DEFAULT_HOST))
    serve_cmd.add_argument("--port", type=int, default=int(os.environ.get("DESKPILOT_HUB_PORT", DEFAULT_PORT)))

    mint_cmd = sub.add_parser("mint-setup-link", help="print a one-time owner passphrase setup URL")
    mint_cmd.add_argument("--config-dir", required=True)
    mint_cmd.add_argument("--ttl-minutes", type=int, default=60)

    set_cmd = sub.add_parser("set-passphrase", help="set the owner passphrase from stdin or a file")
    set_cmd.add_argument("--config-dir", required=True)
    set_cmd.add_argument("--passphrase-file")

    init_target_cmd = sub.add_parser("init-target", help="create a local target token and sandbox")
    init_target_cmd.add_argument("--config-dir", required=True)
    init_target_cmd.add_argument("--sandbox-dir", required=True)
    init_target_cmd.add_argument("--token-out", required=True)
    init_target_cmd.add_argument(
        "--fresh-bundle",
        action="store_true",
        help="create a new private target bundle without replacing an existing target",
    )

    target_serve = sub.add_parser("target-serve", help="serve the fail-closed target agent")
    target_serve.add_argument("--host", default="127.0.0.1")
    target_serve.add_argument("--port", type=int, default=8741)
    target_serve.add_argument("--token-file", required=True)
    target_serve.add_argument("--sandbox-dir", required=True)
    target_serve.add_argument("--allow-wildcard-bind", action="store_true")
    target_serve.add_argument("--allow-writes", action="store_true", help="allow sandbox fs_write and session changes")
    target_serve.add_argument("--allowed-services", default="")
    target_serve.add_argument("--allowed-read-roots", default="")
    target_serve.add_argument("--allowed-read-files", default="")
    target_serve.add_argument("--allowed-health-urls", default="")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        if args.command == "init-owner":
            result = init_owner(
                Path(args.config_dir).expanduser(),
                args.issuer,
                Path(args.passphrase_out).expanduser() if args.passphrase_out else None,
            )
            print(json.dumps({
                "state": "OWNER_INITIALIZED",
                "config_dir": result["config_dir"],
                "issuer": result["issuer"],
                "passphrase_file": result["passphrase_file"],
                "targets_file": result["targets_file"],
            }, sort_keys=True))
            return 0
        if args.command == "serve":
            if not args.config_dir:
                raise HubError("OWNER_CONFIG_REQUIRED", "--config-dir is required", status=500)
            config = load_config(args.config_dir, host=args.host, port=args.port)
            serve(config)
            return 0
        if args.command == "mint-setup-link":
            print(mint_setup_link(Path(args.config_dir).expanduser(), args.ttl_minutes))
            return 0
        if args.command == "set-passphrase":
            passphrase = _read_passphrase(args.passphrase_file)
            set_passphrase_from_cli(Path(args.config_dir).expanduser(), passphrase)
            print(json.dumps({"state": "PASSPHRASE_UPDATED"}, sort_keys=True))
            return 0
        if args.command == "init-target":
            paths = tuple(Path(p).expanduser() for p in (args.config_dir, args.sandbox_dir, args.token_out))
            if args.fresh_bundle:
                from deskpilot_hub.target_bootstrap_storage import CommitUnconfirmed, create_target_bundle

                try:
                    result = create_target_bundle(*paths, generate_target_token() + "\n")
                except CommitUnconfirmed as exc:
                    raise HubError(
                        "TARGET_COMMIT_UNCONFIRMED",
                        "Inspect the existing target; do not retry setup.",
                    ) from exc
                except FileExistsError as exc:
                    raise HubError("TARGET_ALREADY_EXISTS", "Existing target was not replaced.") from exc
                except (OSError, ValueError) as exc:
                    raise HubError(
                        "TARGET_SETUP_REFUSED",
                        "Fresh setup requires supported storage, a private parent, and bundled paths.",
                    ) from exc
            else:
                result = init_target(*paths)
            print(json.dumps({"state": "TARGET_INITIALIZED", **result}, sort_keys=True))
            return 0
        if args.command == "target-serve":
            serve_target(
                args.host,
                args.port,
                Path(args.token_file).expanduser(),
                Path(args.sandbox_dir).expanduser(),
                allow_wildcard_bind=bool(args.allow_wildcard_bind),
                allow_writes=bool(args.allow_writes),
                allowed_services=parse_csv_list(args.allowed_services),
                allowed_read_roots=parse_csv_list(args.allowed_read_roots),
                allowed_read_files=parse_csv_list(args.allowed_read_files),
                allowed_health_urls=parse_csv_list(args.allowed_health_urls),
            )
            return 0
        parser.error("unknown command")
        return 2
    except HubError as exc:
        print(json.dumps({"error": exc.code, "message": exc.message}, sort_keys=True), file=sys.stderr)
        return 1
    except ValueError as exc:
        print(json.dumps({"error": str(exc)}, sort_keys=True), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
