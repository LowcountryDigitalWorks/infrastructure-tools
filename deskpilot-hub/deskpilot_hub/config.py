"""Fail-closed owner configuration loaded from a private config directory."""
from __future__ import annotations

import json
import os
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

from deskpilot_hub.crypto_util import chmod_private_dir, require_private_file
from deskpilot_hub.errors import HubError
from deskpilot_hub.targets import parse_targets, validate_enabled_targets

LOOPBACK_BINDS = frozenset({"127.0.0.1", "localhost", "::1"})

OWNER_FILE = "owner.json"
SIGNING_KEY_FILE = "signing.key"
HUB_FILE = "hub.json"
TARGETS_FILE = "targets.json"
CLIENTS_FILE = "clients.json"
REFRESH_FILE = "refresh_tokens.json"
AUDIT_FILE = "audit.jsonl"
SESSIONS_FILE = "sessions.json"
SETUP_TOKENS_FILE = "setup_tokens.json"
ELEVATED_FILE = "elevated.json"
PASSKEYS_FILE = "passkeys.json"
LEGACY_PASSPHRASE_FILE = "owner.passphrase"

DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 8787


@dataclass(frozen=True)
class HubConfig:
    config_dir: Path
    issuer: str
    signing_key: bytes
    owner: dict
    host: str
    port: int

    @property
    def resource(self) -> str:
        return self.issuer.rstrip("/")

    @property
    def mcp_resource(self) -> str:
        return self.resource + "/mcp"

    def path(self, name: str) -> Path:
        return self.config_dir / name

    @property
    def cookie_secure(self) -> bool:
        return self.issuer.startswith("https://")


def _read_json(path: Path) -> dict:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise HubError("OWNER_CONFIG_INVALID", status=500) from exc
    if not isinstance(data, dict):
        raise HubError("OWNER_CONFIG_INVALID", status=500)
    return data


def normalize_issuer(issuer: str) -> str:
    if not isinstance(issuer, str) or not issuer:
        raise HubError("ISSUER_REQUIRED", status=500)
    parsed = urlsplit(issuer)
    if parsed.scheme != "https" or not parsed.netloc or parsed.path not in {"", "/"}:
        raise HubError("UNSAFE_ISSUER", status=500)
    if parsed.query or parsed.fragment or parsed.username or parsed.password:
        raise HubError("ISSUER_INVALID", status=500)
    return f"{parsed.scheme}://{parsed.netloc}"


def load_config(config_dir: str | Path, *, host: str | None = None, port: int | None = None) -> HubConfig:
    root = Path(config_dir).expanduser().resolve()
    if not root.is_dir():
        raise HubError("OWNER_CONFIG_REQUIRED", "config directory is missing", status=500)

    required = (OWNER_FILE, SIGNING_KEY_FILE, HUB_FILE, TARGETS_FILE)
    for name in required:
        path = root / name
        if not path.is_file():
            raise HubError("OWNER_CONFIG_REQUIRED", f"{name} is missing", status=500)
        try:
            require_private_file(path)
        except PermissionError as exc:
            raise HubError("INSECURE_CONFIG_PERMISSIONS", str(exc), status=500) from exc

    hub = _read_json(root / HUB_FILE)
    owner = _read_json(root / OWNER_FILE)
    issuer = normalize_issuer(str(hub.get("issuer", "")))
    if owner.get("kdf") != "scrypt" or "hash" not in owner or "salt" not in owner:
        raise HubError("OWNER_CONFIG_INVALID", status=500)

    key_text = (root / SIGNING_KEY_FILE).read_text(encoding="utf-8").strip()
    try:
        signing_key = bytes.fromhex(key_text)
    except ValueError as exc:
        raise HubError("OWNER_CONFIG_INVALID", status=500) from exc
    if len(signing_key) < 32:
        raise HubError("OWNER_CONFIG_INVALID", status=500)

    bind_host = host or os.environ.get("DESKPILOT_HUB_HOST") or str(hub.get("host") or DEFAULT_HOST)
    bind_port = port if port is not None else int(os.environ.get("DESKPILOT_HUB_PORT") or hub.get("port") or DEFAULT_PORT)
    if not isinstance(bind_host, str) or bind_host not in LOOPBACK_BINDS:
        raise HubError("UNSAFE_BIND", status=500)
    if isinstance(bind_port, bool) or not isinstance(bind_port, int) or not 0 <= bind_port <= 65535:
        raise HubError("BIND_PORT_INVALID", status=500)
    validate_enabled_targets(parse_targets(_read_json(root / TARGETS_FILE)))

    chmod_private_dir(root)
    return HubConfig(
        config_dir=root,
        issuer=issuer,
        signing_key=signing_key,
        owner=owner,
        host=bind_host,
        port=bind_port,
    )
