"""Disabled-by-default, loopback-only stdlib HTTP OAuth 2.1 / PKCE endpoint adapter.

Wraps ``oauth_store.DurableOAuthStore`` (schema ``crewstew-oauth-store-v2``) with
the same fail-closed safety posture as ``receiver_endpoint.py``:

- Zero external dependencies (Python 3.11+ stdlib only).
- Disabled and loopback-only by default: refuses non-loopback bind addresses
  (only ``127.0.0.1``, ``localhost``, and ``::1``). Live CLI serving requires
  both ``CREWSTEW_OAUTH_ENABLED=1`` and ``--opt-in LDW_CREWSTEW_OAUTH_OPT_IN_V1``.
- Exposes three exact routes:
  - ``POST /oauth/token``: ``authorization_code`` + PKCE ``S256`` exchange and
    ``refresh_token`` rotation with reuse revocation. Requires strict
    ``application/x-www-form-urlencoded`` body with duplicate-key rejection,
    allowlisted parameters per grant type, and strict body-size cap.
  - ``POST /oauth/revoke``: idempotent token-family revocation (optional
    ``client_id`` binding verification before revocation).
  - ``GET /oauth/status``: redacted operational readiness exposing only
    ``DurableOAuthStore.index_stats()`` and safe non-secret flags (zero tokens,
    zero hashes, zero client secrets, zero client IDs).
- Server-derived ``ClientPolicy`` registry only: NEVER accepts or trusts
  caller-supplied ``allowed_scopes``, ``registered_redirect_uris``, or
  ``allow_admin``.
- Strict HTTP framing: requires valid ASCII ``Content-Length``, refuses
  ``Transfer-Encoding``, rejects oversized bodies with ``413``, and returns
  ``404`` for unknown routes / ``405`` for disallowed methods.
- Security headers on every response (success and error):
  ``Cache-Control: no-store``, ``Pragma: no-cache``,
  ``Content-Security-Policy: default-src 'none'; frame-ancestors 'none'``,
  and ``X-Content-Type-Options: nosniff``.
- Strict RFC 8259 JSON responses (``allow_nan=False``).
"""
from __future__ import annotations

import argparse
from collections.abc import Callable, Mapping
from dataclasses import dataclass
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import re
import sys
import threading
from typing import Any
from urllib.parse import unquote_plus, urlsplit

from grokbot_webhook import (
    _is_loopback_host,
    _parse_bool,
    _parse_bounded_int,
    parse_env_file,
)
from oauth_pkce import OAuthError
from oauth_store import OAUTH_STORE_SCHEMA, DurableOAuthStore
from relay_common import RelayError

OAUTH_OPT_IN_TOKEN = "LDW_CREWSTEW_OAUTH_OPT_IN_V1"
DEFAULT_BIND_HOST = "127.0.0.1"
DEFAULT_BIND_PORT = 0
DEFAULT_TOKEN_PATH = "/oauth/token"
DEFAULT_REVOKE_PATH = "/oauth/revoke"
DEFAULT_STATUS_PATH = "/oauth/status"
DEFAULT_MAX_BODY_BYTES = 4096
MIN_BODY_BYTES = 256
HARD_MAX_BODY_BYTES = 8192

STRICT_CSP_HEADER = "default-src 'none'; frame-ancestors 'none'"
_FORM_MEDIA_TYPE = "application/x-www-form-urlencoded"
_JSON_CONTENT_TYPE = "application/json; charset=utf-8"

_ASCII_NONNEG_INT_RE = re.compile(r"^[0-9]+$")
_FORM_KEY_RE = re.compile(r"^[A-Za-z0-9_]{1,64}$")
_PCT_SEQ_RE = re.compile(r"%(?![0-9A-Fa-f]{2})")

_AUTH_CODE_ALLOWED_KEYS = frozenset(
    {"grant_type", "code", "client_id", "redirect_uri", "code_verifier"}
)
_REFRESH_ALLOWED_KEYS = frozenset({"grant_type", "refresh_token", "client_id"})
_REVOKE_ALLOWED_KEYS = frozenset({"family_id", "client_id", "token", "token_type_hint"})
_FORBIDDEN_POLICY_KEYS = frozenset(
    {"allowed_scopes", "registered_redirect_uris", "allow_admin", "policy_version"}
)

_OAUTH_ERROR_STATUS: dict[str, int] = {
    "invalid_client": 401,
    "insufficient_scope": 403,
    "invalid_request": 400,
    "invalid_grant": 400,
    "refresh_token_reused": 400,
    "invalid_scope": 400,
    "invalid_redirect_uri": 400,
    "invalid_token": 400,
    "unsupported_grant_type": 400,
    "corrupt_state": 500,
    "server_error": 500,
}


def _validate_path(path: str, code: str) -> str:
    if (
        type(path) is not str
        or not path.startswith("/")
        or " " in path
        or "?" in path
        or "#" in path
        or "\r" in path
        or "\n" in path
    ):
        raise RelayError(400, code)
    return path


def _extract_media_type(content_type: str | None) -> str:
    if not isinstance(content_type, str):
        return ""
    media_type = content_type.split(";", 1)[0].strip().lower()
    return media_type


def _strict_decode_form_component(raw: str, label: str) -> str:
    if _PCT_SEQ_RE.search(raw):
        raise RelayError(400, f"INVALID_FORM_{label}_ENCODING")
    try:
        decoded = unquote_plus(raw, encoding="utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise RelayError(400, f"INVALID_FORM_{label}_UTF8") from exc
    if any(ch == "\x00" or ch == "\r" or ch == "\n" for ch in decoded):
        raise RelayError(400, f"INVALID_FORM_{label}_CHARS")
    return decoded


def parse_strict_form_urlencoded(
    raw_body: bytes,
    *,
    max_body_bytes: int = DEFAULT_MAX_BODY_BYTES,
) -> dict[str, str]:
    """Parse ``application/x-www-form-urlencoded`` strictly with duplicate-key rejection."""
    if not isinstance(raw_body, (bytes, bytearray)):
        raise RelayError(400, "INVALID_FORM_BODY")
    if len(raw_body) > max_body_bytes:
        raise RelayError(413, "PAYLOAD_TOO_LARGE")
    if not raw_body:
        raise RelayError(400, "EMPTY_BODY")
    try:
        text = bytes(raw_body).decode("utf-8")
    except UnicodeDecodeError as exc:
        raise RelayError(400, "INVALID_UTF8") from exc
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in text):
        raise RelayError(400, "INVALID_FORM_CHARS")

    out: dict[str, str] = {}
    for pair in text.split("&"):
        if not pair or "=" not in pair:
            raise RelayError(400, "MALFORMED_FORM_PAIR")
        raw_key, _, raw_value = pair.partition("=")
        key = _strict_decode_form_component(raw_key, "KEY")
        if not _FORM_KEY_RE.match(key):
            raise RelayError(400, "INVALID_FORM_KEY")
        if key in out:
            raise RelayError(400, "DUPLICATE_FORM_KEY")
        value = _strict_decode_form_component(raw_value, "VALUE")
        out[key] = value
    return out


@dataclass(frozen=True)
class OAuthEndpointConfig:
    """Validated runtime configuration for the loopback-only OAuth 2.1 adapter."""

    store_path: Path
    host: str = DEFAULT_BIND_HOST
    port: int = DEFAULT_BIND_PORT
    enabled: bool = False
    token_path: str = DEFAULT_TOKEN_PATH
    revoke_path: str = DEFAULT_REVOKE_PATH
    status_path: str = DEFAULT_STATUS_PATH
    max_body_bytes: int = DEFAULT_MAX_BODY_BYTES
    bootstrap_store: bool = False

    def __post_init__(self) -> None:
        if not isinstance(self.store_path, Path):
            raise RelayError(400, "INVALID_STORE_PATH")
        if not str(self.store_path).strip():
            raise RelayError(400, "MISSING_STORE_PATH")
        if not _is_loopback_host(self.host):
            raise RelayError(400, "NON_LOOPBACK_BIND_REFUSED")
        if type(self.port) is not int or isinstance(self.port, bool) or not (0 <= self.port <= 65535):
            raise RelayError(400, "INVALID_BIND_PORT")
        if type(self.enabled) is not bool:
            raise RelayError(400, "INVALID_ENABLED_FLAG")
        if type(self.bootstrap_store) is not bool:
            raise RelayError(400, "INVALID_BOOTSTRAP_FLAG")
        _validate_path(self.token_path, "INVALID_TOKEN_PATH")
        _validate_path(self.revoke_path, "INVALID_REVOKE_PATH")
        _validate_path(self.status_path, "INVALID_STATUS_PATH")
        if len({self.token_path, self.revoke_path, self.status_path}) != 3:
            raise RelayError(400, "DUPLICATE_ROUTE_PATH")
        if (
            type(self.max_body_bytes) is not int
            or isinstance(self.max_body_bytes, bool)
            or not (MIN_BODY_BYTES <= self.max_body_bytes <= HARD_MAX_BODY_BYTES)
        ):
            raise RelayError(400, "INVALID_MAX_BODY_BYTES")

    def __repr__(self) -> str:
        return (
            "OAuthEndpointConfig("
            f"enabled={self.enabled!r}, "
            f"host={self.host!r}, "
            f"port={self.port!r}, "
            f"token_path={self.token_path!r}, "
            f"revoke_path={self.revoke_path!r}, "
            f"status_path={self.status_path!r}, "
            f"max_body_bytes={self.max_body_bytes!r}, "
            f"bootstrap_store={self.bootstrap_store!r}, "
            "store_path='<redacted>')"
        )

    @classmethod
    def from_mapping(
        cls,
        env: Mapping[str, str],
        *,
        enabled_override: bool | None = None,
    ) -> "OAuthEndpointConfig":
        """Build validated config from an environment mapping (fail-closed defaults)."""
        store_raw = env.get("CREWSTEW_OAUTH_STORE_PATH", "").strip()
        if not store_raw:
            raise RelayError(400, "MISSING_STORE_PATH")

        host = env.get("CREWSTEW_OAUTH_HOST", "").strip() or DEFAULT_BIND_HOST
        port = _parse_bounded_int(
            env.get("CREWSTEW_OAUTH_PORT"),
            default=DEFAULT_BIND_PORT,
            low=0,
            high=65535,
            code="INVALID_BIND_PORT",
        )
        enabled = (
            enabled_override
            if enabled_override is not None
            else _parse_bool(env.get("CREWSTEW_OAUTH_ENABLED"), default=False)
        )
        token_path = env.get("CREWSTEW_OAUTH_TOKEN_PATH", "").strip() or DEFAULT_TOKEN_PATH
        revoke_path = env.get("CREWSTEW_OAUTH_REVOKE_PATH", "").strip() or DEFAULT_REVOKE_PATH
        status_path = env.get("CREWSTEW_OAUTH_STATUS_PATH", "").strip() or DEFAULT_STATUS_PATH
        max_body_bytes = _parse_bounded_int(
            env.get("CREWSTEW_OAUTH_MAX_BODY_BYTES"),
            default=DEFAULT_MAX_BODY_BYTES,
            low=MIN_BODY_BYTES,
            high=HARD_MAX_BODY_BYTES,
            code="INVALID_MAX_BODY_BYTES",
        )
        bootstrap_store = _parse_bool(env.get("CREWSTEW_OAUTH_BOOTSTRAP"), default=False)

        return cls(
            store_path=Path(store_raw),
            host=host,
            port=port,
            enabled=enabled,
            token_path=token_path,
            revoke_path=revoke_path,
            status_path=status_path,
            max_body_bytes=max_body_bytes,
            bootstrap_store=bootstrap_store,
        )

    @classmethod
    def from_env(
        cls,
        *,
        env_file: str | Path | None = None,
        environ: Mapping[str, str] | None = None,
        enabled_override: bool | None = None,
    ) -> "OAuthEndpointConfig":
        """Load config from optional 0600 dotenv file overridden by process env."""
        merged: dict[str, str] = {}
        if env_file is not None:
            merged.update(parse_env_file(env_file))
        source = os.environ if environ is None else environ
        for key, value in source.items():
            if key.startswith("CREWSTEW_OAUTH_"):
                merged[key] = value
        return cls.from_mapping(merged, enabled_override=enabled_override)


def _oauth_error_response(exc: OAuthError) -> tuple[int, dict[str, Any]]:
    status = _OAUTH_ERROR_STATUS.get(exc.code, 400)
    # Emit bounded, non-secret error payload (never reflect raw tokens/hashes).
    return status, {
        "error": exc.code,
        "error_description": exc.message,
    }


class OAuthEndpointService:
    """Thread-safe HTTP adapter service backed by ``DurableOAuthStore``."""

    def __init__(
        self,
        config: OAuthEndpointConfig,
        *,
        store: DurableOAuthStore | None = None,
        clock: Callable[[], float] | None = None,
    ) -> None:
        self.config = config
        self._lock = threading.Lock()
        self._counters: dict[str, int] = {
            "requestsTotal": 0,
            "tokensIssuedTotal": 0,
            "tokensRotatedTotal": 0,
            "revocationsTotal": 0,
            "rejectedTotal": 0,
            "errorsTotal": 0,
        }
        self.store = (
            store
            if store is not None
            else DurableOAuthStore(
                config.store_path,
                clock=clock,
                bootstrap=config.bootstrap_store,
            )
        )

    def _inc(self, key: str) -> None:
        with self._lock:
            self._counters[key] += 1

    def _check_ready_for_mutation(self) -> tuple[int, dict[str, Any]] | None:
        if not self.config.enabled:
            self._inc("rejectedTotal")
            return 503, {"error": "server_error", "error_code": "OAUTH_DISABLED"}
        try:
            if not self.store.path.exists():
                self._inc("errorsTotal")
                return 503, {"error": "server_error", "error_code": "NOT_READY"}
            # Verify initialized, readable policy store before mutating.
            self.store.index_stats()
        except (OSError, OAuthError):
            self._inc("errorsTotal")
            return 503, {"error": "server_error", "error_code": "NOT_READY"}
        return None

    def status_payload(self) -> dict[str, Any]:
        """Return redacted readiness & aggregate index bounds (zero tokens, zero hashes)."""
        persisted = False
        stats: dict[str, int] = {}
        store_ok = True
        try:
            persisted = self.store.path.exists()
            if persisted:
                stats = self.store.index_stats()
        except (OSError, OAuthError):
            store_ok = False
        with self._lock:
            counters = dict(self._counters)
        ready = store_ok and persisted and self.config.enabled
        if not store_ok:
            status = "DEGRADED"
        elif not persisted:
            status = "NOT_READY"
        else:
            status = "OK"
        return {
            "status": status,
            "service": "crewstew-oauth",
            "schema": OAUTH_STORE_SCHEMA,
            "enabled": self.config.enabled,
            "mode": "loopback_only",
            "ready": ready,
            "persisted": persisted,
            "pkceMethodRequired": "S256",
            "policySource": "server_derived_registry",
            "indexStats": stats,
            "counters": counters,
        }

    def handle_token_request(
        self,
        *,
        content_type: str | None,
        raw_body: bytes,
    ) -> tuple[int, dict[str, Any]]:
        """Handle ``POST /oauth/token`` (authorization_code + refresh_token grants)."""
        self._inc("requestsTotal")
        not_ready = self._check_ready_for_mutation()
        if not_ready is not None:
            return not_ready

        if _extract_media_type(content_type) != _FORM_MEDIA_TYPE:
            self._inc("rejectedTotal")
            return 415, {"error": "invalid_request", "error_code": "UNSUPPORTED_MEDIA_TYPE"}

        try:
            form = parse_strict_form_urlencoded(raw_body, max_body_bytes=self.config.max_body_bytes)
            if any(k in _FORBIDDEN_POLICY_KEYS for k in form):
                self._inc("rejectedTotal")
                return 400, {"error": "invalid_request", "error_code": "CALLER_POLICY_REFUSED"}

            grant_type = form.get("grant_type", "")
            if grant_type == "authorization_code":
                extra = set(form.keys()) - _AUTH_CODE_ALLOWED_KEYS
                if extra:
                    self._inc("rejectedTotal")
                    return 400, {"error": "invalid_request", "error_code": "UNEXPECTED_FORM_FIELD"}
                for req in ("code", "client_id", "redirect_uri", "code_verifier"):
                    if not form.get(req):
                        self._inc("rejectedTotal")
                        return 400, {"error": "invalid_request", "error_code": f"MISSING_{req.upper()}"}
                pair = self.store.exchange_authorization_code(
                    code=form["code"],
                    client_id=form["client_id"],
                    redirect_uri=form["redirect_uri"],
                    code_verifier=form["code_verifier"],
                )
                self._inc("tokensIssuedTotal")
            elif grant_type == "refresh_token":
                extra = set(form.keys()) - _REFRESH_ALLOWED_KEYS
                if extra:
                    self._inc("rejectedTotal")
                    return 400, {"error": "invalid_request", "error_code": "UNEXPECTED_FORM_FIELD"}
                for req in ("refresh_token", "client_id"):
                    if not form.get(req):
                        self._inc("rejectedTotal")
                        return 400, {"error": "invalid_request", "error_code": f"MISSING_{req.upper()}"}
                pair = self.store.rotate_refresh_token(
                    refresh_token=form["refresh_token"],
                    client_id=form["client_id"],
                )
                self._inc("tokensRotatedTotal")
            else:
                self._inc("rejectedTotal")
                return 400, {"error": "unsupported_grant_type", "error_code": "UNSUPPORTED_GRANT_TYPE"}

            return 200, {
                "access_token": pair.access_token,
                "token_type": pair.token_type,
                "expires_in": pair.expires_in,
                "refresh_token": pair.refresh_token,
                "scope": " ".join(pair.scopes),
                "family_id": pair.family_id,
            }
        except RelayError as exc:
            self._inc("rejectedTotal")
            return exc.status, {"error": "invalid_request", "error_code": exc.code}
        except OAuthError as exc:
            status, payload = _oauth_error_response(exc)
            if status >= 500:
                self._inc("errorsTotal")
            else:
                self._inc("rejectedTotal")
            return status, payload
        except Exception:
            self._inc("errorsTotal")
            return 500, {"error": "server_error", "error_code": "INTERNAL_ERROR"}

    def handle_revoke_request(
        self,
        *,
        content_type: str | None,
        raw_body: bytes,
    ) -> tuple[int, dict[str, Any]]:
        """Handle ``POST /oauth/revoke`` (RFC 7009 token revocation or explicit family revocation)."""
        self._inc("requestsTotal")
        not_ready = self._check_ready_for_mutation()
        if not_ready is not None:
            return not_ready

        if _extract_media_type(content_type) != _FORM_MEDIA_TYPE:
            self._inc("rejectedTotal")
            return 415, {"error": "invalid_request", "error_code": "UNSUPPORTED_MEDIA_TYPE"}

        try:
            form = parse_strict_form_urlencoded(raw_body, max_body_bytes=self.config.max_body_bytes)
            if any(k in _FORBIDDEN_POLICY_KEYS for k in form):
                self._inc("rejectedTotal")
                return 400, {"error": "invalid_request", "error_code": "CALLER_POLICY_REFUSED"}
            extra = set(form.keys()) - _REVOKE_ALLOWED_KEYS
            if extra:
                self._inc("rejectedTotal")
                return 400, {"error": "invalid_request", "error_code": "UNEXPECTED_FORM_FIELD"}

            token = form.get("token")
            family_id = form.get("family_id", "")
            claimed_client = form.get("client_id")
            token_type_hint = form.get("token_type_hint")
            if token_type_hint is not None and token_type_hint not in ("access_token", "refresh_token"):
                self._inc("rejectedTotal")
                return 400, {"error": "unsupported_token_type", "error_code": "UNSUPPORTED_TOKEN_TYPE"}

            if token is not None:
                if not token:
                    self._inc("rejectedTotal")
                    return 400, {"error": "invalid_request", "error_code": "MISSING_TOKEN"}
                if not claimed_client or not claimed_client.strip():
                    self._inc("rejectedTotal")
                    return 401, {"error": "invalid_client", "error_code": "MISSING_CLIENT_ID"}
                revoked = self.store.revoke_token(
                    token,
                    client_id=claimed_client,
                    token_type_hint=token_type_hint,
                )
                if revoked:
                    self._inc("revocationsTotal")
                return 200, {"status": "OK", "revoked": bool(revoked)}

            if not family_id:
                self._inc("rejectedTotal")
                return 400, {"error": "invalid_request", "error_code": "MISSING_FAMILY_ID"}

            # If caller supplies client_id, verify binding before revoking so one
            # client cannot revoke another client's family via mismatching claim.
            # Only treat invalid_grant (unknown family_id) as a 200 no-op; fail closed
            # on storage/corruption faults.
            if claimed_client is not None:
                try:
                    info = self.store.family_status(family_id)
                except OAuthError as exc:
                    if exc.error == "invalid_grant":
                        return 200, {"status": "OK", "revoked": False}
                    raise
                if not hmac.compare_digest(claimed_client.strip(), info["client_id"]):
                    self._inc("rejectedTotal")
                    return 401, {"error": "invalid_client", "error_code": "CLIENT_ID_MISMATCH"}

            revoked = self.store.revoke_family(family_id)
            if revoked:
                self._inc("revocationsTotal")
            return 200, {"status": "OK", "revoked": bool(revoked)}
        except RelayError as exc:
            self._inc("rejectedTotal")
            return exc.status, {"error": "invalid_request", "error_code": exc.code}
        except OAuthError as exc:
            status, payload = _oauth_error_response(exc)
            if status >= 500:
                self._inc("errorsTotal")
            else:
                self._inc("rejectedTotal")
            return status, payload
        except Exception:
            self._inc("errorsTotal")
            return 500, {"error": "server_error", "error_code": "INTERNAL_ERROR"}


def make_handler_class(service: OAuthEndpointService) -> type[BaseHTTPRequestHandler]:
    """Build a ``BaseHTTPRequestHandler`` subclass bound to ``service``."""

    class OAuthHTTPRequestHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        server_version = "crewstew-oauth/1.0"
        sys_version = ""
        timeout = 10.0

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            # Suppress default stderr logging so tokens/paths/headers never leak.
            return

        def _send_json(self, status: int, payload: dict[str, Any]) -> None:
            body = (
                json.dumps(payload, separators=(",", ":"), sort_keys=True, allow_nan=False) + "\n"
            ).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", _JSON_CONTENT_TYPE)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("Pragma", "no-cache")
            self.send_header("Content-Security-Policy", STRICT_CSP_HEADER)
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(body)

        def _route_path(self) -> str:
            return urlsplit(self.path).path

        def _read_bounded_body(self) -> bytes | None:
            if self.headers.get("Transfer-Encoding") is not None:
                service._inc("requestsTotal")
                service._inc("rejectedTotal")
                self._send_json(400, {"error": "invalid_request", "error_code": "TRANSFER_ENCODING_REFUSED"})
                return None

            raw_cl = self.headers.get("Content-Length")
            if raw_cl is None:
                service._inc("requestsTotal")
                service._inc("rejectedTotal")
                self._send_json(411, {"error": "invalid_request", "error_code": "CONTENT_LENGTH_REQUIRED"})
                return None

            cleaned_cl = raw_cl.strip()
            if not _ASCII_NONNEG_INT_RE.match(cleaned_cl):
                service._inc("requestsTotal")
                service._inc("rejectedTotal")
                self._send_json(400, {"error": "invalid_request", "error_code": "INVALID_CONTENT_LENGTH"})
                return None

            content_length = int(cleaned_cl)
            if content_length > service.config.max_body_bytes:
                service._inc("requestsTotal")
                service._inc("rejectedTotal")
                self._send_json(413, {"error": "invalid_request", "error_code": "PAYLOAD_TOO_LARGE"})
                return None

            raw_body = self.rfile.read(content_length) if content_length > 0 else b""
            if len(raw_body) != content_length:
                service._inc("requestsTotal")
                service._inc("rejectedTotal")
                self._send_json(400, {"error": "invalid_request", "error_code": "INCOMPLETE_BODY"})
                return None
            return raw_body

        def do_GET(self) -> None:  # noqa: N802
            path = self._route_path()
            if path == service.config.status_path:
                payload = service.status_payload()
                self._send_json(200 if payload["status"] == "OK" else 503, payload)
                return
            if path in (service.config.token_path, service.config.revoke_path):
                self._send_json(405, {"error": "invalid_request", "error_code": "METHOD_NOT_ALLOWED"})
                return
            self._send_json(404, {"error": "invalid_request", "error_code": "NOT_FOUND"})

        def do_POST(self) -> None:  # noqa: N802
            path = self._route_path()
            if path == service.config.status_path:
                self._send_json(405, {"error": "invalid_request", "error_code": "METHOD_NOT_ALLOWED"})
                return
            if path not in (service.config.token_path, service.config.revoke_path):
                self._send_json(404, {"error": "invalid_request", "error_code": "NOT_FOUND"})
                return

            raw_body = self._read_bounded_body()
            if raw_body is None:
                return

            content_type = self.headers.get("Content-Type")
            if path == service.config.token_path:
                status, payload = service.handle_token_request(
                    content_type=content_type,
                    raw_body=raw_body,
                )
            else:
                status, payload = service.handle_revoke_request(
                    content_type=content_type,
                    raw_body=raw_body,
                )
            self._send_json(status, payload)

        def do_PUT(self) -> None:  # noqa: N802
            self._send_json(405, {"error": "invalid_request", "error_code": "METHOD_NOT_ALLOWED"})

        def do_DELETE(self) -> None:  # noqa: N802
            self._send_json(405, {"error": "invalid_request", "error_code": "METHOD_NOT_ALLOWED"})

        def do_PATCH(self) -> None:  # noqa: N802
            self._send_json(405, {"error": "invalid_request", "error_code": "METHOD_NOT_ALLOWED"})

        def do_HEAD(self) -> None:  # noqa: N802
            self._send_json(405, {"error": "invalid_request", "error_code": "METHOD_NOT_ALLOWED"})

        def do_OPTIONS(self) -> None:  # noqa: N802
            self._send_json(405, {"error": "invalid_request", "error_code": "METHOD_NOT_ALLOWED"})

    return OAuthHTTPRequestHandler


class LoopbackOAuthHTTPServer(ThreadingHTTPServer):
    """Loopback-only ``ThreadingHTTPServer`` refusing public interface binds."""

    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, service: OAuthEndpointService) -> None:
        if not _is_loopback_host(service.config.host):
            raise RelayError(400, "NON_LOOPBACK_BIND_REFUSED")
        self.service = service
        handler_cls = make_handler_class(service)
        super().__init__((service.config.host, service.config.port), handler_cls)


def create_oauth_server(
    config: OAuthEndpointConfig,
    *,
    store: DurableOAuthStore | None = None,
    clock: Callable[[], float] | None = None,
) -> LoopbackOAuthHTTPServer:
    """Create a loopback-only OAuth 2.1 HTTP server backed by ``DurableOAuthStore``."""
    service = OAuthEndpointService(config, store=store, clock=clock)
    return LoopbackOAuthHTTPServer(service)


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Disabled-by-default, loopback-only CrewStew OAuth 2.1 HTTP adapter (stdlib only).",
    )
    parser.add_argument("--env-file", help="Path to 0600 env file outside git.")
    parser.add_argument("--opt-in", help=f"Required opt-in token ({OAUTH_OPT_IN_TOKEN}) to bind.")
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--check-config", action="store_true", help="Validate config without binding.")
    mode.add_argument("--serve", action="store_true", help="Serve on configured loopback host/port.")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    try:
        config = OAuthEndpointConfig.from_env(env_file=args.env_file)
        if args.check_config:
            print(
                json.dumps(
                    {
                        "status": "OK",
                        "enabled": config.enabled,
                        "host": config.host,
                        "port": config.port,
                        "tokenPath": config.token_path,
                        "revokePath": config.revoke_path,
                        "statusPath": config.status_path,
                        "maxBodyBytes": config.max_body_bytes,
                        "bootstrapStore": config.bootstrap_store,
                    },
                    sort_keys=True,
                    allow_nan=False,
                )
            )
            return 0

        if not config.enabled:
            raise RelayError(403, "OAUTH_DISABLED")
        if args.opt_in != OAUTH_OPT_IN_TOKEN:
            raise RelayError(403, "OPT_IN_REQUIRED")

        server = create_oauth_server(config)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass
        finally:
            server.server_close()
        return 0
    except RelayError as exc:
        print(
            json.dumps({"status": "ERROR", "code": exc.code}, sort_keys=True, allow_nan=False),
            file=sys.stderr,
        )
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
