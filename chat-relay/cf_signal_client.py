"""Zero-dependency stdlib client for the LDW Cloudflare Worker signal relay.

Connects `ldw-beats-01` (durable SQLite/mailbox) to the optional edge
payload-free monotonic poke relay (`deploy/cf-signal-worker/worker.js`):
- Zero external dependencies (`urllib.request` only).
- NO hardcoded URLs or tokens; never logs or leaks secrets in repr/errors.
- Enforces `https://` except for strict loopback (`127.0.0.1`, `localhost`, `::1`).
- Enforces `event_signal.py` v0 payload allowlist (`room_id`, `seq`, `changed_at`,
  `event_type` ONLY; rejects any extra/body/secret keys before sending).
- Supports conditional `If-None-Match` polling (`304 Not Modified`).
- Sends a non-default `User-Agent` header (verified live: `GET /signal/<room_id>`
  is unauthenticated, returns `200 OK` -> `304 Not Modified` with `ETag`, and
  nests `seq` under `rooms[room_id]["seq"]`, while Cloudflare blocks Python's
  default `Python-urllib/*` User-Agent with `403 Forbidden`).
- Bounded timeout (default `10.0s`) and **zero blind retries** on timeout or
  transport uncertainty (`HOLD_UNKNOWN_TIMEOUT`).
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import math
import os
import sys
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Callable

from event_signal import (
    ALLOWED_POKE_KEYS,
    SIGNAL_EVENT_TYPES,
    _normalize_room_id,
)
from relay import RelayError

DEFAULT_TIMEOUT_S = 10.0
MAX_TIMEOUT_S = 30.0
MAX_RESPONSE_BYTES = 16_384
USER_AGENT = "ldw-relay-cf-signal-client/v0"
_REDIRECT_STATUS_CODES = frozenset({301, 302, 303, 307, 308})


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Fail closed on HTTP 3xx redirects so auth headers are never forwarded."""

    def _refuse(self, req: urllib.request.Request, fp: Any, code: int, headers: Any) -> Any:
        raise urllib.error.HTTPError(
            req.full_url,
            int(code),
            "REDIRECT_REFUSED",
            headers,
            fp,
        )

    def redirect_request(self, req: urllib.request.Request, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> Any:
        return self._refuse(req, fp, code, headers)

    def http_error_301(self, req: urllib.request.Request, fp: Any, code: int, msg: str, headers: Any) -> Any:
        return self._refuse(req, fp, code, headers)

    def http_error_302(self, req: urllib.request.Request, fp: Any, code: int, msg: str, headers: Any) -> Any:
        return self._refuse(req, fp, code, headers)

    def http_error_303(self, req: urllib.request.Request, fp: Any, code: int, msg: str, headers: Any) -> Any:
        return self._refuse(req, fp, code, headers)

    def http_error_307(self, req: urllib.request.Request, fp: Any, code: int, msg: str, headers: Any) -> Any:
        return self._refuse(req, fp, code, headers)

    def http_error_308(self, req: urllib.request.Request, fp: Any, code: int, msg: str, headers: Any) -> Any:
        return self._refuse(req, fp, code, headers)


_NO_REDIRECT_OPENER = urllib.request.build_opener(_NoRedirectHandler())


def _default_urlopen(req: urllib.request.Request, timeout: float = DEFAULT_TIMEOUT_S) -> Any:
    return _NO_REDIRECT_OPENER.open(req, timeout=timeout)


def validate_user_agent(user_agent: str) -> str:
    """Validate non-default User-Agent header to avoid Cloudflare 403 on Python-urllib."""
    if type(user_agent) is not str:
        raise RelayError(400, "INVALID_USER_AGENT")
    cleaned = user_agent.strip()
    if not cleaned or len(cleaned) > 128 or any(ord(ch) < 32 or ord(ch) == 127 for ch in cleaned):
        raise RelayError(400, "INVALID_USER_AGENT")
    if cleaned.lower().startswith("python-urllib"):
        raise RelayError(400, "INVALID_USER_AGENT")
    return cleaned


def _is_loopback_host(hostname: str | None) -> bool:
    if not hostname:
        return False
    cleaned = hostname.strip().lower().strip("[]")
    if cleaned == "localhost":
        return True
    try:
        return ipaddress.ip_address(cleaned).is_loopback
    except ValueError:
        return False


def validate_worker_base_url(base_url: str) -> str:
    """Validate base URL: require `https://` unless targeting strict loopback."""
    if type(base_url) is not str or not base_url.strip():
        raise RelayError(400, "INVALID_WORKER_URL")
    cleaned = base_url.strip().rstrip("/")
    parsed = urllib.parse.urlparse(cleaned)
    if parsed.scheme not in {"https", "http"}:
        raise RelayError(400, "INVALID_WORKER_SCHEME")
    if parsed.username or parsed.password:
        raise RelayError(400, "WORKER_URL_CREDENTIALS_FORBIDDEN")
    if parsed.query or parsed.fragment:
        raise RelayError(400, "WORKER_URL_QUERY_FORBIDDEN")
    if not parsed.hostname:
        raise RelayError(400, "INVALID_WORKER_URL")
    if parsed.scheme == "http" and not _is_loopback_host(parsed.hostname):
        raise RelayError(400, "HTTPS_REQUIRED")
    return cleaned


def validate_poke_dict(payload: dict[str, Any], room_id: str) -> dict[str, Any]:
    """Validate payload-free monotonic poke matching `event_signal.py` v0."""
    if type(payload) is not dict:
        raise RelayError(400, "INVALID_POKE_PAYLOAD")
    extra_keys = set(payload.keys()) - ALLOWED_POKE_KEYS
    if extra_keys:
        raise RelayError(400, "POKE_PAYLOAD_FORBIDDEN")
    normalized_room = _normalize_room_id(room_id)
    payload_room = _normalize_room_id(payload.get("room_id"))
    if payload_room != normalized_room:
        raise RelayError(400, "INVALID_ROOM_ID")
    seq = payload.get("seq")
    if type(seq) is not int or seq < 0:
        raise RelayError(400, "INVALID_SEQ")
    changed_at = payload.get("changed_at")
    if type(changed_at) is not str or not changed_at.strip() or len(changed_at) > 64:
        raise RelayError(400, "INVALID_CHANGED_AT")
    event_type = payload.get("event_type")
    if type(event_type) is not str or event_type not in SIGNAL_EVENT_TYPES:
        raise RelayError(400, "INVALID_EVENT_TYPE")
    return {
        "room_id": normalized_room,
        "seq": seq,
        "changed_at": changed_at.strip(),
        "event_type": event_type,
    }


def parse_room_seq(data: Any, room_id: str) -> tuple[int | None, str | None]:
    """Strictly parse non-negative integer ``seq`` for ``room_id``.

    Returns ``(seq, None)`` for valid snapshots or ``(None, error_code)`` when the
    payload is non-object, missing the target room/sequence, or malformed.
    Supports canonical ``worker.js`` snapshots (``{"rooms": {room_id: {"seq": N}}}``)
    plus ``{"signal": {"seq": N}}`` and top-level ``{"seq": N}``.
    """
    if type(data) is not dict:
        return None, "INVALID_SIGNAL_RESPONSE"
    norm_room = _normalize_room_id(room_id)
    if "rooms" in data:
        rooms = data.get("rooms")
        if type(rooms) is not dict:
            return None, "INVALID_SIGNAL_RESPONSE"
        if norm_room not in rooms:
            return None, "ROOM_NOT_FOUND"
        entry = rooms.get(norm_room)
        if type(entry) is not dict:
            return None, "INVALID_SIGNAL_RESPONSE"
        raw_seq = entry.get("seq")
        if type(raw_seq) is int and raw_seq >= 0:
            return raw_seq, None
        return None, "INVALID_SIGNAL_SEQ"
    if "signal" in data:
        signal_obj = data.get("signal")
        if type(signal_obj) is not dict:
            return None, "INVALID_SIGNAL_RESPONSE"
        raw_seq = signal_obj.get("seq")
        if type(raw_seq) is int and raw_seq >= 0:
            return raw_seq, None
        return None, "INVALID_SIGNAL_SEQ"
    if "seq" in data:
        raw_seq = data.get("seq")
        if type(raw_seq) is int and raw_seq >= 0:
            return raw_seq, None
        return None, "INVALID_SIGNAL_SEQ"
    return None, "MISSING_SIGNAL_SEQ"


def extract_room_seq(data: Any, room_id: str) -> int:
    """Extract current non-negative integer ``seq`` for ``room_id`` from a Worker snapshot.

    Returns ``0`` when absent or malformed. Prefer ``parse_room_seq()`` when callers
    must distinguish valid ``seq=0`` from missing or invalid payloads.
    """
    seq, err = parse_room_seq(data, room_id)
    return seq if err is None and seq is not None else 0


@dataclass(frozen=True)
class SignalClientResult:
    ok: bool
    status_code: int | None
    decision: str
    etag: str | None = None
    not_modified: bool = False
    error_code: str | None = None
    data: dict[str, Any] | None = None

    def to_safe_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "status_code": self.status_code,
            "decision": self.decision,
            "etag": self.etag,
            "not_modified": self.not_modified,
            "error_code": self.error_code,
            "data": self.data,
        }


@dataclass(frozen=True)
class SignalPollResult:
    ok: bool
    decision: str
    seq: int | None
    etag: str | None = None
    status_code: int | None = None
    not_modified: bool = False
    advanced: bool = False
    error_code: str | None = None

    def to_safe_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "decision": self.decision,
            "seq": self.seq,
            "etag": self.etag,
            "status_code": self.status_code,
            "not_modified": self.not_modified,
            "advanced": self.advanced,
            "error_code": self.error_code,
        }


class CfSignalClient:
    """Minimal stdlib client for `deploy/cf-signal-worker/worker.js`."""

    def __init__(
        self,
        base_url: str,
        *,
        write_token: str | None = None,
        timeout_s: float = DEFAULT_TIMEOUT_S,
        user_agent: str = USER_AGENT,
        urlopen: Callable[..., Any] | None = None,
    ) -> None:
        self.base_url = validate_worker_base_url(base_url)
        if (
            isinstance(timeout_s, bool)
            or not isinstance(timeout_s, (int, float))
            or not math.isfinite(timeout_s)
            or timeout_s <= 0
            or timeout_s > MAX_TIMEOUT_S
        ):
            raise RelayError(400, "INVALID_TIMEOUT")
        self.user_agent = validate_user_agent(user_agent)
        self._write_token = write_token.strip() if isinstance(write_token, str) and write_token.strip() else None
        self.timeout_s = float(timeout_s)
        self._urlopen = urlopen or _default_urlopen

    def __repr__(self) -> str:
        return (
            f"CfSignalClient(base_url={self.base_url!r}, "
            f"has_write_token={self._write_token is not None}, "
            f"timeout_s={self.timeout_s!r})"
        )

    @classmethod
    def from_env(
        cls,
        *,
        url_env: str = "LDW_SIGNAL_WORKER_URL",
        token_env: str = "LDW_SIGNAL_WRITE_TOKEN",
        timeout_s: float = DEFAULT_TIMEOUT_S,
        user_agent: str = USER_AGENT,
        urlopen: Callable[..., Any] | None = None,
    ) -> "CfSignalClient":
        base_url = os.environ.get(url_env, "")
        token = os.environ.get(token_env)
        return cls(base_url, write_token=token, timeout_s=timeout_s, user_agent=user_agent, urlopen=urlopen)

    def _request(
        self,
        method: str,
        path: str,
        *,
        headers: dict[str, str] | None = None,
        body_bytes: bytes | None = None,
    ) -> SignalClientResult:
        url = f"{self.base_url}{path}"
        req_headers = {"User-Agent": self.user_agent, "Accept": "application/json"}
        if headers:
            req_headers.update(headers)
        req = urllib.request.Request(url, data=body_bytes, headers=req_headers, method=method)
        try:
            with self._urlopen(req, timeout=self.timeout_s) as resp:
                status = int(getattr(resp, "status", resp.getcode()))
                resp_headers = getattr(resp, "headers", {})
                etag = resp_headers.get("ETag") if resp_headers else None
                raw = resp.read(MAX_RESPONSE_BYTES + 1)
                if len(raw) > MAX_RESPONSE_BYTES:
                    return SignalClientResult(
                        ok=False,
                        status_code=status,
                        decision="ERROR",
                        etag=etag,
                        error_code="RESPONSE_TOO_LARGE",
                    )
                if 300 <= status < 400 and status != 304:
                    return SignalClientResult(
                        ok=False,
                        status_code=status,
                        decision="ERROR",
                        etag=etag,
                        error_code="REDIRECT_REFUSED",
                    )
                parsed = json.loads(raw.decode("utf-8"), parse_constant=lambda c: (_ for _ in ()).throw(ValueError(c))) if raw else {}
                if type(parsed) is not dict:
                    return SignalClientResult(
                        ok=False,
                        status_code=status,
                        decision="ERROR",
                        etag=etag,
                        error_code="INVALID_SIGNAL_RESPONSE",
                    )
                decision = str(parsed.get("decision") or ("OK" if 200 <= status < 300 else "ERROR"))
                return SignalClientResult(
                    ok=200 <= status < 300,
                    status_code=status,
                    decision=decision,
                    etag=etag or parsed.get("etag"),
                    data=parsed,
                )
        except urllib.error.HTTPError as exc:
            status = int(exc.code)
            resp_headers = getattr(exc, "headers", {}) or {}
            etag = resp_headers.get("ETag")
            if status == 304:
                try:
                    exc.close()
                except Exception:
                    pass
                return SignalClientResult(
                    ok=True,
                    status_code=304,
                    decision="NOT_MODIFIED",
                    etag=etag,
                    not_modified=True,
                )
            if status in _REDIRECT_STATUS_CODES or (300 <= status < 400):
                try:
                    exc.close()
                except Exception:
                    pass
                return SignalClientResult(
                    ok=False,
                    status_code=status,
                    decision="ERROR",
                    etag=etag,
                    error_code="REDIRECT_REFUSED",
                )
            err_code = f"HTTP_{status}"
            try:
                body = exc.read(MAX_RESPONSE_BYTES)
                if body:
                    parsed_err = json.loads(body.decode("utf-8"), parse_constant=lambda c: (_ for _ in ()).throw(ValueError(c)))
                    if isinstance(parsed_err, dict) and isinstance(parsed_err.get("error"), str):
                        err_code = parsed_err["error"]
            except Exception:
                pass
            finally:
                try:
                    exc.close()
                except Exception:
                    pass
            return SignalClientResult(
                ok=False,
                status_code=status,
                decision="ERROR",
                etag=etag,
                error_code=err_code,
            )
        except (TimeoutError, urllib.error.URLError) as exc:
            reason = getattr(exc, "reason", exc)
            if isinstance(reason, TimeoutError) or isinstance(exc, TimeoutError):
                return SignalClientResult(
                    ok=False,
                    status_code=None,
                    decision="HOLD_UNKNOWN_TIMEOUT",
                    error_code="REQUEST_TIMEOUT",
                )
            return SignalClientResult(
                ok=False,
                status_code=None,
                decision="HOLD_UNKNOWN_TIMEOUT",
                error_code="NETWORK_ERROR",
            )
        except (ValueError, UnicodeDecodeError):
            return SignalClientResult(
                ok=False,
                status_code=None,
                decision="ERROR",
                error_code="INVALID_RESPONSE_JSON",
            )

    def health(self) -> SignalClientResult:
        return self._request("GET", "/health")

    def get_signal(self, room_id: str, *, if_none_match: str | None = None) -> SignalClientResult:
        norm = _normalize_room_id(room_id)
        headers: dict[str, str] = {}
        if if_none_match:
            headers["If-None-Match"] = if_none_match.strip()
        return self._request("GET", f"/signal/{norm}", headers=headers)

    def poll_room_once(
        self,
        room_id: str,
        *,
        last_etag: str | None = None,
        last_seq: int | None = None,
    ) -> SignalPollResult:
        """Poll ``GET /signal/<room_id>`` once using conditional ``ETag`` / ``304`` handling.

        Extracts ``seq`` from nested ``rooms[room_id]["seq"]`` via ``extract_room_seq()``.
        """
        if last_seq is not None and (type(last_seq) is not int or last_seq < 0):
            raise RelayError(400, "INVALID_SEQ")
        res = self.get_signal(room_id, if_none_match=last_etag)
        if not res.ok:
            return SignalPollResult(
                ok=False,
                decision=res.decision,
                seq=last_seq,
                etag=last_etag,
                status_code=res.status_code,
                error_code=res.error_code,
            )
        if res.not_modified:
            return SignalPollResult(
                ok=True,
                decision="IDLE",
                seq=last_seq,
                etag=res.etag or last_etag,
                status_code=304,
                not_modified=True,
                advanced=False,
            )
        seq, parse_err = parse_room_seq(res.data, room_id)
        if parse_err is not None or seq is None:
            return SignalPollResult(
                ok=False,
                decision="ERROR",
                seq=last_seq,
                etag=last_etag,
                status_code=res.status_code,
                not_modified=False,
                advanced=False,
                error_code=parse_err or "INVALID_SIGNAL_RESPONSE",
            )
        # Preserve monotonic high-water (seq, etag): never regress on stale-cache reads.
        if last_seq is not None and seq < last_seq:
            return SignalPollResult(
                ok=True,
                decision="IDLE",
                seq=last_seq,
                etag=last_etag,
                status_code=res.status_code,
                not_modified=False,
                advanced=False,
            )
        if last_seq is not None and seq == last_seq:
            return SignalPollResult(
                ok=True,
                decision="IDLE",
                seq=last_seq,
                etag=res.etag or last_etag,
                status_code=res.status_code,
                not_modified=False,
                advanced=False,
            )
        advanced = seq > last_seq if last_seq is not None else seq > 0
        return SignalPollResult(
            ok=True,
            decision="ADVANCE" if advanced else "IDLE",
            seq=seq,
            etag=res.etag if advanced or last_etag is None else (res.etag or last_etag),
            status_code=res.status_code,
            not_modified=False,
            advanced=advanced,
        )

    def post_poke(
        self,
        room_id: str,
        *,
        seq: int,
        changed_at: str,
        event_type: str,
    ) -> SignalClientResult:
        if not self._write_token:
            raise RelayError(401, "MISSING_WRITE_TOKEN")
        poke = validate_poke_dict(
            {
                "room_id": room_id,
                "seq": seq,
                "changed_at": changed_at,
                "event_type": event_type,
            },
            room_id,
        )
        body = json.dumps(poke, separators=(",", ":"), sort_keys=True, allow_nan=False).encode("utf-8")
        headers = {
            "Authorization": f"Bearer {self._write_token}",
            "Content-Type": "application/json; charset=utf-8",
        }
        return self._request("POST", f"/signal/{poke['room_id']}", headers=headers, body_bytes=body)


def _format_table(result: SignalClientResult) -> str:
    tag = "[OK]" if result.ok else ("[WARN]" if result.decision == "HOLD_UNKNOWN_TIMEOUT" else "[ERR]")
    lines = [
        "LDW CF Signal Client",
        f"  Status   : {tag} {result.decision}",
        f"  HTTP     : {result.status_code if result.status_code is not None else 'none'}",
    ]
    if result.etag:
        lines.append(f"  ETag     : {result.etag}")
    if result.error_code:
        lines.append(f"  Error    : {result.error_code}")
    if result.decision == "HOLD_UNKNOWN_TIMEOUT":
        lines.append("  Hint     : Do not blind-retry; check GET /signal/<room> first.")
    return "\n".join(lines)


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="cf_signal_client.py",
        description="Read-only/opt-in client for the LDW Cloudflare Worker signal relay (zero external deps).",
        epilog="Exit codes: 0=OK, 1=degraded/remote error/HOLD, 2=usage/config error.",
    )
    parser.add_argument(
        "--url",
        default="",
        help="Worker base URL (defaults to LDW_SIGNAL_WORKER_URL env var). Must be https:// unless loopback.",
    )
    parser.add_argument(
        "--format",
        choices=("json", "table"),
        default="table",
        help="Output format (default: table).",
    )
    parser.add_argument("--json", action="store_true", help="Alias for --format json.")
    parser.add_argument("--timeout", type=float, default=DEFAULT_TIMEOUT_S, help="Timeout in seconds (<=30).")
    sub = parser.add_subparsers(dest="cmd", required=True)
    sub.add_parser("health", help="Check GET /health.")
    get_p = sub.add_parser("get", help="Check GET /signal/<room>.")
    get_p.add_argument("room_id", help="Normalized room id (e.g. pilot-room).")
    get_p.add_argument("--if-none-match", default="", help="Optional quoted ETag for 304 check.")
    poke_p = sub.add_parser(
        "poke",
        help="Send one payload-free monotonic poke (reads token strictly from LDW_SIGNAL_WRITE_TOKEN).",
    )
    poke_p.add_argument("room_id", help="Normalized room id (e.g. pilot-room).")
    poke_p.add_argument(
        "--seq",
        type=int,
        default=None,
        help="Explicit monotonic seq (default: GET /signal/<room> and use current_seq + 1).",
    )
    poke_p.add_argument(
        "--event-type",
        choices=tuple(sorted(SIGNAL_EVENT_TYPES)),
        default="message_persisted",
        help="Payload-free event type (default: message_persisted).",
    )
    poke_p.add_argument(
        "--changed-at",
        default="",
        help="Optional ISO-8601 UTC timestamp (default: current UTC time).",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    fmt = "json" if args.json else args.format
    base_url = args.url or os.environ.get("LDW_SIGNAL_WORKER_URL", "")
    try:
        write_token = os.environ.get("LDW_SIGNAL_WRITE_TOKEN") if args.cmd == "poke" else None
        client = CfSignalClient(base_url, write_token=write_token, timeout_s=args.timeout)
        if args.cmd == "health":
            res = client.health()
        elif args.cmd == "get":
            res = client.get_signal(args.room_id, if_none_match=args.if_none_match or None)
        else:
            if not write_token or not write_token.strip():
                raise RelayError(401, "MISSING_WRITE_TOKEN")
            if args.seq is None:
                current = client.get_signal(args.room_id)
                if not current.ok:
                    print(json.dumps(current.to_safe_dict(), sort_keys=True, allow_nan=False) if fmt == "json" else _format_table(current))
                    return 1
                next_seq = extract_room_seq(current.data, args.room_id) + 1
            else:
                next_seq = args.seq
            changed_at = args.changed_at.strip() or datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
            res = client.post_poke(
                args.room_id,
                seq=next_seq,
                changed_at=changed_at,
                event_type=args.event_type,
            )
    except RelayError as exc:
        err_res = SignalClientResult(
            ok=False,
            status_code=exc.status,
            decision="ERROR",
            error_code=exc.code,
        )
        print(json.dumps(err_res.to_safe_dict(), sort_keys=True, allow_nan=False) if fmt == "json" else _format_table(err_res))
        return 2
    print(json.dumps(res.to_safe_dict(), sort_keys=True, allow_nan=False) if fmt == "json" else _format_table(res))
    return 0 if res.ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
