"""LDW Chat Relay: local, in-memory, role-authenticated message transport.

Not a ChatGPT UI integration or a conversation wake API. No runtime dependency on
GitHub, ChatGPT Work, or an OpenAI API key. Production deployment is NOT implied.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import time
import uuid
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import socket
from threading import BoundedSemaphore, RLock, Timer
from urllib.parse import parse_qs, urlsplit

ROLE = re.compile(r"^[a-z][a-z0-9_-]{1,31}$")
MAX_BODY = 8192
MAX_ROLES = 16
MAX_CLIENT_THREADS = 8
MAX_CONNECTION_SECONDS = 4.0
MAX_MESSAGES = 128
MAX_PER_SENDER = 16
TTL_SECONDS = 900
PAGE_WIRE_BYTES = 32768
REQUEST_WIRE_BYTES = 16384


class RelayError(Exception):
    def __init__(self, status: int, code: str):
        super().__init__(code)
        self.status = status
        self.code = code


def _unique_json_object(pairs: list[tuple[str, object]]) -> dict:
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON key")
        result[key] = value
    return result


def reject_json_constant(value: str) -> None:
    raise ValueError("non-finite JSON constant")


_reject_json_constant = reject_json_constant


def canonical_id(value: object) -> str:
    try:
        parsed = uuid.UUID(str(value))
    except (ValueError, TypeError, AttributeError):
        raise RelayError(400, "INVALID_MESSAGE_ID") from None
    if str(parsed) != value:
        raise RelayError(400, "INVALID_MESSAGE_ID")
    return str(parsed)


def role_name(value: object) -> str:
    if not isinstance(value, str) or not ROLE.fullmatch(value):
        raise RelayError(400, "INVALID_ROLE")
    return value


@dataclass
class Message:
    message_id: str
    sender: str
    recipient: str
    body: str
    reply_to: str | None
    created_at: float
    expires_at: float
    acknowledged: bool = False

    def view(self) -> dict:
        return {
            "message_id": self.message_id,
            "sender": self.sender,
            "recipient": self.recipient,
            "body": self.body,
            "reply_to": self.reply_to,
            "created_at": self.created_at,
        }


class Mailbox:
    def __init__(self, master_secret: bytes, clock=time.time, allowed_roles: tuple[str, ...] = (), expiry_clock=time.monotonic):
        if len(master_secret) < 32:
            raise ValueError("relay master secret must be at least 32 bytes")
        if not isinstance(allowed_roles, (list, tuple)) or not 2 <= len(allowed_roles) <= MAX_ROLES:
            raise ValueError("INVALID_ROLE_ROSTER")
        try:
            self._roles = frozenset(role_name(x) for x in allowed_roles)
        except RelayError:
            raise ValueError("INVALID_ROLE_ROSTER") from None
        if len(self._roles) != len(allowed_roles):
            raise ValueError("INVALID_ROLE_ROSTER")
        self._secret = master_secret
        self._clock = clock  # wall-clock metadata only; never TTL authority
        self._expiry_clock = expiry_clock
        self._last_expiry_tick = expiry_clock()
        self._messages: dict[str, Message] = {}
        self._lock = RLock()

    def token_for_role(self, role: str) -> str:
        """For trusted local provisioning only. Never expose as an HTTP endpoint."""
        role_name(role)
        if role not in self._roles:
            raise RelayError(403, "ROLE_NOT_REGISTERED")
        return hmac.new(self._secret, b"ldw-relay-v1:" + role.encode(), hashlib.sha256).hexdigest()

    def authenticate(self, role: str, provided: str) -> None:
        try:
            role_name(role)
        except RelayError:
            raise RelayError(401, "UNAUTHORIZED") from None
        if role not in self._roles:
            raise RelayError(401, "UNAUTHORIZED")
        if (not isinstance(provided, str) or not re.fullmatch(r"[0-9a-f]{64}", provided)
                or not hmac.compare_digest(self.token_for_role(role), provided)):
            raise RelayError(401, "UNAUTHORIZED")

    def _expiry_now(self) -> float:
        # In-memory high-water mark: backwards wall-clock/ticker adjustments
        # cannot resurrect expired UUIDs or release retained tombstones late.
        self._last_expiry_tick = max(self._last_expiry_tick, self._expiry_clock())
        return self._last_expiry_tick

    def _gc(self) -> None:
        now = self._expiry_now()
        for k, msg in list(self._messages.items()):
            if msg.expires_at <= now:
                del self._messages[k]

    def send(self, actor: str, data: dict) -> dict:
        if not isinstance(data, dict) or set(data) - {
            "message_id", "sender", "recipient", "body", "reply_to"
        }:
            raise RelayError(400, "INVALID_ENVELOPE")
        if not {"message_id", "sender", "recipient", "body"} <= set(data):
            raise RelayError(400, "INVALID_ENVELOPE")
        msg_id = canonical_id(data["message_id"])
        sender = role_name(data["sender"])
        recipient = role_name(data["recipient"])
        if sender != actor or sender == recipient:
            raise RelayError(403, "ROLE_MISMATCH")
        if recipient not in self._roles:
            raise RelayError(403, "ROLE_NOT_REGISTERED")
        body = data["body"]
        if not isinstance(body, str) or not body:
            raise RelayError(400, "INVALID_BODY")
        try:
            size = len(body.encode("utf-8"))
        except UnicodeEncodeError:
            raise RelayError(400, "INVALID_BODY") from None
        if size > MAX_BODY:
            raise RelayError(400, "INVALID_BODY")
        reply_to = data.get("reply_to")
        if reply_to is not None:
            reply_to = canonical_id(reply_to)
        with self._lock:
            self._gc()
            previous = self._messages.get(msg_id)
            if previous:
                if (previous.sender, previous.recipient, previous.body, previous.reply_to) != (
                    sender, recipient, body, reply_to
                ):
                    raise RelayError(409, "MESSAGE_ID_CONFLICT")
                return {"message_id": msg_id, "state": "IN_MAILBOX", "duplicate": True}
            if reply_to is not None:
                parent = self._messages.get(reply_to)
                if parent is None or parent.sender != recipient or parent.recipient != actor:
                    raise RelayError(400, "INVALID_REPLY_TO")
            if len(self._messages) >= MAX_MESSAGES:
                raise RelayError(429, "MAILBOX_FULL")
            # Acknowledged messages retain their slot until expiration so a
            # sender cannot evade the allowance by immediately ACKing/retrying.
            if sum(msg.sender == actor for msg in self._messages.values()) >= MAX_PER_SENDER:
                raise RelayError(429, "SENDER_QUOTA_EXCEEDED")
            now = self._clock()
            candidate = Message(
                msg_id, sender, recipient, body, reply_to, now, self._expiry_now() + TTL_SECONDS
            )
            # Admission and retrieval use the same conservative singleton-page encoder.
            if len(_json_wire({"state": "MAILBOX_READ", "messages": [candidate.view()],
                               "has_more": False})) > PAGE_WIRE_BYTES:
                raise RelayError(413, "MESSAGE_EXCEEDS_PAGE_BUDGET")
            self._messages[msg_id] = candidate
            return {"message_id": msg_id, "state": "IN_MAILBOX", "duplicate": False}

    def receive(self, actor: str, limit: int = 20) -> dict:
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 20:
            raise RelayError(400, "INVALID_LIMIT")
        with self._lock:
            self._gc()
            pending = [x for x in self._messages.values() if x.recipient == actor and not x.acknowledged]
            pending.sort(key=lambda x: (x.expires_at, x.message_id))
            return {"messages": [x.view() for x in pending[:limit]], "state": "MAILBOX_READ"}

    def receive_page(self, actor: str, limit: int = 20) -> dict:
        """Read an ordered, non-mutating page bounded by its encoded JSON bytes.

        Explicit acknowledgements advance the pending head. This is not a
        snapshot or a delivery/processing receipt.
        """
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 20:
            raise RelayError(400, "INVALID_LIMIT")
        with self._lock:
            self._gc()
            pending = [x for x in self._messages.values() if x.recipient == actor and not x.acknowledged]
            pending.sort(key=lambda x: (x.expires_at, x.message_id))
            page = {"state": "MAILBOX_READ", "messages": [], "has_more": False}
            for message in pending[:limit]:
                page["messages"].append(message.view())
                # False is one byte longer than true; use the conservative
                # representation during fitting. The HTTP writer uses the
                # identical encoder below.
                if len(_json_wire(page)) > PAGE_WIRE_BYTES:
                    page["messages"].pop()
                    if not page["messages"]:
                        raise RelayError(413, "MESSAGE_EXCEEDS_PAGE_BUDGET")
                    break
            page["has_more"] = len(page["messages"]) < len(pending)
            return page

    def acknowledge(self, actor: str, message_id: object) -> dict:
        mid = canonical_id(message_id)
        with self._lock:
            self._gc()
            m = self._messages.get(mid)
            if m is None:
                raise RelayError(404, "NOT_FOUND")
            if m.recipient != actor:
                raise RelayError(403, "ROLE_MISMATCH")
            m.acknowledged = True
            return {"message_id": mid, "state": "ACKNOWLEDGED"}


class LocalRelay(ThreadingHTTPServer):
    allow_reuse_address = True
    request_queue_size = MAX_CLIENT_THREADS

    def __init__(self, address: tuple[str, int], mailbox: Mailbox):
        if address[0] != "127.0.0.1":
            raise ValueError("proof relay must be loopback-only")
        self.mailbox = mailbox
        self._slots = BoundedSemaphore(MAX_CLIENT_THREADS)
        super().__init__(address, Handler)

    def handle_error(self, request, client_address):
        # ThreadingHTTPServer otherwise prints an exception traceback with
        # the client address on short/invalid connections. This local-only
        # proof never logs requester IPs, headers, bodies or bearer tokens.
        return

    def get_request(self):
        request, addr = super().get_request()
        request.settimeout(2.0)  # idle-read deadline, separate from absolute deadline
        return request, addr

    def process_request(self, request, client_address):
        # Refuse excess unauthenticated clients without spawning unbounded threads.
        if not self._slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self._slots.release()
            raise

    @staticmethod
    def _expire_connection(request):
        try:
            request.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        try:
            request.close()
        except OSError:
            pass

    def process_request_thread(self, request, client_address):
        # Absolute wall-clock cap even for clients dripping bytes indefinitely.
        deadline = Timer(MAX_CONNECTION_SECONDS, self._expire_connection, args=(request,))
        deadline.daemon = True
        deadline.start()
        try:
            super().process_request_thread(request, client_address)
        finally:
            deadline.cancel()
            self._slots.release()


def _json_wire(payload: dict) -> bytes:
    return json.dumps(payload, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8")


class Handler(BaseHTTPRequestHandler):
    server: LocalRelay

    def log_message(self, fmt: str, *args: object) -> None:
        # No request body, token, IP or path logging. The proof stays quiet.
        return

    def _json(self, status: int, payload: dict) -> None:
        wire = _json_wire(payload)
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(wire)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(wire)

    def _actor(self) -> str:
        role = role_name(self.headers.get("X-LDW-Role"))
        auth = self.headers.get("Authorization", "")
        if not auth.startswith("Bearer "):
            raise RelayError(401, "UNAUTHORIZED")
        self.server.mailbox.authenticate(role, auth[7:])
        return role

    def _body(self) -> dict:
        try:
            length = int(self.headers.get("Content-Length", ""))
        except ValueError:
            raise RelayError(411, "LENGTH_REQUIRED") from None
        if not 0 < length <= REQUEST_WIRE_BYTES:
            raise RelayError(413, "REQUEST_TOO_LARGE")
        try:
            data = json.loads(self.rfile.read(length), object_pairs_hook=_unique_json_object,
                              parse_constant=_reject_json_constant)
        except (UnicodeDecodeError, ValueError, RecursionError, OverflowError):
            raise RelayError(400, "INVALID_JSON") from None
        if not isinstance(data, dict):
            raise RelayError(400, "INVALID_ENVELOPE")
        return data

    def do_POST(self) -> None:
        try:
            actor = self._actor()
            route = urlsplit(self.path).path
            data = self._body()
            if route == "/v1/send":
                self._json(200, self.server.mailbox.send(actor, data))
            elif route == "/v1/ack":
                if set(data) != {"message_id"}:
                    raise RelayError(400, "INVALID_ENVELOPE")
                self._json(200, self.server.mailbox.acknowledge(actor, data["message_id"]))
            else:
                raise RelayError(404, "NOT_FOUND")
        except RelayError as e:
            self._json(e.status, {"error": e.code})

    def do_GET(self) -> None:
        try:
            route = urlsplit(self.path)
            if route.path == "/health":
                self._json(200, {"status": "UP", "scope": "LOCAL_ONLY"})
                return
            actor = self._actor()
            if route.path != "/v1/receive":
                raise RelayError(404, "NOT_FOUND")
            p = parse_qs(route.query, keep_blank_values=True)
            if (set(p) - {"limit", "page"} or any(len(v) != 1 for v in p.values())
                    or ("limit" in p and not p["limit"][0])
                    or ("page" in p and p["page"] != ["1"])):
                raise RelayError(400, "INVALID_QUERY")
            try:
                limit = int(p.get("limit", ["20"])[0])
            except ValueError:
                raise RelayError(400, "INVALID_LIMIT") from None
            result = (self.server.mailbox.receive_page(actor, limit)
                      if "page" in p else self.server.mailbox.receive(actor, limit))
            self._json(200, result)
        except RelayError as e:
            self._json(e.status, {"error": e.code})


def main() -> None:
    key = os.environ.get("LDW_CHAT_RELAY_SECRET", "")
    if len(key.encode("utf-8")) < 32:
        raise SystemExit("LDW_CHAT_RELAY_SECRET must be supplied securely (32+ bytes)")
    try:
        roles_raw = os.environ.get("LDW_CHAT_RELAY_ROLES", "")
        if len(roles_raw) > 1024:
            raise ValueError("INVALID_ROLE_ROSTER")
        roles = json.loads(roles_raw, parse_constant=reject_json_constant)
        mailbox = Mailbox(key.encode("utf-8"), allowed_roles=roles)
    except (ValueError, TypeError):
        raise SystemExit("LDW_CHAT_RELAY_ROLES must be a trusted JSON list of 2–16 role names") from None
    port = int(os.environ.get("LDW_CHAT_RELAY_PORT", "8767"))
    with LocalRelay(("127.0.0.1", port), mailbox) as srv:
        print(f"LDW_CHAT_RELAY_LOCAL_READY port={srv.server_port} scope=loopback-only", flush=True)
        srv.serve_forever(poll_interval=0.25)


if __name__ == "__main__":
    main()
