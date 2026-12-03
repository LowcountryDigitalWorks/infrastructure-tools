"""Gate B — synthetic Site-facing typed message tools over an owner-private HTTPS boundary.

SOURCE-ONLY. Not a ChatGPT plugin install, not auto-wake, not Operations Bridge (#623).
Trusted role identity is fixed at adapter construction; model arguments cannot supply
bearer tokens, sender overrides, or alternate roles.
"""
from __future__ import annotations

import json
import math
import re
from typing import Protocol

from relay import MAX_BODY, PAGE_WIRE_BYTES, REQUEST_WIRE_BYTES, RelayError, _json_wire, canonical_id, role_name

SITE_PROTOCOL = "ldw.chat-relay.site-gate-b.v1"
TARGET_INTENT_SCHEME = "https"
ACTUAL_WIRE_SCHEME_LOOPBACK = "http_loopback_only"
DELIVERY_NOTICE = "IN_MAILBOX / NOT_AUTO_WOKEN"
MAX_RESPONSE = PAGE_WIRE_BYTES
FORBIDDEN_PROMOTION_STATES = frozenset({
    "CHAT_STARTED", "IR_PASS", "AUTO_WOKEN", "CONVERSATION_STARTED",
    "chat_started", "ir_pass", "auto_woken",
})

SITE_TOOLS = (
    (
        "send_message",
        "Deliver one typed message to IN_MAILBOX only; does not wake a ChatGPT chat",
        {
            "message_id": {"type": "string"},
            "recipient": {"type": "string"},
            "body": {"type": "string", "maxLength": 8192},
            "reply_to": {"type": "string"},
        },
        ["message_id", "recipient", "body"],
    ),
    (
        "receive_messages",
        "Read the trusted role inbox; bounded mode returns has_more; receipt is NOT_AUTO_WOKEN",
        {"limit": {"type": "integer", "minimum": 1, "maximum": 20},
         "bounded": {"type": "boolean", "default": False}},
        [],
    ),
    (
        "ack_message",
        "Acknowledge one message for the trusted role only",
        {"message_id": {"type": "string"}},
        ["message_id"],
    ),
)

SEND_RESPONSE_KEYS = frozenset({"message_id", "state", "duplicate"})
ACK_RESPONSE_KEYS = frozenset({"message_id", "state"})
RECEIVE_TOP_KEYS = frozenset({"state", "messages"})
MESSAGE_VIEW_KEYS = frozenset({"message_id", "sender", "recipient", "body", "reply_to", "created_at"})


RELAY_ERROR_CODES = frozenset({
    "INVALID_BODY", "INVALID_ENVELOPE", "INVALID_JSON", "INVALID_LIMIT",
    "INVALID_MESSAGE_ID", "INVALID_QUERY", "INVALID_REPLY_TO", "INVALID_ROLE",
    "UNAUTHORIZED", "ROLE_MISMATCH", "ROLE_NOT_REGISTERED", "NOT_FOUND",
    "MESSAGE_ID_CONFLICT", "LENGTH_REQUIRED", "REQUEST_TOO_LARGE", "MAILBOX_FULL",
    "MESSAGE_EXCEEDS_PAGE_BUDGET",
    "SENDER_QUOTA_EXCEEDED",
})


def _valid_body(value: object) -> bool:
    if not isinstance(value, str) or not value:
        return False
    try:
        return len(value.encode("utf-8")) <= MAX_BODY
    except UnicodeEncodeError:
        return False


def _finite_timestamp(value: object) -> bool:
    if type(value) not in (int, float):
        return False
    try:
        return math.isfinite(value)
    except OverflowError:
        return False


def _unique_json_object(pairs: list[tuple[str, object]]) -> dict:
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("DUPLICATE_JSON_KEY")
        result[key] = value
    return result


def _reject_json_constant(value: str) -> None:
    raise ValueError("NONFINITE_JSON_CONSTANT")


class SiteTransportError(Exception):
    def __init__(self, code: str):
        self.code = code
        super().__init__(code)


class HttpsSiteTransport(Protocol):
    def request(
        self,
        method: str,
        path: str,
        *,
        role: str,
        bearer: str,
        body: dict | None,
    ) -> tuple[int, dict]:
        ...


class SiteHttpsMessageAdapter:
    """Fixed-schema Site tool surface over reviewed HTTPS gateway transport."""

    FORBIDDEN_ARGUMENT_KEYS = frozenset({
        "sender", "token", "bearer", "authorization", "role", "wake", "auto_wake",
        "chat_started", "ir_pass", "promotion", "identity",
    })

    def __init__(self, role: str, bearer: str, transport: HttpsSiteTransport):
        try:
            self._role = role_name(role)
        except RelayError:
            raise ValueError("INVALID_SITE_ROLE") from None
        if not isinstance(bearer, str) or not re.fullmatch(r"[0-9a-f]{64}", bearer):
            raise ValueError("INVALID_SITE_BEARER")
        self._bearer = bearer
        self._transport = transport

    @staticmethod
    def tool_catalog() -> list[dict]:
        return [
            {
                "name": name,
                "description": desc,
                "inputSchema": {
                    "type": "object",
                    "additionalProperties": False,
                    "properties": props,
                    "required": required,
                },
            }
            for name, desc, props, required in SITE_TOOLS
        ]

    def _validate_tool(self, tool: str, args: object) -> None:
        known = {name: (props, required) for name, _, props, required in SITE_TOOLS}
        if not isinstance(tool, str) or tool not in known:
            raise SiteTransportError("UNKNOWN_TOOL")
        if not isinstance(args, dict):
            raise SiteTransportError("INVALID_ARGUMENTS")
        if set(args) & self.FORBIDDEN_ARGUMENT_KEYS:
            raise SiteTransportError("FORBIDDEN_ARGUMENT_FIELD")
        props, required = known[tool]
        if set(args) - set(props) or not set(required) <= set(args):
            raise SiteTransportError("INVALID_ARGUMENTS")
        if "message_id" in args:
            try:
                canonical_id(args["message_id"])
            except RelayError:
                raise SiteTransportError("INVALID_MESSAGE_ID") from None
        if "reply_to" in args:
            try:
                canonical_id(args["reply_to"])
            except RelayError:
                raise SiteTransportError("INVALID_REPLY_TO") from None
        if "recipient" in args:
            try:
                role_name(args["recipient"])
            except RelayError:
                raise SiteTransportError("INVALID_RECIPIENT") from None
        if "body" in args and not _valid_body(args["body"]):
            raise SiteTransportError("INVALID_BODY")
        if "bounded" in args and type(args["bounded"]) is not bool:
            raise SiteTransportError("INVALID_ARGUMENTS")
        if "limit" in args and (
            isinstance(args["limit"], bool) or not isinstance(args["limit"], int)
            or not 1 <= args["limit"] <= 20
        ):
            raise SiteTransportError("INVALID_LIMIT")

    @staticmethod
    def _forbidden_surface_key(key: object) -> bool:
        if not isinstance(key, str):
            return True
        low = key.lower()
        if low in {"wake", "auto_wake", "auto_woken", "chat_started", "ir_pass", "promotion"}:
            return True
        return any(fragment in low for fragment in ("auto_woken", "chat_started", "ir_pass"))

    @classmethod
    def _reject_surprise_keys(cls, payload: dict, allowed: frozenset[str]) -> None:
        if not isinstance(payload, dict):
            raise SiteTransportError("INVALID_RELAY_RESULT")
        extra = set(payload) - allowed
        if extra:
            for key in extra:
                if cls._forbidden_surface_key(key):
                    raise SiteTransportError("FORBIDDEN_RESPONSE_FIELD")
            raise SiteTransportError("UNEXPECTED_RESPONSE_FIELD")
        for key in payload:
            if cls._forbidden_surface_key(key):
                raise SiteTransportError("FORBIDDEN_RESPONSE_FIELD")

    @staticmethod
    def _reject_promotion_state(value: object) -> None:
        if isinstance(value, str) and value in FORBIDDEN_PROMOTION_STATES:
            raise SiteTransportError("FORBIDDEN_PROMOTION_STATE")

    def _validate_send_response(self, payload: dict, expected_message_id: str) -> dict:
        self._reject_surprise_keys(payload, SEND_RESPONSE_KEYS)
        self._reject_promotion_state(payload.get("state"))
        if payload.get("state") != "IN_MAILBOX":
            raise SiteTransportError("UNEXPECTED_MAILBOX_STATE")
        if payload.get("message_id") != expected_message_id:
            raise SiteTransportError("MESSAGE_ID_MISMATCH")
        duplicate = payload.get("duplicate", False)
        if not isinstance(duplicate, bool):
            raise SiteTransportError("INVALID_DUPLICATE")
        return {
            "message_id": expected_message_id,
            "state": "IN_MAILBOX",
            "duplicate": duplicate,
            "delivery_notice": DELIVERY_NOTICE,
        }

    def _validate_receive_response(self, payload: dict, limit: int, bounded: bool = False) -> dict:
        self._reject_surprise_keys(payload, RECEIVE_TOP_KEYS | {"has_more"} if bounded else RECEIVE_TOP_KEYS)
        self._reject_promotion_state(payload.get("state"))
        if payload.get("state") != "MAILBOX_READ":
            raise SiteTransportError("UNEXPECTED_MAILBOX_STATE")
        messages = payload.get("messages")
        if not isinstance(messages, list):
            raise SiteTransportError("INVALID_MESSAGE_LIST")
        if len(messages) > limit:
            raise SiteTransportError("RECEIVE_ROW_CARDINALITY_EXCEEDED")
        if bounded and (type(payload.get("has_more")) is not bool
                        or (payload["has_more"] and not messages)):
            raise SiteTransportError("INVALID_PAGE_METADATA")
        normalized = []
        seen_ids = set()
        for item in messages:
            if not isinstance(item, dict):
                raise SiteTransportError("INVALID_MESSAGE_ENVELOPE")
            self._reject_surprise_keys(item, MESSAGE_VIEW_KEYS)
            for key in item:
                if self._forbidden_surface_key(key):
                    raise SiteTransportError("FORBIDDEN_RESPONSE_FIELD")
            self._reject_promotion_state(item.get("state"))
            mid = item.get("message_id")
            try:
                canonical_id(mid)
            except RelayError:
                raise SiteTransportError("INVALID_MESSAGE_ID") from None
            if mid in seen_ids:
                raise SiteTransportError("INVALID_MESSAGE_ENVELOPE")
            seen_ids.add(mid)
            sender = item.get("sender")
            recipient = item.get("recipient")
            try:
                role_name(sender)
                role_name(recipient)
            except RelayError:
                raise SiteTransportError("INVALID_MESSAGE_ENVELOPE") from None
            if recipient != self._role:
                raise SiteTransportError("RECIPIENT_ROLE_MISMATCH")
            if sender == self._role:
                raise SiteTransportError("CROSS_ROLE_MESSAGE")
            body = item.get("body")
            if not _valid_body(body):
                raise SiteTransportError("INVALID_MESSAGE_ENVELOPE")
            reply_to = item.get("reply_to")
            if reply_to is not None:
                try:
                    canonical_id(reply_to)
                except RelayError:
                    raise SiteTransportError("INVALID_MESSAGE_ENVELOPE") from None
            created_at = item.get("created_at")
            if not _finite_timestamp(created_at):
                raise SiteTransportError("INVALID_MESSAGE_ENVELOPE")
            normalized.append({
                "message_id": mid,
                "sender": sender,
                "recipient": recipient,
                "body": body,
                "reply_to": reply_to,
                "created_at": created_at,
            })
        return {
            "state": "MAILBOX_READ",
            "messages": normalized,
            "delivery_notice": DELIVERY_NOTICE,
            **({"has_more": payload["has_more"]} if bounded else {}),
        }

    def _validate_ack_response(self, payload: dict, expected_message_id: str) -> dict:
        self._reject_surprise_keys(payload, ACK_RESPONSE_KEYS)
        self._reject_promotion_state(payload.get("state"))
        if payload.get("state") != "ACKNOWLEDGED":
            raise SiteTransportError("UNEXPECTED_MAILBOX_STATE")
        if payload.get("message_id") != expected_message_id:
            raise SiteTransportError("MESSAGE_ID_MISMATCH")
        return {
            "message_id": expected_message_id,
            "state": "ACKNOWLEDGED",
            "delivery_notice": DELIVERY_NOTICE,
        }

    def invoke(self, tool: str, args: object) -> dict:
        self._validate_tool(tool, args)
        if tool == "send_message":
            expected_mid = args["message_id"]
            wire = {
                "message_id": expected_mid,
                "sender": self._role,
                "recipient": args["recipient"],
                "body": args["body"],
            }
            if "reply_to" in args:
                wire["reply_to"] = args["reply_to"]
            if len(_json_wire(wire)) > REQUEST_WIRE_BYTES:
                raise SiteTransportError("REQUEST_TOO_LARGE")
            status, payload = self._transport.request(
                "POST", "/v1/send", role=self._role, bearer=self._bearer, body=wire,
            )
        elif tool == "receive_messages":
            path = "/v1/receive"
            if args.get("bounded", False):
                path += "?page=1&limit=" + str(args.get("limit", 20))
            elif "limit" in args:
                path += "?limit=" + str(args["limit"])
            status, payload = self._transport.request(
                "GET", path, role=self._role, bearer=self._bearer, body=None,
            )
            expected_mid = None
        else:
            expected_mid = args["message_id"]
            status, payload = self._transport.request(
                "POST", "/v1/ack",
                role=self._role,
                bearer=self._bearer,
                body={"message_id": expected_mid},
            )
        if status != 200:
            code = payload.get("error", "RELAY_REFUSED") if isinstance(payload, dict) else "RELAY_REFUSED"
            if not isinstance(code, str) or code not in RELAY_ERROR_CODES:
                code = "RELAY_REFUSED"
            raise SiteTransportError(code)
        if not isinstance(payload, dict):
            raise SiteTransportError("INVALID_RELAY_RESULT")
        if tool == "send_message":
            return self._validate_send_response(payload, expected_mid)
        if tool == "receive_messages":
            return self._validate_receive_response(payload, args.get("limit", 20), args.get("bounded", False))
        return self._validate_ack_response(payload, expected_mid)


class SyntheticLoopbackGatewayTransport:
    """Synthetic test shim: plaintext loopback wire only; HTTPS is a future target, not proven here."""

    def __init__(self, *, host: str, port: int):
        if not isinstance(host, str) or host not in ("127.0.0.1", "gateway.chat-relay.invalid"):
            raise ValueError("SYNTHETIC_GATEWAY_HOST_REFUSED")
        if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
            raise ValueError("INVALID_GATEWAY_PORT")
        self._host = host
        self._port = port
        self.calls: list[dict] = []

    def request(
        self,
        method: str,
        path: str,
        *,
        role: str,
        bearer: str,
        body: dict | None,
    ) -> tuple[int, dict]:
        import http.client

        if method not in ("GET", "POST"):
            raise SiteTransportError("INVALID_HTTP_METHOD")
        if not path.startswith("/v1/"):
            raise SiteTransportError("INVALID_GATEWAY_PATH")
        self.calls.append({
            "target_intent_scheme": TARGET_INTENT_SCHEME,
            "actual_wire_scheme": ACTUAL_WIRE_SCHEME_LOOPBACK,
            "host": self._host,
            "method": method,
            "path": path,
            "role": role,
        })
        conn = http.client.HTTPConnection(self._host, self._port, timeout=3)
        try:
            payload = _json_wire(body) if body is not None else None
            if payload is not None and len(payload) > REQUEST_WIRE_BYTES:
                raise SiteTransportError("REQUEST_TOO_LARGE")
            conn.request(
                method,
                path,
                body=payload,
                headers={
                    "X-LDW-Role": role,
                    "Authorization": "Bearer " + bearer,
                    "Content-Type": "application/json",
                    "X-LDW-Site-Gateway": SITE_PROTOCOL,
                },
            )
            response = conn.getresponse()
            raw = response.read(MAX_RESPONSE + 1)
            if len(raw) > MAX_RESPONSE:
                raise SiteTransportError("RESPONSE_TOO_LARGE")
            obj = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_json_object,
                             parse_constant=_reject_json_constant)
            if not isinstance(obj, dict):
                raise SiteTransportError("INVALID_RELAY_RESULT")
            return response.status, obj
        except (OSError, TimeoutError, ValueError, RecursionError, OverflowError, http.client.HTTPException):
            raise SiteTransportError("GATEWAY_UNAVAILABLE") from None
        finally:
            conn.close()
