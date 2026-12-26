"""Stage 2 internal messenger foundation (local SQLite, synthetic/public only).

Extends the PR #307 / #207 chat-relay lineage without introducing external
dependencies, competing stores, listeners, or automatic model wake.

Status remains IN_MAILBOX / MANUAL_OR_TOOL_POLL_REQUIRED.
Full-snapshot HMAC-SHA256 authenticates every table and metadata entry.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import sqlite3
import stat
import time
from pathlib import Path
from threading import RLock

from durable_mailbox import OPT_IN, STATUS_NOTICE, DurableRefused
from relay import MAX_BODY, MAX_MESSAGES, Mailbox, RelayError, canonical_id, role_name

STAGE2_SCHEMA = 1
_STAGE2_APP_ID = 0x4C445732  # "LDW2"
_STAGE2_DB_NAME = "stage2_messenger.sqlite"
_STAGE2_KEY_DOMAIN = b"LDW/chat-relay/stage2/v1/state-key"
_STAGE2_STATE_DOMAIN = "LDW/chat-relay/stage2/v1/state"
_MAC_FIELD = "state_mac"
MAX_PAGE_BYTES = 32768
MAX_ROOM_TITLE = 80
MAX_ROOMS = 64
ROOM_KINDS = frozenset({"dm_1to1", "dm_group", "room"})
PRESENCE_STATES = frozenset({"available", "unavailable", "unknown"})
_FORBIDDEN = (
    "bearer ",
    "private key",
    "begin ",
    "ldw_chat_relay_secret",
    "api_key",
    "password=",
)


def _room_id(value: object) -> str:
    if type(value) is not str or not value or len(value) > 64:
        raise RelayError(400, "INVALID_ROOM_ID")
    if not value.isascii() or not all(ch.isalnum() or ch in "-_" for ch in value):
        raise RelayError(400, "INVALID_ROOM_ID")
    return value


def _clean_title(value: object) -> str:
    if type(value) is not str:
        raise RelayError(400, "INVALID_ROOM_TITLE")
    title = value.strip()
    if not title or len(title) > MAX_ROOM_TITLE:
        raise RelayError(400, "INVALID_ROOM_TITLE")
    return title


class Stage2Messenger:
    """Restart-durable named rooms, threads, unread cursors, and presence."""

    def __init__(
        self,
        master_secret: bytes,
        journal_directory: Path,
        *,
        opt_in: str,
        allowed_roles: tuple[str, ...] = (),
        clock=None,
    ):
        if opt_in != OPT_IN:
            raise DurableRefused("DURABLE_OPT_IN_REQUIRED")
        if not isinstance(journal_directory, Path):
            raise DurableRefused("DURABLE_PATH_REFUSED")
        self._clock = clock if clock is not None else time.time
        self._directory = self._private_directory(journal_directory)
        self._db_path = self._directory / _STAGE2_DB_NAME
        self._auth = Mailbox(master_secret, clock=self._clock, allowed_roles=allowed_roles)
        self._roles = self._auth._roles
        self._role_token_markers = tuple(
            self._auth.token_for_role(role).casefold()
            for role in sorted(self._roles)
        )
        self._roster = hashlib.sha256(
            ("\n".join(sorted(self._roles))).encode("ascii")
        ).hexdigest()
        self._secret = master_secret
        self._mac_key = hmac.new(master_secret, _STAGE2_KEY_DOMAIN, hashlib.sha256).digest()
        self._lock = RLock()
        self._conn = self._open_db()

    def close(self) -> None:
        with self._lock:
            conn, self._conn = self._conn, None
            if conn is not None:
                conn.close()

    def token_for_role(self, role: str) -> str:
        return self._auth.token_for_role(role)

    def authenticate(self, role: str, provided: str) -> None:
        self._auth.authenticate(role, provided)

    # --- Public Stage 2 API ---

    def create_room(
        self,
        actor: str,
        room_id: str,
        room_kind: str,
        title: str,
        members: tuple[str, ...] | list[str],
    ) -> dict:
        self._require_role(actor)
        rid = _room_id(room_id)
        if type(room_kind) is not str or room_kind not in ROOM_KINDS:
            raise RelayError(400, "INVALID_ROOM_KIND")
        clean_title = _clean_title(title)
        if not isinstance(members, (list, tuple)) or not members:
            raise RelayError(400, "INVALID_MEMBERS")
        normalized: list[str] = []
        seen: set[str] = set()
        for member in members:
            m = role_name(member)
            if m not in self._roles:
                raise RelayError(403, "ROLE_NOT_REGISTERED")
            if m not in seen:
                seen.add(m)
                normalized.append(m)
        if actor not in seen:
            raise RelayError(403, "ACTOR_NOT_MEMBER")
        if room_kind == "dm_1to1" and len(normalized) != 2:
            raise RelayError(400, "INVALID_MEMBERS")
        if room_kind == "dm_group" and len(normalized) < 2:
            raise RelayError(400, "INVALID_MEMBERS")
        normalized.sort()
        return self._transaction(
            lambda: self._create_room_tx(rid, room_kind, clean_title, tuple(normalized))
        )

    def post_message(self, actor: str, data: dict) -> dict:
        self._require_role(actor)
        if not isinstance(data, dict) or set(data) - {
            "message_id", "room_id", "sender", "body", "reply_to"
        }:
            raise RelayError(400, "INVALID_ENVELOPE")
        if not {"message_id", "room_id", "sender", "body"} <= set(data):
            raise RelayError(400, "INVALID_ENVELOPE")
        mid = canonical_id(data["message_id"])
        rid = _room_id(data["room_id"])
        sender = role_name(data["sender"])
        if sender != actor:
            raise RelayError(403, "ROLE_MISMATCH")
        body = self._public_body(data["body"])
        reply_to = data.get("reply_to")
        if reply_to is not None:
            reply_to = canonical_id(reply_to)
        return self._transaction(
            lambda: self._post_message_tx(mid, rid, sender, body, reply_to)
        )

    def read_room_page(
        self, actor: str, room_id: str, *, after_seq: int = 0, limit: int = 20
    ) -> dict:
        self._require_role(actor)
        rid = _room_id(room_id)
        if type(after_seq) is not int or after_seq < 0:
            raise RelayError(400, "INVALID_CURSOR")
        if type(limit) is not int or not 1 <= limit <= 20:
            raise RelayError(400, "INVALID_LIMIT")
        return self._transaction(
            lambda: self._read_messages_tx(actor, rid, after_seq, limit, thread_root_id=None)
        )

    def read_thread(
        self,
        actor: str,
        room_id: str,
        thread_root_id: str,
        *,
        after_seq: int = 0,
        limit: int = 20,
    ) -> dict:
        self._require_role(actor)
        rid = _room_id(room_id)
        root_id = canonical_id(thread_root_id)
        if type(after_seq) is not int or after_seq < 0:
            raise RelayError(400, "INVALID_CURSOR")
        if type(limit) is not int or not 1 <= limit <= 20:
            raise RelayError(400, "INVALID_LIMIT")
        return self._transaction(
            lambda: self._read_messages_tx(actor, rid, after_seq, limit, thread_root_id=root_id)
        )

    def advance_cursor(self, actor: str, room_id: str, last_seq: int) -> dict:
        self._require_role(actor)
        rid = _room_id(room_id)
        if type(last_seq) is not int or last_seq < 0:
            raise RelayError(400, "INVALID_CURSOR")
        return self._transaction(lambda: self._advance_cursor_tx(actor, rid, last_seq))

    def unread_count(self, actor: str, room_id: str) -> dict:
        self._require_role(actor)
        rid = _room_id(room_id)
        return self._transaction(lambda: self._unread_count_tx(actor, rid))

    def set_presence(self, actor: str, state: str) -> dict:
        self._require_role(actor)
        if type(state) is not str or state not in PRESENCE_STATES:
            raise RelayError(400, "INVALID_PRESENCE_STATE")
        return self._transaction(lambda: self._set_presence_tx(actor, state))

    def get_presence(self, actor: str, principal_id: str | None = None) -> dict:
        self._require_role(actor)
        target = actor if principal_id is None else role_name(principal_id)
        if target not in self._roles:
            raise RelayError(403, "ROLE_NOT_REGISTERED")
        return self._transaction(lambda: self._get_presence_tx(target))

    def list_rooms(self, actor: str) -> dict:
        self._require_role(actor)
        return self._transaction(lambda: self._list_rooms_tx(actor))

    # --- Transaction bodies ---

    def _create_room_tx(
        self, rid: str, room_kind: str, title: str, members: tuple[str, ...]
    ) -> dict:
        existing = self._conn.execute(
            "SELECT room_kind, title FROM rooms WHERE room_id=?", (rid,)
        ).fetchone()
        if existing is not None:
            existing_members = tuple(
                row[0]
                for row in self._conn.execute(
                    "SELECT principal_id FROM room_members WHERE room_id=? ORDER BY principal_id",
                    (rid,),
                ).fetchall()
            )
            if existing == (room_kind, title) and existing_members == members:
                return {
                    "room_id": rid,
                    "room_kind": room_kind,
                    "title": title,
                    "members": list(members),
                    "duplicate": True,
                }
            raise RelayError(409, "ROOM_CONFLICT")
        room_count = self._conn.execute("SELECT COUNT(*) FROM rooms").fetchone()[0]
        if room_count >= MAX_ROOMS:
            raise RelayError(429, "ROOMS_FULL")
        now = self._wall_now()
        self._conn.execute(
            "INSERT INTO rooms(room_id, room_kind, title, created_ms, next_seq) VALUES(?,?,?,?,1)",
            (rid, room_kind, title, now),
        )
        for member in members:
            self._conn.execute(
                "INSERT INTO room_members(room_id, principal_id, joined_ms) VALUES(?,?,?)",
                (rid, member, now),
            )
            self._conn.execute(
                "INSERT INTO read_cursors(room_id, principal_id, last_seq, updated_ms) VALUES(?,?,0,?)",
                (rid, member, now),
            )
        return {
            "room_id": rid,
            "room_kind": room_kind,
            "title": title,
            "members": list(members),
            "duplicate": False,
        }

    def _require_member(self, actor: str, rid: str) -> None:
        room = self._conn.execute(
            "SELECT 1 FROM rooms WHERE room_id=?", (rid,)
        ).fetchone()
        if room is None:
            raise RelayError(404, "ROOM_NOT_FOUND")
        member = self._conn.execute(
            "SELECT 1 FROM room_members WHERE room_id=? AND principal_id=?",
            (rid, actor),
        ).fetchone()
        if member is None:
            raise RelayError(403, "NOT_ROOM_MEMBER")

    def _post_message_tx(
        self, mid: str, rid: str, sender: str, body: str, reply_to: str | None
    ) -> dict:
        self._require_member(sender, rid)
        previous = self._conn.execute(
            "SELECT room_id, seq, sender, body, reply_to, thread_root_id "
            "FROM room_messages WHERE message_id=?",
            (mid,),
        ).fetchone()
        if previous is not None:
            if (previous[0], previous[2], previous[3], previous[4]) != (
                rid, sender, body, reply_to
            ):
                raise RelayError(409, "MESSAGE_ID_CONFLICT")
            return {
                "message_id": mid,
                "room_id": rid,
                "seq": previous[1],
                "thread_root_id": previous[5],
                "state": "IN_MAILBOX",
                "poll_notice": STATUS_NOTICE,
                "duplicate": True,
            }
        thread_root_id = mid
        if reply_to is not None:
            parent = self._conn.execute(
                "SELECT room_id, thread_root_id FROM room_messages WHERE message_id=?",
                (reply_to,),
            ).fetchone()
            if parent is None or parent[0] != rid:
                raise RelayError(400, "INVALID_REPLY_TO")
            thread_root_id = parent[1]
        count = self._conn.execute("SELECT COUNT(*) FROM room_messages").fetchone()[0]
        if count >= MAX_MESSAGES:
            raise RelayError(429, "MAILBOX_FULL")
        seq = self._conn.execute(
            "SELECT next_seq FROM rooms WHERE room_id=?", (rid,)
        ).fetchone()[0]
        now = self._wall_now()
        self._conn.execute(
            "INSERT INTO room_messages("
            "message_id, room_id, seq, sender, body, reply_to, thread_root_id, created_ms"
            ") VALUES(?,?,?,?,?,?,?,?)",
            (mid, rid, seq, sender, body, reply_to, thread_root_id, now),
        )
        self._conn.execute(
            "UPDATE rooms SET next_seq=? WHERE room_id=?", (seq + 1, rid)
        )
        return {
            "message_id": mid,
            "room_id": rid,
            "seq": seq,
            "thread_root_id": thread_root_id,
            "state": "IN_MAILBOX",
            "poll_notice": STATUS_NOTICE,
            "duplicate": False,
        }

    def _read_messages_tx(
        self,
        actor: str,
        rid: str,
        after_seq: int,
        limit: int,
        *,
        thread_root_id: str | None,
    ) -> dict:
        self._require_member(actor, rid)
        if thread_root_id is None:
            rows = self._conn.execute(
                "SELECT message_id, room_id, seq, sender, body, reply_to, thread_root_id, created_ms "
                "FROM room_messages WHERE room_id=? AND seq>? ORDER BY seq LIMIT ?",
                (rid, after_seq, limit + 1),
            ).fetchall()
        else:
            rows = self._conn.execute(
                "SELECT message_id, room_id, seq, sender, body, reply_to, thread_root_id, created_ms "
                "FROM room_messages WHERE room_id=? AND thread_root_id=? AND seq>? "
                "ORDER BY seq LIMIT ?",
                (rid, thread_root_id, after_seq, limit + 1),
            ).fetchall()
        messages: list[dict] = []
        encoded_bytes = 0
        has_more = False
        for idx, row in enumerate(rows):
            if idx >= limit:
                has_more = True
                break
            self._public_body(row[4])
            item = {
                "message_id": row[0],
                "room_id": row[1],
                "seq": row[2],
                "sender": row[3],
                "body": row[4],
                "reply_to": row[5],
                "thread_root_id": row[6],
                "created_at": row[7] / 1000,
            }
            item_size = len(
                json.dumps(item, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode("ascii")
            )
            if messages and encoded_bytes + item_size > MAX_PAGE_BYTES:
                has_more = True
                break
            encoded_bytes += item_size
            messages.append(item)
        next_after_seq = messages[-1]["seq"] if messages else after_seq
        return {
            "room_id": rid,
            "messages": messages,
            "next_after_seq": next_after_seq,
            "has_more": has_more,
            "state": "IN_MAILBOX",
            "poll_notice": STATUS_NOTICE,
        }

    def _advance_cursor_tx(self, actor: str, rid: str, last_seq: int) -> dict:
        self._require_member(actor, rid)
        next_seq = self._conn.execute(
            "SELECT next_seq FROM rooms WHERE room_id=?", (rid,)
        ).fetchone()[0]
        max_committed = next_seq - 1
        if last_seq > max_committed:
            raise RelayError(400, "CURSOR_OUT_OF_RANGE")
        current = self._conn.execute(
            "SELECT last_seq FROM read_cursors WHERE room_id=? AND principal_id=?",
            (rid, actor),
        ).fetchone()[0]
        if last_seq < current:
            raise RelayError(409, "CURSOR_ROLLBACK_REFUSED")
        now = self._wall_now()
        self._conn.execute(
            "UPDATE read_cursors SET last_seq=?, updated_ms=? "
            "WHERE room_id=? AND principal_id=?",
            (last_seq, now, rid, actor),
        )
        unread = self._conn.execute(
            "SELECT COUNT(*) FROM room_messages WHERE room_id=? AND seq>?",
            (rid, last_seq),
        ).fetchone()[0]
        return {"room_id": rid, "principal_id": actor, "last_seq": last_seq, "unread_count": unread}

    def _unread_count_tx(self, actor: str, rid: str) -> dict:
        self._require_member(actor, rid)
        last_seq = self._conn.execute(
            "SELECT last_seq FROM read_cursors WHERE room_id=? AND principal_id=?",
            (rid, actor),
        ).fetchone()[0]
        unread = self._conn.execute(
            "SELECT COUNT(*) FROM room_messages WHERE room_id=? AND seq>?",
            (rid, last_seq),
        ).fetchone()[0]
        return {"room_id": rid, "principal_id": actor, "last_seq": last_seq, "unread_count": unread}

    def _set_presence_tx(self, actor: str, state: str) -> dict:
        now = self._wall_now()
        self._conn.execute(
            "INSERT INTO presence(principal_id, state, observed_ms) VALUES(?,?,?) "
            "ON CONFLICT(principal_id) DO UPDATE SET state=excluded.state, observed_ms=excluded.observed_ms",
            (actor, state, now),
        )
        return {"principal_id": actor, "state": state, "observed_at": now / 1000}

    def _get_presence_tx(self, target: str) -> dict:
        row = self._conn.execute(
            "SELECT state, observed_ms FROM presence WHERE principal_id=?", (target,)
        ).fetchone()
        if row is None:
            return {"principal_id": target, "state": "unknown", "observed_at": None}
        return {"principal_id": target, "state": row[0], "observed_at": row[1] / 1000}

    def _list_rooms_tx(self, actor: str) -> dict:
        rows = self._conn.execute(
            "SELECT r.room_id, r.room_kind, r.title, r.next_seq, rc.last_seq, "
            "(SELECT COUNT(*) FROM room_members rm2 WHERE rm2.room_id = r.room_id), "
            "(SELECT COUNT(*) FROM room_messages msg WHERE msg.room_id = r.room_id AND msg.seq > rc.last_seq) "
            "FROM rooms r "
            "JOIN room_members rm ON rm.room_id = r.room_id AND rm.principal_id = ? "
            "JOIN read_cursors rc ON rc.room_id = r.room_id AND rc.principal_id = ? "
            "ORDER BY r.room_id",
            (actor, actor),
        ).fetchall()
        return {
            "principal_id": actor,
            "rooms": [
                {
                    "room_id": row[0],
                    "room_kind": row[1],
                    "title": row[2],
                    "latest_seq": row[3] - 1,
                    "last_seq": row[4],
                    "member_count": row[5],
                    "unread_count": row[6],
                    "state": "IN_MAILBOX",
                    "poll_notice": STATUS_NOTICE,
                }
                for row in rows
            ],
        }

    # --- Helpers & full-snapshot HMAC ---

    def _require_role(self, actor: str) -> None:
        if actor not in self._roles:
            raise RelayError(403, "ROLE_NOT_REGISTERED")

    def _wall_now(self) -> int:
        observed = self._clock()
        if isinstance(observed, bool) or not isinstance(observed, (int, float)):
            raise DurableRefused("DURABLE_CLOCK")
        if observed != observed or observed in (float("inf"), float("-inf")) or observed < 0:
            raise DurableRefused("DURABLE_CLOCK")
        observed_ms = int(observed * 1000)
        stored = self._conn.execute(
            "SELECT value FROM meta WHERE key='wall_high_ms'"
        ).fetchone()
        high = int(stored[0]) if stored else 0
        if high < 0:
            raise DurableRefused("DURABLE_TAMPER")
        effective = max(high, observed_ms)
        self._conn.execute(
            "INSERT INTO meta(key,value) VALUES('wall_high_ms',?) "
            "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            (str(effective),),
        )
        return effective

    @staticmethod
    def _sqlite_refusal(error: sqlite3.Error) -> DurableRefused:
        detail = str(error).casefold()
        if "locked" in detail or "busy" in detail:
            return DurableRefused("DURABLE_BUSY")
        return DurableRefused("DURABLE_CORRUPT")

    def _transaction(self, fn):
        with self._lock:
            if self._conn is None:
                raise DurableRefused("DURABLE_CLOSED")
            try:
                self._conn.execute("BEGIN IMMEDIATE")
            except sqlite3.Error as error:
                raise self._sqlite_refusal(error) from None
            try:
                self._verify_mac(self._conn)
                result = fn()
                self._store_mac(self._conn)
                self._conn.execute("COMMIT")
            except Exception as error:
                try:
                    self._conn.execute("ROLLBACK")
                except sqlite3.Error:
                    pass
                if isinstance(error, sqlite3.Error):
                    raise self._sqlite_refusal(error) from None
                raise
            return result

    def _state_mac(self, conn: sqlite3.Connection) -> str:
        try:
            version = conn.execute("PRAGMA user_version").fetchone()[0]
            app_id = conn.execute("PRAGMA application_id").fetchone()[0]
            if type(version) is not int or version != STAGE2_SCHEMA or app_id != _STAGE2_APP_ID:
                raise DurableRefused("DURABLE_TAMPER")
            schema = conn.execute(
                "SELECT type,name,tbl_name,sql FROM sqlite_schema ORDER BY type,name"
            ).fetchall()
            expected_tables = {
                ("table", "meta"),
                ("table", "rooms"),
                ("table", "room_members"),
                ("table", "room_messages"),
                ("table", "read_cursors"),
                ("table", "presence"),
            }
            if {(row[0], row[1]) for row in schema if row[0] == "table"} != expected_tables:
                raise DurableRefused("DURABLE_TAMPER")
            if any(row[0] not in ("table", "index") for row in schema):
                raise DurableRefused("DURABLE_TAMPER")
            meta_rows = conn.execute("SELECT key,value FROM meta ORDER BY key").fetchall()
            meta = dict(meta_rows)
            if len(meta_rows) != 3 or set(meta) != {"roster", "wall_high_ms", _MAC_FIELD}:
                raise DurableRefused("DURABLE_TAMPER")
            if meta["roster"] != self._roster:
                raise DurableRefused("DURABLE_ROSTER_MISMATCH")
            rooms = conn.execute(
                "SELECT room_id,room_kind,title,created_ms,next_seq FROM rooms ORDER BY room_id"
            ).fetchall()
            members = conn.execute(
                "SELECT room_id,principal_id,joined_ms FROM room_members ORDER BY room_id,principal_id"
            ).fetchall()
            messages = conn.execute(
                "SELECT message_id,room_id,seq,sender,body,reply_to,thread_root_id,created_ms "
                "FROM room_messages ORDER BY room_id,seq,message_id"
            ).fetchall()
            cursors = conn.execute(
                "SELECT room_id,principal_id,last_seq,updated_ms FROM read_cursors "
                "ORDER BY room_id,principal_id"
            ).fetchall()
            presence = conn.execute(
                "SELECT principal_id,state,observed_ms FROM presence ORDER BY principal_id"
            ).fetchall()
            for row in rooms:
                if row[1] not in ROOM_KINDS or type(row[4]) is not int or row[4] < 1:
                    raise DurableRefused("DURABLE_TAMPER")
            for row in members:
                if row[1] not in self._roles:
                    raise DurableRefused("DURABLE_TAMPER")
            for row in messages:
                if row[3] not in self._roles or type(row[2]) is not int or row[2] < 1:
                    raise DurableRefused("DURABLE_TAMPER")
                self._public_body(row[4])
            for row in cursors:
                if row[1] not in self._roles or type(row[2]) is not int or row[2] < 0:
                    raise DurableRefused("DURABLE_TAMPER")
            for row in presence:
                if row[0] not in self._roles or row[1] not in PRESENCE_STATES:
                    raise DurableRefused("DURABLE_TAMPER")
            payload = json.dumps(
                {
                    "domain": _STAGE2_STATE_DOMAIN,
                    "application_id": app_id,
                    "user_version": version,
                    "schema": schema,
                    "meta": [(k, v) for k, v in meta_rows if k != _MAC_FIELD],
                    "rooms": rooms,
                    "room_members": members,
                    "room_messages": messages,
                    "read_cursors": cursors,
                    "presence": presence,
                },
                sort_keys=True,
                separators=(",", ":"),
                ensure_ascii=True,
                allow_nan=False,
            )
            return hmac.new(
                self._mac_key, payload.encode("ascii"), hashlib.sha256
            ).hexdigest()
        except DurableRefused:
            raise
        except (sqlite3.Error, RelayError, TypeError, ValueError, OverflowError, UnicodeError):
            raise DurableRefused("DURABLE_TAMPER") from None

    def _verify_mac(self, conn: sqlite3.Connection) -> None:
        try:
            stored = conn.execute(
                "SELECT value FROM meta WHERE key=?", (_MAC_FIELD,)
            ).fetchone()
            if stored is None or type(stored[0]) is not str or not hmac.compare_digest(
                stored[0], self._state_mac(conn)
            ):
                raise DurableRefused("DURABLE_TAMPER")
        except sqlite3.Error:
            raise DurableRefused("DURABLE_TAMPER") from None

    def _store_mac(self, conn: sqlite3.Connection) -> None:
        mac = self._state_mac(conn)
        result = conn.execute(
            "UPDATE meta SET value=? WHERE key=?", (mac, _MAC_FIELD)
        )
        if result.rowcount != 1:
            raise DurableRefused("DURABLE_TAMPER")

    def _public_body(self, body: object) -> str:
        if not isinstance(body, str) or not body:
            raise RelayError(400, "INVALID_BODY")
        try:
            encoded = body.encode("utf-8")
        except UnicodeError:
            raise RelayError(400, "INVALID_BODY") from None
        if len(encoded) > MAX_BODY:
            raise RelayError(400, "INVALID_BODY")
        folded = body.casefold()
        if any(marker in folded for marker in _FORBIDDEN):
            raise RelayError(400, "INVALID_BODY")
        try:
            secret_text = self._secret.decode("utf-8")
        except UnicodeDecodeError:
            secret_text = ""
        if secret_text and secret_text.casefold() in folded:
            raise RelayError(400, "INVALID_BODY")
        if any(token and token in folded for token in self._role_token_markers):
            raise RelayError(400, "INVALID_BODY")
        return body

    def _private_directory(self, directory: Path) -> Path:
        if not directory.is_absolute():
            raise DurableRefused("DURABLE_PATH_REFUSED")
        if os.name == "nt" and directory.drive.startswith("\\\\"):
            raise DurableRefused("DURABLE_PATH_REFUSED")
        parent = directory.parent
        for ancestor in (parent, *parent.parents):
            self._refuse_link(ancestor)
        if not parent.is_dir():
            raise DurableRefused("DURABLE_PATH_REFUSED")
        if directory.exists() or directory.is_symlink():
            self._refuse_link(directory)
            if not directory.is_dir():
                raise DurableRefused("DURABLE_PATH_REFUSED")
            self._refuse_widened(directory, 0o700)
        else:
            os.mkdir(directory, 0o700)
            os.chmod(directory, 0o700)
        self._require_private(directory, 0o700)
        return directory

    def _open_db(self) -> sqlite3.Connection:
        if self._db_path.exists() or self._db_path.is_symlink():
            self._refuse_link(self._db_path)
            if not stat.S_ISREG(os.lstat(self._db_path).st_mode):
                raise DurableRefused("DURABLE_PATH_REFUSED")
            self._refuse_widened(self._db_path, 0o600)
        else:
            fd = os.open(self._db_path, os.O_CREAT | os.O_EXCL | os.O_RDWR, 0o600)
            os.close(fd)
            os.chmod(self._db_path, 0o600)
        self._require_private(self._db_path, 0o600)
        with self._db_path.open("rb") as db_header:
            header = db_header.read(16)
        if header and not header.startswith(b"SQLite format 3\x00"):
            raise DurableRefused("DURABLE_CORRUPT")
        try:
            conn = sqlite3.connect(
                self._db_path, isolation_level=None, check_same_thread=False, timeout=0.5
            )
        except sqlite3.Error as error:
            raise self._sqlite_refusal(error) from None
        try:
            mode = conn.execute("PRAGMA journal_mode=DELETE").fetchone()[0]
            if str(mode).lower() != "delete":
                raise DurableRefused("DURABLE_SIDECAR")
            sync_mode = "EXTRA" if os.name == "posix" else "FULL"
            conn.execute(f"PRAGMA synchronous={sync_mode}")
            conn.execute("PRAGMA temp_store=MEMORY")
            conn.execute("PRAGMA secure_delete=ON")
            conn.execute("PRAGMA foreign_keys=ON")
            if not header:
                conn.execute(f"PRAGMA application_id={_STAGE2_APP_ID}")
                conn.execute(f"PRAGMA user_version={STAGE2_SCHEMA}")
                conn.execute("CREATE TABLE meta(key TEXT PRIMARY KEY, value TEXT NOT NULL)")
                conn.execute(
                    "CREATE TABLE rooms("
                    "room_id TEXT PRIMARY KEY, room_kind TEXT NOT NULL, title TEXT NOT NULL, "
                    "created_ms INTEGER NOT NULL, next_seq INTEGER NOT NULL)"
                )
                conn.execute(
                    "CREATE TABLE room_members("
                    "room_id TEXT NOT NULL, principal_id TEXT NOT NULL, joined_ms INTEGER NOT NULL, "
                    "PRIMARY KEY(room_id, principal_id), "
                    "FOREIGN KEY(room_id) REFERENCES rooms(room_id))"
                )
                conn.execute(
                    "CREATE TABLE room_messages("
                    "message_id TEXT PRIMARY KEY, room_id TEXT NOT NULL, seq INTEGER NOT NULL, "
                    "sender TEXT NOT NULL, body TEXT NOT NULL, reply_to TEXT, "
                    "thread_root_id TEXT NOT NULL, created_ms INTEGER NOT NULL, "
                    "UNIQUE(room_id, seq), "
                    "FOREIGN KEY(room_id) REFERENCES rooms(room_id))"
                )
                conn.execute(
                    "CREATE TABLE read_cursors("
                    "room_id TEXT NOT NULL, principal_id TEXT NOT NULL, "
                    "last_seq INTEGER NOT NULL, updated_ms INTEGER NOT NULL, "
                    "PRIMARY KEY(room_id, principal_id), "
                    "FOREIGN KEY(room_id) REFERENCES rooms(room_id))"
                )
                conn.execute(
                    "CREATE TABLE presence("
                    "principal_id TEXT PRIMARY KEY, state TEXT NOT NULL, observed_ms INTEGER)"
                )
                conn.execute("INSERT INTO meta(key,value) VALUES('roster',?)", (self._roster,))
                conn.execute("INSERT INTO meta(key,value) VALUES('wall_high_ms','0')")
                conn.execute("INSERT INTO meta(key,value) VALUES(?, '')", (_MAC_FIELD,))
                self._store_mac(conn)
            else:
                if conn.execute("PRAGMA application_id").fetchone()[0] != _STAGE2_APP_ID:
                    raise DurableRefused("DURABLE_TAMPER")
                if conn.execute("PRAGMA user_version").fetchone()[0] != STAGE2_SCHEMA:
                    raise DurableRefused("DURABLE_SCHEMA")
                self._verify_mac(conn)
            return conn
        except Exception:
            conn.close()
            raise

    def _refuse_link(self, path: Path) -> None:
        try:
            info = os.lstat(path)
        except OSError:
            raise DurableRefused("DURABLE_PATH_REFUSED") from None
        if stat.S_ISLNK(info.st_mode) or (
            getattr(info, "st_file_attributes", 0)
            & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
        ):
            raise DurableRefused("DURABLE_PATH_REFUSED")

    def _refuse_widened(self, path: Path, expected: int) -> None:
        if os.name != "posix":
            return
        if stat.S_IMODE(os.lstat(path).st_mode) != expected:
            raise DurableRefused("DURABLE_PERMISSIONS")

    def _require_private(self, path: Path, expected: int) -> None:
        if os.name != "posix":
            return
        info = os.lstat(path)
        if stat.S_ISLNK(info.st_mode) or stat.S_IMODE(info.st_mode) != expected:
            raise DurableRefused("DURABLE_PERMISSIONS")
        if info.st_uid != os.getuid():
            raise DurableRefused("DURABLE_PERMISSIONS")
