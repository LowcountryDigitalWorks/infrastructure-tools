"""Strictly opt-in single-SQLite unified store & read-only parity migrator.

Does NOT mutate or replace legacy `journal.sqlite` or `stage2_messenger.sqlite`
stores unless explicitly opted in via `opt_in=UNIFIED_STORE_OPT_IN`.

Durability & security properties:
- SQLite `journal_mode=DELETE` and `synchronous=EXTRA` (POSIX).
- Optional POSIX safe-open validation via `posix_open_safe` on POSIX hosts.
- Atomic cross-stage transactions covering:
  - Stage 1 DM envelopes (`dm_messages`)
  - Stage 2 rooms / messages / cursors / presence (`s2_rooms`, `s2_messages`, `s2_cursors`, `s2_presence`)
  - Stage 3 adapter lifecycle records (`s3_lifecycle`)
  - Stage 4 trigger entries (`s4_triggers`)
  - Stage 5 continuity handoffs (`s5_handoffs`)
  - Dead-letter entries (`dead_letters`)
- Domain-separated full-snapshot HMAC-SHA256 seal (`seal_snapshot` / `verify_snapshot`).
- Optional `MonotonicSnapshotWitness` hook for whole-DB rollback detection.
- Read-only `verify_legacy_parity()` comparing legacy `journal.sqlite` +
  `stage2_messenger.sqlite` snapshots against unified store contents without
  mutating or deleting any legacy files.
"""
from __future__ import annotations

import json
import os
import sqlite3
import time
from urllib.parse import quote
from pathlib import Path
from threading import RLock
from typing import Callable

from durable_mailbox import DurableRefused
from posix_open_safe import open_safe_dir, supports_posix_nofollow
from relay import RelayError, reject_json_constant
from relay_common import (
    assert_no_secret_markers,
    canonical_json,
    derive_mac_key,
    non_empty_id,
    seal_snapshot,
    verify_snapshot,
)
from snapshot_witness import MonotonicSnapshotWitness, WitnessCheckpoint, digest_state_mac

UNIFIED_STORE_OPT_IN = "LDW_UNIFIED_STORE_OPT_IN_V1"
UNIFIED_SCHEMA_VERSION = 1
_UNIFIED_KEY_DOMAIN = b"LDW/chat-relay/unified/v1/key"
_UNIFIED_SNAPSHOT_DOMAIN = "LDW/chat-relay/unified/v1/snapshot"

_TABLES = (
    "dm_messages",
    "s2_rooms",
    "s2_messages",
    "s2_cursors",
    "s2_presence",
    "s3_lifecycle",
    "s4_triggers",
    "s5_handoffs",
    "dead_letters",
)

_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS dm_messages (
    record_id TEXT PRIMARY KEY,
    payload_json TEXT NOT NULL,
    updated_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS s2_rooms (
    record_id TEXT PRIMARY KEY,
    payload_json TEXT NOT NULL,
    updated_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS s2_messages (
    record_id TEXT PRIMARY KEY,
    payload_json TEXT NOT NULL,
    updated_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS s2_cursors (
    record_id TEXT PRIMARY KEY,
    payload_json TEXT NOT NULL,
    updated_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS s2_presence (
    record_id TEXT PRIMARY KEY,
    payload_json TEXT NOT NULL,
    updated_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS s3_lifecycle (
    record_id TEXT PRIMARY KEY,
    payload_json TEXT NOT NULL,
    updated_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS s4_triggers (
    record_id TEXT PRIMARY KEY,
    payload_json TEXT NOT NULL,
    updated_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS s5_handoffs (
    record_id TEXT PRIMARY KEY,
    payload_json TEXT NOT NULL,
    updated_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS dead_letters (
    record_id TEXT PRIMARY KEY,
    payload_json TEXT NOT NULL,
    updated_at REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_dm_messages_updated_at ON dm_messages(updated_at, record_id);
CREATE INDEX IF NOT EXISTS idx_s2_rooms_updated_at ON s2_rooms(updated_at, record_id);
CREATE INDEX IF NOT EXISTS idx_s2_messages_updated_at ON s2_messages(updated_at, record_id);
CREATE INDEX IF NOT EXISTS idx_s2_cursors_updated_at ON s2_cursors(updated_at, record_id);
CREATE INDEX IF NOT EXISTS idx_s2_presence_updated_at ON s2_presence(updated_at, record_id);
CREATE INDEX IF NOT EXISTS idx_s3_lifecycle_updated_at ON s3_lifecycle(updated_at, record_id);
CREATE INDEX IF NOT EXISTS idx_s4_triggers_updated_at ON s4_triggers(updated_at, record_id);
CREATE INDEX IF NOT EXISTS idx_s5_handoffs_updated_at ON s5_handoffs(updated_at, record_id);
CREATE INDEX IF NOT EXISTS idx_dead_letters_updated_at ON dead_letters(updated_at, record_id);
"""


def _connect_sqlite(db_path: Path) -> sqlite3.Connection:
    conn = sqlite3.connect(str(db_path), isolation_level=None, check_same_thread=False)
    try:
        conn.execute("PRAGMA journal_mode=DELETE;")
        conn.execute("PRAGMA synchronous=EXTRA;" if os.name == "posix" else "PRAGMA synchronous=FULL;")
        conn.execute("PRAGMA foreign_keys=ON;")
        conn.execute("PRAGMA trusted_schema=OFF;")
        conn.execute("PRAGMA secure_delete=ON;")
        conn.execute("PRAGMA temp_store=MEMORY;")
        conn.execute("PRAGMA busy_timeout=5000;")
        if os.name == "posix" and __import__("sys").platform == "darwin":
            conn.execute("PRAGMA fullfsync=ON;")
        return conn
    except Exception:
        conn.close()
        raise


class UnifiedRelayStore:
    """Opt-in single-SQLite-file unified store across Relay stages 1–5 + DLQ."""

    def __init__(
        self,
        store_dir: Path,
        master_secret: bytes,
        *,
        opt_in: str,
        filename: str = "unified_relay.sqlite",
        witness: MonotonicSnapshotWitness | None = None,
        clock: Callable[[], float] | None = None,
        use_posix_safe_open: bool = True,
    ):
        if opt_in != UNIFIED_STORE_OPT_IN:
            raise RelayError(403, "UNIFIED_STORE_NOT_OPTED_IN")
        if not isinstance(master_secret, (bytes, bytearray)) or len(master_secret) < 32:
            raise RelayError(400, "INVALID_MASTER_SECRET")
        if not isinstance(store_dir, Path):
            raise RelayError(400, "INVALID_STORE_DIR")
        self._dir = store_dir
        self._dir.mkdir(parents=True, exist_ok=True)
        if use_posix_safe_open and supports_posix_nofollow():
            os.chmod(self._dir, 0o700)
            with open_safe_dir(self._dir):
                self._db_path = self._dir / filename
        else:
            self._db_path = self._dir / filename
        self._mac_key = derive_mac_key(bytes(master_secret), _UNIFIED_KEY_DOMAIN)
        self._witness = witness
        self._clock = clock if clock is not None else time.time
        self._lock = RLock()
        self._conn: sqlite3.Connection | None = _connect_sqlite(self._db_path)
        try:
            self._init_schema()
        except Exception:
            self.close()
            raise

    def _init_schema(self) -> None:
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                for stmt in _SCHEMA_SQL.strip().split(";"):
                    s = stmt.strip()
                    if s:
                        self._conn.execute(s)
                row = self._conn.execute("SELECT value FROM meta WHERE key='schema_version'").fetchone()
                if row is None:
                    self._conn.execute(
                        "INSERT INTO meta (key, value) VALUES (?, ?)",
                        ("schema_version", str(UNIFIED_SCHEMA_VERSION)),
                    )
                    self._conn.execute(
                        "INSERT INTO meta (key, value) VALUES (?, ?)",
                        ("seq", "0"),
                    )
                    snap = self._build_snapshot_locked(seq=0)
                    mac = seal_snapshot(self._mac_key, _UNIFIED_SNAPSHOT_DOMAIN, snap)
                    self._conn.execute(
                        "INSERT INTO meta (key, value) VALUES (?, ?)",
                        ("snapshot_mac", mac),
                    )
                self._conn.execute("COMMIT")
            except Exception:
                self._conn.execute("ROLLBACK")
                raise
        self.verify_integrity()


    def explain_query_plans(self) -> dict[str, list[str]]:
        """Return read-only SQLite EXPLAIN QUERY PLAN details for bounded time queries."""
        plans: dict[str, list[str]] = {}
        with self._lock:
            for tbl in _TABLES:
                sql = (
                    f"EXPLAIN QUERY PLAN SELECT record_id, payload_json, updated_at "
                    f"FROM {tbl} WHERE updated_at >= 0.0 ORDER BY updated_at ASC LIMIT 50"
                )
                rows = self._conn.execute(sql).fetchall()
                plans[tbl] = [str(r[3]) for r in rows]
        return plans

    def close(self) -> None:
        with self._lock:
            conn, self._conn = self._conn, None
            if conn is not None:
                conn.close()

    def _next_seq_locked(self) -> int:
        row = self._conn.execute("SELECT value FROM meta WHERE key='seq'").fetchone()
        return int(row[0]) + 1 if row is not None else 1

    def _current_seq_locked(self) -> int:
        row = self._conn.execute("SELECT value FROM meta WHERE key='seq'").fetchone()
        return int(row[0]) if row is not None else 0

    def _build_snapshot_locked(self, *, seq: int | None = None) -> dict:
        s = self._current_seq_locked() if seq is None else seq
        tables: dict[str, dict[str, dict]] = {}
        for tbl in _TABLES:
            rows = self._conn.execute(
                f"SELECT record_id, payload_json FROM {tbl} ORDER BY record_id ASC"
            ).fetchall()
            tables[tbl] = {rid: json.loads(pj, parse_constant=reject_json_constant) for rid, pj in rows}
        return {
            "schema_version": UNIFIED_SCHEMA_VERSION,
            "seq": s,
            "tables": tables,
        }

    def _commit_seal_and_witness_locked(self, seq: int) -> tuple[str, dict]:
        self._conn.execute("UPDATE meta SET value=? WHERE key='seq'", (str(seq),))
        snap = self._build_snapshot_locked(seq=seq)
        mac = seal_snapshot(self._mac_key, _UNIFIED_SNAPSHOT_DOMAIN, snap)
        self._conn.execute("UPDATE meta SET value=? WHERE key='snapshot_mac'", (mac,))
        return mac, snap

    def apply_batch(self, operations: list[tuple[str, str, dict]]) -> dict:
        """Atomically write records across multiple Relay tables in one SQLite txn.

        Each operation is `(table_name, record_id, payload_dict)`.
        """
        if not operations:
            raise RelayError(400, "EMPTY_BATCH")
        validated: list[tuple[str, str, str]] = []
        for table_name, record_id, payload in operations:
            if table_name not in _TABLES:
                raise RelayError(400, "INVALID_TABLE")
            rid = non_empty_id(record_id, "INVALID_RECORD_ID")
            if not isinstance(payload, dict):
                raise RelayError(400, "INVALID_PAYLOAD")
            pj = canonical_json(payload)
            assert_no_secret_markers(pj)
            validated.append((table_name, rid, pj))

        now = float(self._clock())
        with self._lock:
            self.verify_integrity()
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                for tbl, rid, pj in validated:
                    self._conn.execute(
                        f"INSERT INTO {tbl} (record_id, payload_json, updated_at) VALUES (?, ?, ?) "
                        f"ON CONFLICT(record_id) DO UPDATE SET payload_json=excluded.payload_json, updated_at=excluded.updated_at",
                        (rid, pj, now),
                    )
                seq = self._next_seq_locked()
                mac, snap = self._commit_seal_and_witness_locked(seq)
                self._conn.execute("COMMIT")
            except Exception:
                self._conn.execute("ROLLBACK")
                raise

            if self._witness is not None:
                prev = self._witness.head()
                expected_seq = prev.seq if prev is not None else None
                cp = WitnessCheckpoint(
                    epoch=1,
                    seq=seq,
                    state_mac_digest=digest_state_mac(mac),
                    wall_high_ms=int(now * 1000),
                )
                self._witness.commit(expected_seq, cp)

            return {"seq": seq, "snapshot_mac": mac, "count": len(validated)}

    def get_record(self, table_name: str, record_id: str) -> dict | None:
        if table_name not in _TABLES:
            raise RelayError(400, "INVALID_TABLE")
        rid = non_empty_id(record_id, "INVALID_RECORD_ID")
        with self._lock:
            row = self._conn.execute(
                f"SELECT payload_json FROM {table_name} WHERE record_id=?",
                (rid,),
            ).fetchone()
            return json.loads(row[0], parse_constant=reject_json_constant) if row is not None else None

    def snapshot(self) -> dict:
        with self._lock:
            return self._build_snapshot_locked()

    def snapshot_mac(self) -> str:
        with self._lock:
            row = self._conn.execute("SELECT value FROM meta WHERE key='snapshot_mac'").fetchone()
            if row is None:
                raise DurableRefused("DURABLE_TAMPER", "missing snapshot_mac")
            return row[0]

    def verify_integrity(self) -> dict:
        with self._lock:
            snap = self._build_snapshot_locked()
            mac = self.snapshot_mac()
            verify_snapshot(self._mac_key, _UNIFIED_SNAPSHOT_DOMAIN, mac, snap)
            if self._witness is not None:
                latest = self._witness.head()
                if latest is not None:
                    local_cp = WitnessCheckpoint(
                        epoch=1,
                        seq=snap["seq"],
                        state_mac_digest=digest_state_mac(mac),
                        wall_high_ms=latest.wall_high_ms,
                    )
                    self._witness.verify_head(local_cp)
            return {"seq": snap["seq"], "snapshot_mac": mac, "verified": True}

    def _sidecars_present(self, db_path: Path) -> list[str]:
        found: list[str] = []
        for suffix in ("-wal", "-shm", "-journal"):
            sidecar = db_path.with_name(f"{db_path.name}{suffix}")
            if sidecar.exists() or sidecar.is_symlink():
                found.append(sidecar.name)
        return found

    def compact_and_verify(self) -> dict:
        """Run VACUUM, check PRAGMA integrity_check, sidecars, HMAC seal & witness."""
        with self._lock:
            before_bytes = self._db_path.stat().st_size if self._db_path.exists() else 0
            self._conn.execute("VACUUM;")
            row = self._conn.execute("PRAGMA integrity_check;").fetchone()
            integrity_ok = row is not None and row[0] == "ok"
            if not integrity_ok:
                raise DurableRefused("DURABLE_TAMPER", f"integrity_check failed: {row}")
            sidecars = self._sidecars_present(self._db_path)
            if sidecars:
                raise DurableRefused("DURABLE_SIDECAR_LEFTOVER", ",".join(sidecars))
            after_bytes = self._db_path.stat().st_size if self._db_path.exists() else 0
            verified = self.verify_integrity()
            return {
                "before_bytes": before_bytes,
                "after_bytes": after_bytes,
                "reclaimed_bytes": max(0, before_bytes - after_bytes),
                "integrity_ok": integrity_ok,
                "sidecars_present": sidecars,
                "seq": verified["seq"],
                "verified": verified["verified"],
            }

    def backup_to(self, dest_path: Path) -> dict:
        """Create a compacted single-file snapshot via SQLite VACUUM INTO ?."""
        if not isinstance(dest_path, Path):
            raise RelayError(400, "INVALID_BACKUP_PATH")
        if dest_path.exists() or dest_path.is_symlink():
            raise RelayError(409, "BACKUP_TARGET_EXISTS")
        dest_path.parent.mkdir(parents=True, exist_ok=True)
        with self._lock:
            self.verify_integrity()
            self._conn.execute("VACUUM INTO ?;", (str(dest_path),))
        if os.name == "posix":
            os.chmod(dest_path, 0o600)
        ro_conn = _read_sqlite_readonly(dest_path)
        try:
            row = ro_conn.execute("PRAGMA integrity_check;").fetchone()
            integrity_ok = row is not None and row[0] == "ok"
        finally:
            ro_conn.close()
        if not integrity_ok:
            raise DurableRefused("DURABLE_TAMPER", "backup integrity_check failed")
        sidecars = self._sidecars_present(dest_path)
        return {
            "dest_path": str(dest_path),
            "bytes": dest_path.stat().st_size,
            "integrity_ok": integrity_ok,
            "sidecars_present": sidecars,
        }


def _read_sqlite_readonly(path: Path) -> sqlite3.Connection:
    safe_path = quote(str(path.resolve()), safe="/:")
    uri = f"file:{safe_path}?mode=ro&cache=private"
    conn = sqlite3.connect(uri, uri=True)
    try:
        conn.execute("PRAGMA query_only=ON;")
        conn.execute("PRAGMA trusted_schema=OFF;")
        return conn
    except Exception:
        conn.close()
        raise


def verify_legacy_parity(
    *,
    legacy_journal_path: Path | None,
    legacy_stage2_path: Path | None,
    unified_store: UnifiedRelayStore,
) -> dict:
    """Read-only parity check comparing legacy SQLite files against `unified_store`.

    Never mutates or deletes any legacy file.
    """
    report: dict = {
        "mode": "read_only_dry_run",
        "legacy_files_mutated": False,
        "journal_checked": False,
        "stage2_checked": False,
        "journal_row_count": 0,
        "unified_dm_count": 0,
        "stage2_room_count": 0,
        "unified_s2_room_count": 0,
        "stage2_message_count": 0,
        "unified_s2_message_count": 0,
        "parity_ok": True,
        "mismatches": [],
    }
    snap = unified_store.snapshot()
    tables = snap["tables"]
    report["unified_dm_count"] = len(tables["dm_messages"])
    report["unified_s2_room_count"] = len(tables["s2_rooms"])
    report["unified_s2_message_count"] = len(tables["s2_messages"])

    if legacy_journal_path is not None and legacy_journal_path.exists():
        report["journal_checked"] = True
        conn = _read_sqlite_readonly(legacy_journal_path)
        try:
            tbls = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
            if "messages" in tbls:
                count = int(conn.execute("SELECT COUNT(*) FROM messages").fetchone()[0])
                report["journal_row_count"] = count
                if count != report["unified_dm_count"]:
                    report["parity_ok"] = False
                    report["mismatches"].append(
                        f"dm_messages mismatch: legacy={count} unified={report['unified_dm_count']}"
                    )
        finally:
            conn.close()

    if legacy_stage2_path is not None and legacy_stage2_path.exists():
        report["stage2_checked"] = True
        conn = _read_sqlite_readonly(legacy_stage2_path)
        try:
            tbls = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
            if "rooms" in tbls:
                rc = int(conn.execute("SELECT COUNT(*) FROM rooms").fetchone()[0])
                report["stage2_room_count"] = rc
                if rc != report["unified_s2_room_count"]:
                    report["parity_ok"] = False
                    report["mismatches"].append(
                        f"s2_rooms mismatch: legacy={rc} unified={report['unified_s2_room_count']}"
                    )
            if "room_messages" in tbls:
                mc = int(conn.execute("SELECT COUNT(*) FROM room_messages").fetchone()[0])
                report["stage2_message_count"] = mc
                if mc != report["unified_s2_message_count"]:
                    report["parity_ok"] = False
                    report["mismatches"].append(
                        f"s2_messages mismatch: legacy={mc} unified={report['unified_s2_message_count']}"
                    )
        finally:
            conn.close()

    return report


def verify_backup_restore_drill(
    backup_path: Path,
    master_secret: bytes,
    *,
    opt_in: str,
    witness_path: Path | None = None,
    expected_counts: dict[str, int] | None = None,
    dedupe_state_path: Path | None = None,
) -> dict:
    """Restore a `backup_to()` SQLite archive into an isolated temp dir and verify.

    Never mutates the original backup file or witness file. Verifies:
    - Non-symlink regular backup file & SHA-256 digest before/after restore.
    - SQLite `PRAGMA integrity_check == 'ok'` and zero sidecars.
    - HMAC-SHA256 snapshot seal (and optional witness head match).
    - Optional per-table expected record counts (e.g., `s2_cursors`, `s2_messages`).
    - Optional `stage4-dedupe-v1` digest-only dedupe state file load.
    """
    import hashlib
    import shutil
    import stat
    import tempfile

    if opt_in != UNIFIED_STORE_OPT_IN:
        raise RelayError(403, "UNIFIED_STORE_NOT_OPTED_IN")
    if not isinstance(backup_path, Path):
        raise RelayError(400, "INVALID_BACKUP_PATH")
    if not backup_path.exists() and not backup_path.is_symlink():
        raise RelayError(404, "BACKUP_NOT_FOUND")
    info = os.lstat(backup_path)
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
        raise RelayError(403, "SYMLINK_OR_NON_REGULAR_BACKUP_REFUSED")

    with backup_path.open("rb") as fh:
        backup_sha256 = hashlib.file_digest(fh, "sha256").hexdigest()

    with tempfile.TemporaryDirectory(prefix="ldw-restore-drill-") as tmp:
        restore_dir = Path(tmp) / "restored"
        restore_dir.mkdir(mode=0o700)
        restored_db = restore_dir / "unified_relay.sqlite"
        shutil.copyfile(backup_path, restored_db)
        if os.name == "posix":
            os.chmod(restored_db, 0o600)

        ro_conn = _read_sqlite_readonly(restored_db)
        try:
            row = ro_conn.execute("PRAGMA integrity_check;").fetchone()
            sqlite_integrity_ok = row is not None and row[0] == "ok"
        finally:
            ro_conn.close()
        if not sqlite_integrity_ok:
            raise DurableRefused("DURABLE_TAMPER", "restore integrity_check failed")

        witness = None
        if witness_path is not None and witness_path.exists():
            from snapshot_witness import FileBackedSnapshotWitness

            wit_copy = Path(tmp) / "witness.json"
            shutil.copyfile(witness_path, wit_copy)
            if os.name == "posix":
                os.chmod(wit_copy, 0o600)
            witness = FileBackedSnapshotWitness(wit_copy)

        store = UnifiedRelayStore(
            restore_dir,
            master_secret,
            opt_in=opt_in,
            filename="unified_relay.sqlite",
            witness=witness,
        )
        try:
            integrity = store.verify_integrity()
            snap = store.snapshot()
            counts = {tbl: len(rows) for tbl, rows in sorted(snap["tables"].items())}
            sidecars = store._sidecars_present(restored_db)
        finally:
            store.close()

        mismatches: list[str] = []
        if expected_counts is not None:
            for tbl, exp in sorted(expected_counts.items()):
                got = counts.get(tbl, -1)
                if got != exp:
                    mismatches.append(f"{tbl}: expected={exp} actual={got}")

        dedupe_result: dict | None = None
        if dedupe_state_path is not None:
            from stage4_triggers import Stage4TriggerCoordinator

            coord = Stage4TriggerCoordinator(master_secret=master_secret)
            dedupe_result = coord.load_dedupe_state(dedupe_state_path)

    with backup_path.open("rb") as fh:
        after_sha256 = hashlib.file_digest(fh, "sha256").hexdigest()
    if after_sha256 != backup_sha256:
        raise DurableRefused("DURABLE_TAMPER", "backup file mutated during restore drill")

    ok = (
        sqlite_integrity_ok
        and bool(integrity["verified"])
        and not sidecars
        and not mismatches
    )
    return {
        "ok": ok,
        "backup_path": str(backup_path),
        "backup_sha256": backup_sha256,
        "backup_mutated": False,
        "sqlite_integrity_ok": sqlite_integrity_ok,
        "seal_verified": bool(integrity["verified"]),
        "seq": int(integrity["seq"]),
        "table_counts": counts,
        "sidecars_present": sidecars,
        "count_mismatches": mismatches,
        "witness_checked": witness is not None,
        "dedupe_state": dedupe_result,
    }
