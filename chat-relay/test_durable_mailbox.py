import os
import sqlite3
import subprocess
import sys
import stat
import tempfile
import threading
import unittest
import uuid
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from durable_mailbox import (
    OPT_IN, STATUS_NOTICE, DurableMailbox, DurableRefused,
)
from relay import MAX_MESSAGES, Mailbox, RelayError

SECRET = b"synthetic-test-key-only-NOT-FOR-PRODUCTION-00000"
ROLES = ("gm17", "ir02")


class DurableMailboxTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.now = [1_000.0]
        self.boxes = []

    def tearDown(self):
        for box in self.boxes:
            box.close()

    def directory(self, name="journal"):
        return Path(self.tmp.name) / name

    def open(self, *, roles=ROLES, clock=None, directory=None):
        box = DurableMailbox(
            SECRET, directory or self.directory(), opt_in=OPT_IN,
            allowed_roles=roles, clock=clock or (lambda: self.now[0]),
        )
        self.boxes.append(box)
        return box

    def send(self, box, **kw):
        payload = dict(
            message_id=kw.pop("message_id", str(uuid.uuid4())),
            sender=kw.pop("sender", "gm17"),
            recipient=kw.pop("recipient", "ir02"),
            body=kw.pop("body", "review synthetic candidate"),
        )
        payload.update(kw)
        actor = payload["sender"]
        return payload["message_id"], box.send(actor, payload)

    def assert_code(self, error, code, fn):
        with self.assertRaises(error) as caught:
            fn()
        self.assertEqual(caught.exception.code, code)

    def test_opt_in_required_and_default_mailbox_unchanged(self):
        self.assertIn("MANUAL_OR_TOOL_POLL_REQUIRED", STATUS_NOTICE)
        self.assert_code(
            DurableRefused, "DURABLE_OPT_IN_REQUIRED",
            lambda: DurableMailbox(SECRET, self.directory(), opt_in="yes", allowed_roles=ROLES),
        )
        memory = Mailbox(SECRET, allowed_roles=ROLES)
        sent = memory.send("gm17", {
            "message_id": str(uuid.uuid4()), "sender": "gm17",
            "recipient": "ir02", "body": "review synthetic candidate",
        })
        self.assertEqual(sent["state"], "IN_MAILBOX")
        self.assertFalse((Path(self.tmp.name) / "journal.sqlite").exists())

    def test_restart_keeps_pending_then_ack_tombstone(self):
        box = self.open()
        mid, receipt = self.send(box)
        self.assertEqual(receipt, {"message_id": mid, "state": "IN_MAILBOX", "duplicate": False})
        box.close()
        restored = self.open(directory=self.directory())
        self.assertEqual(restored.receive("ir02")["messages"][0]["message_id"], mid)
        self.assertEqual(restored.acknowledge("ir02", mid)["state"], "ACKNOWLEDGED")
        restored.close()
        again = self.open(directory=self.directory())
        self.assertEqual(again.receive("ir02")["messages"], [])
        self.assertTrue(self.send(again, message_id=mid)[1]["duplicate"])

    def test_changed_uuid_conflicts_after_restart(self):
        box = self.open()
        mid, _ = self.send(box)
        box.close()
        restored = self.open(directory=self.directory())
        self.assert_code(
            RelayError, "MESSAGE_ID_CONFLICT",
            lambda: self.send(restored, message_id=mid, body="changed synthetic text"),
        )

    def test_role_spoof_and_unknown_role_refused(self):
        box = self.open()
        self.assert_code(
            RelayError, "ROLE_MISMATCH",
            lambda: box.send("gm17", {
                "message_id": str(uuid.uuid4()), "sender": "ir02",
                "recipient": "gm17", "body": "review synthetic candidate",
            }),
        )
        self.assert_code(
            RelayError, "ROLE_NOT_REGISTERED",
            lambda: self.send(box, recipient="unknown"),
        )
        self.assert_code(RelayError, "ROLE_NOT_REGISTERED", lambda: box.receive("unknown"))

    def test_wrong_role_cannot_ack(self):
        box = self.open()
        mid, _ = self.send(box)
        self.assert_code(RelayError, "ROLE_MISMATCH", lambda: box.acknowledge("gm17", mid))
        self.assertEqual(len(box.receive("ir02")["messages"]), 1)

    def test_corruption_and_schema_tamper_fail_closed(self):
        box = self.open()
        self.send(box)
        box.close()
        path = self.directory() / "journal.sqlite"
        blob = bytearray(path.read_bytes())
        blob[0:4] = b"XXXX"
        path.write_bytes(blob)
        self.assert_code(DurableRefused, "DURABLE_CORRUPT", lambda: self.open(directory=self.directory()))
        path.write_bytes(b"SQLite format 3\x00" + b"\x00" * 64)
        self.assert_code(DurableRefused, "DURABLE_CORRUPT", lambda: self.open(directory=self.directory()))

    def test_close_reopen_and_roster_mismatch(self):
        box = self.open()
        mid, _ = self.send(box)
        box.close()
        self.assert_code(
            DurableRefused, "DURABLE_ROSTER_MISMATCH",
            lambda: self.open(directory=self.directory(), roles=("gm17", "ir03")),
        )
        restored = self.open(directory=self.directory())
        self.assertEqual(restored.receive("ir02")["messages"][0]["message_id"], mid)

    def test_concurrent_send_and_ack_are_isolated(self):
        box = self.open()
        ids = [str(uuid.uuid4()) for _ in range(2)]
        barrier = threading.Barrier(2)
        errors = []

        def worker(index):
            try:
                barrier.wait()
                if index == 0:
                    self.send(box, message_id=ids[0])
                else:
                    self.send(box, message_id=ids[1], sender="ir02", recipient="gm17",
                              body="synthetic reply candidate")
            except Exception as exc:
                errors.append(exc)

        threads = [threading.Thread(target=worker, args=(i,)) for i in range(2)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        self.assertEqual(errors, [])
        self.assertEqual(
            {row["message_id"] for row in box.receive("ir02")["messages"]}, {ids[0]}
        )
        self.assertEqual(
            {row["message_id"] for row in box.receive("gm17")["messages"]}, {ids[1]}
        )

    def test_expiry_tombstone_and_wall_clock_rollback(self):
        box = self.open()
        mid, _ = self.send(box)
        self.now[0] = 500.0
        self.assertEqual(box.receive("ir02")["messages"][0]["message_id"], mid)
        box.close()
        restored = self.open(directory=self.directory())
        self.assertEqual(restored.receive("ir02")["messages"][0]["message_id"], mid)
        self.now[0] = 1_000.0 + 901
        self.assertEqual(restored.receive("ir02")["messages"], [])
        self.assert_code(RelayError, "NOT_FOUND", lambda: restored.acknowledge("ir02", mid))
        self.now[0] = 100.0
        again, receipt = self.send(restored, message_id=mid)
        self.assertEqual(again, mid)
        self.assertFalse(receipt["duplicate"])

    def test_forward_jump_expires_without_resurrecting_on_reopen(self):
        box = self.open()
        mid, _ = self.send(box)
        self.now[0] += 901
        self.assertEqual(box.receive("ir02")["messages"], [])
        box.close()
        self.now[0] = 100.0
        restored = self.open(directory=self.directory())
        self.assertEqual(restored.receive("ir02")["messages"], [])
        self.assert_code(RelayError, "NOT_FOUND", lambda: restored.acknowledge("ir02", mid))

    def test_path_symlink_and_sidecar_refused(self):
        file_path = Path(self.tmp.name) / "not-a-directory"
        file_path.write_text("synthetic", encoding="utf-8")
        self.assert_code(
            DurableRefused, "DURABLE_PATH_REFUSED",
            lambda: self.open(directory=file_path),
        )
        occupied = self.directory("occupied")
        occupied.mkdir()
        if os.name == "posix":
            os.chmod(occupied, 0o700)
        (occupied / "journal.sqlite-wal").write_bytes(b"")
        self.assert_code(
            DurableRefused, "DURABLE_SIDECAR",
            lambda: self.open(directory=occupied),
        )
        link_parent = Path(self.tmp.name) / "links"
        link_parent.mkdir()
        target = Path(self.tmp.name) / "target"
        target.mkdir()
        link = link_parent / "alias"
        try:
            os.symlink(target, link, target_is_directory=True)
        except OSError:
            return
        self.assert_code(
            DurableRefused, "DURABLE_PATH_REFUSED",
            lambda: self.open(directory=link),
        )

    def test_permissions_fail_closed_on_posix(self):
        if os.name != "posix":
            box = self.open()
            self.assertTrue((self.directory() / "journal.sqlite").is_file())
            box.close()
            return
        box = self.open()
        db_path = self.directory() / "journal.sqlite"
        self.assertEqual(stat.S_IMODE(os.lstat(self.directory()).st_mode), 0o700)
        self.assertEqual(stat.S_IMODE(os.lstat(db_path).st_mode), 0o600)
        box.close()
        os.chmod(db_path, 0o644)
        self.assert_code(
            DurableRefused, "DURABLE_PERMISSIONS",
            lambda: self.open(directory=self.directory()),
        )

    def test_crash_before_commit_discards_the_row(self):
        box = self.open()
        self.send(box)
        calls = {"crash": False}

        def crashing_clock():
            if calls["crash"]:
                raise RuntimeError("simulated crash")
            return self.now[0]

        box._clock = crashing_clock
        calls["crash"] = True
        with self.assertRaises(RuntimeError):
            self.send(box)
        box.close()
        restored = self.open(directory=self.directory())
        self.assertEqual(len(restored.receive("ir02")["messages"]), 1)

    def test_secret_and_token_are_not_stored(self):
        box = self.open()
        token = box.token_for_role("gm17")
        self.send(box)
        blob = (self.directory() / "journal.sqlite").read_bytes()
        self.assertNotIn(SECRET, blob)
        self.assertNotIn(token.encode("ascii"), blob)
        self.assert_code(
            RelayError, "INVALID_BODY",
            lambda: self.send(box, body="prefix " + SECRET.decode("ascii")),
        )

    def test_bounded_capacity(self):
        box = self.open()
        for _ in range(MAX_MESSAGES):
            self.send(box, message_id=str(uuid.uuid4()))
        self.assert_code(RelayError, "MAILBOX_FULL", lambda: self.send(box))

    def test_synthetic_send_receive_ack_restart_reply(self):
        box = self.open()
        mid, receipt = self.send(box)
        self.assertEqual(receipt["state"], "IN_MAILBOX")
        self.assertNotIn("CHAT_STARTED", receipt["state"])
        pending = box.receive("ir02")
        self.assertEqual(pending["state"], "MAILBOX_READ")
        self.assertEqual(pending["messages"][0]["body"], "review synthetic candidate")
        self.assertEqual(box.acknowledge("ir02", mid)["state"], "ACKNOWLEDGED")
        box.close()
        restored = self.open(directory=self.directory())
        reply = str(uuid.uuid4())
        sent = restored.send("ir02", {
            "message_id": reply, "sender": "ir02", "recipient": "gm17",
            "body": "synthetic reply", "reply_to": mid,
        })
        self.assertEqual(sent["state"], "IN_MAILBOX")
        self.assertFalse(sent["duplicate"])
        restored.close()
        final = self.open(directory=self.directory())
        row = final.receive("gm17")["messages"][0]
        self.assertEqual(row["reply_to"], mid)
        self.assertEqual(row["sender"], "ir02")
        self.assertEqual(final.receive("ir02")["messages"], [])

    def test_stage1_offline_unread_dm_capture_reply_isolation_replay(self):
        # Stage 1 proof: unread offline DM survives clean restart, bounded
        # receive(limit=...) captures before ACK without consuming, registered
        # unrelated role cannot view or ACK, ACK retains parent for linked
        # reverse reply across restart, identical UUID replay deduplicates,
        # and changed-payload replay raises 409 MESSAGE_ID_CONFLICT.
        # Cursor pagination is covered by test_stage1_cursor_pagination_and_restart.
        three_roles = ("gm17", "ir02", "obs01")
        box = self.open(roles=three_roles, directory=self.directory("stage1_proof"))
        mid = str(uuid.uuid4())
        receipt = box.send("gm17", {
            "message_id": mid,
            "sender": "gm17",
            "recipient": "ir02",
            "body": "stage1 offline unread synthetic dm",
        })
        self.assertEqual(receipt["state"], "IN_MAILBOX")
        self.assertFalse(receipt["duplicate"])
        self.assertNotIn("CHAT_STARTED", receipt["state"])
        if os.name == "posix":
            sync_val = box._conn.execute("PRAGMA synchronous").fetchone()[0]
            self.assertEqual(sync_val, 3)  # EXTRA on POSIX
        box.close()

        # Reopen after clean restart before recipient reads or ACKs.
        restored = self.open(roles=three_roles, directory=self.directory("stage1_proof"))
        # Bounded capture before ACK; repeat peek remains unread.
        first_peek = restored.receive("ir02", limit=1)
        self.assertEqual(first_peek["state"], "MAILBOX_READ")
        self.assertEqual(len(first_peek["messages"]), 1)
        self.assertEqual(first_peek["messages"][0]["message_id"], mid)
        self.assertEqual(first_peek["messages"][0]["body"], "stage1 offline unread synthetic dm")
        second_peek = restored.receive("ir02", limit=1)
        self.assertEqual(len(second_peek["messages"]), 1)
        self.assertEqual(second_peek["messages"][0]["message_id"], mid)

        # Registered unrelated third role cannot see or ACK the DM.
        self.assertEqual(restored.receive("obs01", limit=1)["messages"], [])
        self.assert_code(RelayError, "ROLE_MISMATCH", lambda: restored.acknowledge("obs01", mid))
        self.assert_code(RelayError, "ROLE_MISMATCH", lambda: restored.acknowledge("gm17", mid))
        # Unregistered role and spoofed sender denied.
        self.assert_code(RelayError, "ROLE_NOT_REGISTERED", lambda: restored.receive("eve99", limit=1))
        self.assert_code(
            RelayError, "ROLE_MISMATCH",
            lambda: restored.send("obs01", {
                "message_id": str(uuid.uuid4()),
                "sender": "gm17",
                "recipient": "ir02",
                "body": "spoofed sender attempt",
            }),
        )

        # Identical UUID replay returns duplicate=True; changed payload conflicts.
        replay = restored.send("gm17", {
            "message_id": mid,
            "sender": "gm17",
            "recipient": "ir02",
            "body": "stage1 offline unread synthetic dm",
        })
        self.assertEqual(replay["message_id"], mid)
        self.assertEqual(replay["state"], "IN_MAILBOX")
        self.assertTrue(replay["duplicate"])
        self.assert_code(
            RelayError, "MESSAGE_ID_CONFLICT",
            lambda: restored.send("gm17", {
                "message_id": mid,
                "sender": "gm17",
                "recipient": "ir02",
                "body": "tampered payload same uuid",
            }),
        )

        # ACK clears pending while retaining parent for linked reverse reply.
        self.assertEqual(restored.acknowledge("ir02", mid)["state"], "ACKNOWLEDGED")
        self.assertEqual(restored.receive("ir02", limit=1)["messages"], [])
        reply_id = str(uuid.uuid4())
        reply_receipt = restored.send("ir02", {
            "message_id": reply_id,
            "sender": "ir02",
            "recipient": "gm17",
            "body": "stage1 linked synthetic reply",
            "reply_to": mid,
        })
        self.assertEqual(reply_receipt["state"], "IN_MAILBOX")
        self.assertFalse(reply_receipt["duplicate"])
        restored.close()

        # Reopen again and confirm linked reply routes only to original sender.
        final = self.open(roles=three_roles, directory=self.directory("stage1_proof"))
        gm_rows = final.receive("gm17", limit=1)["messages"]
        self.assertEqual(len(gm_rows), 1)
        self.assertEqual(gm_rows[0]["message_id"], reply_id)
        self.assertEqual(gm_rows[0]["reply_to"], mid)
        self.assertEqual(gm_rows[0]["sender"], "ir02")
        self.assertEqual(final.receive("ir02", limit=1)["messages"], [])
        self.assertEqual(final.receive("obs01", limit=1)["messages"], [])
        final.close()

    def test_h1_complete_state_mac_refuses_offline_forgery(self):
        # These five probes were independently reproduced as accepted
        # against the unkeyed PR307 baseline. No real credentials/data.
        for attack in ("body", "insert", "delete", "secret", "high_water"):
            with self.subTest(attack=attack):
                directory = self.directory("h1_" + attack)
                box = self.open(directory=directory)
                mid, _ = self.send(box)
                box.close()
                path = directory / "journal.sqlite"
                if attack != "secret":
                    conn = sqlite3.connect(path)
                    try:
                        if attack == "body":
                            conn.execute(
                                "UPDATE messages SET body=? WHERE message_id=?",
                                ("forged public message", mid),
                            )
                        elif attack == "insert":
                            conn.execute(
                                "INSERT INTO messages VALUES(?,?,?,?,?,?,?,?)",
                                (str(uuid.uuid4()), "gm17", "ir02",
                                 "forged public message", None,
                                 1000000, 1900000, 0),
                            )
                        elif attack == "delete":
                            conn.execute(
                                "DELETE FROM messages WHERE message_id=?", (mid,)
                            )
                        elif attack == "high_water":
                            conn.execute(
                                "UPDATE meta SET value='0' WHERE key='wall_high_ms'"
                            )
                        conn.commit()
                    finally:
                        conn.close()
                def reopen():
                    return DurableMailbox(
                        b"synthetic-alternate-master-key-NEVER-REAL-000000"
                        if attack == "secret" else SECRET,
                        directory, opt_in=OPT_IN, allowed_roles=ROLES,
                        clock=lambda: self.now[0],
                    )
                self.assert_code(DurableRefused, "DURABLE_TAMPER", reopen)

    def test_h1_live_sqlite_mutation_detected_before_receive(self):
        box = self.open(directory=self.directory("h1_live"))
        mid, _ = self.send(box)
        path = self.directory("h1_live") / "journal.sqlite"
        conn = sqlite3.connect(path)
        try:
            conn.execute(
                "UPDATE messages SET body='forged public message' WHERE message_id=?",
                (mid,),
            )
            conn.commit()
        finally:
            conn.close()
        self.assert_code(
            DurableRefused, "DURABLE_TAMPER",
            lambda: box.receive("ir02"),
        )

    def test_h1_integrity_commits_valid_ack_and_reopen(self):
        box = self.open(directory=self.directory("h1_roundtrip"))
        mid, _ = self.send(box)
        self.assertEqual(len(box.receive("ir02")["messages"]), 1)
        self.assertEqual(box.acknowledge("ir02", mid)["state"], "ACKNOWLEDGED")
        box.close()
        reopened = self.open(directory=self.directory("h1_roundtrip"))
        self.assertEqual(reopened.receive("ir02")["messages"], [])
        self.assertTrue(self.send(reopened, message_id=mid)[1]["duplicate"])

    def test_m4_surrogate_and_casefold_sensitive_content_refused(self):
        box = self.open(directory=self.directory("m4_inputs"))
        self.assert_code(
            RelayError, "INVALID_BODY",
            lambda: self.send(box, body="bad\ud800surrogate"),
        )
        self.assert_code(
            RelayError, "INVALID_BODY",
            lambda: self.send(
                box, body="synthetic " + SECRET.decode("ascii").swapcase()
            ),
        )
        self.assert_code(
            RelayError, "INVALID_BODY",
            lambda: self.send(
                box, body="synthetic " + box.token_for_role("ir02").upper()
            ),
        )
        self.assert_code(
            RelayError, "INVALID_LIMIT",
            lambda: box.receive("ir02", limit=True),
        )
        self.assertEqual(self.send(box)[1]["state"], "IN_MAILBOX")

    def test_m1_hot_rollback_journal_recovery_keeps_sealed_state(self):
        directory = self.directory("m1_hot")
        box = self.open(directory=directory)
        mid, _ = self.send(box)
        box.close()
        path = directory / "journal.sqlite"
        script = (
            "import sqlite3,os,sys\n"
            "c=sqlite3.connect(sys.argv[1],isolation_level=None)\n"
            "c.execute('BEGIN IMMEDIATE')\n"
            "c.execute(\"UPDATE messages SET body='interrupted synthetic text'\")\n"
            "os._exit(9)\n"
        )
        child = subprocess.run([sys.executable, "-c", script, str(path)],
                               check=False, capture_output=True, timeout=10)
        self.assertEqual(child.returncode, 9, child.stderr.decode(errors="replace"))
        journal = directory / "journal.sqlite-journal"
        self.assertTrue(journal.is_file(), "no hot SQLite rollback journal reproduced")
        recovered = self.open(directory=directory)
        self.assertEqual(
            recovered.receive("ir02")["messages"][0]["message_id"], mid
        )
        self.assertFalse(journal.exists())

    def test_m1_rejects_forged_short_rollback_sidecar(self):
        directory = self.directory("m1_fake")
        box = self.open(directory=directory)
        self.send(box)
        box.close()
        (directory / "journal.sqlite-journal").write_bytes(b"not-sqlite")
        self.assert_code(
            DurableRefused, "DURABLE_SIDECAR",
            lambda: self.open(directory=directory),
        )

    def test_m1_concurrent_sqlite_lock_returns_closed_busy_code(self):
        directory = self.directory("m1_busy")
        box = self.open(directory=directory)
        path = directory / "journal.sqlite"
        locker = sqlite3.connect(path, isolation_level=None)
        try:
            locker.execute("BEGIN EXCLUSIVE")
            self.assert_code(
                DurableRefused, "DURABLE_BUSY",
                lambda: box.receive("ir02"),
            )
        finally:
            locker.execute("ROLLBACK")
            locker.close()
        self.assertEqual(box.receive("ir02")["messages"], [])

    def test_m2_dropped_schema_or_malformed_values_refuse(self):
        for attack in ("drop_table", "bad_high", "bad_timestamp"):
            with self.subTest(attack=attack):
                directory = self.directory("m2_" + attack)
                box = self.open(directory=directory)
                self.send(box)
                box.close()
                conn = sqlite3.connect(directory / "journal.sqlite")
                try:
                    if attack == "drop_table":
                        conn.execute("DROP TABLE messages")
                    elif attack == "bad_high":
                        conn.execute(
                            "UPDATE meta SET value='not-an-integer' "
                            "WHERE key='wall_high_ms'"
                        )
                    else:
                        conn.execute(
                            "UPDATE messages SET created_ms='invalid'"
                        )
                    conn.commit()
                finally:
                    conn.close()
                self.assert_code(
                    DurableRefused, "DURABLE_TAMPER",
                    lambda: self.open(directory=directory),
                )

    def test_m3_static_grandparent_symlink_refused(self):
        # The earlier immediate-parent check accepted a linked grandparent.
        real_parent = Path(self.tmp.name) / "m3_real"
        real_parent.mkdir()
        nested = real_parent / "nested"
        nested.mkdir()
        alias = Path(self.tmp.name) / "m3_alias"
        try:
            os.symlink(real_parent, alias, target_is_directory=True)
        except (OSError, NotImplementedError):
            self.skipTest("directory symlink creation unavailable on this host")
        self.assert_code(
            DurableRefused, "DURABLE_PATH_REFUSED",
            lambda: self.open(directory=alias / "nested" / "journal"),
        )
        self.assertFalse((nested / "journal").exists())

    def test_m3_static_reparse_attribute_refused(self):
        # Synthetic Windows FILE_ATTRIBUTE_REPARSE_POINT, not a real junction.
        flagged_parent = Path(self.tmp.name) / "m3_flagged"
        flagged_parent.mkdir()
        original_lstat = os.lstat

        def tagged_lstat(path, *args, **kwargs):
            result = original_lstat(path, *args, **kwargs)
            if Path(path) == flagged_parent:
                return SimpleNamespace(
                    st_mode=result.st_mode, st_file_attributes=0x400
                )
            return result

        with patch("durable_mailbox.os.lstat", side_effect=tagged_lstat):
            self.assert_code(
                DurableRefused, "DURABLE_PATH_REFUSED",
                lambda: self.open(directory=flagged_parent / "journal"),
            )
        self.assertFalse((flagged_parent / "journal").exists())

    def test_l1_header_reopen_never_reads_whole_database(self):
        directory = self.directory("l1_bounded_header")
        box = self.open(directory=directory)
        mid, _ = self.send(box)
        box.close()
        # A whole-file read for 16-byte SQLite magic must fail this test.
        with patch.object(
            Path, "read_bytes",
            side_effect=AssertionError("unbounded SQLite header read"),
        ):
            reopened = self.open(directory=directory)
            self.assertEqual(
                reopened.receive("ir02")["messages"][0]["message_id"], mid
            )

    def test_l1_windows_unc_network_and_namespace_paths_refused(self):
        # Path on Linux parses this spelling as relative and refuses it;
        # Windows must refuse BEFORE any network share is touched.
        examples = (
            "\\\\ldw-synthetic-host\\synthetic-share\\journal",
            "\\\\?\\UNC\\ldw-synthetic-host\\synthetic-share\\journal",
            "\\\\.\\C:\\synthetic-journal",
        )
        for spelling in examples:
            with self.subTest(spelling=spelling):
                self.assert_code(
                    DurableRefused, "DURABLE_PATH_REFUSED",
                    lambda spelling=spelling: self.open(
                        directory=Path(spelling)
                    ),
                )

    def test_schema_version_mismatch_fails_closed(self):
        box = self.open(directory=self.directory("schema"))
        box.close()
        conn = sqlite3.connect(self.directory("schema") / "journal.sqlite")
        conn.execute("PRAGMA user_version=2")
        conn.commit()
        conn.close()
        self.assert_code(
            DurableRefused, "DURABLE_SCHEMA",
            lambda: self.open(directory=self.directory("schema")),
        )



    def test_stage1_cursor_pagination_and_restart(self):
        path = self.directory("cursor_proof")
        box = self.open(directory=path)
        mids = [str(uuid.uuid4()) for _ in range(3)]
        for idx, mid in enumerate(mids):
            self.now[0] += 1
            box.send("gm17", {
                "message_id": mid,
                "sender": "gm17",
                "recipient": "ir02",
                "body": f"synthetic page item {idx}",
            })

        # Page 1 before restart
        page1 = box.receive("ir02", limit=1)
        self.assertEqual([m["message_id"] for m in page1["messages"]], [mids[0]])
        self.assertIsNotNone(page1["next_cursor"])
        c1 = page1["next_cursor"]
        box.close()

        # Resume from cursor after restart
        reopened = self.open(directory=path)
        page2 = reopened.receive("ir02", limit=1, cursor=c1)
        self.assertEqual([m["message_id"] for m in page2["messages"]], [mids[1]])
        self.assertIsNotNone(page2["next_cursor"])
        c2 = page2["next_cursor"]

        # Final page has empty tail (next_cursor is None)
        page3 = reopened.receive("ir02", limit=1, cursor=c2)
        self.assertEqual([m["message_id"] for m in page3["messages"]], [mids[2]])
        self.assertIsNone(page3["next_cursor"])

        # Reading past last message returns empty list and None cursor
        tail = reopened.receive("ir02", limit=1, cursor=f"{int((self.now[0] + 9999) * 1000)}:{mids[2]}")
        self.assertEqual(tail["messages"], [])
        self.assertIsNone(tail["next_cursor"])

        # Invalid cursor inputs refused
        for bad in ("", "nocolon", "abc:" + mids[0], "01:" + mids[0], "123:not-a-uuid", 42):
            self.assert_code(
                RelayError, "INVALID_CURSOR",
                lambda b=bad: reopened.receive("ir02", limit=1, cursor=b),
            )


    def test_context_manager_closes_connection(self) -> None:
        path = self.directory("ctx_mgr")
        with self.open(directory=path) as box:
            _, res = self.send(box, body="ctx test")
            self.assertEqual(res["state"], "IN_MAILBOX")
        self.assert_code(
            DurableRefused, "DURABLE_CLOSED",
            lambda: box.receive("ir02"),
        )

    def test_overflow_clock_raises_durable_clock(self) -> None:
        box = self.open(directory=self.directory("overflow_clock"))
        self.now[0] = 1e20
        self.assert_code(
            DurableRefused, "DURABLE_CLOCK",
            lambda: self.send(box, body="overflow clock"),
        )


if __name__ == "__main__":
    unittest.main()
