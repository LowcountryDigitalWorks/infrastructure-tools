import unittest
import uuid
import json
import base64
import tempfile
from pathlib import Path
from approval_journal import ApprovalJournal

from session import OwnerPolicy, SessionIssuer, SyntheticAgent, SessionRefused, MAX_COMMANDS
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from owner_decision import SyntheticOwnerDecisionSigner

TEST_PRIVATE_KEY = Ed25519PrivateKey.from_private_bytes(b"\x11" * 32)
TEST_PUBLIC_KEY = TEST_PRIVATE_KEY.public_key()
OWNER_PRIVATE_KEY = Ed25519PrivateKey.from_private_bytes(bytes([0x44]) * 32)
OWNER_PUBLIC_KEY = OWNER_PRIVATE_KEY.public_key()
POLICY = OwnerPolicy(
    policy_id="synthetic-owner-policy-001", operator="owner", host="canary-win-01",
    max_privilege="FULL_ADMIN", max_ttl_seconds=60
)


def new_id():
    return str(uuid.uuid4())


class SyntheticSessionTests(unittest.TestCase):
    def setUp(self):
        self.now = [1000.0]
        self.owner_signer = SyntheticOwnerDecisionSigner(OWNER_PRIVATE_KEY)
        self.private_dir = tempfile.TemporaryDirectory(prefix='ldw-session-journal-')
        self.addCleanup(self.private_dir.cleanup)
        self.journal = ApprovalJournal(Path(self.private_dir.name) / 'decisions.db', initialize=True)
        self.issuer = SessionIssuer(
            TEST_PRIVATE_KEY, POLICY, clock=lambda: self.now[0],
            owner_public_key=OWNER_PUBLIC_KEY, approval_journal=self.journal,
        )
        self.agent = SyntheticAgent(
            TEST_PUBLIC_KEY, POLICY, "canary-win-01",
            clock=lambda: self.now[0], owner_public_key=OWNER_PUBLIC_KEY,
        )
        self.token = self.issuer.issue(
            "owner", "canary-win-01", "FULL_ADMIN", 20,
            owner_decision=self.owner_approval(),
        )

    def owner_approval(self, *, host="canary-win-01", operator="owner",
                       policy="synthetic-owner-policy-001", issued=None,
                       duration=45, max_session_seconds=30):
        return self.owner_signer.sign(
            host=host, operator=operator, policy=policy,
            issued=int(self.now[0]) if issued is None else issued,
            duration=duration, max_session_seconds=max_session_seconds,
        )

    def assert_refused(self, reason, thunk):
        with self.assertRaises(SessionRefused) as result:
            thunk()
        self.assertEqual(result.exception.reason, reason)

    def _raw_grant(self):
        payload = self.token.split(".", 1)[0]
        return base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4))

    def _sign_modified_grant(self, raw):
        payload = base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")
        signature = base64.urlsafe_b64encode(TEST_PRIVATE_KEY.sign(raw)).rstrip(b"=").decode("ascii")
        return payload + "." + signature

    def test_valid_signature_over_duplicate_grant_key_is_rejected(self):
        raw = self._raw_grant()
        changed = raw.replace(b'"issuer":', b'"issuer":"INJECTED","issuer":', 1)
        self.assertNotEqual(raw, changed)
        self.assert_refused("INVALID_GRANT", lambda: self.agent.open(
            self._sign_modified_grant(changed), "owner"))

    def test_valid_signature_over_boolean_grant_epoch_is_rejected(self):
        raw = self._raw_grant()
        changed = raw.replace(b'"epoch":1,', b'"epoch":true,', 1)
        self.assertNotEqual(raw, changed)
        self.assert_refused("INVALID_GRANT", lambda: self.agent.open(
            self._sign_modified_grant(changed), "owner"))

    def test_opens_valid_full_admin_scope_as_synthetic_only(self):
        r = self.agent.open(self.token, "owner")
        self.assertEqual((r["state"], r["host"]), ("SYNTHETIC_OPEN", "canary-win-01"))

    def test_canary_command_not_shell_execution(self):
        self.agent.open(self.token, "owner")
        r = self.agent.execute_canary(self.token, "owner", new_id(), "harmless proof")
        self.assertEqual((r["state"], r["result"]), ("SYNTHETIC_CANARY_PASS", "HARMLESS PROOF"))
        self.assertNotIn("stdout", r)
        self.assertNotIn("admin", r)

    def test_duplicate_same_command_only_one_execution(self):
        self.agent.open(self.token, "owner")
        cid = new_id()
        self.assertFalse(self.agent.execute_canary(self.token, "owner", cid, "first")["duplicate"])
        self.assertTrue(self.agent.execute_canary(self.token, "owner", cid, "first")["duplicate"])
        self.assert_refused("COMMAND_ID_CONFLICT", lambda: self.agent.execute_canary(
            self.token, "owner", cid, "changed"
        ))

    def test_command_budget_and_session_busy(self):
        self.agent.open(self.token, "owner")
        for _ in range(MAX_COMMANDS):
            self.agent.execute_canary(self.token, "owner", new_id(), "hello")
        self.assert_refused("COMMAND_BUDGET_EXHAUSTED", lambda: self.agent.execute_canary(
            self.token, "owner", new_id(), "one-more"
        ))
        second = self.issuer.issue(
            "owner", "canary-win-01", "FULL_ADMIN", 20,
            owner_decision=self.owner_approval(),
        )
        self.assert_refused("HOST_BUSY", lambda: self.agent.open(second, "owner"))

    def test_operator_and_target_fail_closed(self):
        self.assert_refused("WRONG_OPERATOR", lambda: self.agent.open(self.token, "ir02"))
        self.assert_refused("POLICY_REFUSED", lambda: self.issuer.issue(
            "ir02", "canary-win-01", "FULL_ADMIN", 5
        ))
        self.assert_refused("POLICY_REFUSED", lambda: self.issuer.issue(
            "owner", "unregistered-linux", "FULL_ADMIN", 5
        ))

    def test_host_bound_not_reusable_on_other_host(self):
        other = SyntheticAgent(TEST_PUBLIC_KEY, POLICY, "other-host", clock=lambda: self.now[0],
                               owner_public_key=OWNER_PUBLIC_KEY)
        self.assert_refused("WRONG_HOST", lambda: other.open(self.token, "owner"))

    def test_tampered_token_refused(self):
        p, sig = self.token.split(".")
        first = "A" if sig[0] != "A" else "B"
        tampered = p + "." + first + sig[1:]
        self.assert_refused("INVALID_SIGNATURE", lambda: self.agent.open(tampered, "owner"))

    def test_expired_grant_cannot_open_or_execute(self):
        self.agent.open(self.token, "owner")
        self.now[0] += 21
        self.assert_refused("EXPIRED_OR_NOT_YET_VALID", lambda: self.agent.open(self.token, "owner"))
        self.assert_refused("EXPIRED_OR_NOT_YET_VALID", lambda: self.agent.execute_canary(
            self.token, "owner", new_id(), "stale"
        ))
        grant = self.agent._decode(self.token)
        self.assertEqual(self.agent._check(grant, "owner", teardown=True), grant["session_id"])
        self.assert_refused("EXPIRED_OR_NOT_YET_VALID", lambda: self.agent._check(grant, "owner"))
        self.assert_refused("EXPIRED_OR_NOT_YET_VALID", lambda: self.agent.execute_canary(
            self.token, "owner", new_id(), "still-stale"
        ))

    def test_future_grant_rejected(self):
        future_issuer = SessionIssuer(TEST_PRIVATE_KEY, POLICY, clock=lambda: 1500)
        future = future_issuer.issue("owner", "canary-win-01", "OBSERVE", 10)
        self.assert_refused("EXPIRED_OR_NOT_YET_VALID", lambda: self.agent.open(future, "owner"))

    def test_revoked_session_does_not_reopen(self):
        session = self.agent.open(self.token, "owner")["session_id"]
        self.agent.revoke(session)
        self.assert_refused("REVOKED_SESSION", lambda: self.agent.open(self.token, "owner"))
        self.assert_refused("REVOKED_SESSION", lambda: self.agent.execute_canary(
            self.token, "owner", new_id(), "not allowed"
        ))

    def test_epoch_rotation_refuses_old_grant(self):
        self.agent.open(self.token, "owner")
        self.agent.set_epoch(2)
        self.assert_refused("REVOKED_EPOCH", lambda: self.agent.open(self.token, "owner"))

    def test_public_key_agent_cannot_mint_a_forged_grant(self):
        self.assertFalse(hasattr(self.agent, "_private_key"))
        self.assertFalse(hasattr(self.agent, "_secret"))
        attacker_key = Ed25519PrivateKey.from_private_bytes(bytes([0x22]) * 32)
        forged_issuer = SessionIssuer(
            attacker_key, POLICY, clock=lambda: self.now[0],
            owner_public_key=OWNER_PUBLIC_KEY, approval_journal=self.journal,
        )
        forged = forged_issuer.issue(
            "owner", "canary-win-01", "FULL_ADMIN", 20,
            owner_decision=self.owner_approval(),
        )
        self.assert_refused("INVALID_SIGNATURE", lambda: self.agent.open(forged, "owner"))

    def test_no_overlong_grant_issued(self):
        self.assert_refused("POLICY_REFUSED", lambda: self.issuer.issue(
            "owner", "canary-win-01", "FULL_ADMIN", 120
        ))
        self.assert_refused("POLICY_REFUSED", lambda: self.issuer.issue(
            "owner", "canary-win-01", "FULL_ADMIN", 0
        ))

    def test_privilege_max_protects_owner_policy(self):
        limited = OwnerPolicy("observe-only", "owner", "canary-win-01", "OBSERVE", 30)
        issuer = SessionIssuer(TEST_PRIVATE_KEY, limited, clock=lambda: self.now[0])
        self.assert_refused("POLICY_REFUSED", lambda: issuer.issue(
            "owner", "canary-win-01", "FULL_ADMIN", 20
        ))

    def test_open_requires_signature_and_matching_policy(self):
        other = OwnerPolicy("other-policy", "owner", "canary-win-01", "FULL_ADMIN", 60)
        host = SyntheticAgent(TEST_PUBLIC_KEY, other, "canary-win-01",
                              clock=lambda: self.now[0], owner_public_key=OWNER_PUBLIC_KEY)
        self.assert_refused("WRONG_ISSUER_POLICY", lambda: host.open(self.token, "owner"))

    def test_unsupported_operation_not_exposed(self):
        self.agent.open(self.token, "owner")
        self.assertFalse(hasattr(self.agent, "run_command"))
        self.assertFalse(hasattr(self.agent, "execute_shell"))
        self.assertFalse(hasattr(self.agent, "file_write"))


if __name__ == "__main__":
    unittest.main()
