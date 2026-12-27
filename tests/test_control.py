from __future__ import annotations

import unittest
import sqlite3
import base64

from copilot_contract import (
    HmacSigner,
    IdempotencyConflict,
    Store,
    add_revision,
    confirm_revision,
    create_engagement,
    engagement_status,
    export_audit,
    stop_engagement,
    verify_chain,
    verify_checkpoints,
)
from copilot_contract.manifest import ManifestError
from copilot_contract.store import create_session
from copilot_contract.destination import parse_destination, DestinationRejected
from copilot_contract.scope import check_scope, ScopeDenied
from copilot_contract.approvals import issue
from copilot_contract.dispatch import dispatch_active
from copilot_contract.egress import Outcome, OutcomeState, Reconciliation


def manifest(cidr: str = "192.0.2.0/24") -> dict:
    return {
        "scope": {"cidrs": [cidr], "domains": ["example.test"]},
        "window": {"valid_from": 1_000, "valid_until": 2_000},
    }


class MockBoundary:
    def __init__(self):
        self.forwards = []
        self.disabled = False

    def disable(self):
        self.disabled = True

    def forward(self, intent, raw_http, destination):
        self.forwards.append((intent, raw_http, destination))
        return Outcome(OutcomeState.EXECUTED, "mock result")

    def reconcile(self, intent, outcome):
        return Reconciliation(
            verified=True,
            detail="mock reconciliation",
            connected=True,
        )

    def quarantine(self, reason):
        raise AssertionError("mock reconciliation should not quarantine")


class ControlTests(unittest.TestCase):
    def setUp(self) -> None:
        self.store = Store(":memory:")
        self.signer = HmacSigner(b"test-only-key")
        self.created = create_engagement(
            self.store, "lead-1", "create-1", "internal-test", {"ref": "ticket-123"}, 10
        )
        self.engagement_id = self.created["engagement_id"]

    def tearDown(self) -> None:
        self.store.close()

    def test_engagement_requires_confirmed_current_revision(self) -> None:
        self.assertEqual(self.created["state"], "SUSPENDED_REVISION")
        add_revision(
            self.store, "lead-1", "revision-1", self.engagement_id,
            "r1", manifest(), "sig", 11
        )
        status = engagement_status(self.store, "lead-1", self.engagement_id, self.signer)
        self.assertEqual(status["state"], "SUSPENDED_REVISION")
        self.assertFalse(status["revision_confirmed"])

        confirm_revision(
            self.store, "lead-1", "confirm-1", self.engagement_id, "r1", 12
        )
        self.assertEqual(
            engagement_status(self.store, "lead-1", self.engagement_id, self.signer)["state"],
            "ACTIVE",
        )

        add_revision(
            self.store, "lead-1", "revision-2", self.engagement_id,
            "r2", manifest(), "sig", 13
        )
        self.assertEqual(
            engagement_status(self.store, "lead-1", self.engagement_id, self.signer)["state"],
            "SUSPENDED_REVISION",
        )

    def test_idempotency_is_principal_scoped_and_conflicts_on_changed_payload(self) -> None:
        replay = create_engagement(
            self.store, "lead-1", "create-1", "internal-test", {"ref": "ticket-123"}, 99
        )
        self.assertEqual(replay, self.created)
        with self.assertRaises(IdempotencyConflict):
            create_engagement(
                self.store, "lead-1", "create-1", "different", {"ref": "ticket-123"}, 99
            )

        other_principal = create_engagement(
            self.store, "lead-2", "create-1", "second-test", {}, 20
        )
        self.assertNotEqual(other_principal["engagement_id"], self.engagement_id)

    def test_failed_operation_does_not_leave_idempotency_marker(self) -> None:
        with self.assertRaises(sqlite3.IntegrityError):
            create_engagement(
                self.store, "lead-1", "failed-create", "internal-test", {}, 11
            )
        with self.store.txn() as cur:
            marker_count = cur.execute(
                """SELECT COUNT(*) FROM idempotency_keys
                   WHERE principal='lead-1' AND key='failed-create'"""
            ).fetchone()[0]
        self.assertEqual(marker_count, 0)

    def test_malformed_cidr_fails_as_manifest_error(self) -> None:
        with self.assertRaises(ManifestError):
            add_revision(
                self.store, "lead-1", "bad-rev", self.engagement_id,
                "r-bad", manifest("192.0.2.7/24"), "sig", 11
            )
        status = engagement_status(self.store, "lead-1", self.engagement_id, self.signer)
        self.assertEqual(status["state"], "SUSPENDED_REVISION")

    def test_stop_revokes_sessions_and_is_idempotent(self) -> None:
        add_revision(
            self.store, "lead-1", "revision-1", self.engagement_id,
            "r1", manifest(), "sig", 11, confirmed=True
        )
        with self.store.txn() as cur:
            create_session(
                cur,
                session_id="s1",
                agent_id="agent",
                engagement_id=self.engagement_id,
                revision_id="r1",
                model_name="offline",
                model_digest="sha256:model",
                prompt_hash="sha256:prompt",
                tool_schema_hash="sha256:schema",
                started_at=12,
                expires_at=100,
            )
        stopped = stop_engagement(
            self.store, "lead-1", "stop-1", self.engagement_id, 13
        )
        self.assertEqual(stopped["state"], "STOPPED")
        self.assertEqual(stopped["revoked_sessions"], 1)
        with self.store.txn() as cur:
            session = cur.execute(
                "SELECT revoked_at FROM sessions WHERE session_id='s1'"
            ).fetchone()
            self.assertIsNotNone(session["revoked_at"])
        replay = stop_engagement(
            self.store, "lead-1", "stop-1", self.engagement_id, 14
        )
        self.assertEqual(replay, stopped)
        second_stop = stop_engagement(
            self.store, "lead-1", "stop-2", self.engagement_id, 15
        )
        self.assertEqual(second_stop["state"], "STOPPED")

    def test_export_reports_local_checkpoint_as_unanchored(self) -> None:
        export = export_audit(
            self.store, "lead-1", self.engagement_id, self.signer, 11
        )
        self.assertTrue(export["checkpoint_pending"])
        with self.store.txn() as cur:
            self.assertTrue(verify_chain(cur, self.engagement_id)[0])
            self.assertTrue(verify_checkpoints(cur, self.engagement_id, self.signer)[0])
            self.assertEqual(verify_checkpoints(cur, self.engagement_id, self.signer)[1], 2)

    def test_audit_chain_detects_payload_changes(self) -> None:
        export_audit(self.store, "lead-1", self.engagement_id, self.signer, 11)
        with self.store.txn() as cur:
            cur.execute(
                """UPDATE audit_entries SET payload_json='{}'
                   WHERE engagement_id=? AND seq=1""",
                (self.engagement_id,),
            )
            self.assertFalse(verify_chain(cur, self.engagement_id)[0])

    def test_request_line_and_scope_are_strict(self) -> None:
        bad_lines = [
            b"GET / HTTP/1.1\r\n",
            b"GET /extra HTTP/1.1\r\nHost: example.test\r\n",
            b"GET / HTTP/1.1\r\nHost: example.test\r\nHost: example.test\r\n\r\n",
        ]
        for raw in bad_lines:
            with self.assertRaises(DestinationRejected):
                parse_destination("https", raw)

        valid = b"GET / HTTP/1.1\r\nHost: example.test\r\n\r\n"
        destination = parse_destination("https", valid)
        check_scope(
            {"cidrs": ["192.0.2.0/24"], "domains": ["example.test"]},
            destination,
        )
        with self.assertRaises(ScopeDenied):
            check_scope(
                {"cidrs": ["198.51.100.0/24"], "domains": ["other.test"]},
                destination,
            )

    def test_dispatch_requires_approval_then_executes_offline_mock(self) -> None:
        confirmed = manifest()
        confirmed["active_mode"] = "active"
        confirmed["active_tools"] = ["burp.send_request"]
        confirmed["limits"] = {"max_requests": 10}
        add_revision(
            self.store,
            "lead-1",
            "dispatch-add",
            self.engagement_id,
            "r1",
            confirmed,
            "sig",
            11,
            confirmed=True,
        )
        session = {
            "session_id": "session-1",
            "engagement_id": self.engagement_id,
            "revision_id": "r1",
        }
        raw = b"GET /status HTTP/1.1\r\nHost: example.test\r\n\r\n"
        params = {
            "action": {
                "raw_http_b64": base64.b64encode(raw).decode("ascii"),
                "scheme": "https",
            }
        }
        boundary = MockBoundary()
        request = dispatch_active(
            self.store, boundary, session, "burp.send_request", params, 1500
        )
        self.assertEqual(request["status"], "NEEDS_APPROVAL")
        approval_id = request["approval_id"]

        with self.store.txn() as cur:
            issued = issue(cur, approval_id, "lead-1", 1800, 1501)

        params["approval"] = {
            "id": issued["approval_id"],
            "nonce": issued["nonce"],
        }
        result = dispatch_active(
            self.store, boundary, session, "burp.send_request", params, 1502
        )
        self.assertEqual(result["status"], "EXECUTED")
        self.assertEqual(len(boundary.forwards), 1)


if __name__ == "__main__":
    unittest.main()
