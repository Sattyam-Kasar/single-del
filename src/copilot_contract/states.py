from __future__ import annotations

import threading
import time

from . import approvals, audit
from .audit import HmacSigner
from .util import iso

from .store import Store, cas_state


_locks: dict[str, threading.RLock] = {}
_locks_guard = threading.Lock()


def engagement_lock(engagement_id: str) -> threading.RLock:
    with _locks_guard:
        return _locks.setdefault(engagement_id, threading.RLock())


class Deny(ValueError):
    def __init__(self, code: str, detail: str = ""):
        super().__init__(detail)
        self.code = code
        self.detail = detail


def ensure_active(row) -> None:
    if row["state"] != "ACTIVE":
        raise Deny("ENGAGEMENT_NOT_ACTIVE", row["state"])


class CheckpointSinkFailed(Exception):
    pass


def stop(
    store: Store,
    boundary,
    sink,
    signer: HmacSigner,
    engagement_id: str,
    hard: bool = False,
    now: float | None = None,
) -> dict:
    now = time.time() if now is None else now
    with engagement_lock(engagement_id):
        with store.txn() as cur:
            row = cur.execute(
                "SELECT state FROM engagements WHERE engagement_id=?",
                (engagement_id,),
            ).fetchone()
            if row is None:
                raise KeyError(engagement_id)
            if row["state"] == "STOPPED":
                return {
                    "state": "STOPPED",
                    "checkpoint_pending": bool(
                        cur.execute(
                            """SELECT audit_checkpoint_pending
                               FROM engagements WHERE engagement_id=?""",
                            (engagement_id,),
                        ).fetchone()["audit_checkpoint_pending"]
                    ),
                    "egress_disable_failed": False,
                }
            cas_state(
                cur,
                engagement_id,
                ("ACTIVE", "SUSPENDED_REVISION", "STOPPING"),
                "STOPPING",
            )
            audit.append(
                cur, engagement_id, "STOP_INITIATED", {"hard": hard}, now=now
            )
            revoked = approvals.revoke_all_issued(cur, engagement_id)

        egress_disable_failed = False
        try:
            boundary.disable()
        except Exception as exc:
            egress_disable_failed = True
            audit.error(store, engagement_id, "EGRESS_DISABLE_FAILED", exc)

        with store.txn() as cur:
            cur.execute(
                """UPDATE dispatch_intents SET state='AMBIGUOUS', settled_at=?
                   WHERE engagement_id=? AND state='INTENT_DISPATCHED'""",
                (iso(now), engagement_id),
            )
            ambiguous = cur.rowcount
            cur.execute(
                """UPDATE sessions SET revoked_at=?
                   WHERE engagement_id=? AND revoked_at IS NULL""",
                (iso(now), engagement_id),
            )
            sessions_revoked = cur.rowcount
            audit.append(
                cur,
                engagement_id,
                "STOP_DRAINED",
                {
                    "revoked": revoked,
                    "ambiguous": ambiguous,
                    "revoked_sessions": sessions_revoked,
                },
                now=now,
            )

        checkpoint_pending = False
        with store.txn() as cur:
            audit.append(cur, engagement_id, "STOPPED", {"hard": hard}, now=now)
            checkpoint = audit.build_checkpoint(
                cur, engagement_id, "runner-1", now
            )
        payload = audit.canonical_json(checkpoint).encode("utf-8")
        signature = signer.sign(payload)
        try:
            published = sink.publish(checkpoint, signature)
            if published is False:
                raise CheckpointSinkFailed("sink refused checkpoint")
            with store.txn() as cur:
                audit.record_checkpoint(cur, checkpoint, signature)
        except Exception as exc:
            checkpoint_pending = True
            audit.error(store, engagement_id, "CHECKPOINT_FAILED", exc)

        with store.txn() as cur:
            cas_state(cur, engagement_id, ("STOPPING",), "STOPPED")
            if checkpoint_pending:
                store.mark_checkpoint_pending(cur, engagement_id)
        return {
            "state": "STOPPED",
            "checkpoint_pending": checkpoint_pending,
            "egress_disable_failed": egress_disable_failed,
        }
