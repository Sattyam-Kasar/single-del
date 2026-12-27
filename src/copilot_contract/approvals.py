from __future__ import annotations

import hashlib
import secrets
import sqlite3
import uuid

from .util import iso


class ApprovalInvalid(ValueError):
    def __init__(self, code: str, detail: str = ""):
        super().__init__(detail)
        self.code = code
        self.detail = detail


def create_pending(
    cur: sqlite3.Cursor,
    engagement_id: str,
    revision_id: str,
    action_hash: str,
    action_display: str,
    now: float,
) -> str:
    approval_id = str(uuid.uuid4())
    cur.execute(
        """INSERT INTO approvals(approval_id, engagement_id, revision_id,
           action_hash, action_display, created_at, state)
           VALUES(?,?,?,?,?,?,'PENDING')""",
        (approval_id, engagement_id, revision_id, action_hash, action_display, iso(now)),
    )
    return approval_id


def issue(
    cur: sqlite3.Cursor,
    approval_id: str,
    operator_id: str,
    expires_at: float,
    now: float,
    approval_kind: str = "initial",
) -> dict:
    if approval_kind not in ("initial", "repeat"):
        raise ApprovalInvalid("APPROVAL_KIND_INVALID", approval_kind)
    nonce = secrets.token_urlsafe(32)
    nonce_hash = "sha256:" + hashlib.sha256(nonce.encode("ascii")).hexdigest()
    row = cur.execute(
        """SELECT state FROM approvals WHERE approval_id=?""", (approval_id,)
    ).fetchone()
    if row is None:
        raise ApprovalInvalid("APPROVAL_NOT_FOUND", approval_id)
    if row["state"] != "PENDING":
        raise ApprovalInvalid("APPROVAL_NOT_PENDING", row["state"])
    cur.execute(
        """UPDATE approvals SET operator_id=?, nonce_hash=?, issued_at=?,
           expires_at=?, approval_kind=?, state='ISSUED'
           WHERE approval_id=? AND state='PENDING'""",
        (
            operator_id,
            nonce_hash,
            iso(now),
            iso(expires_at),
            approval_kind,
            approval_id,
        ),
    )
    if cur.rowcount != 1:
        raise ApprovalInvalid("APPROVAL_CONFLICT")
    return {"approval_id": approval_id, "nonce": nonce}


def consume(
    cur: sqlite3.Cursor,
    *,
    approval_id: str,
    nonce: str,
    engagement_id: str,
    revision_id: str,
    action_hash: str,
    now: float,
) -> dict:
    nonce_hash = "sha256:" + hashlib.sha256(nonce.encode("ascii")).hexdigest()
    row = cur.execute(
        """SELECT * FROM approvals WHERE approval_id=?""", (approval_id,)
    ).fetchone()
    if row is None:
        raise ApprovalInvalid("APPROVAL_NOT_FOUND", approval_id)
    if row["state"] != "ISSUED":
        raise ApprovalInvalid("APPROVAL_NOT_ISSUED", row["state"])
    if (
        row["engagement_id"] != engagement_id
        or row["revision_id"] != revision_id
        or row["action_hash"] != action_hash
        or row["nonce_hash"] != nonce_hash
    ):
        raise ApprovalInvalid("APPROVAL_BINDING_MISMATCH")
    if row["expires_at"] is not None and iso(now) >= row["expires_at"]:
        cur.execute(
            "UPDATE approvals SET state='EXPIRED' WHERE approval_id=?", (approval_id,)
        )
        raise ApprovalInvalid("APPROVAL_EXPIRED")
    cur.execute(
        """UPDATE approvals SET state='CONSUMED', consumed_at=?
           WHERE approval_id=? AND state='ISSUED'""",
        (iso(now), approval_id),
    )
    if cur.rowcount != 1:
        raise ApprovalInvalid("APPROVAL_CONFLICT")
    return {"approval_kind": row["approval_kind"]}


def revoke_all_issued(cur: sqlite3.Cursor, engagement_id: str) -> int:
    cur.execute(
        """UPDATE approvals SET state='REVOKED'
           WHERE engagement_id=? AND state IN ('PENDING','ISSUED')""",
        (engagement_id,),
    )
    return cur.rowcount
