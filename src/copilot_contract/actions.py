from __future__ import annotations

import sqlite3
import uuid

from .canonical import sha256_json
from .util import iso


class Duplicate(ValueError):
    def __init__(self, detail: str):
        super().__init__(detail)
        self.code = "DUPLICATE_ACTION"
        self.detail = detail


def action_hash(tool: str, action_args: dict) -> str:
    return sha256_json({"tool": tool, "action": action_args})


def assert_not_executed(cur: sqlite3.Cursor, engagement_id: str, action_hash: str) -> None:
    row = cur.execute(
        """SELECT attempt_count FROM logical_actions
           WHERE engagement_id=? AND action_hash=?""",
        (engagement_id, action_hash),
    ).fetchone()
    if row is not None:
        executed = cur.execute(
            """SELECT COUNT(*) AS c FROM attempts a
               JOIN dispatch_intents i ON i.attempt_id=a.attempt_id
               WHERE a.engagement_id=? AND a.action_hash=? AND i.state='EXECUTED'""",
            (engagement_id, action_hash),
        ).fetchone()["c"]
        if executed:
            raise Duplicate("action has already executed")


def register_attempt(
    cur: sqlite3.Cursor,
    engagement_id: str,
    action_hash: str,
    approval_id: str,
    approval_kind: str,
    now: float,
) -> dict:
    row = cur.execute(
        """INSERT INTO logical_actions(engagement_id, action_hash, first_seen, attempt_count)
           VALUES(?,?,?,1)
           ON CONFLICT(engagement_id, action_hash)
           DO UPDATE SET attempt_count=attempt_count+1
           RETURNING attempt_count""",
        (engagement_id, action_hash, iso(now)),
    ).fetchone()
    attempt_id = str(uuid.uuid4())
    cur.execute(
        """INSERT INTO attempts(attempt_id, engagement_id, action_hash, attempt_seq,
           approval_id, repeats_ambiguous)
           VALUES(?,?,?,?,?,?)""",
        (
            attempt_id,
            engagement_id,
            action_hash,
            row["attempt_count"],
            approval_id,
            1 if approval_kind == "repeat" else 0,
        ),
    )
    return {
        "attempt_id": attempt_id,
        "attempt_seq": row["attempt_count"],
        "repeats_ambiguous": 1 if approval_kind == "repeat" else 0,
    }
