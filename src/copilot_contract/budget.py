from __future__ import annotations

import sqlite3
import time


class BudgetExceeded(ValueError):
    def __init__(self, detail: str):
        super().__init__(detail)
        self.code = "BUDGET_EXCEEDED"
        self.detail = detail


def _bucket(cur, engagement_id: str, bucket: str, capacity: float, now: float) -> sqlite3.Row:
    row = cur.execute(
        """SELECT * FROM budget_buckets
           WHERE engagement_id=? AND bucket=?""",
        (engagement_id, bucket),
    ).fetchone()
    if row is None:
        cur.execute(
            """INSERT INTO budget_buckets(engagement_id,bucket,tokens,last_refill)
               VALUES(?,?,?,?)""",
            (engagement_id, bucket, float(capacity), now),
        )
        return cur.execute(
            "SELECT * FROM budget_buckets WHERE engagement_id=? AND bucket=?",
            (engagement_id, bucket),
        ).fetchone()
    return row


def check(
    cur: sqlite3.Cursor,
    engagement_id: str,
    destinations: list,
    limits: dict,
    now: float,
) -> None:
    max_requests = limits.get("max_requests", 0)
    active_total = sum(
        row["active_total"]
        for row in cur.execute(
            "SELECT active_total FROM budget_buckets WHERE engagement_id=?",
            (engagement_id,),
        ).fetchall()
    )
    if active_total + len(destinations) > max_requests:
        raise BudgetExceeded("engagement active request limit exceeded")


def reserve(
    cur: sqlite3.Cursor,
    engagement_id: str,
    destinations: list,
    limits: dict,
    now: float,
) -> None:
    check(cur, engagement_id, destinations, limits, now)
    bucket = "active_requests"
    row = _bucket(cur, engagement_id, bucket, limits.get("max_requests", 0), now)
    active_total = row["active_total"] + len(destinations)
    if active_total > limits.get("max_requests", 0):
        raise BudgetExceeded("engagement active request limit exceeded")
    cur.execute(
        """UPDATE budget_buckets SET active_total=?
           WHERE engagement_id=? AND bucket=?""",
        (active_total, engagement_id, bucket),
    )
