from __future__ import annotations

import json
import hashlib
import sqlite3
import threading
import time
import uuid
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator

from .canonical import canonical_json
from .util import iso

DDL = """
CREATE TABLE IF NOT EXISTS engagements(
  engagement_id TEXT PRIMARY KEY,
  label TEXT NOT NULL UNIQUE,
  state TEXT NOT NULL CHECK(state IN
    ('SUSPENDED_REVISION','ACTIVE','STOPPING','STOPPED','EXPIRED')),
  created_by TEXT NOT NULL,
  created_at TEXT NOT NULL,
  auth_ref_json TEXT NOT NULL,
  auth_ref_hash TEXT NOT NULL,
  audit_checkpoint_pending INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS manifest_revisions(
  engagement_id TEXT NOT NULL REFERENCES engagements(engagement_id),
  revision_id TEXT NOT NULL,
  revision_seq INTEGER NOT NULL,
  prev_revision_id TEXT,
  manifest_json TEXT NOT NULL,
  manifest_hash TEXT NOT NULL,
  signature TEXT NOT NULL,
  revised_by TEXT NOT NULL,
  revised_at TEXT NOT NULL,
  confirmed_at TEXT,
  PRIMARY KEY(engagement_id, revision_id),
  UNIQUE(engagement_id, revision_seq)
);
CREATE TABLE IF NOT EXISTS sessions(
  session_id TEXT PRIMARY KEY,
  agent_id TEXT NOT NULL,
  engagement_id TEXT NOT NULL REFERENCES engagements(engagement_id),
  revision_id TEXT NOT NULL,
  model_name TEXT NOT NULL,
  model_digest TEXT NOT NULL,
  prompt_hash TEXT NOT NULL,
  tool_schema_hash TEXT NOT NULL,
  started_at TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  revoked_at TEXT
);
CREATE TABLE IF NOT EXISTS approvals(
  approval_id TEXT PRIMARY KEY,
  engagement_id TEXT NOT NULL REFERENCES engagements(engagement_id),
  revision_id TEXT NOT NULL,
  operator_id TEXT,
  action_hash TEXT NOT NULL,
  action_display TEXT NOT NULL,
  nonce_hash TEXT,
  approval_kind TEXT NOT NULL DEFAULT 'initial'
    CHECK(approval_kind IN ('initial','repeat')),
  created_at TEXT NOT NULL,
  issued_at TEXT,
  expires_at TEXT,
  consumed_at TEXT,
  state TEXT NOT NULL CHECK(state IN
    ('PENDING','ISSUED','CONSUMED','EXECUTED','AMBIGUOUS','MISMATCH',
     'FAILED_EGRESS','DENIED','REVOKED','EXPIRED'))
);
CREATE UNIQUE INDEX IF NOT EXISTS approvals_issued_nonce
  ON approvals(nonce_hash) WHERE state='ISSUED';
CREATE UNIQUE INDEX IF NOT EXISTS approvals_one_pending
  ON approvals(engagement_id, action_hash) WHERE state='PENDING';
CREATE TABLE IF NOT EXISTS engagement_members(
  engagement_id TEXT NOT NULL REFERENCES engagements(engagement_id),
  principal TEXT NOT NULL,
  role TEXT NOT NULL CHECK(role IN ('lead','tester','auditor')),
  PRIMARY KEY(engagement_id, principal)
);
CREATE TABLE IF NOT EXISTS idempotency_keys(
  principal TEXT NOT NULL,
  key TEXT NOT NULL,
  endpoint TEXT NOT NULL,
  request_hash TEXT NOT NULL,
  response_json TEXT NOT NULL,
  created_at TEXT NOT NULL,
  PRIMARY KEY(principal, key, endpoint)
);
CREATE TABLE IF NOT EXISTS audit_entries(
  global_rowid INTEGER PRIMARY KEY AUTOINCREMENT,
  engagement_id TEXT NOT NULL REFERENCES engagements(engagement_id),
  seq INTEGER NOT NULL,
  prev_hash TEXT NOT NULL,
  entry_hash TEXT NOT NULL,
  ts TEXT NOT NULL,
  actor TEXT NOT NULL,
  kind TEXT NOT NULL,
  payload_json TEXT NOT NULL,
  UNIQUE(engagement_id, seq)
);
CREATE TABLE IF NOT EXISTS audit_checkpoints(
  checkpoint_id TEXT PRIMARY KEY,
  engagement_id TEXT NOT NULL REFERENCES engagements(engagement_id),
  seq_last INTEGER NOT NULL,
  head_hash TEXT NOT NULL,
  prev_checkpoint_hash TEXT NOT NULL,
  created_at TEXT NOT NULL,
  gateway_instance TEXT NOT NULL,
  signature TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS artifacts(
  artifact_id TEXT PRIMARY KEY,
  engagement_id TEXT NOT NULL REFERENCES engagements(engagement_id),
  kind TEXT NOT NULL CHECK(kind IN ('request','response','excerpt','draft','prompt','playbook')),
  sha256 TEXT NOT NULL,
  bytes BLOB NOT NULL,
  captured_at TEXT NOT NULL,
  source TEXT NOT NULL,
  meta_json TEXT
);
CREATE TABLE IF NOT EXISTS budget_buckets(
  engagement_id TEXT NOT NULL REFERENCES engagements(engagement_id),
  bucket TEXT NOT NULL,
  tokens REAL NOT NULL,
  last_refill REAL NOT NULL,
  active_total INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY(engagement_id, bucket)
);
CREATE TABLE IF NOT EXISTS logical_actions(
  engagement_id TEXT NOT NULL REFERENCES engagements(engagement_id),
  action_hash TEXT NOT NULL,
  first_seen TEXT NOT NULL,
  attempt_count INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY(engagement_id, action_hash)
);
CREATE TABLE IF NOT EXISTS attempts(
  attempt_id TEXT PRIMARY KEY,
  engagement_id TEXT NOT NULL REFERENCES engagements(engagement_id),
  action_hash TEXT NOT NULL,
  attempt_seq INTEGER NOT NULL,
  approval_id TEXT NOT NULL REFERENCES approvals(approval_id),
  repeats_ambiguous INTEGER NOT NULL DEFAULT 0,
  UNIQUE(engagement_id, action_hash, attempt_seq)
);
CREATE TABLE IF NOT EXISTS dispatch_intents(
  intent_id TEXT PRIMARY KEY,
  attempt_id TEXT NOT NULL REFERENCES attempts(attempt_id),
  engagement_id TEXT NOT NULL REFERENCES engagements(engagement_id),
  revision_id TEXT NOT NULL,
  action_hash TEXT NOT NULL,
  request_artifact_id TEXT NOT NULL,
  scheme TEXT NOT NULL,
  host TEXT NOT NULL,
  port INTEGER NOT NULL,
  path TEXT NOT NULL,
  egress_attestation TEXT,
  state TEXT NOT NULL CHECK(state IN
    ('INTENT_DISPATCHED','EXECUTED','AMBIGUOUS','MISMATCH','FAILED_EGRESS')),
  dispatched_at TEXT NOT NULL,
  settled_at TEXT,
  result_artifact_id TEXT
);
"""


class Store:
    """A single-process SQLite store; callers own transaction boundaries."""

    def __init__(self, path: str | Path):
        self.path = str(path)
        self._db = sqlite3.connect(
            self.path, timeout=30, isolation_level=None, check_same_thread=False
        )
        self._lock = threading.RLock()
        self._db.row_factory = sqlite3.Row
        self._db.execute("PRAGMA foreign_keys=ON")
        self._db.execute("PRAGMA busy_timeout=30000")
        if self.path != ":memory:":
            self._db.execute("PRAGMA journal_mode=WAL")
        self._db.executescript(DDL)

    @contextmanager
    def txn(self) -> Iterator[sqlite3.Cursor]:
        with self._lock:
            self._db.execute("BEGIN IMMEDIATE")
            cur = self._db.cursor()
            try:
                yield cur
            except BaseException:
                self._db.execute("ROLLBACK")
                raise
            else:
                try:
                    self._db.execute("COMMIT")
                except BaseException:
                    if self._db.in_transaction:
                        self._db.execute("ROLLBACK")
                    raise
            finally:
                cur.close()

    def close(self) -> None:
        self._db.close()

    def engagement_for_update(self, cur: sqlite3.Cursor, engagement_id: str):
        row = cur.execute(
            "SELECT * FROM engagements WHERE engagement_id=?", (engagement_id,)
        ).fetchone()
        if row is None:
            raise KeyError(engagement_id)
        return row

    def current_revision(self, cur: sqlite3.Cursor, engagement_id: str):
        return current_revision(cur, engagement_id)

    def create_session(self, **kwargs) -> None:
        with self.txn() as cur:
            create_session(cur, **kwargs)

    def mark_checkpoint_pending(self, cur: sqlite3.Cursor, engagement_id: str) -> None:
        cur.execute(
            "UPDATE engagements SET audit_checkpoint_pending=1 WHERE engagement_id=?",
            (engagement_id,),
        )


def require_role(
    cur: sqlite3.Cursor, engagement_id: str, principal: str, roles: tuple[str, ...]
) -> None:
    row = cur.execute(
        """SELECT role FROM engagement_members
           WHERE engagement_id=? AND principal=?""",
        (engagement_id, principal),
    ).fetchone()
    if row is None or row["role"] not in roles:
        raise PermissionError("principal lacks the required engagement role")


def add_revision(
    cur: sqlite3.Cursor,
    engagement_id: str,
    revision_id: str,
    manifest: dict,
    signature: str,
    revised_by: str,
    now: float,
    confirmed: bool = False,
) -> None:
    from .manifest import validate_manifest

    validate_manifest(manifest)
    engagement = cur.execute(
        "SELECT state FROM engagements WHERE engagement_id=?", (engagement_id,)
    ).fetchone()
    if engagement is None:
        raise KeyError(engagement_id)
    if engagement["state"] not in ("ACTIVE", "SUSPENDED_REVISION"):
        raise RuntimeError(f"cannot revise engagement in {engagement['state']} state")

    prior = cur.execute(
        """SELECT revision_id, revision_seq FROM manifest_revisions
           WHERE engagement_id=? ORDER BY revision_seq DESC LIMIT 1""",
        (engagement_id,),
    ).fetchone()
    sequence = prior["revision_seq"] + 1 if prior else 1
    manifest_json = canonical_json(manifest)
    manifest_hash = "sha256:" + hashlib.sha256(manifest_json.encode("utf-8")).hexdigest()
    cur.execute(
        """INSERT INTO manifest_revisions(engagement_id, revision_id, revision_seq,
           prev_revision_id, manifest_json, manifest_hash, signature, revised_by,
           revised_at, confirmed_at) VALUES(?,?,?,?,?,?,?,?,?,?)""",
        (
            engagement_id,
            revision_id,
            sequence,
            prior["revision_id"] if prior else None,
            manifest_json,
            manifest_hash,
            signature,
            revised_by,
            iso(now),
            iso(now) if confirmed else None,
        ),
    )
    target = "ACTIVE" if confirmed else "SUSPENDED_REVISION"
    cur.execute(
        """UPDATE engagements SET state=?
           WHERE engagement_id=? AND state IN ('ACTIVE','SUSPENDED_REVISION')""",
        (target, engagement_id),
    )
    if cur.rowcount != 1:
        raise RuntimeError("engagement state transition conflict")


def current_revision(cur: sqlite3.Cursor, engagement_id: str) -> dict | None:
    row = cur.execute(
        """SELECT revision_id, manifest_json, confirmed_at
           FROM manifest_revisions WHERE engagement_id=?
           ORDER BY revision_seq DESC LIMIT 1""",
        (engagement_id,),
    ).fetchone()
    if row is None:
        return None
    manifest = json.loads(row["manifest_json"])
    manifest.update(
        revision_id=row["revision_id"],
        confirmed_at=row["confirmed_at"],
    )
    return manifest


def create_session(
    cur: sqlite3.Cursor,
    *,
    session_id: str,
    agent_id: str,
    engagement_id: str,
    revision_id: str,
    model_name: str,
    model_digest: str,
    prompt_hash: str,
    tool_schema_hash: str,
    started_at: float,
    expires_at: float,
) -> None:
    cur.execute(
        """INSERT INTO sessions(session_id, agent_id, engagement_id, revision_id,
           model_name, model_digest, prompt_hash, tool_schema_hash, started_at,
           expires_at) VALUES(?,?,?,?,?,?,?,?,?,?)""",
        (
            session_id,
            agent_id,
            engagement_id,
            revision_id,
            model_name,
            model_digest,
            prompt_hash,
            tool_schema_hash,
            iso(started_at),
            iso(expires_at),
        ),
    )


def revoke_sessions(cur: sqlite3.Cursor, engagement_id: str, now: float) -> int:
    cur.execute(
        """UPDATE sessions SET revoked_at=?
           WHERE engagement_id=? AND revoked_at IS NULL""",
        (iso(now), engagement_id),
    )
    return cur.rowcount


def revoke_approvals(cur: sqlite3.Cursor, engagement_id: str) -> int:
    cur.execute(
        """UPDATE approvals SET state='REVOKED'
           WHERE engagement_id=? AND state IN ('PENDING','ISSUED')""",
        (engagement_id,),
    )
    return cur.rowcount


def store_idempotent_response(
    cur: sqlite3.Cursor,
    *,
    principal: str,
    key: str,
    endpoint: str,
    request_hash: str,
    response: dict,
    now: float,
) -> None:
    cur.execute(
        """INSERT INTO idempotency_keys(principal, key, endpoint, request_hash,
           response_json, created_at) VALUES(?,?,?,?,?,?)""",
        (principal, key, endpoint, request_hash, canonical_json(response), iso(now)),
    )


def get_idempotency_record(
    cur: sqlite3.Cursor, principal: str, key: str, endpoint: str
) -> sqlite3.Row | None:
    return cur.execute(
        """SELECT request_hash, response_json FROM idempotency_keys
           WHERE principal=? AND key=? AND endpoint=?""",
        (principal, key, endpoint),
    ).fetchone()


def new_id() -> str:
    return str(uuid.uuid4())


def now_timestamp() -> float:
    return time.time()


def put_artifact(
    cur: sqlite3.Cursor,
    engagement_id: str,
    kind: str,
    data: bytes,
    source: str = "gateway",
    meta: dict | None = None,
) -> dict:
    artifact_id = new_id()
    digest = "sha256:" + hashlib.sha256(data).hexdigest()
    cur.execute(
        """INSERT INTO artifacts(artifact_id, engagement_id, kind, sha256, bytes,
           captured_at, source, meta_json)
           VALUES(?,?,?,?,?,?,?,?)""",
        (
            artifact_id,
            engagement_id,
            kind,
            digest,
            sqlite3.Binary(data),
            iso(time.time()),
            source,
            canonical_json(meta or {}),
        ),
    )
    return {"artifact_id": artifact_id, "sha256": digest}


def insert_intent(
    cur: sqlite3.Cursor,
    *,
    attempt_id: str,
    engagement_id: str,
    revision_id: str,
    action_hash: str,
    artifact_id: str,
    dest,
    now: float,
) -> dict:
    intent_id = new_id()
    cur.execute(
        """INSERT INTO dispatch_intents(intent_id, attempt_id, engagement_id,
           revision_id, action_hash, request_artifact_id, scheme, host, port,
           path, state, dispatched_at)
           VALUES(?,?,?,?,?,?,?,?,?,?,'INTENT_DISPATCHED',?)""",
        (
            intent_id,
            attempt_id,
            engagement_id,
            revision_id,
            action_hash,
            artifact_id,
            dest.scheme,
            dest.host,
            dest.port,
            dest.raw_path,
            iso(now),
        ),
    )
    return {"intent_id": intent_id}


def set_intent_outcome(
    cur: sqlite3.Cursor,
    intent_id: str,
    state: str,
    attestation_json: str,
    result_artifact_id: str | None = None,
    now: float | None = None,
) -> None:
    cur.execute(
        """UPDATE dispatch_intents SET state=?, settled_at=?, egress_attestation=?,
           result_artifact_id=? WHERE intent_id=? AND state='INTENT_DISPATCHED'""",
        (
            state,
            iso(now if now is not None else time.time()),
            attestation_json,
            result_artifact_id,
            intent_id,
        ),
    )
    if cur.rowcount != 1:
        raise RuntimeError(f"intent {intent_id} already settled or missing")


def cas_state(
    cur: sqlite3.Cursor, engagement_id: str, expected: tuple[str, ...], new: str
) -> None:
    placeholders = ",".join("?" for _ in expected)
    cur.execute(
        f"""UPDATE engagements SET state=? WHERE engagement_id=? AND state IN
            ({placeholders})""",
        (new, engagement_id, *expected),
    )
    if cur.rowcount != 1:
        raise RuntimeError("engagement state transition conflict")
