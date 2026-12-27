from __future__ import annotations

import hashlib
import json

from . import audit
from .canonical import canonical_json, sha256_json
from .manifest import validate_manifest
from .store import (
    Store,
    add_revision as _add_revision,
    current_revision,
    get_idempotency_record,
    new_id,
    require_role,
    revoke_approvals,
    revoke_sessions,
    store_idempotent_response,
)
from .util import iso


class IdempotencyConflict(ValueError):
    """The same principal/key/endpoint was reused for a different request."""


def _idempotent(
    cur, principal: str, key: str, endpoint: str, request: dict, now: float
) -> dict | None:
    if not isinstance(key, str) or not key.strip():
        raise ValueError("Idempotency-Key must be a non-empty string")
    request_hash = sha256_json(request)
    existing = get_idempotency_record(cur, principal, key, endpoint)
    if existing is None:
        return None
    if existing["request_hash"] != request_hash:
        raise IdempotencyConflict("Idempotency-Key reused with a different request")
    return json.loads(existing["response_json"])


def _store_response(
    cur,
    principal: str,
    key: str,
    endpoint: str,
    request: dict,
    response: dict,
    now: float,
) -> None:
    store_idempotent_response(
        cur,
        principal=principal,
        key=key,
        endpoint=endpoint,
        request_hash=sha256_json(request),
        response=response,
        now=now,
    )


def create_engagement(
    store: Store,
    principal: str,
    key: str,
    label: str,
    auth_ref: dict,
    now: float,
) -> dict:
    request = {"label": label, "auth_ref": auth_ref}
    endpoint = "create_engagement"
    with store.txn() as cur:
        replay = _idempotent(cur, principal, key, endpoint, request, now)
        if replay is not None:
            return replay
        engagement_id = new_id()
        auth_json = canonical_json(auth_ref)
        cur.execute(
            """INSERT INTO engagements(engagement_id, label, state, created_by,
               created_at, auth_ref_json, auth_ref_hash)
               VALUES(?, ?, 'SUSPENDED_REVISION', ?, ?, ?, ?)""",
            (
                engagement_id,
                label,
                principal,
                iso(now),
                auth_json,
                "sha256:" + hashlib.sha256(auth_json.encode("utf-8")).hexdigest(),
            ),
        )
        cur.execute(
            """INSERT INTO engagement_members(engagement_id, principal, role)
               VALUES(?, ?, 'lead')""",
            (engagement_id, principal),
        )
        response = {"engagement_id": engagement_id, "state": "SUSPENDED_REVISION"}
        audit.append(
            cur, engagement_id, "ENGAGEMENT_CREATED", {"label": label}, principal, now
        )
        _store_response(cur, principal, key, endpoint, request, response, now)
        return response


def add_revision(
    store: Store,
    principal: str,
    key: str,
    engagement_id: str,
    revision_id: str,
    manifest: dict,
    signature: str,
    now: float,
    confirmed: bool = False,
) -> dict:
    manifest = validate_manifest(manifest)
    request = {
        "engagement_id": engagement_id,
        "revision_id": revision_id,
        "manifest": manifest,
        "signature": signature,
        "confirmed": confirmed,
    }
    endpoint = "add_revision"
    with store.txn() as cur:
        replay = _idempotent(cur, principal, key, endpoint, request, now)
        if replay is not None:
            return replay
        require_role(cur, engagement_id, principal, ("lead",))
        _add_revision(
            cur, engagement_id, revision_id, manifest, signature, principal, now, confirmed
        )
        response = {
            "engagement_id": engagement_id,
            "revision_id": revision_id,
            "state": "ACTIVE" if confirmed else "SUSPENDED_REVISION",
        }
        audit.append(
            cur,
            engagement_id,
            "REVISION_ADDED",
            {"revision_id": revision_id, "confirmed": confirmed},
            principal,
            now,
        )
        _store_response(cur, principal, key, endpoint, request, response, now)
        return response


def confirm_revision(
    store: Store,
    principal: str,
    key: str,
    engagement_id: str,
    revision_id: str,
    now: float,
) -> dict:
    request = {"engagement_id": engagement_id, "revision_id": revision_id}
    endpoint = "confirm_revision"
    with store.txn() as cur:
        replay = _idempotent(cur, principal, key, endpoint, request, now)
        if replay is not None:
            return replay
        require_role(cur, engagement_id, principal, ("lead",))
        engagement = cur.execute(
            "SELECT state FROM engagements WHERE engagement_id=?", (engagement_id,)
        ).fetchone()
        if engagement is None:
            raise KeyError(engagement_id)
        revision = cur.execute(
            """SELECT revision_seq, confirmed_at FROM manifest_revisions
               WHERE engagement_id=? AND revision_id=?""",
            (engagement_id, revision_id),
        ).fetchone()
        if revision is None:
            raise KeyError(revision_id)
        latest = cur.execute(
            """SELECT revision_id FROM manifest_revisions WHERE engagement_id=?
               ORDER BY revision_seq DESC LIMIT 1""",
            (engagement_id,),
        ).fetchone()
        if latest["revision_id"] != revision_id:
            raise RuntimeError("only the current revision can be confirmed")
        if engagement["state"] not in ("ACTIVE", "SUSPENDED_REVISION"):
            raise RuntimeError(f"cannot confirm revision in {engagement['state']} state")
        if revision["confirmed_at"] is None:
            cur.execute(
                """UPDATE manifest_revisions SET confirmed_at=?
                   WHERE engagement_id=? AND revision_id=? AND confirmed_at IS NULL""",
                (iso(now), engagement_id, revision_id),
            )
        cur.execute(
            """UPDATE engagements SET state='ACTIVE'
               WHERE engagement_id=? AND state IN ('ACTIVE','SUSPENDED_REVISION')""",
            (engagement_id,),
        )
        if cur.rowcount != 1:
            raise RuntimeError("engagement state transition conflict")
        response = {"engagement_id": engagement_id, "revision_id": revision_id, "state": "ACTIVE"}
        audit.append(cur, engagement_id, "REVISION_CONFIRMED", response, principal, now)
        _store_response(cur, principal, key, endpoint, request, response, now)
        return response


def stop_engagement(
    store: Store,
    principal: str,
    key: str,
    engagement_id: str,
    now: float,
    hard: bool = False,
) -> dict:
    request = {"engagement_id": engagement_id, "hard": hard}
    endpoint = "stop_engagement"
    with store.txn() as cur:
        replay = _idempotent(cur, principal, key, endpoint, request, now)
        if replay is not None:
            return replay
        require_role(cur, engagement_id, principal, ("lead",))
        row = cur.execute(
            "SELECT state FROM engagements WHERE engagement_id=?", (engagement_id,)
        ).fetchone()
        if row is None:
            raise KeyError(engagement_id)
        if row["state"] == "STOPPED":
            response = {"engagement_id": engagement_id, "state": "STOPPED"}
            _store_response(cur, principal, key, endpoint, request, response, now)
            return response
        if row["state"] not in ("ACTIVE", "SUSPENDED_REVISION", "STOPPING"):
            raise RuntimeError(f"cannot stop engagement in {row['state']} state")

        cur.execute(
            """UPDATE engagements SET state='STOPPING'
               WHERE engagement_id=? AND state IN
               ('ACTIVE','SUSPENDED_REVISION','STOPPING')""",
            (engagement_id,),
        )
        if cur.rowcount != 1:
            raise RuntimeError("engagement state transition conflict")
        audit.append(cur, engagement_id, "STOP_INITIATED", {"hard": hard}, principal, now)
        revoked_approvals = revoke_approvals(cur, engagement_id)
        revoked_sessions = revoke_sessions(cur, engagement_id, now)
        audit.append(
            cur,
            engagement_id,
            "STOP_DRAINED",
            {
                "revoked_approvals": revoked_approvals,
                "revoked_sessions": revoked_sessions,
            },
            principal,
            now,
        )
        audit.append(cur, engagement_id, "STOPPED", {"hard": hard}, principal, now)
        cur.execute(
            """UPDATE engagements SET state='STOPPED'
               WHERE engagement_id=? AND state='STOPPING'""",
            (engagement_id,),
        )
        if cur.rowcount != 1:
            raise RuntimeError("engagement state transition conflict")
        response = {
            "engagement_id": engagement_id,
            "state": "STOPPED",
            "revoked_approvals": revoked_approvals,
            "revoked_sessions": revoked_sessions,
        }
        _store_response(cur, principal, key, endpoint, request, response, now)
        return response


def engagement_status(
    store: Store, principal: str, engagement_id: str, audit_signer
) -> dict:
    with store.txn() as cur:
        require_role(cur, engagement_id, principal, ("lead", "tester", "auditor"))
        row = cur.execute(
            """SELECT engagement_id, label, state, created_at,
               audit_checkpoint_pending FROM engagements WHERE engagement_id=?""",
            (engagement_id,),
        ).fetchone()
        if row is None:
            raise KeyError(engagement_id)
        revision = current_revision(cur, engagement_id)
        chain_ok, seq, _ = audit.verify_chain(cur, engagement_id)
        checkpoint_ok, anchored_seq, checkpoint_detail = audit.verify_checkpoints(
            cur, engagement_id, audit_signer
        )
        return {
            "engagement_id": row["engagement_id"],
            "label": row["label"],
            "state": row["state"],
            "created_at": row["created_at"],
            "revision_id": revision["revision_id"] if revision else None,
            "revision_confirmed": bool(revision and revision["confirmed_at"] is not None),
            "audit": {
                "chain_valid": chain_ok,
                "seq": seq,
                "checkpoint_valid": checkpoint_ok,
                "anchored_seq": anchored_seq,
                "checkpoint_detail": checkpoint_detail,
                "checkpoint_pending": bool(row["audit_checkpoint_pending"]),
            },
        }


def export_audit(
    store: Store,
    principal: str,
    engagement_id: str,
    audit_signer,
    now: float,
) -> dict:
    """Return local audit data; local signatures are not external anchoring."""
    with store.txn() as cur:
        require_role(cur, engagement_id, principal, ("lead", "auditor"))
        audit.append(cur, engagement_id, "AUDIT_EXPORTED", {}, principal, now)
        checkpoint = audit.build_checkpoint(cur, engagement_id, "offline-local", now)
        signed = canonical_json(checkpoint).encode("utf-8")
        signature = audit_signer.sign(signed)
        audit.record_checkpoint(cur, checkpoint, signature)
        cur.execute(
            "UPDATE engagements SET audit_checkpoint_pending=1 WHERE engagement_id=?",
            (engagement_id,),
        )
        entries = cur.execute(
            """SELECT seq, prev_hash, entry_hash, ts, actor, kind, payload_json
               FROM audit_entries WHERE engagement_id=? ORDER BY seq""",
            (engagement_id,),
        ).fetchall()
        encoded = [
            {
                "seq": entry["seq"],
                "prev_hash": entry["prev_hash"],
                "entry_hash": entry["entry_hash"],
                "ts": entry["ts"],
                "actor": entry["actor"],
                "kind": entry["kind"],
                "payload": json.loads(entry["payload_json"]),
            }
            for entry in entries
        ]
        return {
            "engagement_id": engagement_id,
            "entries": encoded,
            "checkpoint": {**checkpoint, "signature": signature},
            "checkpoint_pending": True,
            "checkpoint_note": "Stored and signed locally; no external anchor was published.",
        }
