from __future__ import annotations

import hashlib
import hmac
import json
import time
import uuid
from typing import Protocol

from .canonical import canonical_json
from .util import iso

ZERO_HASH = "sha256:" + "0" * 64


class Signer(Protocol):
    def sign(self, data: bytes) -> str: ...

    def verify(self, data: bytes, signature: str) -> bool: ...


class HmacSigner:
    def __init__(self, key: bytes):
        if not key:
            raise ValueError("signing key must not be empty")
        self._key = key

    def sign(self, data: bytes) -> str:
        digest = hmac.new(self._key, data, hashlib.sha256).hexdigest()
        return "hmac-sha256:" + digest

    def verify(self, data: bytes, signature: str) -> bool:
        return hmac.compare_digest(self.sign(data), signature)


def error(store, engagement_id: str, kind: str, exc: Exception) -> None:
    with store.txn() as cur:
        append(cur, engagement_id, kind, {"error": repr(exc)})


def append(
    cur, engagement_id: str, kind: str, payload: dict, actor: str = "gateway", now=None
) -> str:
    now = time.time() if now is None else now
    prior = cur.execute(
        """SELECT seq, entry_hash FROM audit_entries WHERE engagement_id=?
           ORDER BY seq DESC LIMIT 1""",
        (engagement_id,),
    ).fetchone()
    seq = prior["seq"] + 1 if prior else 1
    prev_hash = prior["entry_hash"] if prior else ZERO_HASH
    timestamp = iso(now)
    entry = {
        "engagement_id": engagement_id,
        "seq": seq,
        "prev_hash": prev_hash,
        "ts": timestamp,
        "actor": actor,
        "kind": kind,
        "payload": payload,
    }
    entry_hash = "sha256:" + hashlib.sha256(
        canonical_json(entry).encode("utf-8")
    ).hexdigest()
    cur.execute(
        """INSERT INTO audit_entries(engagement_id, seq, prev_hash, entry_hash,
           ts, actor, kind, payload_json) VALUES(?,?,?,?,?,?,?,?)""",
        (
            engagement_id,
            seq,
            prev_hash,
            entry_hash,
            timestamp,
            actor,
            kind,
            canonical_json(payload),
        ),
    )
    return entry_hash


def chain_head(cur, engagement_id: str) -> tuple[int, str]:
    row = cur.execute(
        """SELECT seq, entry_hash FROM audit_entries WHERE engagement_id=?
           ORDER BY seq DESC LIMIT 1""",
        (engagement_id,),
    ).fetchone()
    return (row["seq"], row["entry_hash"]) if row else (0, ZERO_HASH)


def _checkpoint_payload(row) -> dict:
    return {
        "engagement_id": row["engagement_id"],
        "seq_last": row["seq_last"],
        "head_hash": row["head_hash"],
        "prev_checkpoint_hash": row["prev_checkpoint_hash"],
        "created_at": row["created_at"],
        "gateway_instance": row["gateway_instance"],
    }


def checkpoint_hash(payload: dict) -> str:
    return "sha256:" + hashlib.sha256(
        canonical_json(payload).encode("utf-8")
    ).hexdigest()


def build_checkpoint(cur, engagement_id: str, gateway_instance: str, now: float) -> dict:
    seq_last, head_hash = chain_head(cur, engagement_id)
    previous = cur.execute(
        """SELECT engagement_id, seq_last, head_hash, prev_checkpoint_hash,
           created_at, gateway_instance FROM audit_checkpoints
           WHERE engagement_id=? ORDER BY rowid DESC LIMIT 1""",
        (engagement_id,),
    ).fetchone()
    prev_hash = checkpoint_hash(_checkpoint_payload(previous)) if previous else ZERO_HASH
    return {
        "engagement_id": engagement_id,
        "seq_last": seq_last,
        "head_hash": head_hash,
        "prev_checkpoint_hash": prev_hash,
        "created_at": iso(now),
        "gateway_instance": gateway_instance,
    }


def record_checkpoint(cur, payload: dict, signature: str) -> None:
    cur.execute(
        """INSERT INTO audit_checkpoints(checkpoint_id, engagement_id, seq_last,
           head_hash, prev_checkpoint_hash, created_at, gateway_instance, signature)
           VALUES(?,?,?,?,?,?,?,?)""",
        (
            str(uuid.uuid4()),
            payload["engagement_id"],
            payload["seq_last"],
            payload["head_hash"],
            payload["prev_checkpoint_hash"],
            payload["created_at"],
            payload["gateway_instance"],
            signature,
        ),
    )


def verify_chain(cur, engagement_id: str) -> tuple[bool, int, list[str]]:
    rows = cur.execute(
        """SELECT seq, prev_hash, entry_hash, ts, actor, kind, payload_json
           FROM audit_entries WHERE engagement_id=? ORDER BY seq""",
        (engagement_id,),
    ).fetchall()
    previous_hash = ZERO_HASH
    hashes = []
    for expected_seq, row in enumerate(rows, start=1):
        try:
            payload = json.loads(row["payload_json"])
        except json.JSONDecodeError:
            return False, expected_seq - 1, hashes
        entry = {
            "engagement_id": engagement_id,
            "seq": row["seq"],
            "prev_hash": row["prev_hash"],
            "ts": row["ts"],
            "actor": row["actor"],
            "kind": row["kind"],
            "payload": payload,
        }
        computed = "sha256:" + hashlib.sha256(
            canonical_json(entry).encode("utf-8")
        ).hexdigest()
        if (
            row["seq"] != expected_seq
            or row["prev_hash"] != previous_hash
            or row["entry_hash"] != computed
        ):
            return False, expected_seq - 1, hashes
        hashes.append(computed)
        previous_hash = computed
    return True, len(hashes), hashes


def verify_checkpoints(
    cur, engagement_id: str, signer: Signer
) -> tuple[bool, int, str]:
    valid, _, hashes = verify_chain(cur, engagement_id)
    if not valid:
        return False, 0, "audit chain is invalid"

    previous_hash = ZERO_HASH
    anchored_seq = 0
    checkpoints = cur.execute(
        """SELECT engagement_id, seq_last, head_hash, prev_checkpoint_hash,
           created_at, gateway_instance, signature FROM audit_checkpoints
           WHERE engagement_id=? ORDER BY rowid""",
        (engagement_id,),
    ).fetchall()
    for row in checkpoints:
        payload = _checkpoint_payload(row)
        if row["prev_checkpoint_hash"] != previous_hash:
            return False, anchored_seq, "checkpoint chain is invalid"
        signed = canonical_json(payload).encode("utf-8")
        if not signer.verify(signed, row["signature"]):
            return False, anchored_seq, "checkpoint signature is invalid"
        if row["seq_last"] > len(hashes):
            return False, anchored_seq, "checkpoint references a missing audit entry"
        expected_head = ZERO_HASH if row["seq_last"] == 0 else hashes[row["seq_last"] - 1]
        if row["head_hash"] != expected_head:
            return False, anchored_seq, "checkpoint head does not match the audit chain"
        previous_hash = checkpoint_hash(payload)
        anchored_seq = row["seq_last"]
    return True, anchored_seq, ""
