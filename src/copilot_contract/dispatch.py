from __future__ import annotations

import base64
import json
import time

from . import actions, approvals, audit, budget, scope
from .actions import Duplicate
from .approvals import ApprovalInvalid
from .destination import DestinationRejected, parse_destination
from .egress import Outcome, OutcomeState, Reconciliation
from .manifest import ManifestError
from .scope import ScopeDenied
from .states import Deny, engagement_lock, ensure_active
from .store import Store, cas_state, insert_intent, put_artifact, set_intent_outcome

ACTIVE_TOOLS = ("burp.send_request",)


def window_ok(revision: dict, now: float) -> None:
    window = revision["window"]
    if not window["valid_from"] <= now <= window["valid_until"]:
        raise Deny("OUTSIDE_WINDOW")


def _display(tool: str, plan: list[dict]) -> dict:
    return {
        "tool": tool,
        "plan": [
            {
                "scheme": item["scheme"],
                "host": item["dest"].host,
                "port": item["dest"].port,
                "path": item["dest"].raw_path.split("?", 1)[0],
            }
            for item in plan
        ],
    }


def _finalize(
    store: Store,
    boundary,
    engagement_id: str,
    plan: list[dict],
    intent_ids: list[str],
    approval_id: str,
    now: float,
) -> dict:
    states_seen = []
    for item, intent_id in zip(plan, intent_ids):
        try:
            outcome = boundary.forward(
                {"intent_id": intent_id}, item["raw"], item["dest"]
            )
        except Exception as exc:
            audit.error(store, engagement_id, "EGRESS_EXCEPTION", exc)
            outcome = Outcome(
                OutcomeState.AMBIGUOUS,
                detail=f"unclassified egress exception: {type(exc).__name__}",
            )
        try:
            reconciliation = boundary.reconcile(
                {"intent_id": intent_id}, outcome
            )
        except Exception as exc:
            audit.error(store, engagement_id, "RECONCILE_EXCEPTION", exc)
            reconciliation = Reconciliation(
                verified=False,
                detail=f"reconcile unavailable: {type(exc).__name__}",
            )

        final = outcome.state
        if outcome.state != OutcomeState.FAILED_EGRESS and not reconciliation.verified:
            final = OutcomeState.MISMATCH
            try:
                boundary.quarantine(
                    f"reconciliation failed: {reconciliation.detail}"
                )
            except Exception:
                pass

        attestation = json.dumps(
            {
                "verified": reconciliation.verified,
                "skipped": reconciliation.skipped,
                "connected": reconciliation.connected,
                "detail": reconciliation.detail,
            },
            sort_keys=True,
        )
        with store.txn() as cur:
            set_intent_outcome(
                cur,
                intent_id,
                final.value,
                attestation,
                outcome.result_artifact_id,
                now,
            )
            cur.execute(
                """UPDATE budget_buckets SET active_total=MAX(active_total-1,0)
                   WHERE engagement_id=? AND bucket='active_requests'""",
                (engagement_id,),
            )
            audit.append(
                cur,
                engagement_id,
                f"SETTLE_{final.value}",
                {"detail": reconciliation.detail},
                now=now,
            )
        states_seen.append(final)

    worst = OutcomeState.EXECUTED
    for state in states_seen:
        if state == OutcomeState.MISMATCH:
            worst = OutcomeState.MISMATCH
        elif state == OutcomeState.AMBIGUOUS and worst != OutcomeState.MISMATCH:
            worst = OutcomeState.AMBIGUOUS
        elif (
            state == OutcomeState.FAILED_EGRESS
            and worst == OutcomeState.EXECUTED
        ):
            worst = OutcomeState.FAILED_EGRESS
    with store.txn() as cur:
        cur.execute(
            "UPDATE approvals SET state=? WHERE approval_id=?",
            (worst.value, approval_id),
        )
        audit.append(
            cur,
            engagement_id,
            "ATTEMPT_FINAL",
            {"approval_id": approval_id, "outcome": worst.value},
            now=now,
        )
    return {"status": worst.value, "intents": intent_ids}


def dispatch_active(
    store: Store,
    boundary,
    session: dict,
    tool: str,
    params: dict,
    now: float | None = None,
) -> dict:
    now = time.time() if now is None else now
    engagement_id = session["engagement_id"]
    with engagement_lock(engagement_id):
        if tool not in ACTIVE_TOOLS:
            raise Deny("UNKNOWN_TOOL", tool)
        action_args = params["action"]
        approval = params.get("approval")
        with store.txn() as cur:
            engagement = cur.execute(
                "SELECT * FROM engagements WHERE engagement_id=?",
                (engagement_id,),
            ).fetchone()
            if engagement is None:
                raise KeyError(engagement_id)
            ensure_active(engagement)
            revision = store.current_revision(cur, engagement_id)
            if revision is None or revision["confirmed_at"] is None:
                raise Deny("ENGAGEMENT_NOT_ACTIVE", "revision unconfirmed")
            if revision["revision_id"] != session["revision_id"]:
                raise Deny("ENGAGEMENT_NOT_ACTIVE", "revision mismatch")
            window_ok(revision, now)
            if tool in revision.get("forbidden_tools", []):
                raise Deny("TOOL_FORBIDDEN", tool)
            if tool not in revision.get("active_tools", [tool]):
                raise Deny("UNKNOWN_TOOL", tool)

            try:
                raw = base64.b64decode(
                    action_args["raw_http_b64"], validate=True
                )
            except (KeyError, ValueError, base64.binascii.Error) as exc:
                raise Deny("BAD_PARAM", "raw_http_b64 must be valid base64") from exc
            try:
                destination = parse_destination(action_args["scheme"], raw)
                scope.check_scope(revision["scope"], destination)
            except (KeyError, DestinationRejected, ScopeDenied):
                raise
            plan = [
                {"scheme": action_args["scheme"], "raw": raw, "dest": destination}
            ]
            action_hash = actions.action_hash(tool, action_args)

            if revision.get("active_mode") == "draft_only":
                artifact = put_artifact(
                    cur,
                    engagement_id,
                    "draft",
                    json.dumps(_display(tool, plan), sort_keys=True).encode("utf-8"),
                )
                audit.append(
                    cur,
                    engagement_id,
                    "DRAFT",
                    {"draft_id": artifact["artifact_id"]},
                    now=now,
                )
                return {"status": "DRAFT", "draft_id": artifact["artifact_id"]}

            if approval is None:
                budget.check(
                    cur,
                    engagement_id,
                    [item["dest"] for item in plan],
                    revision["limits"],
                    now,
                )
                actions.assert_not_executed(cur, engagement_id, action_hash)
                approval_id = approvals.create_pending(
                    cur,
                    engagement_id,
                    session["revision_id"],
                    action_hash,
                    json.dumps(_display(tool, plan), sort_keys=True),
                    now,
                )
                audit.append(
                    cur,
                    engagement_id,
                    "APPROVAL_REQUESTED",
                    {"approval_id": approval_id},
                    now=now,
                )
                return {"status": "NEEDS_APPROVAL", "approval_id": approval_id}

            budget.check(
                cur,
                engagement_id,
                [item["dest"] for item in plan],
                revision["limits"],
                now,
            )
            consumed = approvals.consume(
                cur,
                approval_id=approval["id"],
                nonce=approval["nonce"],
                engagement_id=engagement_id,
                revision_id=session["revision_id"],
                action_hash=action_hash,
                now=now,
            )
            attempt = actions.register_attempt(
                cur,
                engagement_id,
                action_hash,
                approval["id"],
                consumed["approval_kind"],
                now,
            )
            budget.reserve(
                cur,
                engagement_id,
                [item["dest"] for item in plan],
                revision["limits"],
                now,
            )
            intent_ids = []
            for item in plan:
                artifact = put_artifact(
                    cur, engagement_id, "request", item["raw"]
                )
                intent_ids.append(
                    insert_intent(
                        cur,
                        attempt_id=attempt["attempt_id"],
                        engagement_id=engagement_id,
                        revision_id=session["revision_id"],
                        action_hash=action_hash,
                        artifact_id=artifact["artifact_id"],
                        dest=item["dest"],
                        now=now,
                    )["intent_id"]
                )
            audit.append(
                cur,
                engagement_id,
                "DISPATCH",
                {"intents": intent_ids, "attempt_seq": attempt["attempt_seq"]},
                now=now,
            )

    return _finalize(
        store,
        boundary,
        engagement_id,
        plan,
        intent_ids,
        approval["id"],
        now,
    )


def handle_tool_call(
    store: Store,
    boundary,
    session: dict,
    tool: str,
    params: dict,
    now: float | None = None,
) -> dict:
    now = time.time() if now is None else now
    engagement_id = session["engagement_id"]
    try:
        return dispatch_active(store, boundary, session, tool, params, now)
    except (
        Deny,
        DestinationRejected,
        ScopeDenied,
        ApprovalInvalid,
        budget.BudgetExceeded,
        Duplicate,
    ) as exc:
        code = getattr(exc, "code", type(exc).__name__)
        detail = getattr(exc, "detail", "") or str(exc)
        with store.txn() as cur:
            audit.append(
                cur,
                engagement_id,
                "DENY",
                {"tool": tool, "code": code, "detail": detail},
                now=now,
            )
        return {"denied": True, "code": code, "detail": detail}
    except ManifestError as exc:
        with store.txn() as cur:
            audit.append(
                cur,
                engagement_id,
                "ERROR",
                {"tool": tool, "error": repr(exc)},
                now=now,
            )
        return {
            "error": "INTERNAL_ERROR",
            "detail": "gateway configuration defect",
        }
    except ValueError as exc:
        with store.txn() as cur:
            audit.append(
                cur,
                engagement_id,
                "DENY",
                {"tool": tool, "code": "BAD_PARAM", "detail": str(exc)},
                now=now,
            )
        return {"denied": True, "code": "BAD_PARAM", "detail": str(exc)}
    except Exception as exc:
        with store.txn() as cur:
            audit.append(
                cur,
                engagement_id,
                "ERROR",
                {"tool": tool, "error": repr(exc)},
                now=now,
            )
        return {"error": "INTERNAL_ERROR"}
