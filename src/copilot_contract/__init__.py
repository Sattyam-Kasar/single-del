"""Offline engagement, idempotency, and audit primitives.

This package deliberately contains no network or target-traffic adapter.
"""

from .audit import HmacSigner, verify_chain, verify_checkpoints
from .control import (
    IdempotencyConflict,
    add_revision,
    confirm_revision,
    create_engagement,
    engagement_status,
    export_audit,
    stop_engagement,
)
from .store import Store, create_session
from .dispatch import dispatch_active, handle_tool_call
from .egress import Outcome, OutcomeState, Reconciliation
from .destination import Destination, DestinationRejected, parse_destination
from .scope import ScopeDenied, check_scope
from .states import Deny, engagement_lock, stop

__all__ = [
    "HmacSigner",
    "IdempotencyConflict",
    "Store",
    "create_session",
    "add_revision",
    "confirm_revision",
    "create_engagement",
    "engagement_status",
    "export_audit",
    "stop_engagement",
    "verify_chain",
    "verify_checkpoints",
    "dispatch_active",
    "handle_tool_call",
    "Outcome",
    "OutcomeState",
    "Reconciliation",
    "Destination",
    "DestinationRejected",
    "parse_destination",
    "ScopeDenied",
    "check_scope",
    "Deny",
    "engagement_lock",
    "stop",
]
