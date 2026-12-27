from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Protocol


class OutcomeState(str, Enum):
    EXECUTED = "EXECUTED"
    AMBIGUOUS = "AMBIGUOUS"
    MISMATCH = "MISMATCH"
    FAILED_EGRESS = "FAILED_EGRESS"


@dataclass(frozen=True)
class Outcome:
    state: OutcomeState
    detail: str = ""
    result_artifact_id: str | None = None


@dataclass(frozen=True)
class Reconciliation:
    verified: bool
    detail: str
    skipped: bool = False
    connected: bool = False


class EgressBoundary(Protocol):
    def disable(self) -> None: ...

    def forward(self, intent: dict, raw_http: bytes, destination) -> Outcome: ...

    def reconcile(self, intent: dict, outcome: Outcome) -> Reconciliation: ...

    def quarantine(self, reason: str) -> None: ...
