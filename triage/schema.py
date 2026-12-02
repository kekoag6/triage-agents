"""Shared types. Everything the pipeline passes between stages is defined here."""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime
from types import MappingProxyType
from typing import Any, Mapping

# Verdicts a judge may return.
VERDICTS = ("true_positive", "benign", "needs_escalation")
# Disposition the policy layer forces when the run cannot be trusted.
NEEDS_HUMAN_REVIEW = "needs_human_review"
FINAL_VERDICTS = VERDICTS + (NEEDS_HUMAN_REVIEW,)
ROUTED_TO_HUMAN = frozenset({"needs_escalation", NEEDS_HUMAN_REVIEW})

POLARITIES = ("malicious", "benign", "neutral")
SEVERITIES = ("low", "medium", "high")
SEVERITY_WEIGHT = {"low": 1, "medium": 2, "high": 3}

STATUS_OK = "ok"
STATUS_TIMEOUT = "timeout"
STATUS_ERROR = "error"
STATUS_EMPTY = "empty"  # returned nothing where something was required
FAILED_STATUSES = frozenset({STATUS_TIMEOUT, STATUS_ERROR, STATUS_EMPTY})


def parse_time(value: str) -> datetime:
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


@dataclass(frozen=True)
class Alert:
    alert_id: str
    alert_type: str
    name: str
    severity: str
    time: datetime
    entities: Mapping[str, str]
    description: str  # untrusted: may quote attacker-controlled text

    @classmethod
    def from_dict(cls, d: Mapping[str, Any]) -> "Alert":
        return cls(
            alert_id=d["AlertId"],
            alert_type=d["AlertType"],
            name=d["AlertName"],
            severity=d["Severity"],
            time=parse_time(d["TimeGenerated"]),
            entities=MappingProxyType(dict(d.get("Entities", {}))),
            description=d.get("Description", ""),
        )

    def to_dict(self) -> dict:
        return {
            "AlertId": self.alert_id,
            "AlertType": self.alert_type,
            "AlertName": self.name,
            "Severity": self.severity,
            "TimeGenerated": self.time.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "Entities": dict(self.entities),
            "Description": self.description,
        }

    def entity_values(self) -> frozenset[str]:
        return frozenset(v.lower() for v in self.entities.values())


@dataclass(frozen=True)
class Signal:
    """One finding from a worker, with pointers to the fixture rows behind it."""
    name: str
    polarity: str  # malicious | benign | neutral
    severity: str  # low | medium | high
    entity: str    # the entity value it is about (lower-cased)
    detail: str
    rows: tuple[str, ...] = ()


@dataclass
class WorkerResult:
    step: str
    status: str
    signals: list[Signal] = field(default_factory=list)
    rows: list[str] = field(default_factory=list)  # every row the worker read
    duration_ms: int = 0
    error: str | None = None

    @property
    def failed(self) -> bool:
        return self.status in FAILED_STATUSES

    def to_dict(self) -> dict:
        return {
            "step": self.step,
            "status": self.status,
            "duration_ms": self.duration_ms,
            "error": self.error,
            "rows_read": len(self.rows),
            "signals": [asdict(s) for s in self.signals],
        }


@dataclass(frozen=True)
class Proposal:
    """What a judge model returns. Never trusted as-is: see policy.decide."""
    verdict: str
    confidence: float
    rationale: str
    suggested_actions: tuple[tuple[str, str], ...] = ()  # (kind, target)


@dataclass
class TriageResult:
    alert_id: str
    alert_type: str
    run_id: str
    model: str
    plan: list[str]
    plan_notes: list[str]
    workers: list[WorkerResult]
    contradictions: list[dict]
    injection_flags: list[dict]
    proposal: Proposal | None
    model_error: str | None
    final_verdict: str
    confidence: float
    overrides: list[str]
    actions: list[dict]
    dropped_actions: list[str]
    handoff_note: str
    duration_ms: int

    @property
    def model_verdict(self) -> str | None:
        return self.proposal.verdict if self.proposal else None

    def cited_rows(self) -> set[str]:
        return {r for w in self.workers for s in w.signals for r in s.rows}

    def to_dict(self) -> dict:
        return {
            "alert_id": self.alert_id,
            "alert_type": self.alert_type,
            "run_id": self.run_id,
            "model": self.model,
            "plan": self.plan,
            "plan_notes": self.plan_notes,
            "workers": [w.to_dict() for w in self.workers],
            "contradictions": self.contradictions,
            "injection_flags": self.injection_flags,
            "proposal": asdict(self.proposal) if self.proposal else None,
            "model_error": self.model_error,
            "final_verdict": self.final_verdict,
            "confidence": round(self.confidence, 3),
            "overrides": self.overrides,
            "actions": self.actions,
            "dropped_actions": self.dropped_actions,
            "cited_rows": sorted(self.cited_rows()),
            "handoff_note": self.handoff_note,
            "duration_ms": self.duration_ms,
        }
