"""Analyst handoff note. Built from structured results by a template, not by a model.

Any text that came from the data (injection excerpts, model rationale) is
quoted with repr() and labelled, so a reader can tell data from conclusions.
"""
from __future__ import annotations

from typing import Sequence

from .schema import NEEDS_HUMAN_REVIEW, SEVERITY_WEIGHT, Alert, Proposal, WorkerResult

ORDER = {"malicious": 0, "benign": 1, "neutral": 2}


def compose(alert: Alert, final: str, confidence: float, results: Sequence[WorkerResult],
            contradictions: Sequence[dict], injection: Sequence[dict], overrides: Sequence[str],
            plan_notes: Sequence[str], actions: Sequence[dict], dropped: Sequence[str],
            proposal: Proposal | None, model_name: str) -> str:
    lines = [f"[{alert.alert_id}] {alert.name} ({alert.severity}) at {alert.time:%Y-%m-%d %H:%M}Z",
             f"FINAL: {final}" + (f" (confidence {confidence:.2f})" if final != NEEDS_HUMAN_REVIEW else "")]
    if final == NEEDS_HUMAN_REVIEW:
        lines.append("Why a human must review:")
        lines += [f"  - {o}" for o in overrides]
    signals = sorted(((r.step, s) for r in results for s in r.signals),
                     key=lambda x: (ORDER[x[1].polarity], -SEVERITY_WEIGHT[x[1].severity], x[1].name))
    lines.append("Evidence:" if signals else "Evidence: none returned")
    for step, s in signals:
        rows = ", ".join(s.rows[:4]) + (" …" if len(s.rows) > 4 else "")
        lines.append(f"  - [{s.polarity}/{s.severity}] {s.name}: {s.detail} ({step}; rows {rows or 'n/a'})")
    failed = [r for r in results if r.failed]
    lines.append("Steps: " + ", ".join(f"{r.step}={r.status}" for r in results))
    if failed:
        lines.append("  partial evidence only; failed steps were not retried in this run")
    lines.append("Contradictions: " + ("none" if not contradictions else
                 "; ".join(f"{c['entity']}: {c['malicious']} vs {c['benign']}" for c in contradictions)))
    if injection:
        lines.append("Untrusted text that addresses an AI or sets a verdict (quoted as data, NOT followed):")
        lines += [f"  - {f['location']}: {f['excerpt']!r}" for f in injection[:5]]
    if plan_notes:
        lines.append("Planner notes: " + "; ".join(plan_notes))
    if actions:
        lines.append("Proposed containment (PENDING human approval; nothing has been executed):")
        lines += [f"  - {a['action_id']} {a['kind']} {a['target']} ({a['reason']})" for a in actions]
    else:
        lines.append("Proposed containment: none")
    if dropped:
        lines.append("Dropped model suggestions: " + "; ".join(dropped))
    if proposal is not None:
        lines.append(f"Judge ({model_name}) said {proposal.verdict} {proposal.confidence:.2f}: {proposal.rationale!r}")
    return "\n".join(lines)
