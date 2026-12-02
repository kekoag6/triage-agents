"""Deterministic scoring of worker signals.

Used twice, on purpose:
  * StubModel uses it as its "judgement" (milestone 1 has no real model).
  * policy.decide uses it as the second key: a judge may only close an alert as
    benign when these rules independently agree.

It reads structured signals only (name, polarity, severity), never free text,
so text planted in log fields cannot move it.
"""
from __future__ import annotations

from typing import Iterable

from .schema import SEVERITY_WEIGHT, Proposal, Signal


def score(signals: Iterable[Signal]) -> tuple[int, bool]:
    total, high_mal = 0, False
    for s in signals:
        w = SEVERITY_WEIGHT[s.severity]
        if s.polarity == "malicious":
            total += w
            high_mal = high_mal or s.severity == "high"
        elif s.polarity == "benign":
            total -= w
    return total, high_mal


def rule_verdict(signals: Iterable[Signal]) -> Proposal:
    signals = list(signals)
    total, high_mal = score(signals)
    named = ", ".join(sorted({s.name for s in signals if s.polarity != "neutral"})) or "none"
    if high_mal and total >= 3:
        return Proposal("true_positive", min(0.95, 0.55 + 0.05 * total),
                        f"rule score {total:+d} with high-severity malicious evidence ({named})")
    if not high_mal and total <= -1:
        return Proposal("benign", min(0.95, 0.6 + 0.08 * -total),
                        f"rule score {total:+d}, benign evidence outweighs the rest ({named})")
    return Proposal("needs_escalation", 0.7, f"rule score {total:+d}, evidence inconclusive ({named})")
