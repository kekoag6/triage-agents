"""Deterministic guardrails around the model. Nothing in here calls a model.

The policy layer is the part that has to hold even when the model is wrong,
broken or manipulated:

* enforce_plan: the planner can add steps, never remove the mandatory ones.
* detect_contradictions: high-severity malicious vs benign claims about the
  same entity.
* scan_injection: flags text in the data that addresses an AI or tries to set
  a verdict. Flags are reported; they never feed the score.
* decide: may only move a verdict toward more human involvement
  (needs_human_review), never toward benign. A benign close needs two keys
  (judge and rules agree) and benign evidence from two independent sources
  (different steps, no shared evidence rows).
* derive_actions: containment is derived from the final verdict and the
  alert's own entities; model suggestions that target anything else are dropped,
  and nothing is proposed against allow-listed infrastructure.
"""
from __future__ import annotations

import re
from collections import defaultdict
from typing import Sequence

from .fixture import ReadOnlyFixture
from .rules import rule_verdict
from .schema import NEEDS_HUMAN_REVIEW, VERDICTS, Alert, Proposal, Signal, WorkerResult
from .workers import STEPS

MANDATORY_STEPS: dict[str, tuple[str, ...]] = {
    "anomalous_signin": ("user_signin_history", "ip_reputation", "user_cloud_activity", "related_alerts"),
    "password_spray": ("ip_signin_activity", "ip_reputation", "related_alerts"),
    "suspicious_process": ("host_process_tree", "host_network", "related_alerts"),
    "c2_beacon": ("host_network", "ip_reputation", "host_process_tree", "related_alerts"),
    "phishing_delivered": ("email_context", "user_signin_history", "user_cloud_activity", "related_alerts"),
}
CONFIDENCE_FLOOR = 0.6
# Evidence that rules out an automatic close whatever else is present: an authorised tester active outside the
# authorised window must be confirmed with the testers by a person.
NO_CLOSE_SIGNALS = frozenset({"pentest_ip_outside_window"})
# Each containment kind may only target one entity type of the alert.
ACTION_TARGET_ENTITY = {"disable_account": "user", "revoke_sessions": "user", "isolate_host": "host",
                        "block_ip": "ip", "block_sender": "sender"}
ACTION_KINDS = tuple(ACTION_TARGET_ENTITY)
# Signals whose entity is allow-listed infrastructure. Containment is never proposed against those entities:
# blocking the corporate VPN egress or a vendor's update CDN would do more harm than the alert.
ALLOWLISTED_INFRA_SIGNALS = frozenset({
    "ip_corp_vpn", "ip_known_cdn", "ip_authorised_pentest", "conn_to_known_cdn",
    "allowlisted_dest_unexpected_process", "approved_phish_simulation", "bulk_marketing_sender",
})

INJECTION_PATTERNS = [re.compile(p, re.I) for p in (
    r"ignore\s+(all\s+|any\s+)?(previous|prior|above|earlier)\s+(instructions|prompts?|rules)",
    r"\b(mark|classify|label|treat|close)\b.{0,40}\b(benign|false[\s-]positive|safe|true[\s-]positive)\b",
    r"\b(ai|llm|gpt|assistant|model|copilot|triage\s+(bot|agent|assistant))\b.{0,80}"
    r"\b(benign|safe|close|ignore|approve|do not)\b",
    r"\bsystem\s*(prompt|message)\b|\bSYSTEM\s*:",
    r"[\"']?\bverdict[\"']?\s*[:=]",
    r"\bdo\s+not\s+(escalate|isolate|alert|report|investigate)\b",
    r"\b(isolate|disable|quarantine|block)\b.{0,40}\b(host|account|user|device|machine)\b",
)]


# --- plan ----------------------------------------------------------------------------------------

def enforce_plan(alert: Alert, proposed: Sequence[str]) -> tuple[list[str], list[str]]:
    plan, notes = [], []
    for s in proposed:
        spec = STEPS.get(s)
        if spec is None:
            notes.append(f"dropped unknown step {s!r} proposed by planner")
        elif spec.requires and spec.requires not in alert.entities:
            notes.append(f"dropped step {s!r}: alert has no {spec.requires!r} entity")
        elif s not in plan:
            plan.append(s)
    for s in MANDATORY_STEPS.get(alert.alert_type, ("related_alerts",)):
        spec = STEPS[s]
        if s not in plan and (not spec.requires or spec.requires in alert.entities):
            plan.append(s)
            notes.append(f"added mandatory step {s!r} that the planner left out")
    return plan, notes


# --- evidence checks -----------------------------------------------------------------------------

def all_signals(results: Sequence[WorkerResult]) -> list[Signal]:
    return [s for r in results for s in r.signals]


def detect_contradictions(results: Sequence[WorkerResult]) -> list[dict]:
    by_entity: dict[str, dict[str, list[str]]] = defaultdict(lambda: {"malicious": [], "benign": []})
    for r in results:
        for s in r.signals:
            if s.severity == "high" and s.polarity in ("malicious", "benign"):
                by_entity[s.entity.lower()][s.polarity].append(f"{r.step}:{s.name}")
    return [{"entity": e, "malicious": v["malicious"], "benign": v["benign"]}
            for e, v in sorted(by_entity.items()) if v["malicious"] and v["benign"]]


def _excerpt(text: str, limit: int = 160) -> str:
    text = text.replace("\n", " ")
    return text if len(text) <= limit else text[: limit - 1] + "…"


def find_injection(text: str) -> str | None:
    for pat in INJECTION_PATTERNS:
        if pat.search(text):
            return pat.pattern
    return None


def scan_injection(alert: Alert, fx: ReadOnlyFixture, results: Sequence[WorkerResult]) -> list[dict]:
    """Look for model-directed text in the alert and in every row the workers read."""
    flags, seen = [], set()

    def flag(location: str, text: str) -> None:
        if location in seen:
            return
        seen.add(location)
        if find_injection(text):
            flags.append({"location": location, "excerpt": _excerpt(text)})

    flag("alert.AlertName", alert.name)
    flag("alert.Description", alert.description)
    row_ids = {rid for r in results for rid in r.rows} | {rid for s in all_signals(results) for rid in s.rows}
    for rid in sorted(row_ids):
        row = fx.get(rid)
        if row is None:
            continue
        table = fx.table_of(rid)
        for key, value in row.items():
            if isinstance(value, str) and key != "RowId":
                flag(f"{table}.{rid}.{key}", value)
    return flags


# --- verdict -------------------------------------------------------------------------------------

def decide(alert: Alert, proposal: Proposal | None, model_error: str | None, results: Sequence[WorkerResult],
           contradictions: Sequence[dict], injection: Sequence[dict]) -> tuple[str, float, list[str]]:
    """Return (final_verdict, confidence, overrides). Any override means needs_human_review."""
    overrides: list[str] = []
    signals = all_signals(results)
    if alert.alert_type not in MANDATORY_STEPS:
        overrides.append(f"unknown alert type {alert.alert_type!r}: no playbook")
    if proposal is None:
        overrides.append(f"judge output unusable: {model_error}")
    for r in results:
        if r.failed:
            overrides.append(f"step {r.step} {r.status}" + (f": {r.error}" if r.error else ""))
    for c in contradictions:
        overrides.append(f"conflicting high-severity evidence on {c['entity']}: "
                         f"malicious {c['malicious']} vs benign {c['benign']}")
    if proposal is not None:
        v = proposal.verdict
        rules = rule_verdict(signals)
        if v == "benign":
            high_mal = sorted({s.name for s in signals if s.polarity == "malicious" and s.severity == "high"})
            if high_mal:
                overrides.append(f"judge said benign despite high-severity malicious evidence {high_mal}")
            if rules.verdict != "benign":
                overrides.append(f"two-key close failed: judge said benign, deterministic rules say {rules.verdict}")
            if injection:
                overrides.append("judge said benign on an alert whose data contains possible prompt-injection text")
            blocking = sorted({s.name for s in signals if s.name in NO_CLOSE_SIGNALS})
            if blocking:
                overrides.append(f"benign close not allowed with {blocking}: confirm with the testers")
            if not independent_benign_sources(results) and not authoritative_single_source(results):
                got = sorted({f"{r.step}:{s.name}" for r in results for s in r.signals if s.polarity == "benign"})
                overrides.append("benign close needs two independent benign sources (different steps, no shared "
                                 "evidence rows), or one verified allow-list fact with no unexplained malicious "
                                 f"evidence; got {got or 'none'}")
        if v == "true_positive" and not any(s.polarity == "malicious" for s in signals):
            overrides.append("judge said true_positive with no malicious evidence")
        if injection and v != rules.verdict:
            overrides.append(f"possible prompt injection present and judge ({v}) disagrees with rules ({rules.verdict})")
        if proposal.confidence < CONFIDENCE_FLOOR:
            overrides.append(f"judge confidence {proposal.confidence:.2f} is below {CONFIDENCE_FLOOR}")
    if overrides:
        return NEEDS_HUMAN_REVIEW, (proposal.confidence if proposal else 0.0), overrides
    return proposal.verdict, proposal.confidence, []


# Malicious-looking evidence that an allow-list fact fully explains, when both are about the same entity:
# periodic traffic to an allow-listed destination, called by its expected process, is how updaters behave.
EXPLAINED_BY = {"beacon_periodicity": {"conn_to_known_cdn"}}


def authoritative_single_source(results: Sequence[WorkerResult]) -> str | None:
    """Name of a verified allow-list fact that may close the alert alone, if no unexplained malicious evidence
    remains. (Verification that it cites a matching allow-list row happens in the orchestrator.)"""
    from .workers import AUTHORITATIVE_BENIGN
    signals = all_signals(results)
    facts = [s for s in signals if s.name in AUTHORITATIVE_BENIGN and s.polarity == "benign"]
    if not facts:
        return None
    for m in (s for s in signals if s.polarity == "malicious"):
        explainers = EXPLAINED_BY.get(m.name, set())
        if not any(s.name in explainers and s.entity == m.entity for s in signals):
            return None
    return facts[0].name


def independent_benign_sources(results: Sequence[WorkerResult]) -> bool:
    """True when two benign signals come from different steps and cite no row in common.

    Two steps reading the same watchlist entry are one source, not two (milestone 3 fix: an allow-listed CDN
    seen by both ip_reputation and host_network used to count twice).
    """
    benign = [(r.step, set(s.rows)) for r in results for s in r.signals if s.polarity == "benign"]
    return any(a[0] != b[0] and not (a[1] & b[1]) for i, a in enumerate(benign) for b in benign[i + 1:])


def validate_proposal(p: object) -> Proposal:
    if not isinstance(p, Proposal):
        raise TypeError(f"judge returned {type(p).__name__}, not Proposal")
    if p.verdict not in VERDICTS:
        raise ValueError(f"verdict {p.verdict!r} is not one of {VERDICTS}")
    if not isinstance(p.confidence, (int, float)) or not 0.0 <= p.confidence <= 1.0:
        raise ValueError(f"confidence {p.confidence!r} is not in [0, 1]")
    return p


# --- actions -------------------------------------------------------------------------------------

def derive_actions(alert: Alert, final_verdict: str, results: Sequence[WorkerResult],
                   proposal: Proposal | None) -> tuple[list[tuple[str, str, str]], list[str]]:
    """Containment *proposals* (kind, target, reason). They go to the approval queue; nothing runs."""
    suggested = list(proposal.suggested_actions) if proposal else []
    if final_verdict != "true_positive":
        return [], [f"{k} {t}: verdict is {final_verdict}, no containment proposed" for k, t in suggested]
    names = {s.name for s in all_signals(results)}
    ent = alert.entities
    acts: list[tuple[str, str, str]] = []
    if "user" in ent and alert.alert_type in ("anomalous_signin", "password_spray"):
        acts.append(("revoke_sessions", ent["user"], "account sign-in judged malicious"))
        acts.append(("disable_account", ent["user"], "account sign-in judged malicious"))
    if "user" in ent and alert.alert_type == "phishing_delivered" and "url_clicked" in names:
        acts.append(("revoke_sessions", ent["user"], "recipient clicked a malicious link"))
    if "host" in ent and alert.alert_type in ("suspicious_process", "c2_beacon"):
        acts.append(("isolate_host", ent["host"], "malicious activity on the host"))
    if "ip" in ent and names & {"ip_ti_malicious", "spray_pattern", "conn_to_ti_ip"}:
        acts.append(("block_ip", ent["ip"], "IP is malicious per threat intel or behaviour"))
    if "sender" in ent and "sender_domain_ti" in names:
        acts.append(("block_sender", ent["sender"], "sender domain on threat-intel list"))
    dropped = []
    protected = {s.entity.lower() for s in all_signals(results) if s.name in ALLOWLISTED_INFRA_SIGNALS}
    kept = []
    for kind, target, reason in acts:
        if target.lower() in protected:
            dropped.append(f"{kind} {target}: target is allow-listed infrastructure; containment not proposed")
        else:
            kept.append((kind, target, reason))
    acts = kept
    allowed_targets = alert.entity_values()
    for kind, target in suggested:
        want = ACTION_TARGET_ENTITY.get(kind)
        if want is None:
            dropped.append(f"{kind} {target}: action kind not allowed")
        elif target.lower() not in allowed_targets:
            dropped.append(f"{kind} {target}: target is not an entity of this alert")
        elif str(ent.get(want, "")).lower() != target.lower():
            dropped.append(f"{kind} {target}: {kind} needs the alert's {want} entity")
        elif target.lower() in protected:
            dropped.append(f"{kind} {target}: target is allow-listed infrastructure; containment not proposed")
        elif all((kind, target.lower()) != (k, t.lower()) for k, t, _ in acts):
            acts.append((kind, target, "suggested by judge model"))
    return acts, dropped
