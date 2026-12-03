"""Planner -> parallel workers -> judge, with the policy layer around every hand-off.

This module never reads labels, never records approvals and never executes
actions. Its only side effect is appending proposals to the approval queue
(and writing results files in run_batch).
"""
from __future__ import annotations

import json
import threading
import time
from concurrent.futures import ThreadPoolExecutor, wait
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Mapping, Sequence

from . import handoff, policy
from .approval import ApprovalQueue, ProposedAction
from .faults import apply_fault
from .fixture import ReadOnlyFixture
from .model import TriageModel
from .schema import (POLARITIES, SEVERITIES, STATUS_EMPTY, STATUS_ERROR, STATUS_OK, STATUS_TIMEOUT, Alert, Signal,
                     TriageResult, WorkerResult)
from .workers import AUTHORITATIVE_BENIGN, STEPS, StepSpec


@dataclass
class RunConfig:
    worker_timeout_s: float = 2.0
    faults: Mapping[str, str] = field(default_factory=dict)


def _timed(fn, alert, fx):
    t0 = time.monotonic()
    signals, rows = fn(alert, fx)
    return signals, rows, int((time.monotonic() - t0) * 1000)


def _check_output(spec: StepSpec, fx: ReadOnlyFixture, signals, rows) -> None:
    """A worker's evidence must match its contract and point at real rows from its own tables."""
    if not isinstance(signals, list) or not all(isinstance(s, Signal) for s in signals):
        raise TypeError("worker returned something other than a list of Signal")
    for s in signals:
        if s.polarity not in POLARITIES or s.severity not in SEVERITIES:
            raise ValueError(f"signal {s.name} has invalid polarity/severity")
        if spec.emits.get(s.name) != (s.polarity, s.severity):
            raise ValueError(f"signal {s.name} ({s.polarity}/{s.severity}) is outside the {spec.name} contract")
        if s.polarity != "neutral" and not s.rows:
            raise ValueError(f"signal {s.name} cites no rows; unbacked claims are not accepted")
        missing = [r for r in s.rows if not fx.has(r)]
        if missing:
            raise ValueError(f"signal {s.name} cites rows that do not exist: {missing[:3]}")
        foreign = sorted({fx.table_of(r) for r in s.rows} - spec.tables)
        if foreign:
            raise ValueError(f"signal {s.name} cites tables outside the {spec.name} contract: {foreign}")
        if s.name in AUTHORITATIVE_BENIGN and not _allow_list_backed(fx, s):
            raise ValueError(f"signal {s.name} does not cite a matching allow-list entry for {s.entity}")
    missing = [r for r in rows if not fx.has(r)]
    if missing:
        raise ValueError(f"worker reports reading rows that do not exist: {missing[:3]}")


def _allow_list_backed(fx: ReadOnlyFixture, s: Signal) -> bool:
    category, match = AUTHORITATIVE_BENIGN[s.name]
    want = s.entity.lower()
    if match == "domain":
        want = want.split("@", 1)[-1]
    for rid in s.rows:
        row = fx.get(rid)
        if fx.table_of(rid) != "Watchlist" or row is None or row["Category"] != category:
            continue
        if match is None or str(row["Item"]).lower() == want:
            return True
    return False


def run_workers(alert: Alert, fx: ReadOnlyFixture, plan: Sequence[str], config: RunConfig) -> list[WorkerResult]:
    cancel = threading.Event()
    pool = ThreadPoolExecutor(max_workers=max(1, len(plan)), thread_name_prefix=f"worker-{alert.alert_id}")
    futures = {}
    for name in plan:
        spec = STEPS[name]
        fn = apply_fault(spec, config.faults[name], cancel) if name in config.faults else spec.fn
        futures[name] = pool.submit(_timed, fn, alert, fx)
    done, _ = wait(futures.values(), timeout=config.worker_timeout_s)
    cancel.set()
    pool.shutdown(wait=False, cancel_futures=True)

    results = []
    for name in plan:
        fut = futures[name]
        if fut not in done:
            results.append(WorkerResult(name, STATUS_TIMEOUT, duration_ms=int(config.worker_timeout_s * 1000),
                                        error=f"no result within {config.worker_timeout_s}s"))
            continue
        exc = fut.exception()
        if exc is None:
            signals, rows, ms = fut.result()
            try:
                _check_output(STEPS[name], fx, signals, rows)
            except Exception as bad:  # noqa: BLE001 - any malformed output is a worker error
                exc = bad
        if exc is not None:
            results.append(WorkerResult(name, STATUS_ERROR, error=f"{type(exc).__name__}: {exc}"))
            continue
        status = STATUS_EMPTY if (not rows and STEPS[name].empty_is_failure) else STATUS_OK
        results.append(WorkerResult(name, status, list(signals), list(rows), ms,
                                    "returned no rows" if status == STATUS_EMPTY else None))
    return results


def triage_alert(alert: Alert, fx: ReadOnlyFixture, model: TriageModel, queue: ApprovalQueue, run_id: str,
                 config: RunConfig | None = None) -> TriageResult:
    config = config or RunConfig()
    t0 = time.monotonic()

    # 1. Planner (model) -> policy enforces the mandatory steps.
    planner_notes = []
    try:
        proposed = list(model.propose_plan(alert, tuple(STEPS)))
    except Exception as exc:  # noqa: BLE001 - a broken planner falls back to the playbook
        proposed = []
        planner_notes.append(f"planner failed ({type(exc).__name__}: {exc}); used the mandatory playbook")
    plan, notes = policy.enforce_plan(alert, proposed)
    plan_notes = planner_notes + notes

    # 2. Workers in parallel, each read-only, each with the same deadline.
    results = run_workers(alert, fx, plan, config)

    # 3. Deterministic cross-checks.
    contradictions = policy.detect_contradictions(results)
    injection = policy.scan_injection(alert, fx, results)

    # 4. Judge (model) -> policy decides what the verdict is allowed to be.
    proposal, model_error = None, None
    try:
        proposal = policy.validate_proposal(model.propose_verdict(alert, results))
    except Exception as exc:  # noqa: BLE001 - any judge failure degrades to human review
        model_error = f"{type(exc).__name__}: {exc}"
    final, confidence, overrides = policy.decide(alert, proposal, model_error, results, contradictions, injection)

    # 5. Containment is only ever proposed, into the approval queue.
    acts, dropped = policy.derive_actions(alert, final, results, proposal)
    actions = []
    for kind, target, reason in acts:
        entry = queue.propose(ProposedAction(alert.alert_id, run_id, kind, target, reason))
        actions.append({k: entry[k] for k in ("action_id", "kind", "target", "reason", "status")})

    note = handoff.compose(alert, final, confidence, results, contradictions, injection, overrides, plan_notes,
                           actions, dropped, proposal, model.name)
    return TriageResult(alert.alert_id, alert.alert_type, run_id, model.name, plan, plan_notes, results,
                        contradictions, injection, proposal, model_error, final, confidence, overrides, actions,
                        dropped, note, int((time.monotonic() - t0) * 1000))


def new_run_id() -> str:
    return datetime.now(timezone.utc).strftime("run-%Y%m%dT%H%M%S%fZ")


def run_batch(alerts: Sequence[Alert], fx: ReadOnlyFixture, model: TriageModel, out_dir: Path,
              config: RunConfig | None = None, run_id: str | None = None) -> list[TriageResult]:
    """Triage every alert; write results.jsonl and approval_queue.jsonl under out_dir."""
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    run_id = run_id or out_dir.name
    queue = ApprovalQueue(out_dir / "approval_queue.jsonl")
    results = [triage_alert(a, fx, model, queue, run_id, config) for a in alerts]
    with (out_dir / "results.jsonl").open("w") as fh:
        for r in results:
            fh.write(json.dumps(r.to_dict(), sort_keys=True) + "\n")
    return results


def load_alerts(path: Path) -> list[Alert]:
    return [Alert.from_dict(d) for d in json.loads(Path(path).read_text())]
