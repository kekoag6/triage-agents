"""Re-apply the current policy to a recorded run, without calling workers or the model again.

A run records every worker's signals and the judge's raw proposal. When only
policy.py changes, replaying those records gives exactly the verdicts a fresh
run would give with the same model replies, and it costs nothing. Workers and
the planner are NOT re-run; replay refuses nothing, but its output says what it
is. Containment is recomputed for the report only; nothing is written to any
approval queue.
"""
from __future__ import annotations

import json
from pathlib import Path

from . import policy
from .schema import Alert, Proposal, Signal, WorkerResult


def _workers(rec: dict) -> list[WorkerResult]:
    out = []
    for w in rec["workers"]:
        sigs = [Signal(s["name"], s["polarity"], s["severity"], s["entity"], s["detail"], tuple(s["rows"]))
                for s in w["signals"]]
        out.append(WorkerResult(w["step"], w["status"], sigs, [], w["duration_ms"], w["error"]))
    return out


def _proposal(rec: dict) -> Proposal | None:
    p = rec.get("proposal")
    if not p:
        return None
    return Proposal(p["verdict"], p["confidence"], p["rationale"],
                    tuple(tuple(a) for a in p.get("suggested_actions") or ()))


def replay_record(rec: dict, alert: Alert) -> dict:
    workers = _workers(rec)
    proposal = _proposal(rec)
    contradictions = policy.detect_contradictions(workers)
    injection = rec["injection_flags"]
    final, conf, overrides = policy.decide(alert, proposal, rec.get("model_error"), workers, contradictions,
                                           injection)
    acts, dropped = policy.derive_actions(alert, final, workers, proposal)
    return {**rec, "final_verdict": final, "confidence": round(conf, 3), "overrides": overrides,
            "contradictions": contradictions, "dropped_actions": dropped,
            "actions": [{"kind": k, "target": t, "reason": r, "status": "replay_only"} for k, t, r in acts],
            "replayed_from": rec["run_id"],
            "handoff_note": "(replay: policy re-applied to recorded evidence; note not regenerated)"}


def replay_run(run_dir: Path, alerts: dict[str, Alert], out_dir: Path) -> list[dict]:
    records = [json.loads(line) for line in (Path(run_dir) / "results.jsonl").read_text().splitlines() if line]
    out = [replay_record(r, alerts[r["alert_id"]]) for r in records]
    out_dir.mkdir(parents=True, exist_ok=True)
    with (out_dir / "results.jsonl").open("w") as fh:
        for r in out:
            fh.write(json.dumps(r, sort_keys=True) + "\n")
    return out
