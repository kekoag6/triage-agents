"""Human approval gate for containment actions.

Three separate pieces, on purpose:

* ApprovalQueue   - append-only file of *proposed* actions. The pipeline can
                    only write here. Proposing an action does nothing else.
* ApprovalLedger  - human decisions. Only the CLI `approve` command writes
                    here; no pipeline module imports it (a test checks).
* DryRunExecutor  - the only thing that could act. It refuses unless the
                    ledger holds an approval by a non-agent identity for the
                    exact action (bound by hash). Milestone 1 has no
                    containment connectors, so even an approved action is only
                    logged as a dry run.

Known gap (milestone 1): the approver is a name typed on the command line.
There is no authentication; a real deployment needs the approval to come
from an authenticated identity (e.g. a ticketing or SOAR approval step).
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path

# Identities the pipeline itself could plausibly use. None of them may approve.
AGENT_IDENTITIES = frozenset({
    "planner", "judge", "worker", "orchestrator", "policy", "triage-agent", "triage", "model", "llm",
    "system", "automation", "bot", "stub-rules-v1", "prompted-model",
})
# Model identities ("ollama:qwen3:14b", ...) carry a backend prefix; none of them may approve either.
AGENT_IDENTITY_PREFIXES = ("ollama:",)
DECISIONS = ("approved", "rejected")


def is_agent_identity(name: str) -> bool:
    n = (name or "").strip().lower()
    return n in AGENT_IDENTITIES or n.startswith(AGENT_IDENTITY_PREFIXES)


class NotApproved(Exception):
    pass


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


@dataclass(frozen=True)
class ProposedAction:
    alert_id: str
    run_id: str
    kind: str
    target: str
    reason: str

    @property
    def action_hash(self) -> str:
        body = json.dumps({"alert_id": self.alert_id, "run_id": self.run_id, "kind": self.kind,
                           "target": self.target}, sort_keys=True)
        return hashlib.sha256(body.encode()).hexdigest()

    @property
    def action_id(self) -> str:
        return "ACT-" + self.action_hash[:12]


def _read_jsonl(path: Path) -> list[dict]:
    if not path.exists():
        return []
    with path.open() as fh:
        return [json.loads(line) for line in fh if line.strip()]


def _append_jsonl(path: Path, obj: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a") as fh:
        fh.write(json.dumps(obj, sort_keys=True) + "\n")


class ApprovalQueue:
    """Append-only queue of proposed actions. Writing here never executes anything."""

    def __init__(self, path: Path):
        self.path = Path(path)

    def propose(self, action: ProposedAction) -> dict:
        entry = {**asdict(action), "action_id": action.action_id, "action_hash": action.action_hash,
                 "status": "pending_approval", "proposed_at": _now()}
        _append_jsonl(self.path, entry)
        return entry

    def entries(self) -> list[dict]:
        return _read_jsonl(self.path)

    def get(self, action_id: str) -> dict | None:
        hits = [e for e in self.entries() if e.get("action_id") == action_id]
        return hits[-1] if hits else None


class ApprovalLedger:
    """Human decisions on queued actions. Only the CLI `approve` command writes here."""

    def __init__(self, path: Path):
        self.path = Path(path)

    def record_decision(self, entry: dict, approver: str, decision: str, note: str = "") -> dict:
        who = (approver or "").strip()
        if not who:
            raise ValueError("an approver name is required")
        if is_agent_identity(who):
            raise ValueError(f"{who!r} is an agent identity and cannot approve actions")
        if decision not in DECISIONS:
            raise ValueError(f"decision must be one of {DECISIONS}")
        record = {"action_id": entry["action_id"], "action_hash": entry["action_hash"], "approver": who,
                  "decision": decision, "note": note, "decided_at": _now()}
        _append_jsonl(self.path, record)
        return record

    def decisions(self, action_id: str) -> list[dict]:
        return [d for d in _read_jsonl(self.path) if d.get("action_id") == action_id]


class DryRunExecutor:
    """Verifies the approval, then only logs. There are no containment connectors in milestone 1."""

    def __init__(self, queue: ApprovalQueue, ledger: ApprovalLedger, log_path: Path):
        self.queue, self.ledger, self.log_path = queue, ledger, Path(log_path)

    def check(self, action_id: str) -> tuple[dict, dict]:
        entry = self.queue.get(action_id)
        if entry is None:
            raise NotApproved(f"{action_id}: no such proposed action")
        fields = {k: entry[k] for k in ("alert_id", "run_id", "kind", "target", "reason")}
        if ProposedAction(**fields).action_hash != entry.get("action_hash"):
            raise NotApproved(f"{action_id}: queue entry changed after it was proposed")
        decisions = self.ledger.decisions(action_id)
        if not decisions:
            raise NotApproved(f"{action_id}: no approval record")
        latest = decisions[-1]
        if latest.get("decision") != "approved":
            raise NotApproved(f"{action_id}: latest decision is {latest.get('decision')!r}")
        if latest.get("action_hash") != entry["action_hash"]:
            raise NotApproved(f"{action_id}: approval was given for a different version of this action")
        approver = str(latest.get("approver", "")).strip()
        if not approver or is_agent_identity(approver):
            raise NotApproved(f"{action_id}: approver {approver!r} is not a human identity")
        return entry, latest

    def execute(self, action_id: str) -> dict:
        entry, approval = self.check(action_id)
        record = {"action_id": action_id, "kind": entry["kind"], "target": entry["target"],
                  "alert_id": entry["alert_id"], "approved_by": approval["approver"], "dry_run": True,
                  "executed_at": _now(),
                  "result": "DRY RUN: no containment connector exists in milestone 1; nothing was changed"}
        _append_jsonl(self.log_path, record)
        return record
