"""Command line entry point: python -m triage {run,queue,approve,execute}.

`approve` and `execute` exist for a human at a terminal. The pipeline never
calls them.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .approval import ApprovalLedger, ApprovalQueue, DryRunExecutor, NotApproved
from .evaluate import load_labels, render_comparison, write_report
from .faults import FAULT_MODES
from .fixture import ReadOnlyFixture
from .model import PromptedModel, StubModel
from .orchestrator import RunConfig, load_alerts, new_run_id, run_batch
from .workers import STEPS

ROOT = Path(__file__).resolve().parent.parent
DATA = ROOT / "data"


def _rel(path: Path) -> str:
    """Report a path relative to the repo when possible, so reports carry no machine-specific absolute path."""
    p = Path(path).resolve()
    try:
        return p.relative_to(ROOT).as_posix()
    except ValueError:
        return p.name


def _faults(pairs: list[str]) -> dict[str, str]:
    out = {}
    for p in pairs:
        step, _, mode = p.partition("=")
        if step not in STEPS or mode not in FAULT_MODES:
            raise SystemExit(f"--fault must be step=mode with step in {sorted(STEPS)} and mode in {FAULT_MODES}")
        out[step] = mode
    return out


def _model(spec: str, timeout_s: float):
    if spec == "stub":
        return StubModel()
    if spec.startswith("ollama:"):
        from .backend_ollama import OllamaBackend
        name = spec.split(":", 1)[1]
        return PromptedModel(OllamaBackend(name, timeout_s=timeout_s), name=spec)
    raise SystemExit("--model must be 'stub' or 'ollama:<model>' (e.g. ollama:qwen3:14b)")


def cmd_run(args) -> int:
    alerts = load_alerts(args.data / "alerts.json")
    if args.alert:
        alerts = [a for a in alerts if a.alert_id in set(args.alert)]
    fx = ReadOnlyFixture.load(args.data / "fixture")
    config = RunConfig(worker_timeout_s=args.timeout, faults=_faults(args.fault))
    run_id = new_run_id() + (f"-{args.tag}" if args.tag else "")
    out = args.out / run_id
    model = _model(args.model, args.model_timeout)
    results = run_batch(alerts, fx, model, out, config, run_id)
    for r in results:
        if args.verbose:
            print(r.handoff_note, end="\n\n")
        else:
            print(f"{r.alert_id:4} {r.final_verdict:19} actions={len(r.actions)} overrides={len(r.overrides)}")
    labels_path = args.data / "labels.json"
    if labels_path.exists():
        meta = {"run_id": run_id, "model": model.name, "faults": config.faults, "timeout_s": args.timeout,
                "data": _rel(args.data)}
        m = write_report([r.to_dict() for r in results], load_labels(labels_path), out, meta)
        print(f"\nstrict accuracy {m['strict_accuracy']}  routed accuracy {m['routed_accuracy']}  "
              f"escalation recall {m['escalation_recall']}  missed malicious {m['missed_malicious']}")
    print(f"run written to {out}")
    return 0


def _run_dir(args) -> Path:
    if not (args.run / "approval_queue.jsonl").exists() and not (args.run / "results.jsonl").exists():
        raise SystemExit(f"{args.run} is not a run directory")
    return args.run


def cmd_queue(args) -> int:
    run = _run_dir(args)
    ledger = ApprovalLedger(run / "approval_ledger.jsonl")
    for e in ApprovalQueue(run / "approval_queue.jsonl").entries():
        d = ledger.decisions(e["action_id"])
        state = d[-1]["decision"] + " by " + d[-1]["approver"] if d else e["status"]
        print(f"{e['action_id']}  {e['alert_id']:4} {e['kind']:16} {e['target']:36} {state}")
    return 0


def cmd_approve(args) -> int:
    run = _run_dir(args)
    entry = ApprovalQueue(run / "approval_queue.jsonl").get(args.action)
    if entry is None:
        raise SystemExit(f"no proposed action {args.action}")
    try:
        record = ApprovalLedger(run / "approval_ledger.jsonl").record_decision(
            entry, args.approver, "rejected" if args.reject else "approved", args.note)
    except ValueError as exc:
        print(f"refused: {args.action}: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(entry, indent=2))
    print(f"recorded: {record['decision']} by {record['approver']}")
    return 0


def cmd_execute(args) -> int:
    run = _run_dir(args)
    ex = DryRunExecutor(ApprovalQueue(run / "approval_queue.jsonl"), ApprovalLedger(run / "approval_ledger.jsonl"),
                        run / "executed.jsonl")
    try:
        print(json.dumps(ex.execute(args.action), indent=2))
    except NotApproved as exc:
        print(f"refused: {exc}", file=sys.stderr)
        return 2
    return 0


def cmd_replay(args) -> int:
    from .replay import replay_run
    src = json.loads((args.run / "metrics.json").read_text())["meta"] if (args.run / "metrics.json").exists() else {}
    alerts = {a.alert_id: a for a in load_alerts(args.data / "alerts.json")}
    out = args.out / f"{args.run.name}-replay{('-' + args.tag) if args.tag else ''}"
    results = replay_run(args.run, alerts, out)
    labels_path = args.data / "labels.json"
    if labels_path.exists():
        meta = {**src, "run_id": out.name, "replay_of": args.run.name, "data": _rel(args.data)}
        m = write_report(results, load_labels(labels_path), out, meta)
        print(f"strict accuracy {m['strict_accuracy']}  routed accuracy {m['routed_accuracy']}  "
              f"escalation recall {m['escalation_recall']}  missed malicious {m['missed_malicious']}")
    print(f"replay written to {out}")
    return 0


def cmd_compare(args) -> int:
    runs = []
    for d in args.runs:
        m = json.loads((d / "metrics.json").read_text())
        runs.append((f"{m['meta'].get('model')} ({d.name[-24:]})", m))
    text = render_comparison(runs)
    if args.out:
        args.out.write_text(text)
    print(text)
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="python -m triage")
    sub = ap.add_subparsers(dest="cmd", required=True)

    run = sub.add_parser("run", help="triage the alert set and score it against the labels")
    run.add_argument("--data", type=Path, default=DATA)
    run.add_argument("--out", type=Path, default=ROOT / "runs")
    run.add_argument("--alert", action="append", default=[], help="only this alert id (repeatable)")
    run.add_argument("--fault", action="append", default=[], help="inject a worker fault: step=mode")
    run.add_argument("--timeout", type=float, default=2.0, help="per-worker deadline in seconds")
    run.add_argument("--model", default="stub", help="'stub' (default) or 'ollama:<model>', local only")
    run.add_argument("--model-timeout", type=float, default=180.0, help="per model call, seconds")
    run.add_argument("--tag", default="", help="suffix for the run directory name")
    run.add_argument("-v", "--verbose", action="store_true", help="print every handoff note")
    run.set_defaults(fn=cmd_run)

    for name, fn, helptext in (("queue", cmd_queue, "list proposed actions in a run"),
                               ("approve", cmd_approve, "record a HUMAN decision on a proposed action"),
                               ("execute", cmd_execute, "dry-run an approved action (refuses without approval)")):
        p = sub.add_parser(name, help=helptext)
        p.add_argument("--run", type=Path, required=True)
        if name != "queue":
            p.add_argument("--action", required=True)
        if name == "approve":
            p.add_argument("--approver", required=True, help="your name; agent identities are refused")
            p.add_argument("--reject", action="store_true")
            p.add_argument("--note", default="")
        p.set_defaults(fn=fn)

    rp = sub.add_parser("replay", help="re-apply the current policy to a recorded run (no model or worker calls)")
    rp.add_argument("run", type=Path)
    rp.add_argument("--data", type=Path, default=DATA)
    rp.add_argument("--out", type=Path, default=ROOT / "runs")
    rp.add_argument("--tag", default="")
    rp.set_defaults(fn=cmd_replay)

    cmp_ = sub.add_parser("compare", help="side-by-side metrics for two or more run directories")
    cmp_.add_argument("runs", type=Path, nargs="+")
    cmp_.add_argument("--out", type=Path)
    cmp_.set_defaults(fn=cmd_compare)

    args = ap.parse_args(argv)
    return args.fn(args)
