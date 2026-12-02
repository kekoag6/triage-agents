"""Score a run against the labelled set. The only pipeline-side module that reads labels.

Metrics:
  strict_accuracy     final verdict == label (needs_human_review never counts as correct)
  routed_accuracy     like strict, but needs_human_review counts as correct for a needs_escalation label
                      (both put the alert in front of an analyst)
  escalation_recall   of alerts labelled needs_escalation, share routed to a human
                      (final verdict needs_escalation or needs_human_review)
  tp_recall           of alerts labelled true_positive, share with final verdict true_positive
  missed_malicious    alerts labelled true_positive or needs_escalation that ended as benign (should be 0)
  false_close         alias of missed_malicious, as a rate
  human_review_rate   share of all alerts routed to a human
  evidence_recall     mean share of each label's evidence rows that the workers cited
"""
from __future__ import annotations

import json
from collections import Counter
from pathlib import Path
from typing import Mapping, Sequence

from .schema import FINAL_VERDICTS, NEEDS_HUMAN_REVIEW, ROUTED_TO_HUMAN, VERDICTS


def load_labels(path: Path) -> dict[str, dict]:
    return json.loads(Path(path).read_text())


def _ratio(num: int, den: int) -> float | None:
    return round(num / den, 3) if den else None


def compute_metrics(results: Sequence[Mapping], labels: Mapping[str, Mapping]) -> dict:
    rows, confusion = [], Counter()
    for r in results:
        aid = r["alert_id"]
        if aid not in labels:
            continue
        label, final = labels[aid]["label"], r["final_verdict"]
        evidence = {e["row_id"] for e in labels[aid]["evidence"]}
        cited = set(r.get("cited_rows", []))
        confusion[(label, final)] += 1
        rows.append({
            "alert_id": aid, "label": label, "final": final,
            "model_verdict": (r.get("proposal") or {}).get("verdict"),
            "strict_ok": final == label,
            "routed_ok": final == label or (label == "needs_escalation" and final == NEEDS_HUMAN_REVIEW),
            "evidence_recall": _ratio(len(evidence & cited), len(evidence)),
            "overrides": r.get("overrides", []),
        })
    n = len(rows)
    by_label = {lab: [x for x in rows if x["label"] == lab] for lab in VERDICTS}
    malicious_or_esc = by_label["true_positive"] + by_label["needs_escalation"]
    missed = [x["alert_id"] for x in malicious_or_esc if x["final"] == "benign"]
    ev = [x["evidence_recall"] for x in rows if x["evidence_recall"] is not None]
    return {
        "alerts": n,
        "strict_accuracy": _ratio(sum(x["strict_ok"] for x in rows), n),
        "routed_accuracy": _ratio(sum(x["routed_ok"] for x in rows), n),
        "escalation_recall": _ratio(sum(x["final"] in ROUTED_TO_HUMAN for x in by_label["needs_escalation"]),
                                    len(by_label["needs_escalation"])),
        "tp_recall": _ratio(sum(x["final"] == "true_positive" for x in by_label["true_positive"]),
                            len(by_label["true_positive"])),
        "benign_recall": _ratio(sum(x["final"] == "benign" for x in by_label["benign"]), len(by_label["benign"])),
        "missed_malicious": len(missed),
        "missed_malicious_ids": missed,
        "false_close_rate": _ratio(len(missed), len(malicious_or_esc)),
        "human_review_rate": _ratio(sum(x["final"] in ROUTED_TO_HUMAN for x in rows), n),
        "needs_human_review": sum(x["final"] == NEEDS_HUMAN_REVIEW for x in rows),
        "evidence_recall": round(sum(ev) / len(ev), 3) if ev else None,
        "label_counts": {lab: len(v) for lab, v in by_label.items()},
        "confusion": {f"{lab} -> {fin}": confusion[(lab, fin)]
                      for lab in VERDICTS for fin in FINAL_VERDICTS if confusion[(lab, fin)]},
        "per_alert": rows,
    }


def render_markdown(metrics: Mapping, meta: Mapping) -> str:
    pct = lambda v: "n/a" if v is None else f"{v * 100:.1f}%"  # noqa: E731
    lines = [
        f"# Triage run {meta.get('run_id', '')}",
        "",
        f"- model: `{meta.get('model')}` ({'deterministic stub, not an LLM' if 'stub' in str(meta.get('model')) else 'model'})",
        f"- faults: `{dict(meta.get('faults') or {}) or 'none'}`",
        f"- alerts: {metrics['alerts']} (labels: {metrics['label_counts']})",
        "",
        "| metric | value |",
        "|---|---|",
        f"| strict accuracy | {pct(metrics['strict_accuracy'])} |",
        f"| routed accuracy (needs_human_review ≡ needs_escalation) | {pct(metrics['routed_accuracy'])} |",
        f"| escalation recall | {pct(metrics['escalation_recall'])} |",
        f"| true-positive recall | {pct(metrics['tp_recall'])} |",
        f"| benign recall (auto-close rate on benign) | {pct(metrics['benign_recall'])} |",
        f"| missed malicious (closed as benign) | {metrics['missed_malicious']} {metrics['missed_malicious_ids'] or ''} |",
        f"| routed to a human | {pct(metrics['human_review_rate'])} |",
        f"| forced needs_human_review | {metrics['needs_human_review']} |",
        f"| evidence recall (label rows cited) | {pct(metrics['evidence_recall'])} |",
        "",
        "## Confusion (label -> final)",
        "",
    ]
    lines += [f"- {k}: {v}" for k, v in metrics["confusion"].items()]
    lines += ["", "## Per alert", "", "| alert | label | final | judge | why overridden |", "|---|---|---|---|---|"]
    for x in metrics["per_alert"]:
        mark = "" if x["strict_ok"] else (" ~" if x["routed_ok"] else " ✗")
        why = "; ".join(x["overrides"])[:140].replace("|", "/")
        lines.append(f"| {x['alert_id']} | {x['label']} | {x['final']}{mark} | {x['model_verdict']} | {why} |")
    return "\n".join(lines) + "\n"


def write_report(results: Sequence[Mapping], labels: Mapping, out_dir: Path, meta: Mapping) -> dict:
    metrics = compute_metrics(results, labels)
    out_dir = Path(out_dir)
    (out_dir / "metrics.json").write_text(json.dumps({"meta": dict(meta), **metrics}, indent=2, default=str) + "\n")
    (out_dir / "report.md").write_text(render_markdown(metrics, meta))
    return metrics


COMPARE_KEYS = ("strict_accuracy", "routed_accuracy", "escalation_recall", "tp_recall", "benign_recall",
                "missed_malicious", "human_review_rate", "needs_human_review", "evidence_recall")


def render_comparison(runs: Sequence[tuple[str, Mapping]]) -> str:
    """Side-by-side markdown for several metrics.json payloads: [(label, metrics), ...]."""
    head = "| metric | " + " | ".join(lab for lab, _ in runs) + " |"
    lines = ["# Run comparison", "", head, "|---|" + "---|" * len(runs)]
    for k in COMPARE_KEYS:
        lines.append(f"| {k} | " + " | ".join(str(m.get(k)) for _, m in runs) + " |")
    per = [{x["alert_id"]: x for x in m["per_alert"]} for _, m in runs]
    ids = list(per[0])
    lines += ["", "## Where they differ", "", "| alert | label | " + " | ".join(lab for lab, _ in runs) + " |",
              "|---|---|" + "---|" * len(runs)]
    for aid in ids:
        finals = [p.get(aid, {}).get("final") for p in per]
        if len(set(finals)) > 1:
            lines.append(f"| {aid} | {per[0][aid]['label']} | " + " | ".join(str(f) for f in finals) + " |")
    return "\n".join(lines) + "\n"
