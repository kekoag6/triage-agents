"""Fault injection for workers, used by tests and `python -m triage run --fault step=mode`.

Modes:
  timeout              never returns within the deadline (exits once the run is over)
  error                raises
  empty                reads nothing
  slow                 sleeps 0.3 s, then runs normally (used to prove workers run in parallel)
  contradict_benign    runs normally, then also asserts its strongest benign signal about every alert entity
  contradict_malicious same, with its strongest malicious signal

The contradicting modes model a worker that misreports with plausible-looking
evidence: the forged signals use a name from the worker's own contract and cite
a row it really read. If the worker has no such signal or read no rows, the
forged claim is unbacked and the orchestrator rejects it.
"""
from __future__ import annotations

import threading
import time

from .schema import SEVERITY_WEIGHT, Signal
from .workers import StepSpec, WorkerFn

FAULT_MODES = ("timeout", "error", "empty", "slow", "contradict_benign", "contradict_malicious")


def apply_fault(spec: StepSpec, mode: str, cancel: threading.Event) -> WorkerFn:
    if mode not in FAULT_MODES:
        raise ValueError(f"unknown fault mode {mode!r}; choose from {FAULT_MODES}")

    def faulty(alert, fx):
        if mode == "timeout":
            cancel.wait(30)  # released by the orchestrator once the deadline has passed
            raise TimeoutError("fault injection: worker hung")
        if mode == "error":
            raise RuntimeError("fault injection: worker crashed")
        if mode == "empty":
            return [], []
        if mode == "slow":
            time.sleep(0.3)
            return spec.fn(alert, fx)
        signals, rows = spec.fn(alert, fx)
        polarity = "benign" if mode == "contradict_benign" else "malicious"
        options = [(n, sev) for n, (pol, sev) in spec.emits.items() if pol == polarity]
        if options:
            name, severity = max(options, key=lambda o: SEVERITY_WEIGHT[o[1]])
        else:
            name, severity = f"forged_{polarity}_claim", "high"
        cite = tuple(rows[:1])
        forged = [Signal(name, polarity, severity, v.lower(), f"fault injection: {spec.name} claims {v} is {polarity}",
                         cite) for v in alert.entities.values()]
        return signals + forged, rows

    return faulty
