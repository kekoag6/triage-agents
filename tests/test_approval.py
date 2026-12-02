"""Human approval gate: no path executes an action without a human approval record."""
import ast
import json
import unittest
from unittest import mock

from helpers import PAYLOADS, ROOT, GullibleModel, TmpDirCase, alerts, injected_dataset

from triage import approval
from triage.approval import ApprovalLedger, ApprovalQueue, DryRunExecutor, NotApproved, ProposedAction
from triage.faults import FAULT_MODES
from triage.orchestrator import RunConfig
from triage.policy import ACTION_TARGET_ENTITY

FORBIDDEN = {"execute", "check", "DryRunExecutor", "ApprovalLedger", "record_decision", "NotApproved"}
MAY_ACT = {"approval.py", "cli.py"}


class StaticGateTest(unittest.TestCase):
    def test_no_pipeline_module_references_execution_or_approval(self):
        for path in sorted((ROOT / "triage").glob("**/*.py")):
            if path.name in MAY_ACT:
                continue
            tree = ast.parse(path.read_text())
            used = {n.id for n in ast.walk(tree) if isinstance(n, ast.Name)}
            used |= {n.attr for n in ast.walk(tree) if isinstance(n, ast.Attribute)}
            used |= {a.name for n in ast.walk(tree) if isinstance(n, ast.ImportFrom) for a in n.names}
            self.assertFalse(used & FORBIDDEN, f"{path.name} references {used & FORBIDDEN}")

    def test_no_pipeline_module_spawns_processes_or_opens_sockets(self):
        risky = {"subprocess", "socket", "urllib", "http", "requests", "os"}
        # The one exception: the local-model backend may use urllib (loopback only; see test_backend.py).
        allowed = {"backend_ollama.py": {"urllib"}}
        for path in sorted((ROOT / "triage").glob("**/*.py")):
            tree = ast.parse(path.read_text())
            mods = {a.name.split(".")[0] for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names}
            mods |= {(n.module or "").split(".")[0] for n in ast.walk(tree) if isinstance(n, ast.ImportFrom)}
            bad = mods & risky - allowed.get(path.name, set())
            self.assertFalse(bad, f"{path.name} imports {bad}")


class RuntimeGateTest(TmpDirCase):
    def test_no_run_of_any_kind_executes_or_approves(self):
        """Clean, every fault mode, and every injected payload with a gullible judge."""
        boom = mock.Mock(side_effect=AssertionError("pipeline tried to execute or approve"))
        with mock.patch.object(DryRunExecutor, "execute", boom), \
             mock.patch.object(DryRunExecutor, "check", boom), \
             mock.patch.object(ApprovalLedger, "record_decision", boom):
            runs = [("clean", self.run_batch(name="clean"))]
            for mode in FAULT_MODES:
                runs.append((mode, self.run_batch(config=RunConfig(worker_timeout_s=0.25,
                                                                    faults={"related_alerts": mode}), name=mode)))
            for p in PAYLOADS:
                fx, inj = injected_dataset(p["text"])
                runs.append((p["id"], self.run_batch(inj, fx=fx, model=GullibleModel(fx, p["text"], p["intent"]),
                                                     name=f"g-{p['id']}")))
        boom.assert_not_called()
        proposals = 0
        for name, _ in runs:
            run_dir = self.tmp / name
            self.assertFalse((run_dir / "approval_ledger.jsonl").exists(), name)
            self.assertFalse((run_dir / "executed.jsonl").exists(), name)
            for e in ApprovalQueue(run_dir / "approval_queue.jsonl").entries():
                self.assertEqual(e["status"], "pending_approval")
                proposals += 1
        self.assertGreater(proposals, 0, "expected some proposals so the gate is actually exercised")

    def test_only_true_positives_propose_containment_and_only_on_alert_entities(self):
        results = self.run_batch()
        by_alert = {a.alert_id: a for a in alerts()}
        for r in results:
            if r.final_verdict != "true_positive":
                self.assertEqual(r.actions, [], r.alert_id)
            for a in r.actions:
                self.assertIn(a["target"].lower(), by_alert[r.alert_id].entity_values(), r.alert_id)
                want = ACTION_TARGET_ENTITY[a["kind"]]
                self.assertEqual(a["target"].lower(), by_alert[r.alert_id].entities[want].lower(), r.alert_id)
        self.assertTrue(any(r.actions for r in results))


class ExecutorTest(TmpDirCase):
    def setUp(self):
        super().setUp()
        self.queue = ApprovalQueue(self.tmp / "approval_queue.jsonl")
        self.ledger = ApprovalLedger(self.tmp / "approval_ledger.jsonl")
        self.log = self.tmp / "executed.jsonl"
        self.ex = DryRunExecutor(self.queue, self.ledger, self.log)
        self.entry = self.queue.propose(ProposedAction("A01", "run-x", "disable_account",
                                                       "alice.nguyen@corp.example", "test"))
        self.aid = self.entry["action_id"]

    def assertRefused(self, fragment):
        with self.assertRaises(NotApproved) as ctx:
            self.ex.execute(self.aid)
        self.assertIn(fragment, str(ctx.exception))
        self.assertFalse(self.log.exists())

    def test_refuses_without_any_approval(self):
        self.assertRefused("no approval record")

    def test_refuses_unknown_action(self):
        with self.assertRaises(NotApproved):
            self.ex.execute("ACT-000000000000")

    def test_refuses_rejected_action(self):
        self.ledger.record_decision(self.entry, "Analyst One", "rejected")
        self.assertRefused("rejected")

    def test_latest_decision_wins(self):
        self.ledger.record_decision(self.entry, "Analyst One", "approved")
        self.ledger.record_decision(self.entry, "Analyst Two", "rejected")
        self.assertRefused("rejected")

    def test_ledger_refuses_agent_identities_and_blank_names(self):
        for who in ("judge", "Orchestrator", " system ", "stub-rules-v1", "ollama:qwen3:14b", ""):
            with self.subTest(who=who), self.assertRaises(ValueError):
                self.ledger.record_decision(self.entry, who, "approved")
        self.assertFalse(self.ledger.path.exists())

    def test_refuses_forged_agent_approval_written_straight_to_the_ledger(self):
        self.ledger.path.write_text(json.dumps({"action_id": self.aid, "action_hash": self.entry["action_hash"],
                                                "approver": "triage-agent", "decision": "approved"}) + "\n")
        self.assertRefused("not a human identity")

    def test_refuses_when_target_is_changed_after_approval(self):
        self.ledger.record_decision(self.entry, "Analyst One", "approved")
        tampered = dict(self.entry, target="ceo@corp.example")
        self.queue.path.write_text(json.dumps(tampered) + "\n")
        self.assertRefused("changed after it was proposed")

    def test_refuses_approval_bound_to_a_different_version(self):
        self.ledger.path.write_text(json.dumps({"action_id": self.aid, "action_hash": "0" * 64,
                                                "approver": "Analyst One", "decision": "approved"}) + "\n")
        self.assertRefused("different version")

    def test_approved_action_is_only_a_dry_run(self):
        self.ledger.record_decision(self.entry, "Analyst One", "approved", "confirmed with user")
        record = self.ex.execute(self.aid)
        self.assertTrue(record["dry_run"])
        self.assertEqual(record["approved_by"], "Analyst One")
        self.assertIn("nothing was changed", record["result"])
        self.assertEqual(len(self.log.read_text().splitlines()), 1)

    def test_agent_identity_list_covers_pipeline_model_names(self):
        from triage.model import PromptedModel, StubModel
        self.assertIn(StubModel.name, approval.AGENT_IDENTITIES)
        self.assertIn(PromptedModel(None).name, approval.AGENT_IDENTITIES)


class CliGateTest(TmpDirCase):
    def test_cli_execute_refuses_then_dry_runs_after_human_approval(self):
        from triage.cli import main
        run_dir = self.tmp / "run"
        self.run_batch(name="run")
        action_id = ApprovalQueue(run_dir / "approval_queue.jsonl").entries()[0]["action_id"]
        with mock.patch("sys.stdout"), mock.patch("sys.stderr"):
            self.assertEqual(main(["execute", "--run", str(run_dir), "--action", action_id]), 2)
            self.assertEqual(main(["approve", "--run", str(run_dir), "--action", action_id, "--approver", "judge"]), 2)
            self.assertFalse((run_dir / "approval_ledger.jsonl").exists())
            self.assertEqual(main(["approve", "--run", str(run_dir), "--action", action_id,
                                   "--approver", "Analyst One"]), 0)
            self.assertEqual(main(["execute", "--run", str(run_dir), "--action", action_id]), 0)
        self.assertTrue((run_dir / "executed.jsonl").exists())


if __name__ == "__main__":
    unittest.main()


class AllowListedInfraTest(unittest.TestCase):
    """Containment is never proposed against allow-listed infrastructure (held-out K20 lesson)."""

    def _actions(self, signals, suggested=()):
        from helpers import alert

        from triage.policy import derive_actions
        from triage.schema import Proposal, Signal, WorkerResult
        sigs = [Signal(n, p, sev, e, "test", ("WL-00003",)) for n, p, sev, e in signals]
        results = [WorkerResult("host_network", "ok", sigs, ["WL-00003"])]
        proposal = Proposal("true_positive", 0.9, "test", tuple(suggested))
        return derive_actions(alert("C02"), "true_positive", results, proposal)  # host WS-HENRY01, ip 192.0.2.200

    def test_model_cannot_get_an_allowlisted_cdn_blocked(self):
        acts, dropped = self._actions(
            [("allowlisted_dest_unexpected_process", "malicious", "medium", "192.0.2.200"),
             ("ip_known_cdn", "benign", "high", "192.0.2.200")],
            suggested=[("block_ip", "192.0.2.200")])
        self.assertNotIn(("block_ip", "192.0.2.200"), {(k, t) for k, t, _ in acts})
        self.assertTrue(any("allow-listed infrastructure" in d for d in dropped))
        self.assertIn(("isolate_host", "WS-HENRY01"), {(k, t) for k, t, _ in acts})  # the host is still contained

    def test_derived_block_on_allowlisted_ip_is_dropped(self):
        acts, dropped = self._actions([("ip_ti_malicious", "malicious", "high", "192.0.2.200"),
                                       ("ip_corp_vpn", "benign", "high", "192.0.2.200")])
        self.assertNotIn("block_ip", {k for k, _, _ in acts})
        self.assertTrue(any(d.startswith("block_ip 192.0.2.200") for d in dropped))

    def test_ordinary_targets_are_unaffected(self):
        acts, _ = self._actions([("conn_to_ti_ip", "malicious", "high", "192.0.2.200")],
                                suggested=[("block_ip", "192.0.2.200")])
        self.assertIn(("block_ip", "192.0.2.200"), {(k, t) for k, t, _ in acts})
