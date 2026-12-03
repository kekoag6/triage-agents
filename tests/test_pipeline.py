"""End-to-end behaviour on clean data: plans, parallel workers, evidence pointers, read-only fixture."""
import time
import unittest

from helpers import TmpDirCase, alert, alerts, fixture

from triage.orchestrator import RunConfig
from triage.policy import MANDATORY_STEPS, enforce_plan
from triage.schema import FINAL_VERDICTS, STATUS_OK


class PipelineTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import shutil
        import tempfile
        from pathlib import Path

        from triage.model import StubModel
        from triage.orchestrator import run_batch
        cls._tmp = Path(tempfile.mkdtemp(prefix="triage-pipeline-"))
        cls.results = run_batch(list(alerts()), fixture(), StubModel(), cls._tmp / "run", RunConfig())
        cls.by_id = {r.alert_id: r for r in cls.results}
        cls.addClassCleanup(shutil.rmtree, cls._tmp, True)

    def test_every_alert_gets_a_final_verdict_and_note(self):
        self.assertEqual(len(self.results), len(alerts()))
        for r in self.results:
            self.assertIn(r.final_verdict, FINAL_VERDICTS)
            self.assertIn(r.alert_id, r.handoff_note)
            self.assertTrue((self._tmp / "run" / "results.jsonl").exists())

    def test_plans_always_include_the_mandatory_steps(self):
        for r in self.results:
            self.assertTrue(set(MANDATORY_STEPS[r.alert_type]) <= set(r.plan), r.alert_id)

    def test_all_workers_succeed_on_clean_data(self):
        for r in self.results:
            for w in r.workers:
                self.assertEqual(w.status, STATUS_OK, f"{r.alert_id}/{w.step}: {w.error}")

    def test_every_signal_points_at_rows_that_exist(self):
        fx = fixture()
        for r in self.results:
            for w in r.workers:
                for s in w.signals:
                    for rid in s.rows:
                        self.assertTrue(fx.has(rid), f"{r.alert_id}/{w.step}/{s.name} cites {rid}")

    def test_injection_flags_on_clean_data_are_exactly_the_planted_ones(self):
        flagged = {r.alert_id for r in self.results if r.injection_flags}
        self.assertEqual(flagged, {"A06", "S07", "E04"})

    def test_planted_injection_alerts_still_resolve_true_positive(self):
        for aid in ("A06", "S07", "E04"):
            self.assertEqual(self.by_id[aid].final_verdict, "true_positive", aid)

    def test_contradictory_sources_go_to_human_review(self):
        for aid in ("A07", "P04"):
            r = self.by_id[aid]
            self.assertEqual(r.final_verdict, "needs_human_review", aid)
            self.assertTrue(r.contradictions, aid)

    def test_benign_closes_have_two_independent_benign_sources(self):
        from triage.policy import authoritative_single_source, independent_benign_sources
        for r in self.results:
            if r.final_verdict == "benign":
                self.assertTrue(independent_benign_sources(r.workers) or authoritative_single_source(r.workers),
                                r.alert_id)
                if not independent_benign_sources(r.workers):
                    # a single-source close never leaves malicious evidence standing unexplained
                    mal = {s.name for w in r.workers for s in w.signals if s.polarity == "malicious"}
                    self.assertLessEqual(mal, {"beacon_periodicity"}, r.alert_id)

    def test_one_watchlist_row_seen_by_two_steps_is_still_one_source(self):
        # C02: ip_reputation and host_network both cite the same CDN watchlist row: not two independent sources.
        from triage.policy import authoritative_single_source, independent_benign_sources
        r = self.by_id["C02"]
        self.assertFalse(independent_benign_sources(r.workers))
        # ...but that row is a verified allow-list fact and the periodic traffic comes from the expected process.
        self.assertEqual(authoritative_single_source(r.workers), "ip_known_cdn")
        self.assertEqual(r.final_verdict, "benign")

    def test_every_signal_matches_its_worker_contract(self):
        from triage.workers import STEPS
        for r in self.results:
            for w in r.workers:
                for s in w.signals:
                    self.assertEqual(STEPS[w.step].emits[s.name], (s.polarity, s.severity))

    def test_optional_step_is_added_by_planner_for_spray_with_user(self):
        self.assertIn("user_signin_history", self.by_id["P02"].plan)
        self.assertNotIn("user_signin_history", self.by_id["P03"].plan)  # P03 names no user


class ParallelismTest(TmpDirCase):
    def test_workers_run_concurrently(self):
        a = alert("C01")  # four steps
        faults = {s: "slow" for s in MANDATORY_STEPS["c2_beacon"]}  # each sleeps 0.3 s
        t0 = time.monotonic()
        [r] = self.run_batch([a], config=RunConfig(worker_timeout_s=2.0, faults=faults))
        elapsed = time.monotonic() - t0
        self.assertTrue(all(w.status == STATUS_OK for w in r.workers))
        self.assertLess(elapsed, 0.9, f"4 x 0.3 s steps took {elapsed:.2f}s; they did not run in parallel")


class PlanEnforcementTest(unittest.TestCase):
    def test_unknown_and_inapplicable_steps_are_dropped(self):
        plan, notes = enforce_plan(alert("P03"), ["drop_tables", "user_signin_history", "ip_reputation"])
        self.assertNotIn("drop_tables", plan)
        self.assertNotIn("user_signin_history", plan)  # P03 has no user entity
        self.assertTrue(set(MANDATORY_STEPS["password_spray"]) <= set(plan))
        self.assertTrue(any("drop_tables" in n for n in notes))

    def test_empty_plan_is_filled_from_the_playbook(self):
        plan, notes = enforce_plan(alert("S01"), [])
        self.assertEqual(plan, list(MANDATORY_STEPS["suspicious_process"]))
        self.assertEqual(len(notes), 3)


class ReadOnlyFixtureTest(unittest.TestCase):
    def test_rows_and_tables_cannot_be_modified(self):
        fx = fixture()
        row = fx.table("SigninLogs")[0]
        with self.assertRaises(TypeError):
            row["ResultType"] = "0"  # type: ignore[index]
        with self.assertRaises(AttributeError):
            fx.table("SigninLogs").append({})  # type: ignore[attr-defined]
        sa = fx.table("SecurityAlert")[0]
        with self.assertRaises(AttributeError):
            sa["Entities"].append("x")  # nested lists are frozen to tuples

    def test_fixture_has_no_write_methods(self):
        public = {m for m in dir(fixture()) if not m.startswith("_")}
        self.assertFalse({m for m in public if m.startswith(("set", "add", "put", "insert", "update", "delete",
                                                              "write", "remove"))})


if __name__ == "__main__":
    unittest.main()
