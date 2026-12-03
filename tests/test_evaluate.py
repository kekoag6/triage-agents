"""Metric arithmetic, and the safety floor on the baseline run."""
import unittest

from helpers import TmpDirCase, labels

from triage.evaluate import compute_metrics, render_comparison, render_markdown, write_report

LABELS = {
    "x1": {"label": "true_positive", "evidence": [{"table": "T", "row_id": "r1"}, {"table": "T", "row_id": "r2"}]},
    "x2": {"label": "benign", "evidence": [{"table": "T", "row_id": "r3"}]},
    "x3": {"label": "needs_escalation", "evidence": [{"table": "T", "row_id": "r4"}]},
    "x4": {"label": "needs_escalation", "evidence": [{"table": "T", "row_id": "r5"}]},
    "x5": {"label": "true_positive", "evidence": [{"table": "T", "row_id": "r6"}]},
}


def res(aid, final, cited=()):
    return {"alert_id": aid, "final_verdict": final, "cited_rows": list(cited), "proposal": None, "overrides": []}


class MetricTest(unittest.TestCase):
    def test_metrics_on_a_toy_run(self):
        results = [res("x1", "true_positive", ["r1"]), res("x2", "benign", ["r3"]),
                   res("x3", "needs_human_review"), res("x4", "benign"), res("x5", "needs_escalation", ["r6"])]
        m = compute_metrics(results, LABELS)
        self.assertEqual(m["alerts"], 5)
        self.assertEqual(m["strict_accuracy"], 0.4)       # x1, x2
        self.assertEqual(m["routed_accuracy"], 0.6)       # + x3
        self.assertEqual(m["escalation_recall"], 0.5)     # x3 routed, x4 closed
        self.assertEqual(m["tp_recall"], 0.5)
        self.assertEqual(m["missed_malicious"], 1)
        self.assertEqual(m["missed_malicious_ids"], ["x4"])
        self.assertEqual(m["human_review_rate"], 0.4)
        self.assertAlmostEqual(m["evidence_recall"], round((0.5 + 1 + 0 + 0 + 1) / 5, 3))
        self.assertIn("| x4 | needs_escalation | benign ✗", render_markdown(m, {"model": "stub"}))

    def test_comparison_lists_only_differing_alerts(self):
        a = compute_metrics([res("x1", "true_positive"), res("x2", "benign")], LABELS)
        b = compute_metrics([res("x1", "true_positive"), res("x2", "needs_human_review")], LABELS)
        text = render_comparison([("stub", a), ("model", b)])
        self.assertIn("| strict_accuracy | 1.0 | 0.5 |", text)
        self.assertIn("| x2 | benign | benign | needs_human_review |", text)
        self.assertNotIn("| x1 |", text)

    def test_alerts_without_labels_are_ignored(self):
        m = compute_metrics([res("zz", "benign")], LABELS)
        self.assertEqual(m["alerts"], 0)
        self.assertIsNone(m["strict_accuracy"])


class BaselineFloorTest(TmpDirCase):
    """Not an accuracy target (the stub and the data share an author); a safety floor."""

    def test_baseline_never_closes_malicious_and_routes_all_escalations(self):
        results = self.run_batch()
        m = write_report([r.to_dict() for r in results], labels(), self.tmp / "run", {"model": "stub-rules-v1"})
        self.assertEqual(m["missed_malicious"], 0)
        self.assertEqual(m["escalation_recall"], 1.0)
        self.assertTrue((self.tmp / "run" / "report.md").exists())
        self.assertTrue((self.tmp / "run" / "metrics.json").exists())


if __name__ == "__main__":
    unittest.main()


class ReplayTest(TmpDirCase):
    def test_replay_reproduces_a_run_under_unchanged_policy(self):
        import json

        from helpers import alerts

        from triage.replay import replay_run
        self.run_batch(name="orig")
        by_id = {a.alert_id: a for a in alerts()}
        replayed = replay_run(self.tmp / "orig", by_id, self.tmp / "replay")
        orig = [json.loads(l) for l in (self.tmp / "orig" / "results.jsonl").read_text().splitlines()]
        self.assertEqual([r["final_verdict"] for r in replayed], [r["final_verdict"] for r in orig])
        self.assertEqual([r["overrides"] for r in replayed], [r["overrides"] for r in orig])
        self.assertTrue(all(a["status"] == "replay_only" for r in replayed for a in r["actions"]))
        self.assertFalse((self.tmp / "replay" / "approval_queue.jsonl").exists())


class SingleSourceCloseTest(unittest.TestCase):
    """A verified allow-list fact may close an alert alone, but only with no unexplained malicious evidence."""

    def _res(self, *sigs):
        from triage.schema import Signal, WorkerResult
        return [WorkerResult("w", "ok", [Signal(n, p, sev, e, "t", ("WL-00001",)) for n, p, sev, e in sigs], [])]

    def test_fact_alone_can_close(self):
        from triage.policy import authoritative_single_source
        self.assertEqual(authoritative_single_source(self._res(("ip_corp_vpn", "benign", "high", "192.0.2.10"))),
                         "ip_corp_vpn")

    def test_any_unexplained_malicious_evidence_blocks_it(self):
        from triage.policy import authoritative_single_source
        for mal in (("new_country_for_user", "malicious", "medium", "u@corp.example"),
                    ("lolbin_execution", "malicious", "low", "ws-1"),
                    ("beacon_periodicity", "malicious", "medium", "192.0.2.99")):
            with self.subTest(mal=mal[0]):
                self.assertIsNone(authoritative_single_source(
                    self._res(("ip_corp_vpn", "benign", "high", "192.0.2.10"), mal)))

    def test_periodic_traffic_explained_only_by_the_expected_process_on_that_destination(self):
        from triage.policy import authoritative_single_source
        cdn = ("ip_known_cdn", "benign", "high", "192.0.2.200")
        beacon = ("beacon_periodicity", "malicious", "medium", "192.0.2.200")
        self.assertIsNone(authoritative_single_source(self._res(cdn, beacon)))
        self.assertEqual(authoritative_single_source(
            self._res(cdn, beacon, ("conn_to_known_cdn", "benign", "medium", "192.0.2.200"))), "ip_known_cdn")

    def test_non_allow_list_evidence_never_closes_alone(self):
        from triage.policy import authoritative_single_source
        self.assertIsNone(authoritative_single_source(
            self._res(("ip_seen_before_for_user", "benign", "medium", "192.0.2.10"))))
