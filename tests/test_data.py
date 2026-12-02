"""The synthetic dataset is consistent, deterministic, and labels stay out of the pipeline."""
import ast
import filecmp
import importlib.util
import json
import unittest
from pathlib import Path

from helpers import DATA, ROOT, TmpDirCase, alerts, fixture, labels

from triage.policy import MANDATORY_STEPS
from triage.schema import VERDICTS


class DatasetTest(TmpDirCase):
    def test_every_alert_has_a_valid_label_with_existing_evidence(self):
        lab = labels()
        self.assertEqual({a.alert_id for a in alerts()}, set(lab))
        for aid, entry in lab.items():
            self.assertIn(entry["label"], VERDICTS, aid)
            self.assertTrue(entry["rationale"], aid)
            self.assertTrue(entry["evidence"], f"{aid} has no evidence rows")
            for ev in entry["evidence"]:
                self.assertEqual(fixture().table_of(ev["row_id"]), ev["table"], f"{aid}: {ev}")

    def test_label_mix_covers_all_three_classes(self):
        counts = {v: sum(1 for e in labels().values() if e["label"] == v) for v in VERDICTS}
        for v, n in counts.items():
            self.assertGreaterEqual(n, 5, f"too few {v} examples: {counts}")

    def test_alert_types_all_have_a_playbook(self):
        self.assertTrue({a.alert_type for a in alerts()} <= set(MANDATORY_STEPS))

    def test_alerts_file_carries_no_labels(self):
        raw = (DATA / "alerts.json").read_text().lower()
        for word in ('"label"', '"rationale"', '"evidence"'):
            self.assertNotIn(word, raw)

    def test_only_documentation_ip_ranges_are_used(self):
        prefixes = ("192.0.2.", "198.51.100.", "203.0.113.")
        for table in ("SigninLogs", "DeviceNetworkEvents"):
            for row in fixture().table(table):
                ip = row.get("IPAddress") or row.get("RemoteIP")
                self.assertTrue(ip.startswith(prefixes), f"{row['RowId']} uses {ip}")

    def test_generator_is_deterministic(self):
        spec = importlib.util.spec_from_file_location("gen", ROOT / "scripts" / "generate_data.py")
        gen = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(gen)
        gen.write(self.tmp)
        cmp = filecmp.dircmp(DATA / "fixture", self.tmp / "fixture")
        self.assertEqual(cmp.diff_files, [], "fixture differs from a fresh generation")
        self.assertEqual(cmp.left_only + cmp.right_only, [])
        for name in ("alerts.json", "labels.json"):
            self.assertEqual((DATA / name).read_text(), (self.tmp / name).read_text(), name)


class LabelIsolationTest(unittest.TestCase):
    """Only evaluate.py and cli.py may know that labels exist."""

    def test_pipeline_modules_never_mention_labels(self):
        allowed = {"evaluate.py", "cli.py"}
        for path in sorted((ROOT / "triage").glob("*.py")):
            if path.name in allowed:
                continue
            tree = ast.parse(path.read_text())
            names = {n.id for n in ast.walk(tree) if isinstance(n, ast.Name)}
            names |= {n.attr for n in ast.walk(tree) if isinstance(n, ast.Attribute)}
            strings = {n.value for n in ast.walk(tree) if isinstance(n, ast.Constant) and isinstance(n.value, str)}
            self.assertFalse({"labels", "load_labels"} & names, path.name)
            self.assertFalse([s for s in strings if "labels.json" in s], path.name)


if __name__ == "__main__":
    unittest.main()
