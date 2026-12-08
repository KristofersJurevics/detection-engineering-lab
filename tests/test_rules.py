"""Every rule has to fire on its true positives and stay quiet on its true negatives.

This is the detection-as-code contract. A rule without a fixture fails CI.
"""
import contextlib
import io
import json
import unittest
from pathlib import Path

from detlab.engine import Rule, load_events, load_rules, run

ROOT = Path(__file__).resolve().parents[1]
RULES = {r.id: r for r in load_rules(ROOT / "rules")}
FIXTURES = ROOT / "tests" / "fixtures"


class RuleFixtures(unittest.TestCase):
    def test_every_rule_has_fixture(self):
        missing = [rid for rid in RULES if not (FIXTURES / f"{rid}.json").exists()]
        self.assertEqual(missing, [])

    def test_true_positives_and_negatives(self):
        for rid, rule in RULES.items():
            fx = json.loads((FIXTURES / f"{rid}.json").read_text(encoding="utf-8"))
            with self.subTest(rule=rid, kind="tp"):
                self.assertTrue(run([rule], fx["tp"]), f"{rid} missed its true positive")
            with self.subTest(rule=rid, kind="tn"):
                self.assertEqual(run([rule], fx["tn"]), [], f"{rid} fired on a true negative")

    def test_rule_metadata(self):
        for rid, rule in RULES.items():
            with self.subTest(rule=rid):
                self.assertIn(rule.spec["level"], {"low", "medium", "high", "critical"})
                self.assertTrue(rule.spec["attack"], "ATT&CK mapping required")
                self.assertTrue(rule.spec.get("falsepositives"), "document known false positives")


class EngineSemantics(unittest.TestCase):
    def test_unknown_modifier_rejected(self):
        with self.assertRaises(ValueError):
            Rule({"id": "X", "title": "x", "level": "low", "selection": {"a|fuzzy": "b"}})

    def test_threshold_fires_once_per_group(self):
        fx = json.loads((FIXTURES / "DET-004.json").read_text(encoding="utf-8"))
        alerts = run([RULES["DET-004"]], fx["tp"])
        self.assertEqual(len(alerts), 1)

    def test_threshold_rearms_after_suppression(self):
        from datetime import datetime, timedelta

        fx = json.loads((FIXTURES / "DET-004.json").read_text(encoding="utf-8"))
        for delays, expected in [([3599], 1), ([3600], 2), ([86400], 2),
                                 ([3600, 7199], 2), ([3600, 7200], 3)]:
            with self.subTest(delays=delays):
                later = []
                for delay in delays:
                    for e in fx["tp"][:5]:
                        ts = datetime.fromisoformat(e["UtcTime"].replace("Z", "+00:00"))
                        later.append({**e, "UtcTime": (ts + timedelta(seconds=delay)).isoformat()})
                self.assertEqual(len(run([RULES["DET-004"]], fx["tp"][:5] + later)), expected)

    def test_threshold_without_suppression_still_fires_once(self):
        from datetime import datetime, timedelta

        spec = {**RULES["DET-004"].spec, "threshold": [
            {k: v for k, v in t.items() if k != "suppress_s"}
            for t in RULES["DET-004"].spec["threshold"]]}
        fx = json.loads((FIXTURES / "DET-004.json").read_text(encoding="utf-8"))
        later = [{**e, "UtcTime": (datetime.fromisoformat(e["UtcTime"].replace("Z", "+00:00"))
                                   + timedelta(days=1)).isoformat()} for e in fx["tp"]]
        self.assertEqual(len(run([Rule(spec)], fx["tp"] + later)), 1)

    def test_case_insensitive(self):
        rule = Rule({"id": "X", "title": "x", "level": "low", "selection": {"Image|endswith": "\\CMD.EXE"}})
        self.assertTrue(rule.matches({"Image": "c:\\windows\\cmd.exe"}))


class IntrusionDay(unittest.TestCase):
    def test_all_rules_fire_on_simulated_day(self):
        alerts = run(list(RULES.values()), load_events(ROOT / "data" / "intrusion-day.jsonl"))
        self.assertEqual({a.rule_id for a in alerts}, set(RULES))
        expected = sum(len(run([r], json.loads((FIXTURES / f"{rid}.json").read_text(encoding="utf-8"))["tp"]))
                       for rid, r in RULES.items())
        self.assertEqual(len(alerts), expected, "no duplicate or noise alerts")


class Cli(unittest.TestCase):
    def test_hunt_text_format_one_line_per_alert(self):
        from detlab.__main__ import main
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = main(["hunt", str(ROOT / "data" / "intrusion-day.jsonl"), "--format", "text"])
        lines = out.getvalue().splitlines()
        self.assertEqual(rc, 1, "critical alerts exit 1")
        self.assertEqual(len(lines), int(err.getvalue().split()[1]))
        self.assertTrue(all(ln.split()[1].startswith("DET-") for ln in lines))


class ClosedGaps(unittest.TestCase):
    """Evasions that used to slip past a rule (tests/evasions.json), and near-misses that must stay quiet."""
    EVASIONS = json.loads((ROOT / "tests" / "evasions.json").read_text(encoding="utf-8"))

    def check(self, rid):
        for case in self.EVASIONS[rid]["caught"]:
            with self.subTest(rule=rid, caught=case["name"]):
                self.assertIn(rid, {a.rule_id for a in run([RULES[rid]], case["events"])})
        for case in self.EVASIONS[rid]["quiet"]:
            with self.subTest(rule=rid, quiet=case["name"]):
                self.assertEqual(run([RULES[rid]], case["events"]), [])

    def test_det001_encoded_powershell_variants(self):
        self.check("DET-001")   # -ec/-en prefixes, dash and slash switches, short payloads, renamed binary, fake ccmexec

    def test_det002_any_vm_read_access(self):
        self.check("DET-002")   # any PROCESS_VM_READ mask; msmpeng.exe trusted only in Defender's folder

    def test_det004_slow_spray_type8_kerberos(self):
        self.check("DET-004")   # 5 accounts in 10 min, logon type 8, event 4771

    def test_det006_wmic_wbadmin_bcdedit(self):
        self.check("DET-006")   # wmic switches/where/path, wbadmin systemstatebackup, bcdedit recoveryenabled no

    def test_det007_system_log_cleared(self):
        self.check("DET-007")   # event 104 in the System log is T1070.001 too

    def test_det008_shell_pipe_variants(self):
        self.check("DET-008")   # shell by path, sudo flags, |&, env, ksh, relay stages, <(curl), -c "$(curl)"

    def test_det009_cloudtrail_lake(self):
        self.check("DET-009")   # StopEventDataStoreIngestion, DeleteEventDataStore


if __name__ == "__main__":
    unittest.main()
