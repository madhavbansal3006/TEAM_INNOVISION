"""Freeze, locked-test safeguards and summaries. Locked data is never opened."""
import importlib.util
import json
import os
import tempfile
import unittest
from unittest import mock

from circuit_ids.freeze import FIXED, FOLDERS, FREEZE, snapshot, verify_freeze
from circuit_ids.records import LeakageError
from circuit_ids.summary import poisson_upper_95, summarise_attacks, summarise_normal

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
HOUR = 3600 * 10**6


def load_script(name):
    spec = importlib.util.spec_from_file_location(name, os.path.join(ROOT, "scripts",
                                                                     name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class FreezeTests(unittest.TestCase):
    """Works in a temporary folder that has no datasets at all."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = tmp.name
        for path in FIXED + [f"{d}/a.py" for d in FOLDERS]:
            self.write(path, "original")

    def write(self, rel, text):
        path = os.path.join(self.root, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as fh:
            fh.write(text)

    def freeze(self):
        self.write(FREEZE, json.dumps({"files": snapshot(self.root)}))

    def test_missing_freeze_stops(self):
        with self.assertRaisesRegex(LeakageError, "not frozen"):
            verify_freeze(self.root)

    def test_unchanged_passes_and_any_change_stops(self):
        self.freeze()
        self.assertEqual(len(verify_freeze(self.root)), len(FIXED) + len(FOLDERS))
        for path in ("config/rule_model_road.json", "scripts/a.py", "tests/new.py"):
            with self.subTest(path):
                self.write(path, "changed")
                with self.assertRaisesRegex(LeakageError, "changed after the freeze"):
                    verify_freeze(self.root)
                if path.endswith("new.py"):
                    os.remove(os.path.join(self.root, path))
                else:
                    self.write(path, "original")

    def test_locked_script_refuses_without_approval_freeze_or_second_run(self):
        script = load_script("run_locked_test")
        approved = [self.root, script.APPROVAL_FLAG]
        with mock.patch.object(script, "SplitData",
                               side_effect=AssertionError("locked data opened")):
            for args in ([], [self.root], [self.root, "--yes"]):
                with self.subTest(args), self.assertRaisesRegex(SystemExit, "approval"):
                    script.main(args)
            with self.assertRaisesRegex(LeakageError, "not frozen"):
                script.main(approved)
            self.freeze()
            self.write(script.LOG, "{}")
            with self.assertRaisesRegex(SystemExit, "already been started"):
                script.main(approved)
            self.write(script.RESULTS, "{}")
            with self.assertRaisesRegex(SystemExit, "results already exist"):
                script.main(approved)

    def test_log_is_written_before_data_is_opened(self):
        script = load_script("run_locked_test")
        self.write("config/rule_model_road.json", "{}")
        self.freeze()

        def opened(root):
            with open(os.path.join(root, script.LOG)) as fh:
                self.assertEqual(json.load(fh)["status"], "started")
            raise RuntimeError("stop here")
        with mock.patch.object(script, "SplitData", side_effect=opened), \
                self.assertRaisesRegex(RuntimeError, "stop here"):
            script.main([self.root, script.APPROVAL_FLAG])
        with self.assertRaisesRegex(SystemExit, "already been started"):
            script.main([self.root, script.APPROVAL_FLAG])  # a failed run still counts


class SummaryTests(unittest.TestCase):
    def test_poisson_limits(self):
        for n, want in ((0, 2.996), (1, 4.744), (2, 6.296), (3, 7.754)):
            self.assertAlmostEqual(poisson_upper_95(n), want, places=3)

    def test_normal_split_by_dyno_and_road(self):
        def row(incidents, hours):
            return {"recorded_us": HOUR, "combined": {"incidents": incidents,
                    "duration_us": hours * HOUR, "active_us": 36 * 10**6}}
        got = summarise_normal({"road/ambient_dyno_x": row(0, 1),
                                "road/ambient_highway_y": row(3, 3)})
        self.assertEqual((got["all"]["incidents_per_hour"], got["dyno"]["upper_95_per_hour"],
                          got["road"]["incidents"], got["all"]["time_in_alert_percent"]),
                         (0.75, 3.0, 3, 0.5))

    def test_attack_groups_stay_separate(self):
        def row(status, delay=None, target=True):
            on_target = {"status": "missed", "delay_us": None} if target else None
            return {"combined": {"event": {"status": status, "delay_us": delay}},
                    "supplementary_event_on_target_id": on_target}
        got = summarise_attacks({
            "road/max_speedometer_attack_2": row("detected", 1_000_000),
            "road/max_speedometer_attack_3": row("detected", 2_000_000),
            "road/max_speedometer_attack_2_masquerade": row("confounded"),
            "road/max_speedometer_attack_3_masquerade": row("missed"),
            "road/fuzzing_attack_2": row("detected", 0, target=False)})
        self.assertEqual(sorted(got), ["fuzzing / original", "max_speedometer / masquerade",
                                       "max_speedometer / original"])
        original, masq = got["max_speedometer / original"], got["max_speedometer / masquerade"]
        self.assertEqual((original["detected"], original["median_delay_s"],
                          original["max_delay_s"],
                          original["supplementary_detected_on_target_id"]), (2, 1.5, 2.0, 0))
        self.assertEqual((masq["events"], masq["confounded"], masq["missed"],
                          masq["median_delay_s"]), (2, 1, 1, None))
        self.assertIsNone(got["fuzzing / original"]["supplementary_detected_on_target_id"])


if __name__ == "__main__":
    unittest.main()
