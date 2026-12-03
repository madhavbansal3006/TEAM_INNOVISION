"""Tests for the optional 7-log check, using made-up results and no datasets."""
import contextlib
import copy
import io
import os
import tempfile
import unittest
from unittest import mock

import check_development_logs as check
from circuit_component3 import loader
from component3_io import APPROVED_DEVELOPMENT_LOGS
from p3_helpers import ROOT

S = 1_000_000
SCORE = loader._import_checked(loader._checked_files(loader.PROJECT_ROOT),
                               ("scoring",))["scoring"].score_event
# (time, rule, can_id, enabled). The attack is from 10 s to 20 s, on ID 0D0.
FOUND = [(5 * S, "R4", 0x0D0, False), (11 * S, "R2", 0x280, True),
         (11 * S + 5, "R2", 0x280, True), (12 * S, "R2", 0x0D0, True),
         (25 * S, "R1", 0x7AB, True)]
MISSED = {"status": "missed", "delay_us": None}
SAVED = {
    "frames": 100, "interval_us": [10 * S, 20 * S], "target_id": "0D0",
    "alerts_by_id_before": {"R4": {"0D0": 1}},
    "alerts_by_id_in_interval": {"R2": {"280": 2, "0D0": 1}},
    "combined": {"event": {"status": "detected", "delay_us": S}},
    "by_rule": {rule: {"event": MISSED} for rule in check.RULES},
    "supplementary_event_on_target_id": {"status": "detected", "delay_us": 2 * S},
}
SAVED["by_rule"]["R2"] = {"event": {"status": "detected", "delay_us": S}}


class CompareTests(unittest.TestCase):
    def compare(self, saved=SAVED, messages=100, found=FOUND):
        return check.compare(saved, messages, found, SCORE)

    def test_matching_results_pass(self):
        self.assertEqual(self.compare(), [])
        fuzzing = dict(SAVED, target_id=None, supplementary_event_on_target_id=None)
        self.assertEqual(self.compare(fuzzing), [])

    def test_every_kind_of_difference_is_found(self):
        self.assertTrue(self.compare(messages=99))
        changes = {
            "missing alert": FOUND[:2] + FOUND[3:],
            "extra alert": sorted(FOUND + [(13 * S, "R2", 0x280, True)]),
            "changed ID": FOUND[:3] + [(12 * S, "R2", 0x0D1, True)] + FOUND[4:],
            "changed time": FOUND[:1] + [(11 * S - 1, "R2", 0x280, True)] + FOUND[2:],
            "missing information-only result": FOUND[1:],
            "alert just before the attack": sorted(FOUND + [(10 * S - 1, "R1", 1, True)]),
        }
        for name, found in changes.items():
            with self.subTest(name):
                self.assertTrue(self.compare(found=found))
        for path in (("combined", "event", "delay_us"), ("by_rule", "R6", "event", "status"),
                     ("supplementary_event_on_target_id", "status")):
            with self.subTest(path):
                saved = copy.deepcopy(SAVED)
                part = saved
                for key in path[:-1]:
                    part = part[key]
                part[path[-1]] = "changed"
                self.assertTrue(self.compare(saved))

    def test_a_check_that_cannot_finish_is_a_clear_failure(self):
        output = io.StringIO()
        with mock.patch.object(check, "run_check", side_effect=OSError("missing file")), \
                contextlib.redirect_stdout(output):
            self.assertEqual(check.main(), 1)
        self.assertEqual(output.getvalue(), "RESULT: FAIL: the check could not finish "
                                            "(OSError: missing file)\n")

    def test_expected_misses_are_approved_masquerades(self):
        self.assertEqual(len(check.EXPECTED_MISSES), 2)
        for entry_id in check.EXPECTED_MISSES:
            self.assertIn(entry_id, APPROVED_DEVELOPMENT_LOGS)
            self.assertTrue(entry_id.endswith("_masquerade"))


class GuardTests(unittest.TestCase):
    def test_only_reading_an_approved_file_is_allowed(self):
        """The guard is called directly, so no file is opened."""
        good = str(ROOT / "road" / "approved")
        opened = set()
        guard = check.make_guard({good}, opened)
        guard("open", (good, "r", os.O_RDONLY))
        self.assertEqual(opened, {good})
        for event, args in (
                ("open", (good, "w", os.O_WRONLY)),
                ("open", (str(ROOT / "road" / "other"), "r", os.O_RDONLY)),
                ("open", (str(ROOT / "ROAD" / "approved"), "r", os.O_RDONLY)),
                ("open", (str(ROOT / "SynCAN-master" / "x"), "r", os.O_RDONLY)),
                ("os.listdir", (str(ROOT / "road"),)), ("os.scandir", (good,))):
            with self.subTest(event=event, args=args), self.assertRaises(PermissionError):
                guard(event, args)
        self.assertEqual(opened, {good})
        with tempfile.TemporaryDirectory() as tmp:
            guard("open", (os.path.join(tmp, "x"), "w", os.O_WRONLY))
            guard("open", (5, "r", 0))


if __name__ == "__main__":
    unittest.main()
