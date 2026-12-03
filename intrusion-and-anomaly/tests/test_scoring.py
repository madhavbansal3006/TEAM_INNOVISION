"""Scoring tests with answers worked out by hand."""
import os
import unittest

from circuit_ids.reader import SplitData
from circuit_ids.records import LeakageError
from circuit_ids.scoring import (check_times, ratio, score_event, score_normal,
                                 score_windows)

S = 1_000_000
ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))


class EventTests(unittest.TestCase):
    START, END = 10 * S, 20 * S

    def status(self, *times):
        return score_event(list(times), self.START, self.END, self.START)["status"]

    def test_detected_includes_both_ends(self):
        self.assertEqual(self.status(self.START), "detected")
        self.assertEqual(self.status(self.END), "detected")

    def test_missed(self):
        self.assertEqual(self.status(), "missed")
        self.assertEqual(self.status(self.END + 1), "missed")  # too late

    def test_confounded_if_active_in_the_second_before(self):
        self.assertEqual(self.status(self.START - 1, 15 * S), "confounded")
        self.assertEqual(self.status(8 * S + 1, 15 * S), "confounded")
        # Active for [8 s, 9 s): ended exactly when the pre-attack second begins.
        self.assertEqual(self.status(8 * S, 15 * S), "detected")

    def test_delay_uses_first_injected_frame(self):
        got = score_event([12 * S, 13 * S], self.START, self.END, self.START + 5)
        self.assertEqual(got, {"status": "detected", "delay_us": 2 * S - 5})


class WindowTests(unittest.TestCase):
    def test_check_times_match_engine_grid(self):
        self.assertEqual(check_times([(50, 300_050), (5 * S, 5 * S + 99_999)]),
                         [100_050, 200_050, 300_050])

    def test_every_category(self):
        checks = [1 * S, 2 * S, 4 * S, 5 * S, 7 * S, 9 * S, 10 * S + 1, 12 * S]
        got = score_windows(times=[2 * S, 4 * S, 11 * S + 1], checks=checks,
                            injected=[4 * S, 5 * S, 9 * S], ambiguous=[10 * S],
                            start=4 * S, end=9 * S + S // 2)
        self.assertEqual((got["tn"], got["fp"]), (1, 1))        # checks at 1 s and 2 s
        self.assertEqual((got["tp"], got["fn"]), (1, 2))        # 4 s; then 5 s and 9 s
        self.assertEqual(got["in_interval_without_injected"], 1)  # 7 s
        self.assertEqual(got["ambiguous"], 1)                   # just after 10 s
        self.assertEqual((got["post"], got["post_with_alert"]), (1, 1))  # 12 s
        self.assertEqual((got["precision"], got["recall"]), (1 / 2, 1 / 3))
        self.assertEqual(got["f1"], 2 / 5)

    def test_window_edges(self):
        def tp(check):
            return score_windows([], [check], [S], [], 0, 99 * S)["fn"]
        self.assertEqual([tp(S - 1), tp(S), tp(2 * S - 1), tp(2 * S)], [0, 1, 1, 0])

    def test_undefined_scores_are_none_not_zero(self):
        got = score_windows([], [S], [], [], 5 * S, 6 * S)
        self.assertEqual((got["precision"], got["recall"], got["f1"]), (None, None, None))
        self.assertIsNone(ratio(0, 0))


class NormalTests(unittest.TestCase):
    def test_counts(self):
        self.assertEqual(score_normal([0, S, 8 * S], 0, 10 * S),
                         {"duration_us": 10 * S, "alerts": 3, "incidents": 2,
                          "active_us": 3 * S})


class LockedAccessTests(unittest.TestCase):
    def test_new_evaluation_methods_respect_the_lock(self):
        data = SplitData(ROOT)
        for read in (data.timed_labels, data.injection_interval, data.injection_target):
            with self.subTest(read.__name__), self.assertRaises(LeakageError):
                read("road/fuzzing_attack_2")


if __name__ == "__main__":
    unittest.main()
