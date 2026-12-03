"""ML tests using small made-up traffic. No dataset files are read."""
import ast
import glob
import json
import math
import os
import unittest
import warnings

import numpy as np

from circuit_ids.records import CanFrame, FrameRef, LeakageError
from circuit_ml import detector as detector_module
from circuit_ml import features as features_module
from circuit_ml import models as models_module
from circuit_ml.crossval import IdData, limit_from, nested
from circuit_ml.decide import average_detected, choose_c, choose_method, passes_b
from circuit_ml.detector import PayloadDetector
from circuit_ml.features import BITS, N_FEATURES, feature_name, to_bits, window_features
from circuit_ml.models import (MULTIPLIERS, alert_scores, fit, from_json, highest,
                               multiply, raw_scores, squared_errors, to_json)
from circuit_ml.recordings import Track, export_training, ready_checks
from circuit_ml.synthetic import (PER_TYPE, TYPES, apply_change, changing_bytes, make_list,
                                  score_change, valid_starts)
from freeze_ml import changes

S = 1_000_000
MS = 1_000
ML = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))


def traffic(seed, seconds=100, gap=50 * MS, mask=0xFF):
    """One segment: the low byte follows a smooth pattern with a little noise."""
    rng = np.random.default_rng(seed)
    n = seconds * S // gap
    times = np.arange(n, dtype=np.int64) * gap
    wave = (127 * (1 + np.sin(times / (3 * S) + seed))).astype(np.int64)
    values = ((wave + rng.integers(0, 4, n)) & mask).astype(np.uint64)
    return Track(times, values, [(0, int(times[-1]))])


def random_traffic(seed, seconds=100):
    """One segment: every bit of the low byte is random, so each changes often."""
    track = traffic(seed, seconds)
    rng = np.random.default_rng(1000 + seed)
    track.payloads = rng.integers(0, 256, len(track.times)).astype(np.uint64)
    return track


class FeatureTests(unittest.TestCase):
    def test_bit_order(self):
        bits = to_bits([0x8000000000000001])[0]
        self.assertEqual(np.flatnonzero(bits).tolist(), [0, 63])
        self.assertEqual(feature_name(0), "byte 0 bit 7 average")
        self.assertEqual(feature_name(127), "byte 7 bit 0 flip rate")

    def test_values_and_window_edges_by_hand(self):
        # Last bit: 1 at 0 s (outside), then 0,1,1,0,0,1 from 0.2 s to 1.0 s inclusive.
        times = [0, 200 * MS, 400 * MS, 500 * MS, 600 * MS, 800 * MS, 1000 * MS, 1001 * MS]
        x, n = window_features(times, [1, 0, 1, 1, 0, 0, 1, 1], [1000 * MS])
        self.assertEqual(n.tolist(), [6])  # excludes exactly 0 s and 1.001 s
        self.assertAlmostEqual(x[0, 63], 3 / 6)
        self.assertAlmostEqual(x[0, BITS + 63], 3 / 5)  # 0>1, 1>0 and 0>1
        self.assertEqual((x[0, :63].sum(), x.shape), (0, (1, N_FEATURES)))

    def test_too_few_messages_is_not_scored(self):
        x, n = window_features([1, 2, 3, 4], [0, 1, 0, 1], [S])
        self.assertEqual(n.tolist(), [4])
        self.assertTrue(np.isnan(x).all())
        self.assertTrue(np.isnan(window_features([], [], [S])[0]).all())

    def test_message_count_is_not_a_feature(self):
        few, _ = window_features(range(1, 7), [5] * 6, [S])
        many, _ = window_features(range(1, 61), [5] * 60, [S])
        np.testing.assert_array_equal(few, many)


class ModelTests(unittest.TestCase):
    def data(self, n=400):
        """Two features move together, one is separate and the rest are constant."""
        rng = np.random.default_rng(1)
        x = np.zeros((n, N_FEATURES))
        x[:, 3] = rng.normal(0, 1, n)
        x[:, 5] = 2 * x[:, 3] + rng.normal(0, 0.05, n)
        x[:, 9] = rng.normal(0, 1, n)
        return x

    def test_matrix_product_matches_exact_sums_and_rejects_bad_values(self):
        rng = np.random.default_rng(2)
        a, b = rng.normal(size=(300, 128)), rng.normal(size=(128, 40))
        with warnings.catch_warnings():
            warnings.simplefilter("error")  # no warning may escape
            got = multiply(a, b)
        for r in (0, 17, 299):
            for c in range(40):
                exact = math.fsum(x * y for x, y in zip(a[r].tolist(), b[:, c].tolist()))
                self.assertAlmostEqual(got[r, c], exact, places=11)
        for bad in (np.nan, np.inf):
            a[3, 4] = bad
            with self.assertRaises(FloatingPointError):
                multiply(a, b)
        with self.assertRaises(FloatingPointError):
            multiply(np.full((2, 2), 1e200), np.full((2, 2), 1e200))  # real overflow

    def test_constant_features_are_dropped(self):
        self.assertEqual(fit(self.data(), "M1")["kept"].tolist(), [3, 5, 9])
        self.assertIsNone(fit(np.zeros((50, N_FEATURES)), "B0"))
        self.assertIsNone(fit(np.full((50, N_FEATURES), np.nan), "B0"))

    def test_b0_score_by_hand(self):
        x = np.zeros((2, N_FEATURES))
        x[1, :2] = [2, 4]  # means 1, 2; standard deviations 1, 2
        model = fit(x, "B0")
        test = np.zeros((1, N_FEATURES))
        test[0, :2] = [3, 2]  # scaled values 2 and 0
        self.assertAlmostEqual(raw_scores(model, test)[0], 2.0)

    def test_pca_finds_a_broken_relationship_that_b0_rates_lower(self):
        x = self.data()
        m1, b0 = fit(x, "M1"), fit(x, "B0")
        normal, broken = np.zeros((1, N_FEATURES)), np.zeros((1, N_FEATURES))
        normal[0, [3, 5]] = [1, 2]
        broken[0, [3, 5]] = [1, -2]
        self.assertEqual(m1["components"].shape, (2, 3))
        self.assertGreater(raw_scores(m1, broken)[0], 100 * raw_scores(m1, normal)[0])
        self.assertLess(raw_scores(b0, broken)[0], 2 * raw_scores(b0, normal)[0])

    def test_pca_with_no_remaining_error_is_not_covered(self):
        x = np.zeros((50, N_FEATURES))
        x[:, 0] = np.arange(50)
        self.assertIsNone(fit(x, "M1"))
        self.assertIsNotNone(fit(x, "B0"))

    def test_alert_score_needs_three_consecutive_scores(self):
        got = alert_scores(np.array([9, 1, 5, 7, 6, np.nan, 8, 8, 8.0]))
        np.testing.assert_array_equal(got, [np.nan, np.nan, 1, 1, 5, np.nan, np.nan,
                                            np.nan, 8])
        self.assertTrue(np.isnan(alert_scores(np.array([1.0, 2.0]))).all())
        self.assertIsNone(highest(np.array([np.nan])))

    def test_saved_model_gives_identical_scores_and_bad_ones_are_refused(self):
        x = self.data()
        for method in ("M1", "B0"):
            saved = json.dumps(to_json(fit(x, method)))
            np.testing.assert_array_equal(raw_scores(from_json(saved), x),
                                          raw_scores(fit(x, method), x))
        bad = json.loads(saved)
        bad["method"] = "M1"  # M1 needs PCA components
        with self.assertRaises(ValueError):
            from_json(bad)


class NestedTests(unittest.TestCase):
    @staticmethod
    def spike(track):
        track.payloads = track.payloads.copy()
        track.payloads[800:1000] = 0xFFFFFFFFFFFFFF00
        return track

    def test_outer_recording_cannot_affect_its_own_model_or_limit(self):
        for method in ("M1", "B0"):
            plain = [traffic(i) for i in range(5)]
            changed = plain[:2] + [self.spike(traffic(2))] + plain[3:]
            a = nested(IdData(plain), method)["outer"][2]
            b = nested(IdData(changed), method)["outer"][2]
            self.assertEqual(to_json(a["model"]), to_json(b["model"]))
            self.assertEqual((a["base"], a["set_by"]), (b["base"], b["set_by"]))

    def test_inner_scoring_never_uses_a_recording_it_fitted(self):
        data, calls = IdData([traffic(i) for i in range(5)]), []
        real_fit, real_score = data.fit, data.score

        def tracked_fit(recordings, method):
            model = real_fit(recordings, method)
            model["fitted_on"] = set(recordings)
            return model

        def tracked_score(model, recording):
            calls.append((frozenset(model["fitted_on"]), recording))
            return real_score(model, recording)
        data.fit, data.score = tracked_fit, tracked_score
        nested(data, "B0")
        self.assertTrue(all(r not in fitted for fitted, r in calls))
        sizes = [len(fitted) for fitted, _ in calls]
        self.assertEqual((sizes.count(3), sizes.count(4)), (20, 5))

    def test_alerts_fall_as_c_rises_and_final_limit_names_its_source(self):
        odd = random_traffic(4)
        odd.payloads[800:1000] = 0xFF  # always-1 bits that are normally random
        got = nested(IdData([random_traffic(i) for i in range(4)] + [odd]), "B0")
        n = [len(got["outer"][4]["alerts"][c]) for c in MULTIPLIERS]
        self.assertEqual(n, sorted(n, reverse=True))
        self.assertGreater(n[0], 0)
        self.assertEqual(got["final"]["set_by"], 4)

    def test_known_blind_spot_changes_only_in_normally_constant_bits(self):
        """Approved limitation: features constant in the fitting data are dropped."""
        plain = [random_traffic(i) for i in range(5)]
        changed = random_traffic(4)
        changed.payloads[800:1000] |= np.uint64(0xFFFFFFFFFFFFFF00)
        for method in ("M1", "B0"):
            a = nested(IdData(plain), method)["outer"][4]
            b = nested(IdData(plain[:4] + [changed]), method)["outer"][4]
            for c in MULTIPLIERS:
                np.testing.assert_array_equal(a["alerts"][c], b["alerts"][c])

    def test_missing_or_zero_limits_mean_not_covered(self):
        self.assertIsNone(limit_from({0: 1.0, 1: None}))
        self.assertIsNone(limit_from({0: 0.0, 1: 0.0}))
        self.assertEqual(limit_from({0: 1.0, 1: 3.0, 2: 2.0}), (3.0, 1))


class FakeData:
    def entry_ids(self, track, purpose):
        return ["train-a"] if (track, purpose) == ("A", "train") else ["other"]

    def frames(self, entry_id):
        yield FrameRef("s", "c", entry_id, 0, 1), CanFrame(5, 1, None, bytes(8))
        yield FrameRef("s", "c", entry_id, 1, 2), CanFrame(9, 2, None, bytes(8))


class ExportTests(unittest.TestCase):
    def test_only_training_entries(self):
        with self.assertRaises(LeakageError):
            export_training((FakeData, "other", [1], os.devnull))


class SyntheticTests(unittest.TestCase):
    def setUp(self):
        self.tracks = {(r, i): traffic(10 * r + i, seconds=90)
                       for r in range(5) for i in (1, 2)}

    def load(self, recording, can_id):
        return self.tracks[recording, can_id]

    def test_changing_bytes_and_valid_starts(self):
        self.assertEqual(changing_bytes([traffic(0)]), [7])
        starts = [t for t, _ in valid_starts(traffic(0, seconds=20))]
        # First check is at 1 s, plus 2 s before. The last message is at 19.95 s.
        self.assertEqual((starts[0], starts[-1]), (3 * S, 14_900 * MS))

    def test_changes_keep_times_and_stay_in_five_seconds(self):
        track = traffic(0, seconds=90)
        base = {"start_us": 70 * S}
        part, new = apply_change(track, dict(base, type="freeze"))
        self.assertEqual((part.start, part.stop), (1400, 1500))
        self.assertTrue((new == track.payloads[1399]).all())
        _, new = apply_change(track, dict(base, type="fixed_byte", byte=6, value=0xAB))
        np.testing.assert_array_equal(new, track.payloads[part] | np.uint64(0xAB00))
        _, new = apply_change(track, dict(base, type="replay", source_index=10))
        np.testing.assert_array_equal(new, track.payloads[10:110])

    def test_list_is_balanced_repeatable_and_valid(self):
        entries = list("abcde")
        got = make_list(entries, [1, 2], self.load)
        self.assertEqual(got, make_list(entries, [1, 2], self.load))
        json.dumps(got)
        for recording, entry in enumerate(entries):
            for kind in TYPES:
                rows = [c for c in got["changes"] if (c["entry"], c["type"]) == (entry, kind)]
                self.assertEqual(len(rows), PER_TYPE)
                for c in rows:
                    track = self.load(recording, int(c["can_id"], 16))
                    part, new = apply_change(track, c)
                    self.assertGreater((new != track.payloads[part]).sum(), 0)
                    if kind == "replay":
                        last = c["source_index"] + c["messages"] - 1
                        self.assertLessEqual(track.times[last], c["start_us"] - 60 * S)

    def test_scoring_shows_changed_and_unchanged_traffic(self):
        tracks = [random_traffic(i) for i in range(5)]
        outer = nested(IdData(tracks), "B0")["outer"][0]
        change = {"type": "fixed_byte", "start_us": 70 * S, "byte": 7, "value": 0xFF,
                  "first_changed_us": 70 * S}
        got = score_change(tracks[0], change, outer)
        self.assertEqual(got[1.0]["changed"]["status"], "detected")
        self.assertNotEqual(got[1.0]["unchanged"]["status"], "detected")
        missed = score_change(tracks[0], change, None)[2.0]
        self.assertEqual((missed["changed"]["status"], missed["covered"]), ("missed", False))


class DetectorTests(unittest.TestCase):
    def saved(self, track, method="B0", limit=1.0):
        model = fit(IdData([track]).fit_rows[0], method)
        return {"method": method, "ids": {"100": {"model": to_json(model), "limit": limit}}}

    @staticmethod
    def frames(track):
        return [CanFrame(int(t), 0x100, None, int(p).to_bytes(8, "big"))
                for t, p in zip(track.times, track.payloads)]

    @staticmethod
    def run_all(detector, frames):
        out = []
        for f in frames:
            out += detector.process(f)
        return out + detector.finish()

    def test_live_alerts_match_batch_scores(self):
        track = traffic(3, seconds=30)
        track.payloads[300:400] = 0xFF  # 15 s to 20 s
        for method in ("M1", "B0"):
            saved = self.saved(track, method)
            model = from_json(saved["ids"]["100"]["model"])
            checks = ready_checks(track.segments[0])
            x, _ = window_features(track.times, track.payloads, checks)
            scores = alert_scores(raw_scores(model, x))
            limit = float(np.nanquantile(scores, 0.9))
            saved["ids"]["100"]["limit"] = limit
            live = self.run_all(PayloadDetector(saved, True, "t"), self.frames(track))
            self.assertEqual([e.event_time_us for e in live],
                             checks[scores > limit].tolist())
            self.assertTrue(live)
            np.testing.assert_allclose([e.evidence["measured"] for e in live],
                                       scores[scores > limit], rtol=1e-9)

    def test_no_future_frames(self):
        track = traffic(4, seconds=20)
        saved, frames = self.saved(track, limit=0.5), self.frames(track)
        whole = self.run_all(PayloadDetector(saved, True, "t"), frames)
        self.assertTrue(whole)
        for cut in (1, 57, 211, 399):
            part = self.run_all(PayloadDetector(saved, True, "t"), frames[:cut])
            last = frames[cut - 1].elapsed_us
            self.assertEqual(part, [e for e in whole if e.event_time_us <= last])

    def test_reset_silence_and_wrong_length(self):
        track = traffic(5, seconds=5)
        saved, frames = self.saved(track, limit=1e-9), self.frames(track)
        detector = PayloadDetector(saved, False, "t")
        first = self.run_all(detector, frames)
        self.assertFalse(first[0].alert_enabled)
        self.assertEqual(first[0].event_time_us, 1200 * MS)  # third full check
        detector.reset()
        self.assertEqual(self.run_all(detector, frames)[0].event_time_us, 1200 * MS)
        # Live silence is not a reset. It becomes "not scored".
        before = detector.unscored_checks
        detector.process(CanFrame(8 * S, 0x200, None, bytes(8)))
        self.assertGreater(detector.unscored_checks, before)
        detector.reset()
        detector.process(CanFrame(0, 0x100, None, b"\x00"))
        self.assertEqual(len(detector._messages[0x100]), 0)

    def test_only_canframe_in_time_order(self):
        detector = PayloadDetector(self.saved(traffic(6)), True)
        for wrong in ((0, 0x100, None, bytes(8)), FrameRef("s", "c", "e", 0, 1)):
            with self.assertRaises(TypeError):
                detector.process(wrong)
        detector.process(CanFrame(5, 0x100, None, bytes(8)))
        with self.assertRaises(ValueError):
            detector.process(CanFrame(4, 0x100, None, bytes(8)))

    def test_evidence_explains_the_score(self):
        track = traffic(7, seconds=30)
        track.payloads[300:400] = 0xFF
        saved = self.saved(track)
        event = self.run_all(PayloadDetector(saved, True, "t"), self.frames(track))[0]
        self.assertEqual((event.rule_id, event.severity), ("B0", "medium"))
        self.assertEqual(len(event.evidence["top_features"]), 3)
        self.assertEqual(set(event.evidence), {"measured", "limit", "messages",
                                               "window_us", "top_features"})


class DecisionTests(unittest.TestCase):
    def test_most_sensitive_c_with_zero_incidents(self):
        self.assertEqual(choose_c({1.0: 2, 1.25: 0, 1.5: 0, 2.0: 0}), 1.25)
        self.assertIsNone(choose_c({1.0: 9, 1.25: 4, 1.5: 2, 2.0: 1}))

    def test_twenty_percent_and_equal_type_average(self):
        average = average_detected({"freeze": 0.6, "fixed_byte": 0.0, "replay": 0.0})
        self.assertAlmostEqual(average, 0.2)
        self.assertTrue(passes_b(average))
        self.assertFalse(passes_b(0.199))

    def test_method_choice(self):
        def choose(m1, b0):
            return choose_method({"M1": {"passed": m1 is not None, "average": m1},
                                  "B0": {"passed": b0 is not None, "average": b0}})
        self.assertEqual(choose(0.40, 0.30), "M1")  # exactly 10 points is enough
        self.assertEqual(choose(0.39, 0.30), "B0")
        self.assertEqual(choose(0.21, None), "M1")
        self.assertEqual(choose(None, 0.21), "B0")
        self.assertIsNone(choose(None, None))


class FreezeTests(unittest.TestCase):
    def test_changed_added_and_removed_files_are_found(self):
        self.assertEqual(changes({"a": "1", "b": "2"}, {"a": "1", "b": "2"}), [])
        self.assertEqual(changes({"a": "1", "b": "2", "c": "3"},
                                 {"a": "1", "b": "X", "d": "4"}), ["b", "c", "d"])


class SafetyTests(unittest.TestCase):
    def test_ml_code_never_unlocks_data(self):
        paths = [p for p in glob.glob(os.path.join(ML, "**", "*.py"), recursive=True)
                 if os.sep + "tests" + os.sep not in p]
        self.assertGreater(len(paths), 6)
        for path in paths:
            with open(path) as fh:
                text = fh.read()
            for word in ("allow_" + "locked", "scan_" + "entry", "test_" + "attack",
                         "test_" + "normal", "case_" + "study"):
                self.assertNotIn(word, text, path)

    def test_detector_imports_no_labels_readers_or_file_tools(self):
        allowed = {"collections", "typing", "uuid", "json", "numpy", "circuit_ids.alerts",
                   "circuit_ids.records", "circuit_ids.rules", "features", "models"}
        for module in (detector_module, features_module, models_module):
            with open(module.__file__) as fh:
                tree = ast.parse(fh.read())
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    self.assertLessEqual({a.name for a in node.names}, allowed)
                elif isinstance(node, ast.ImportFrom):
                    self.assertIn(node.module, allowed)
                    self.assertFalse({a.name for a in node.names} & {"Label", "FrameRef"})

    def test_squared_errors_average_to_the_score(self):
        x = IdData([traffic(8)]).fit_rows[0]
        model = fit(x, "M1")
        np.testing.assert_allclose(squared_errors(model, x).mean(axis=1),
                                   raw_scores(model, x))


if __name__ == "__main__":
    unittest.main()
