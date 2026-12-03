"""Each test damages a copy of the real manifest and proves the check notices."""
import copy
import os
import shutil
import tempfile
import unittest
from collections import defaultdict

from circuit_ids.manifest import (LOCK, MANIFEST, check_manifest,
                                  find_problems, load_manifest)
from circuit_ids.reader import ReadStats, SplitData, scan_entry
from circuit_ids.records import DataQualityError, LeakageError

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
REAL = load_manifest(ROOT)


class ApprovedSplitTests(unittest.TestCase):
    def test_road_matches_the_approved_table(self):
        got = defaultdict(set)
        for e in REAL["entries"]:
            if e["track"] == "A":
                got[e["purpose"]].add(e["id"].split("/")[1])
        hw = "ambient_highway_street_driving_long"
        dyno = "ambient_dyno_"
        self.assertEqual(got["train"], {dyno + "drive_basic_long", dyno + "drive_extended_long",
                                        dyno + "idle_radio_infotainment",
                                        dyno + "exercise_all_bits", hw + "#train"})
        self.assertEqual(got["validation"], {dyno + "drive_basic_short",
                                             dyno + "drive_extended_short",
                                             dyno + "drive_radio_infotainment",
                                             hw + "#validation"})
        self.assertEqual(got["test_normal"], {dyno + "drive_benign_anomaly",
                                              dyno + "drive_winter", dyno + "reverse",
                                              "ambient_highway_street_driving_diagnostics"})
        dev = {"fuzzing_attack_1"}
        for family in ("max_speedometer", "reverse_light_off", "reverse_light_on"):
            dev |= {f"{family}_attack_1", f"{family}_attack_1_masquerade"}
        self.assertEqual(got["dev_attack"], dev)
        self.assertEqual(len(got["test_attack"]), 22)
        self.assertEqual(len(got["case_study"]), 4)

    def test_hcrl_and_syncan_counts(self):
        count = defaultdict(int)
        for e in REAL["entries"]:
            count[e["track"], e["purpose"]] += 1
        self.assertEqual([count["B", p] for p in ("train", "validation", "test_normal",
                                                  "dev_attack", "test_attack")],
                         [1, 1, 1, 4, 4])
        self.assertEqual([count["C", p] for p in ("train", "validation", "test_normal",
                                                  "dev_attack", "test_attack")],
                         [3, 1, 1, 0, 5])


class LeakageCheckTests(unittest.TestCase):
    def setUp(self):
        self.m = copy.deepcopy(REAL)
        self.e = {e["id"]: e for e in self.m["entries"]}

    def expect(self, text):
        problems = find_problems(self.m)
        self.assertTrue(any(text in p for p in problems), problems)
        with self.assertRaises(LeakageError):
            check_manifest(self.m)

    def test_real_manifest_passes(self):
        self.assertEqual(find_problems(REAL), [])

    def test_masquerade_pair_split_apart(self):
        self.e["road/max_speedometer_attack_1_masquerade"]["purpose"] = "test_attack"
        self.expect("original and masquerade")

    def test_attack_file_used_as_normal(self):
        self.e["road/fuzzing_attack_1"].update(purpose="train", kind="normal")
        self.expect("attack file used as normal")

    def test_attack_kind_used_for_training(self):
        self.e["road/fuzzing_attack_1"]["purpose"] = "train"
        self.expect("cannot have purpose")

    def test_misplaced_decoded_file_is_refused(self):
        path = "road/signal_extractions/ambient/accelerator_attack_drive_1.csv"
        self.m["files"][path] = {"sha256": "x", "bytes": 1, "rows": 1, "span_us": 10}
        self.e["road/ambient_dyno_reverse"].update(path=path, start_us=0, end_us=11)
        self.expect("folder is not allowed")
        self.expect("also marked excluded")

    def test_unknown_or_unsafe_file(self):
        self.e["road/ambient_dyno_reverse"]["path"] = "road/ambient/../attacks/x.log"
        self.expect("unsafe path")
        self.expect("not in the allow-list")

    def test_identical_files(self):
        files = self.m["files"]
        a, b = (f"road/ambient/ambient_dyno_{n}.log" for n in ("reverse", "drive_winter"))
        files[a]["sha256"] = files[b]["sha256"]
        self.expect("identical files")

    def test_shared_tail_used_twice(self):
        entry = self.e["hcrl/gear_dataset#test"]
        entry["end_us"] = self.m["files"][entry["path"]]["span_us"] + 1
        self.expect("tail must be used exactly once")

    def test_overlap_and_small_guard(self):
        train = self.e["road/ambient_highway_street_driving_long#train"]
        train["start_us"] = 800 * 10**6
        self.expect("guard gap")
        train["start_us"] = 700 * 10**6
        self.expect("overlap")

    def test_time_cannot_silently_disappear(self):
        self.m["excluded_ranges"].pop(0)
        self.expect("hole or overlap")
        self.setUp()
        self.e["road/ambient_dyno_reverse"]["end_us"] -= 5
        self.expect("end of file is not accounted for")

    def test_held_out_families_runs_and_accelerator(self):
        for suffix in ("", "_masquerade"):
            self.e[f"road/max_engine_coolant_temp_attack{suffix}"]["purpose"] = "dev_attack"
        self.expect("held-out attack family")
        self.setUp()
        self.e["road/fuzzing_attack_2"]["purpose"] = "dev_attack"
        self.expect("runs 2 and 3")
        self.setUp()
        self.e["road/accelerator_attack_drive_1"].update(purpose="test_attack", kind="attack")
        self.expect("case studies only")

    def test_syncan_guard(self):
        entry = self.e["syncan/train_3"]
        entry["end_us"] = self.m["files"][entry["path"]]["span_us"] + 1
        self.expect("SynCAN train_3")

    def test_duplicate_ids(self):
        self.m["entries"].append(copy.deepcopy(self.m["entries"][0]))
        self.expect("duplicate entry IDs")


class AccessTests(unittest.TestCase):
    def test_locked_unknown_and_deferred_data(self):
        data = SplitData(ROOT)
        for read in (data.frames, data.labels):
            for entry_id in ("road/ambient_dyno_reverse", "road/fuzzing_attack_2",
                             "road/accelerator_attack_drive_1", "not/approved"):
                with self.subTest(entry_id), self.assertRaises(LeakageError):
                    read(entry_id)

    def test_edited_manifest_is_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            os.mkdir(os.path.join(tmp, "config"))
            for rel in (MANIFEST, LOCK):
                shutil.copy(os.path.join(ROOT, rel), os.path.join(tmp, rel))
            with open(os.path.join(tmp, MANIFEST), "a") as fh:
                fh.write("\n")
            with self.assertRaisesRegex(LeakageError, "changed after approval"):
                load_manifest(tmp)


class ReaderTests(unittest.TestCase):
    """Uses small temporary files, never the original datasets."""

    def scan(self, text, fmt="road_log", kind="normal", start=0, end=10**9, rejects=0):
        with tempfile.TemporaryDirectory() as tmp:
            with open(os.path.join(tmp, "f"), "wb") as fh:
                fh.write(text)
            entry = {"id": "e", "source": "s", "capture_id": "c", "path": "f", "format": fmt,
                     "kind": kind, "start_us": start, "end_us": end,
                     "expected_rejected_rows": rejects}
            stats = ReadStats()
            return list(scan_entry(tmp, entry, 10**6, stats)), stats

    @staticmethod
    def road(*rows):
        return b"".join(b"(%s) can0 %s#0000000000000000\n" % r for r in rows)

    def test_segments_placeholder_and_row_numbers(self):
        out, stats = self.scan(self.road((b"100.0", b"001"), (b"100.5", b"FFF"),
                                         (b"101.2", b"002"), (b"103.0", b"003")))
        # FFF is dropped, but shows there was no recording gap before row 3.
        self.assertEqual([(r.segment_id, r.row, t) for r, t, _ in out],
                         [(0, 1, 0), (0, 3, 1200000), (1, 4, 3000000)])
        self.assertEqual((stats.emitted, stats.placeholder, stats.segments), (3, 1, 2))

    def test_range_includes_start_and_excludes_end(self):
        text = self.road((b"5.0", b"001"), (b"6.0", b"002"), (b"7.0", b"003"))
        out, _ = self.scan(text, start=10**6, end=2 * 10**6)
        self.assertEqual([row.can_id for _, _, row in out], [2])

    def test_bad_rows_and_backwards_time_stop(self):
        with self.assertRaises(DataQualityError):
            self.scan(self.road((b"1.0", b"001")) + b"broken\n")
        with self.assertRaises(DataQualityError):
            self.scan(self.road((b"1.0", b"001")), rejects=1)
        with self.assertRaisesRegex(DataQualityError, "backwards"):
            self.scan(self.road((b"2.0", b"001"), (b"1.0", b"001")))

    def test_injected_frame_in_normal_data_stops(self):
        with self.assertRaises(LeakageError):
            self.scan(b"1.0,0316,0,R\n1.1,0316,0,T\n", fmt="hcrl_csv")
        self.assertEqual(len(self.scan(b"1.1,0316,0,T\n", fmt="hcrl_csv",
                                       kind="attack")[0]), 1)

    def test_syncan_is_deferred(self):
        with self.assertRaises(NotImplementedError):
            self.scan(b"", fmt="syncan_csv")

    def test_changed_file_is_refused(self):
        data = SplitData(ROOT)
        data.root = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, data.root)
        rel = "road/ambient/ambient_dyno_drive_winter.log"
        os.makedirs(os.path.join(data.root, os.path.dirname(rel)))
        with open(os.path.join(data.root, rel), "wb") as fh:
            fh.write(self.road((b"1.0", b"001")))
        with self.assertRaisesRegex(DataQualityError, "not the file we inspected"):
            data.frames("road/ambient_dyno_drive_winter", allow_locked=True)


if __name__ == "__main__":
    unittest.main()
