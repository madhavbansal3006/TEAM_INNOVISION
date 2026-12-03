"""Path safety, message lines, sources, simulator, speed control and replay."""
import inspect
import json
import os
import random
import threading
import time
import unittest
from collections import Counter
from types import SimpleNamespace
from unittest import mock

from circuit_component3 import CanInput
from circuit_component3.validation import FAULT_MESSAGES
from component3_io import (APPROVED_DEVELOPMENT_LOGS, ENDED, SCENARIOS, WAITING, FileSource,
                           IterableSource, MalformedInput, PacedSource, PathRefused,
                           PipeSource, QueueSource, ReplayRefused, SourceClosed,
                           encode_message, open_development_replay, parse_line, simulate)
from component3_io import frozen_access, paths, replay
from component3_io.formats import MAX_LINE_BYTES, REASONS, LineDecoder
from p2_helpers import (BASELINE, ROOT, S, FakeClock, ScriptSource, TempFolder, Wait, msg,
                        new_engine)

GOOD = b'{"timestamp_us":5,"can_id":208,"dlc":2,"payload":"aBcD","frame_type":"standard"}'


def drain(source):
    out = []
    while True:
        item = source.receive(1)
        if item is ENDED:
            return out
        out.append(item)


class PathTests(TempFolder, unittest.TestCase):
    def setUp(self):
        super().setUp()
        # Not named "road": the verifier would (safely) block its cleanup.
        self.data = self.tmp / "fake_data"
        self.data.mkdir()
        self.secret = self.data / "locked.jsonl"
        self.secret.write_bytes(GOOD + b"\n")
        patcher = mock.patch.object(paths, "DATASET_FOLDERS", (str(self.data),))
        patcher.start()
        self.addCleanup(patcher.stop)

    def refused(self, path):
        """The path must be refused before ANY file is opened."""
        with mock.patch.object(paths.os, "open",
                               side_effect=AssertionError("a file was opened")):
            with self.assertRaises(PathRefused):
                FileSource(path)

    def test_dataset_files_are_refused_by_every_route_before_opening(self):
        (self.tmp / "link.jsonl").symlink_to(self.secret)
        (self.tmp / "folder").symlink_to(self.data)
        (self.tmp / "chain").symlink_to(self.tmp / "folder")
        (self.tmp / "other").mkdir()
        os.link(self.secret, self.tmp / "hard.jsonl")
        for path in (self.secret, str(self.secret), self.tmp / "link.jsonl",
                     self.tmp / "folder" / "locked.jsonl", self.tmp / "chain/locked.jsonl",
                     self.tmp / "other" / ".." / "fake_data" / "locked.jsonl",
                     self.tmp / "FAKE_DATA" / "locked.jsonl", self.tmp / "Fake_Data/LOCKED.JSONL",
                     self.tmp / "hard.jsonl", self.data / "missing", self.data):
            with self.subTest(path=str(path)):
                self.refused(path)

    def test_folder_identity_alone_catches_different_capital_letters(self):
        """Without name matching, the identity check must still work."""
        with mock.patch.object(paths, "_plain", lambda text: text):
            if (self.tmp / "FAKE_DATA").exists():  # most Macs ignore capital letters
                self.refused(self.tmp / "FAKE_DATA" / "locked.jsonl")
            self.assertTrue(paths.is_inside(str(self.secret), (str(self.data),)))

    def test_identity_check_stops_at_the_dataset_folder(self):
        seen, real = [], paths._identity

        def record(path):
            seen.append(path)
            return real(path)
        with mock.patch.object(paths, "_plain", lambda text: text + str(len(text))), \
                mock.patch.object(paths, "_identity", record):
            self.assertTrue(paths.is_inside(str(self.secret), (str(self.data),)))
        self.assertNotIn(str(self.secret), seen)

    def test_similar_names_are_not_confused(self):
        similar = self.tmp / "fake_data_notes"
        similar.mkdir()
        path = similar / "a.jsonl"
        path.write_bytes(GOOD)
        source = FileSource(path)
        self.addCleanup(source.close)
        self.assertEqual(drain(source)[0].can_id, 208)

    def test_special_invalid_and_replaced_files_are_refused(self):
        fifo = self.tmp / "pipe"
        os.mkfifo(fifo)
        for bad in (fifo, self.tmp, "", "a\0b"):
            with self.subTest(bad=str(bad)):
                self.refused(bad)
        for bad in (5, None, b"bytes"):
            with self.subTest(bad=bad), self.assertRaises(TypeError):
                FileSource(bad)
        first, second = self.tmp / "first", self.tmp / "second"
        first.write_bytes(GOOD)
        second.write_bytes(GOOD)
        real_open = os.open
        with mock.patch.object(paths.os, "open",
                               lambda p, *a: real_open(str(second), *a)):
            with self.assertRaisesRegex(PathRefused, "changed while it was being opened"):
                FileSource(first)

    def test_files_redirected_to_a_stream_are_refused(self):
        with open(self.secret, "rb") as fh, self.assertRaises(PathRefused):
            PipeSource(fh.fileno())


class RealPathTests(unittest.TestCase):
    """These use names only. The real dataset folders are never opened or listed."""

    def test_real_dataset_names_are_refused(self):
        self.assertEqual([os.path.basename(p) for p in paths.DATASET_FOLDERS],
                         ["road", "SynCAN-master", "9) Car-Hacking Dataset"])
        for folder in ("road", "ROAD", "syncan-MASTER", "9) CAR-hacking dataset"):
            with self.subTest(folder), self.assertRaises(PathRefused):
                paths.check_not_dataset(ROOT / folder / "does_not_exist")

    def test_output_inside_the_project_is_limited(self):
        for folder in (".", "config", "src", "SRC/circuit_ids", "reports", "ml", "road",
                       "component3", "component3/outputs", "component3/output/../tests",
                       "component3/circuit_component3", "new_folder"):
            with self.subTest(folder), self.assertRaises(PathRefused):
                paths._check_output(ROOT / folder)
        for folder in ("component3/output", "component3/output/demo"):
            self.assertEqual(paths._check_output(ROOT / folder), str(ROOT / folder))


class OutputLinkTests(TempFolder, unittest.TestCase):
    def test_link_into_the_project_is_refused(self):
        (self.tmp / "link").symlink_to(ROOT / "reports")
        with self.assertRaises(PathRefused):
            paths.prepare_output_folder(self.tmp / "link" / "new")
        self.assertFalse((ROOT / "reports" / "new").exists())

    def test_outside_folder_is_created_privately(self):
        made = paths.prepare_output_folder(self.tmp / "a" / "b")
        self.assertEqual(os.stat(made).st_mode & 0o777, 0o700)


BAD_LINES = {
    "LINE_TOO_LONG": [b" " * (MAX_LINE_BYTES + 1)],
    "NOT_UTF8": [b"\xff\xfe", GOOD.replace(b"standard", b"\xc3")],
    "NOT_JSON": [b"", b"   ", b"{", GOOD + b" x", GOOD[:-1], b"[" * 4000,
                 GOOD.replace(b"5", b"NaN", 1), GOOD.replace(b"5", b"-Infinity", 1),
                 b"\xef\xbb\xbf" + GOOD,
                 # Formats used by the original datasets can never become messages.
                 b"(1030000009.191851) can0 6E0#595945450000FFFF",
                 b"1478195721.905736,02b0,5,ff,7f,00,05,49,R"],
    "DUPLICATE_FIELD": [GOOD[:-1] + b',"can_id":1}'],
    "WRONG_FIELDS": [b"1", b"null", b"[]", b"{}", GOOD[:-1] + b',"label":1}',
                     GOOD.replace(b'"dlc":2,', b"")],
    "BAD_PAYLOAD": [GOOD.replace(b"aBcD", x) for x in (b"abc", b"zz", b"0x12", b"12 34")]
    + [GOOD.replace(b'"aBcD"', b"5"), GOOD.replace(b"aBcD", "１２".encode())],
}


class FormatTests(unittest.TestCase):
    def test_valid_line_and_round_trip(self):
        self.assertEqual(parse_line(GOOD), CanInput(5, 208, 2, b"\xab\xcd", "standard"))
        self.assertEqual(parse_line(GOOD + b"\r").can_id, 208)
        for message in (msg(), msg(9, 0x7FF, 8, bytes(range(8))), msg(1, 5, None, b"\x01")):
            line = encode_message(message)
            self.assertEqual((line.count(b"\n"), parse_line(line[:-1])), (1, message))

    def test_only_valid_messages_can_be_encoded(self):
        for bad in (msg(-1), msg(0, 0x800), None):
            with self.assertRaises(ValueError):
                encode_message(bad)

    def test_every_bad_line_has_a_reason_and_never_raises(self):
        self.assertEqual(set(BAD_LINES), set(REASONS))
        for reason, lines in BAD_LINES.items():
            for line in lines:
                with self.subTest(reason=reason, line=line[:50]):
                    self.assertEqual(parse_line(line), MalformedInput(reason))

    def test_wrong_values_are_left_for_safe_engine_to_reject(self):
        """The parser must not repair, convert or hide values."""
        cases = ((b'"can_id":208', b'"can_id":-1', "NEGATIVE_CAN_ID"),
                 (b'"can_id":208', b'"can_id":"208"', "UNSUPPORTED_DATA_TYPE"),
                 (b'"can_id":208', b'"can_id":true', "UNSUPPORTED_DATA_TYPE"),
                 (b'"timestamp_us":5', b'"timestamp_us":5.0', "INVALID_TIMESTAMP_TYPE"),
                 (b'"timestamp_us":5', b'"timestamp_us":1e999', "NON_FINITE_TIMESTAMP"),
                 (b'"dlc":2', b'"dlc":9', "INVALID_DLC"),
                 (b'"dlc":2', b'"dlc":3', "PAYLOAD_DLC_MISMATCH"),
                 (b'"standard"', b'"extended"', "UNSUPPORTED_EXTENDED_FRAME"))
        for old, new, code in cases:
            with self.subTest(code=code, new=new):
                result = new_engine().process(parse_line(GOOD.replace(old, new)))
                self.assertEqual(result.input_faults[0]["fault"]["code"], code)
                self.assertIn(code, FAULT_MESSAGES)

    def test_malformed_input_becomes_a_structure_fault(self):
        result = new_engine().process(MalformedInput("NOT_JSON"))
        self.assertEqual(result.input_faults[0]["fault"]["code"],
                         "INVALID_MESSAGE_STRUCTURE")

    def test_chunk_sizes_never_change_the_result(self):
        rng = random.Random(3)
        lines = [GOOD, b"", b"bad", b"x" * (MAX_LINE_BYTES * 3), b" " * MAX_LINE_BYTES,
                 encode_message(msg(7))[:-1]] * 3
        for ending in (b"", b"\n"):
            data = b"\n".join(lines) + ending
            expected = [parse_line(line) for line in lines]
            for size in (1, 7, 4096, len(data), None):
                decoder, got, at = LineDecoder(), [], 0
                while at < len(data):
                    step = size or rng.randrange(1, 900)
                    got += decoder.feed(data[at:at + step])
                    self.assertLessEqual(len(decoder._buffer), MAX_LINE_BYTES)
                    at += step
                self.assertEqual(got + decoder.finish(), expected)
                self.assertEqual(decoder.finish(), [])


class SourceTests(TempFolder, unittest.TestCase):
    def test_file_source_keeps_order_and_bad_lines(self):
        path = self.tmp / "in.jsonl"
        path.write_bytes(encode_message(msg(2)) + b"bad\n" + encode_message(msg(1))[:-1])
        source = FileSource(path)
        self.assertEqual(drain(source), [msg(2), MalformedInput("NOT_JSON"), msg(1)])
        self.assertIs(source.receive(), ENDED)
        source.close()
        source.close()
        unread = FileSource(path)
        unread.close()
        with self.assertRaises(SourceClosed):
            unread.receive()

    def test_pipe_source_waits_joins_parts_and_ends(self):
        read, write = os.pipe()
        self.addCleanup(os.close, read)
        source = PipeSource(read)
        self.assertIs(source.receive(0), WAITING)
        line = encode_message(msg(4))
        os.write(write, line[:10])
        self.assertIs(source.receive(0.01), WAITING)  # an unfinished line is not a message
        os.write(write, line[10:] + line + b"last")
        self.assertEqual([source.receive(1), source.receive(1)], [msg(4), msg(4)])
        os.close(write)
        self.assertEqual(source.receive(1), MalformedInput("NOT_JSON"))
        self.assertIs(source.receive(1), ENDED)
        source.close()
        os.fstat(read)  # the caller's file descriptor is still open

    def test_queue_is_limited_ordered_and_counts_losses(self):
        source = QueueSource(2)
        self.assertEqual([source.submit(n) for n in (1, 2, 3)], [True, True, False])
        self.assertEqual((source.receive(0), source.dropped), (1, 1))
        self.assertTrue(source.submit(4))
        source.end()
        with self.assertRaises(SourceClosed):
            source.submit(5)
        self.assertEqual([source.receive(0), source.receive(0)], [2, 4])
        self.assertIs(source.receive(0), ENDED)

    def test_queue_waits_and_wakes_and_counts_unread_messages(self):
        source = QueueSource()
        began = time.monotonic()
        self.assertIs(source.receive(0.02), WAITING)
        self.assertGreaterEqual(time.monotonic() - began, 0.015)
        timer = threading.Timer(0.02, source.submit, ("x",))
        timer.start()
        self.assertEqual(source.receive(5), "x")
        timer.join()
        for n in range(3):
            source.submit(n)
        source.close()
        self.assertEqual(source.dropped, 3)
        for bad in (0, -1, 1.5, True):
            with self.assertRaises(ValueError):
                QueueSource(bad)

    def test_queue_with_many_threads_loses_nothing_unseen(self):
        source, accepted, got = QueueSource(50), [], []

        def produce(worker):
            for n in range(500):
                if source.submit((worker, n)):
                    accepted.append((worker, n))
        threads = [threading.Thread(target=produce, args=(w,)) for w in range(4)]
        reader = threading.Thread(target=lambda: got.extend(drain(source)))
        for t in [reader, *threads]:
            t.start()
        for t in threads:
            t.join()
        source.end()
        reader.join(10)
        self.assertFalse(reader.is_alive())
        self.assertEqual(sorted(got), sorted(accepted))
        self.assertEqual(len(got) + source.dropped, 2000)
        for worker in range(4):
            order = [n for w, n in got if w == worker]
            self.assertEqual(order, sorted(order))


class SimulatorTests(unittest.TestCase):
    def rules(self, scenario, seed=1, seconds=10):
        engine, found = new_engine(), Counter()
        for message in simulate(BASELINE, scenario, seed, seconds):
            result = engine.process(message)
            self.assertTrue(result.accepted)
            found.update(e["detection"]["rule_id"] for e in result.detections)
        found.update(e["detection"]["rule_id"] for e in engine.finish().detections)
        return found

    def test_each_scenario_gives_its_expected_result(self):
        for seed in range(5):
            with self.subTest(seed=seed):
                self.assertEqual(self.rules("normal", seed), {})
                self.assertEqual(self.rules("unknown_id", seed), {"R1": 5})
                high = self.rules("high_rate", seed)
                self.assertEqual(set(high), {"R2"})
                self.assertGreater(high["R2"], 20)
                self.assertEqual(self.rules("payload_change", seed), {})

    def test_same_inputs_repeat_and_seeds_differ(self):
        for name in SCENARIOS:
            one = simulate(BASELINE, name, 4)
            self.assertEqual(one, simulate(BASELINE, name, 4))
            self.assertNotEqual(one, simulate(BASELINE, name, 5))
            times = [m.timestamp_us for m in one]
            self.assertEqual(times, sorted(times))

    def test_only_the_stated_change_differs_from_normal_traffic(self):
        normal = simulate(BASELINE, "normal")
        changed = simulate(BASELINE, "payload_change")
        self.assertEqual([m[:3] for m in normal], [m[:3] for m in changed])  # same timing
        different = [(a, b) for a, b in zip(normal, changed) if a != b]
        self.assertGreater(len(different), 100)
        self.assertEqual(len({a.can_id for a, _ in different}), 1)
        self.assertEqual(len({b.payload for _, b in different}), 1)
        self.assertTrue(all(3 * S <= a.timestamp_us < 6 * S for a, _ in different))
        for name in ("unknown_id", "high_rate"):
            extra = Counter(simulate(BASELINE, name)) - Counter(normal)
            missing = Counter(normal) - Counter(simulate(BASELINE, name))
            self.assertTrue(extra)
            self.assertEqual((len({m.can_id for m in extra}), missing), (1, Counter()))

    def test_simulation_is_clearly_labelled(self):
        self.assertIn("NOT a real masquerade", SCENARIOS["payload_change"])

    def test_bad_options_are_refused(self):
        for args in (("attack",), ("normal", 1, 7), ("normal", 1, 601), ("normal", 1, 10.0)):
            with self.subTest(args), self.assertRaises(ValueError):
                simulate(BASELINE, *args)
        for args in (("normal", 1.5), ("normal", None), ("normal", True)):
            with self.subTest(args), self.assertRaises(TypeError):
                simulate(BASELINE, *args)
        with self.assertRaises(TypeError):
            simulate({}, "normal")


class PacingTests(unittest.TestCase):
    MESSAGES = [msg(50 * S), msg(50 * S), msg(52 * S), msg(51 * S), msg(112 * S)]

    def deliver(self, messages, speed):
        clock = FakeClock()
        source = PacedSource(IterableSource(messages), speed, clock=clock, sleep=clock.sleep)
        out = []
        while True:
            item = source.receive(None)
            if item is ENDED:
                return out
            out.append((item, round(clock.now - 100, 6)))

    def test_speed_changes_delivery_time_only(self):
        for speed, gap in ((1.0, 2), (2, 1), (0.5, 4)):
            with self.subTest(speed=speed):
                got = self.deliver(self.MESSAGES, speed)
                self.assertEqual([m for m, _ in got], self.MESSAGES)
                # The backwards message is delivered at once, without changing the plan.
                self.assertEqual([t for _, t in got], [0, 0, gap, gap, 62 / speed])

    def test_bad_timestamps_never_delay_replay(self):
        bad = [msg(float("nan")), MalformedInput("NOT_JSON"), msg(10**15), msg(-5)]
        got = self.deliver([msg(0), *bad, msg(S)], 1.0)
        self.assertEqual([t for _, t in got], [0, 0, 0, 0, 0, 1])

    def test_waiting_respects_the_timeout_and_keeps_the_message(self):
        clock = FakeClock()
        source = PacedSource(IterableSource([msg(0), msg(3 * S)]), clock=clock,
                             sleep=clock.sleep)
        self.assertEqual(source.receive(1), msg(0))
        self.assertIs(source.receive(1), WAITING)
        self.assertIs(source.receive(1), WAITING)
        self.assertEqual(source.receive(1), msg(3 * S))
        self.assertEqual(clock.now, 103)

    def test_delay_is_recorded_and_inner_source_is_used(self):
        clock = FakeClock()
        inner = ScriptSource([msg(0), Wait(1), msg(S)], clock)
        inner.dropped = 7
        source = PacedSource(inner, clock=clock, sleep=clock.sleep)
        source.receive(1)
        self.assertIs(source.receive(1), WAITING)
        clock.now += 4
        self.assertEqual(source.receive(1), msg(S))
        self.assertEqual((source.max_lag_s, source.dropped), (4, 7))
        source.close()
        self.assertEqual(inner.closed, 1)

    def test_bad_speeds_are_refused(self):
        for bad in (0, -1, 0.0099, 1000.1, 1e-308, float("nan"), float("inf"), True, "1",
                    None):
            with self.subTest(bad), self.assertRaises(ValueError):
                PacedSource(IterableSource([]), bad)
        for good in (0.01, 1, 1000):
            self.assertEqual(len(self.deliver(self.MESSAGES, good)), 5)


class FakeSplit:
    def __init__(self, frames, **changes):
        self._frames, self.opened = frames, []
        self._entry = dict({"track": "A", "purpose": "dev_attack", "format": "road_log"},
                           **changes)

    def entry(self, entry_id):
        return self._entry

    def frames(self, entry_id):
        self.opened.append(entry_id)
        return iter(self._frames)


class DevelopmentReplayTests(unittest.TestCase):
    MANIFEST = json.loads((ROOT / "config" / "split_manifest.json").read_text())

    def test_fixed_list_is_exactly_the_road_development_logs(self):
        expected = [e["id"] for e in self.MANIFEST["entries"]
                    if (e["track"], e["purpose"]) == ("A", "dev_attack")]
        self.assertEqual(sorted(APPROVED_DEVELOPMENT_LOGS), sorted(expected))
        self.assertEqual(len(expected), 7)
        self.assertIsInstance(APPROVED_DEVELOPMENT_LOGS, tuple)

    def test_everything_else_is_refused_before_any_reader_or_file_is_opened(self):
        other = [e["id"] for e in self.MANIFEST["entries"]
                 if e["id"] not in APPROVED_DEVELOPMENT_LOGS]
        self.assertEqual(len(other), 60)
        paths_ = [e["path"] for e in self.MANIFEST["entries"]]
        strange = ["", "road/../road/fuzzing_attack_1", "ROAD/FUZZING_ATTACK_1", None, 5,
                   "road/fuzzing_attack_1 ", ["road/fuzzing_attack_1"]]
        stop = AssertionError("a reader or file was opened")
        with mock.patch.object(replay, "checked_split_reader", side_effect=stop), \
                mock.patch("builtins.open", side_effect=stop), \
                mock.patch("os.open", side_effect=stop):
            for entry_id in other + paths_ + strange:
                with self.assertRaisesRegex(ReplayRefused, "approved"):
                    open_development_replay(entry_id)

    def test_there_is_no_unlock_option_or_label_access(self):
        self.assertEqual(list(inspect.signature(open_development_replay).parameters),
                         ["entry_id"])
        for path in (ROOT / "component3" / "component3_io").glob("*.py"):
            text = path.read_text()
            for word in ("allow_" + "locked", ".timed_labels", ".labels(",
                         ".injection_", "label_road"):
                self.assertNotIn(word, text, path.name)

    def open_with(self, split):
        with mock.patch.object(replay, "checked_split_reader", lambda: split):
            return open_development_replay(APPROVED_DEVELOPMENT_LOGS[0])

    def test_only_message_fields_are_passed_on(self):
        ref = SimpleNamespace(segment_id=0, capture_id="SECRET", row=9)
        split = FakeSplit([(ref, BASELINE.CanFrame(5, 0xD0, None, bytes(8)))])
        items = drain(self.open_with(split))
        self.assertEqual(items, [CanInput(5, 0xD0, None, bytes(8), "standard")])
        self.assertNotIn("SECRET", str(items))
        self.assertEqual(split.opened, [APPROVED_DEVELOPMENT_LOGS[0]])

    def test_changed_split_is_refused_before_reading(self):
        for change in ({"purpose": "test_attack"}, {"track": "B"}, {"format": "other"}):
            split = FakeSplit([], **change)
            with self.subTest(change), self.assertRaises(ReplayRefused):
                self.open_with(split)
            self.assertEqual(split.opened, [])

    def test_recording_gap_stops_instead_of_resetting(self):
        frame = BASELINE.CanFrame(5, 0xD0, None, bytes(8))
        source = self.open_with(FakeSplit([(SimpleNamespace(segment_id=0), frame),
                                           (SimpleNamespace(segment_id=1), frame)]))
        source.receive()
        with self.assertRaisesRegex(ReplayRefused, "gap"):
            source.receive()

    def test_reader_errors_are_clear(self):
        with mock.patch.object(replay, "checked_split_reader",
                               side_effect=OSError("missing")):
            with self.assertRaisesRegex(ReplayRefused, "could not be opened"):
                open_development_replay(APPROVED_DEVELOPMENT_LOGS[0])

    def test_real_checked_reader_loads_without_opening_datasets(self):
        """The verifier blocks dataset access, so this also proves none happens."""
        data = frozen_access.checked_split_reader()
        self.assertTrue(type(data).__module__.startswith("_component3_frozen_"))
        self.assertEqual(data.entry(APPROVED_DEVELOPMENT_LOGS[0])["purpose"], "dev_attack")
        with self.assertRaises(Exception) as caught:
            data.frames("road/fuzzing_attack_2")
        self.assertIn("is locked", str(caught.exception))


if __name__ == "__main__":
    unittest.main()
