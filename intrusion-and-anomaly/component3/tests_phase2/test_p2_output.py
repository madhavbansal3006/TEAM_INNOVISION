"""Event log, runtime events and full pipeline tests."""
import ast
import copy
import errno
import json
import os
import threading
import unittest
import uuid
from unittest import mock

from circuit_component3.schema_check import check_keywords
from component3_io import (SCENARIOS, EventLog, EventLogError, IterableSource,
                           LogCorruptError, LogFullError, MalformedInput, PacedSource,
                           Pipeline, QueueSource, read_run, simulate)
from component3_io import event_log as event_log_module
from component3_io.event_log import FINAL_RESERVE_BYTES
from component3_io.runtime_events import CODES, COUNTERS, END_REASONS, INPUT_KINDS
from p2_helpers import (BASELINE, COMPONENT, S, SCHEMAS, FakeClock, ScriptSource, TempFolder,
                        Wait, codes, msg, new_engine, problems)


def event(run_id, n=0, size=10):
    return {"event_id": str(uuid.uuid4()), "run_id": run_id, "n": n, "text": "x" * size}


class EventLogTests(TempFolder, unittest.TestCase):
    def setUp(self):
        super().setUp()
        self.run_id = str(uuid.uuid4())

    def log(self, **limits):
        log = EventLog(self.tmp, self.run_id, **limits)
        self.addCleanup(self.close_quietly, log)
        return log

    @staticmethod
    def close_quietly(log):
        try:
            log.close()
        except EventLogError:
            pass

    def test_every_value_is_saved_and_loaded_without_changes(self):
        log = self.log()
        saved = [dict(event(self.run_id, n), value=v) for n, v in enumerate(
            (None, True, 1, 1.5, 2**53 - 1, "a\nb\r \"\\\0é😀", [1, {"x": []}], {}))]
        for item in saved:
            log.append(item)
        log.close()
        log.close()  # safe to call again
        self.assertEqual(list(read_run(self.tmp, self.run_id).events), saved)
        with open(log.files[0], "rb") as fh:
            data = fh.read()
        self.assertEqual(data.count(b"\n"), len(saved))
        self.assertTrue(data.isascii())
        self.assertEqual(os.stat(log.files[0]).st_mode & 0o777, 0o600)

    def test_events_are_visible_before_the_log_closes(self):
        log = self.log()
        log.append(event(self.run_id))
        self.assertEqual(len(read_run(self.tmp, self.run_id).events), 1)

    def test_existing_files_and_links_are_never_overwritten(self):
        name = self.tmp / f"{self.run_id}-00001.jsonl"
        target = self.tmp / "target"
        target.write_text("keep")
        for make in (lambda: name.write_text("keep"), lambda: name.symlink_to(target),
                     lambda: name.symlink_to(self.tmp / "missing")):
            make()
            with self.assertRaisesRegex(EventLogError, "never overwritten"):
                EventLog(self.tmp, self.run_id)
            self.assertEqual(target.read_text(), "keep")
            self.assertFalse((self.tmp / "missing").exists())
            name.unlink()

    def test_rotation_keeps_every_event_in_order_and_within_limits(self):
        log = self.log(max_file_bytes=8192, max_total_bytes=200_000)
        saved = [event(self.run_id, n, 900) for n in range(60)]
        for item in saved:
            log.append(item)
        log.close()
        self.assertGreater(len(log.files), 5)
        self.assertTrue(all(os.path.getsize(f) <= 8192 for f in log.files))
        self.assertEqual(list(read_run(self.tmp, self.run_id).events), saved)

    def test_rotation_never_overwrites_the_next_file(self):
        log = self.log(max_file_bytes=8192, max_total_bytes=100_000)
        blocker = self.tmp / f"{self.run_id}-00002.jsonl"
        blocker.write_text("keep")
        with self.assertRaises(EventLogError):
            for n in range(20):
                log.append(event(self.run_id, n, 900))
        self.assertEqual((blocker.read_text(), log.state), ("keep", "failed"))

    def test_full_log_keeps_old_events_and_one_final_record(self):
        log = self.log(max_file_bytes=8192, max_total_bytes=16384)
        saved = []
        with self.assertRaises(LogFullError):
            while True:
                item = event(self.run_id, len(saved), 900)
                log.append(item)
                saved.append(item)
        self.assertEqual(log.state, "full")
        with self.assertRaises(EventLogError):  # a smaller event must not hide the gap
            log.append(event(self.run_id, size=1))
        final = event(self.run_id, -1, 1500)
        log.append_final(final)
        with self.assertRaises(EventLogError):
            log.append_final(event(self.run_id))
        log.close()
        self.assertLessEqual(sum(map(os.path.getsize, log.files)), 16384)
        contents = read_run(self.tmp, self.run_id)
        self.assertEqual((list(contents.events), contents.complete), (saved + [final], False))
        self.assertEqual(FINAL_RESERVE_BYTES, 4096)

    def test_final_space_cannot_be_used_early(self):
        log = self.log()
        with self.assertRaises(EventLogError):
            log.append_final(event(self.run_id))
        self.assertEqual(log.state, "open")

    def test_short_writes_are_completed(self):
        log, real = self.log(), os.write
        item = event(self.run_id, size=500)
        with mock.patch.object(event_log_module.os, "write",
                               lambda fd, data: real(fd, bytes(data[:7]))):
            log.append(item)
        self.assertEqual(list(read_run(self.tmp, self.run_id).events), [item])

    def partial_then_fail(self, error):
        real, calls = os.write, []

        def write(fd, data):
            calls.append(1)
            if len(calls) == 2:
                raise error
            return real(fd, bytes(data[:20]))
        return mock.patch.object(event_log_module.os, "write", write)

    def test_disk_full_during_a_line_removes_the_partial_line_and_stops(self):
        log, first = self.log(), event(self.run_id)
        log.append(first)
        with self.partial_then_fail(OSError(errno.ENOSPC, "full")):
            with self.assertRaisesRegex(EventLogError, "could not be saved"):
                log.append(event(self.run_id))
        with self.assertRaisesRegex(EventLogError, "failed"):
            log.append(event(self.run_id))
        contents = read_run(self.tmp, self.run_id)
        self.assertEqual((list(contents.events), contents.truncated_tail), ([first], False))

    def test_partial_line_that_cannot_be_removed_is_reported(self):
        log, first = self.log(), event(self.run_id)
        log.append(first)
        with self.partial_then_fail(OSError("failed")), \
                mock.patch.object(event_log_module.os, "ftruncate", side_effect=OSError):
            with self.assertRaises(EventLogError):
                log.append(event(self.run_id))
        contents = read_run(self.tmp, self.run_id)
        self.assertEqual((list(contents.events), contents.truncated_tail, contents.complete),
                         ([first], True, False))

    def test_ctrl_c_during_a_write_stops_the_log(self):
        log = self.log()
        with self.partial_then_fail(KeyboardInterrupt()), \
                self.assertRaises(KeyboardInterrupt):
            log.append(event(self.run_id))
        self.assertEqual((log.state, os.path.getsize(log.files[0])), ("failed", 0))

    def test_sync_failure_is_reported_and_the_file_is_still_closed(self):
        log = self.log()
        fd = log._fd
        with mock.patch.object(event_log_module.os, "fsync", side_effect=OSError("failed")):
            with self.assertRaisesRegex(EventLogError, "closed safely"):
                log.close()
        self.assertEqual(log.state, "failed")
        with self.assertRaises(OSError):
            os.fstat(fd)

    def test_bad_events_stop_the_log_instead_of_hiding_a_gap(self):
        other = event(str(uuid.uuid4()))
        for bad in (dict(event(self.run_id), x=float("nan")),
                    dict(event(self.run_id), x=object()), other, {}, None,
                    event(self.run_id, size=9000)):
            with self.subTest(str(bad)[:60]):
                self.run_id, old = str(uuid.uuid4()), self.run_id
                if isinstance(bad, dict) and bad.get("run_id") == old:
                    bad["run_id"] = self.run_id
                log = self.log(max_file_bytes=8192)
                with self.assertRaises(EventLogError):
                    log.append(bad)
                self.assertEqual((log.state, os.path.getsize(log.files[0])), ("failed", 0))

    def test_unsafe_run_ids_and_limits_are_refused(self):
        for bad in ("../x", "", self.run_id.upper() + "x", self.run_id + "\n", None):
            with self.subTest(bad), self.assertRaises(ValueError):
                EventLog(self.tmp, bad)
            with self.subTest(bad), self.assertRaises(ValueError):
                read_run(self.tmp, bad)
        for limits in ({"max_file_bytes": 10}, {"max_total_bytes": 10},
                       {"max_file_bytes": 8192, "max_total_bytes": 8192},
                       {"max_file_bytes": 10**9}):
            with self.subTest(limits), self.assertRaises(ValueError):
                self.log(**limits)
        with self.assertRaises(TypeError):
            self.log(max_file_bytes=True)
        self.assertEqual(list(self.tmp.iterdir()), [])


class ReadLogTests(TempFolder, unittest.TestCase):
    def setUp(self):
        super().setUp()
        self.run_id = str(uuid.uuid4())

    def write(self, number, *events, tail=b""):
        data = b"".join(json.dumps(e).encode() + b"\n" if isinstance(e, dict) else e
                        for e in events)
        (self.tmp / f"{self.run_id}-{number:05d}.jsonl").write_bytes(data + tail)

    def corrupt(self, text):
        with self.assertRaisesRegex(LogCorruptError, text):
            read_run(self.tmp, self.run_id)

    def test_missing_files_are_found(self):
        self.corrupt("missing")
        self.write(2, event(self.run_id))
        self.corrupt("missing")
        self.write(1, event(self.run_id))
        self.write(4, event(self.run_id))
        self.corrupt("missing")

    def test_damaged_lines_are_found(self):
        good = event(self.run_id)
        for bad in (b"{\n", b"\n", b"[]\n", b"5\n", b"\xff\n", b'{"run_id":1}\n',
                    b'{"event_id":"a","run_id":"b","x":NaN}\n', b"[" * 9000 + b"\n"):
            with self.subTest(bad[:20]):
                self.write(1, good, bad)
                self.corrupt("line 2: not a valid event")
        self.write(1, good, event(str(uuid.uuid4())))
        self.corrupt("another run")
        self.write(1, good, good)
        self.corrupt("repeated event_id")
        self.write(1, dict(good, event_id=5))
        self.corrupt("missing or repeated")

    def test_unfinished_line_is_allowed_only_at_the_very_end(self):
        good = event(self.run_id)
        self.write(1, good, tail=b'{"event')
        contents = read_run(self.tmp, self.run_id)
        self.assertEqual((list(contents.events), contents.truncated_tail, contents.complete),
                         ([good], True, False))
        self.write(2, event(self.run_id))
        self.corrupt("unfinished line before a later file")

    def test_linked_log_files_are_refused(self):
        other = self.tmp / "other"
        other.write_text("")
        os.link(other, self.tmp / f"{self.run_id}-00001.jsonl")
        with self.assertRaises(Exception) as caught:
            read_run(self.tmp, self.run_id)
        self.assertIn("more than one name", str(caught.exception))


class PipelineTests(TempFolder, unittest.TestCase):
    def run_pipeline(self, steps, *, log=True, clock=None, on_event="collect", **options):
        clock = clock or FakeClock()
        engine = options.pop("engine", None) or new_engine()
        limits = options.pop("limits", {})
        source = steps if not isinstance(steps, list) else ScriptSource(steps, clock)
        self.delivered = []
        if on_event == "collect":
            on_event = self.delivered.append
        self.log = EventLog(self.tmp, engine.run_id, **limits) if log else None
        self.source = source
        pipeline = Pipeline(engine, source, "simulated", log=self.log, on_event=on_event,
                            clock=clock, **options)
        summary = pipeline.run()
        c = summary.counters
        if log:
            self.assertEqual(c["events_logged"] + c["events_not_logged"],
                             c["events_produced"])
        if on_event:
            self.assertEqual(c["events_delivered"] + c["events_not_delivered"],
                             c["events_produced"])
        return summary

    def saved(self, summary):
        return read_run(self.tmp, summary.run_id)

    def assert_sequences(self, events):
        for key, runtime in (("sequence", False), ("runtime_sequence", True)):
            found = [e[key] for e in events
                     if (e["event_type"] == "runtime_status") == runtime]
            self.assertEqual(found, list(range(1, len(found) + 1)), key)

    def test_every_scenario_end_to_end(self):
        expected = {"normal": 0, "unknown_id": 5, "high_rate": None, "payload_change": 0}
        self.assertEqual(set(expected), set(SCENARIOS))
        for name, count in expected.items():
            with self.subTest(name):
                messages = simulate(BASELINE, name)
                summary = self.run_pipeline(IterableSource(messages))
                contents = self.saved(summary)
                self.assertEqual(list(contents.events), self.delivered)
                self.assertTrue(contents.complete)
                self.assertTrue(summary.ok)
                self.assertEqual((summary.end_reason, summary.log_complete,
                                  summary.delivery_complete, summary.engine_status),
                                 ("input_ended", True, True, "stopped"))
                self.assertEqual(summary.counters["items_received"], len(messages))
                self.assertEqual(codes(contents.events)[:2],
                                 ["RUN_STARTED", "health_status"])
                self.assertEqual(codes(contents.events)[-2:], ["health_status", "RUN_ENDED"])
                self.assert_sequences(contents.events)
                for item in contents.events:
                    self.assertEqual(problems(item), [])
                found = codes(contents.events).count("detection")
                self.assertTrue(found > 20 if count is None else found == count)

    def test_pipeline_detections_match_safe_engine_at_every_speed(self):
        messages = []
        for name in ("high_rate", "unknown_id"):
            offset = messages[-1].timestamp_us + 1 if messages else 0
            messages += [m._replace(timestamp_us=m.timestamp_us + offset)
                         for m in simulate(BASELINE, name)]
        messages[50:50] = [MalformedInput("NOT_JSON"), msg(10**15), msg(-1)]
        direct, expected = new_engine("same"), []
        for message in messages:
            expected += [e["detection"] for e in direct.process(message).detections]
        expected += [e["detection"] for e in direct.finish().detections]
        self.assertGreater(len(expected), 30)
        for speed in (None, 1.0, 0.25, 50):
            with self.subTest(speed=speed):
                clock = FakeClock()
                source = IterableSource(messages)
                if speed is not None:
                    source = PacedSource(source, speed, clock=clock, sleep=clock.sleep)
                summary = self.run_pipeline(source, clock=clock, engine=new_engine("same"))
                events = self.saved(summary).events
                self.assertEqual([e["detection"] for e in events
                                  if e["event_type"] == "detection"], expected)
                self.assertEqual(summary.messages_rejected, 3)

    def test_two_runs_share_a_folder_without_mixing(self):
        first = self.run_pipeline([msg(0)])
        before = self.saved(first)
        second = self.run_pipeline([msg(0)])
        self.assertNotEqual(first.run_id, second.run_id)
        self.assertEqual(self.saved(first), before)
        ids = [e["event_id"] for s in (first, second) for e in self.saved(s).events]
        self.assertEqual(len(ids), len(set(ids)))

    def test_missing_input_is_reported_once_and_does_not_run_the_detector(self):
        engine = new_engine()
        real, calls = engine._engine, []
        engine._engine = mock.Mock(wraps=real)
        engine._engine.process.side_effect = lambda f: calls.append(f) or real.process(f)
        summary = self.run_pipeline(
            [msg(0), Wait(4.9), msg(1), Wait(30), msg(2), Wait(5), msg(3)], engine=engine)
        events = self.saved(summary).events
        runtime = [(e["runtime"]["code"], e["runtime"]["silence_ms"])
                   for e in events if e["event_type"] == "runtime_status"]
        self.assertEqual([c for c, _ in runtime],
                         ["RUN_STARTED", "NO_INPUT", "INPUT_RESUMED", "NO_INPUT",
                          "INPUT_RESUMED", "RUN_ENDED"])
        for (_, got), want in zip(runtime[1:5], (5000, 30000, 5000, 5000)):
            self.assertAlmostEqual(got, want, delta=1)
        self.assertEqual([f.elapsed_us for f in calls], [0, 1, 2, 3])
        engine._engine.reset.assert_not_called()
        for item in events:
            self.assertEqual(problems(item), [])
            if item["event_type"] == "runtime_status":
                self.assertEqual(item["runtime"]["security_assessment"], "not_assessed")

    def test_input_that_never_starts_is_reported(self):
        summary = self.run_pipeline([Wait(6)], no_input_after_s=5)
        self.assertIn("NO_INPUT", codes(self.delivered))
        self.assertNotIn("INPUT_RESUMED", codes(self.delivered))
        self.assertTrue(summary.ok)

    def test_bad_lines_and_rejected_messages_are_visible(self):
        summary = self.run_pipeline([MalformedInput("NOT_JSON"), MalformedInput("NOT_JSON"),
                                     MalformedInput("NOT_UTF8"), msg(0, -1), msg(0)])
        self.assertEqual(summary.malformed_reasons, {"NOT_JSON": 2, "NOT_UTF8": 1})
        self.assertEqual((summary.counters["malformed_inputs"], summary.messages_rejected),
                         (3, 4))
        self.assertEqual(codes(self.delivered).count("input_fault"), 4)

    def test_a_run_that_ends_suspended_is_not_ok(self):
        summary = self.run_pipeline([msg(0), msg(3600 * S)])
        self.assertEqual((summary.end_reason, summary.suspended_at_end, summary.ok,
                          summary.engine_status), ("input_ended", True, False, "stopped"))
        recovered = self.run_pipeline([msg(0), msg(3600 * S), msg(1)])
        self.assertEqual((recovered.suspended_at_end, recovered.ok), (False, True))

    def test_lost_live_input_is_reported_and_makes_the_run_not_ok(self):
        source = QueueSource(2)
        for n in range(5):
            source.submit(msg(n))
        source.end()
        summary = self.run_pipeline(source)
        self.assertEqual((summary.counters["input_dropped"], summary.ok), (3, False))
        self.assertEqual(codes(self.delivered).count("INPUT_DROPPED"), 1)

    def test_growing_loss_is_limited_but_the_final_total_is_reported(self):
        clock = FakeClock()
        source = ScriptSource([], clock)

        def drop(n, seconds):
            def step():
                source.dropped += n
                clock.now += seconds
                return msg(0)
            return step
        source.steps = [drop(1, 0), drop(1, 0.1), drop(1, 0.1), drop(1, 1), drop(1, 0.1)]
        self.run_pipeline(source, clock=clock)
        found = [e["runtime"]["counters"]["input_dropped"] for e in self.delivered
                 if codes([e]) == ["INPUT_DROPPED"]]
        self.assertEqual(found, [1, 4, 5])

    def test_stop_request_ends_cleanly_and_counts_unread_queue_messages(self):
        stop, source = threading.Event(), QueueSource()
        for n in range(5):
            source.submit(msg(n))

        def on_event(item):
            if item["event_type"] == "detection":
                stop.set()
        summary = self.run_pipeline(source, on_event=on_event, stop_event=stop)
        self.assertEqual((summary.end_reason, summary.counters["items_received"],
                          summary.counters["input_dropped"], summary.ok),
                         ("stop_requested", 1, 4, False))
        self.assertTrue(self.saved(summary).complete)

    def test_stop_request_works_while_waiting(self):
        stop, source = threading.Event(), QueueSource()
        timer = threading.Timer(0.05, stop.set)
        timer.start()
        engine = new_engine()
        summary = Pipeline(engine, source, "live", on_event=lambda e: None,
                           stop_event=stop).run()
        timer.join()
        self.assertEqual((summary.end_reason, summary.ok), ("stop_requested", True))

    def test_source_failure_is_reported_after_final_checks(self):
        summary = self.run_pipeline([msg(0), OSError("private detail")])
        self.assertEqual((summary.end_reason, summary.ok, summary.engine_status),
                         ("source_error", False, "stopped"))
        events = self.saved(summary).events
        self.assertEqual(codes(events)[-3:], ["SOURCE_ERROR", "health_status", "RUN_FAILED"])
        self.assertNotIn("private detail", str(events))
        self.assertEqual((self.saved(summary).complete, self.source.closed), (True, 1))

    def test_source_close_failure_is_reported(self):
        clock = FakeClock()
        source = ScriptSource([msg(0)], clock, close_error=OSError("failed"))
        summary = self.run_pipeline(source, clock=clock)
        self.assertEqual((summary.end_reason, summary.ok), ("source_error", False))

    def test_detector_failure_ends_the_run(self):
        for where in ("process", "finish"):
            with self.subTest(where):
                engine = new_engine()
                engine._engine = mock.Mock(wraps=engine._engine)
                getattr(engine._engine, where).side_effect = RuntimeError("failed")
                summary = self.run_pipeline([msg(0), msg(1)], engine=engine)
                self.assertEqual((summary.end_reason, summary.engine_status, summary.ok),
                                 ("detector_failed", "failed", False))
                self.assertEqual(codes(self.saved(summary).events)[-2:],
                                 ["health_status", "RUN_FAILED"])

    def test_full_log_is_recorded_and_delivery_continues(self):
        summary = self.run_pipeline([msg(n) for n in range(40)],
                                    limits={"max_file_bytes": 8192,
                                            "max_total_bytes": 16384})
        self.assertEqual((summary.end_reason, summary.ok, summary.log_complete,
                          summary.delivery_complete), ("input_ended", False, False, True))
        self.assertEqual(codes(self.delivered).count("detection"), 40)
        self.assertEqual(codes(self.delivered).count("EVENT_LOG_FULL"), 1)
        contents = self.saved(summary)
        self.assertEqual((codes(contents.events)[-1], contents.complete),
                         ("EVENT_LOG_FULL", False))
        full = contents.events[-1]["runtime"]["counters"]
        self.assertEqual((full["events_logged"], full["events_not_logged"]),
                         (len(contents.events) - 1, 1))
        self.assertEqual(summary.counters["events_logged"], len(contents.events))
        # Saved events are the first ones, with no gap before the final record.
        self.assertEqual(list(contents.events[:-1]),
                         self.delivered[:len(contents.events) - 1])

    def test_write_failure_is_reported_once_and_every_event_is_still_delivered(self):
        real, calls = os.write, []

        def write(fd, data):
            calls.append(1)
            if len(calls) == 4:
                raise OSError(errno.ENOSPC, "full")
            return real(fd, data)
        with mock.patch.object(event_log_module.os, "write", write):
            summary = self.run_pipeline([msg(n) for n in range(10)])
        self.assertEqual((summary.log_complete, summary.delivery_complete, summary.ok),
                         (False, True, False))
        self.assertEqual(summary.counters["events_logged"], 3)
        self.assertEqual(codes(self.delivered).count("detection"), 10)
        self.assertEqual(codes(self.delivered).count("EVENT_LOG_FAILED"), 1)
        self.assertEqual(list(self.saved(summary).events), self.delivered[:3])
        self.assertFalse(self.saved(summary).complete)

    def test_sync_failure_at_the_end_is_reported_once(self):
        with mock.patch.object(event_log_module.os, "fsync", side_effect=OSError("failed")):
            summary = self.run_pipeline([msg(0)])
        self.assertEqual((summary.ok, summary.log_complete), (False, False))
        self.assertEqual(codes(self.delivered)[-2:], ["RUN_ENDED", "EVENT_LOG_FAILED"])

    def test_one_log_failure_is_not_reported_twice(self):
        with mock.patch.object(event_log_module.os, "write", side_effect=OSError("bad")), \
                mock.patch.object(event_log_module.os, "fsync", side_effect=OSError("bad")):
            self.run_pipeline([msg(0)])
        self.assertEqual(codes(self.delivered).count("EVENT_LOG_FAILED"), 1)

    def test_failed_receiver_is_not_called_again_and_logging_continues(self):
        calls = []

        def on_event(item):
            calls.append(item)
            if len(calls) == 3:
                raise BrokenPipeError
        summary = self.run_pipeline([msg(n) for n in range(5)], on_event=on_event)
        events = self.saved(summary).events
        self.assertEqual((len(calls), summary.ok, summary.delivery_complete,
                          summary.log_complete), (3, False, False, True))
        self.assertEqual(codes(events).count("OUTPUT_FAILED"), 1)
        self.assertEqual(codes(events).count("detection"), 5)
        self.assertTrue(self.saved(summary).complete)
        self.assert_sequences(events)
        for item in events:
            self.assertEqual(problems(item), [])

    def test_receiver_cannot_change_the_saved_event(self):
        def on_event(item):
            item.clear()
        summary = self.run_pipeline([msg(0)], on_event=on_event)
        self.assertEqual(codes(self.saved(summary).events).count("detection"), 1)

    def test_run_stops_when_no_output_works(self):
        def fail(item):
            raise ValueError("failed")
        one = self.run_pipeline([msg(n) for n in range(50)], log=False, on_event=fail)
        self.assertEqual((one.end_reason, one.counters["items_received"], one.ok),
                         ("no_working_output", 0, False))
        with mock.patch.object(event_log_module.os, "write", side_effect=OSError("bad")):
            both = self.run_pipeline([msg(n) for n in range(50)], on_event=fail)
        self.assertEqual((both.end_reason, both.counters["items_received"],
                          both.counters["events_logged"], both.counters["events_delivered"]),
                         ("no_working_output", 0, 0, 0))

    def test_output_that_fails_only_at_the_end_makes_the_run_not_ok(self):
        def on_event(item):
            if codes([item]) == ["RUN_ENDED"]:
                raise ValueError("failed")
        summary = self.run_pipeline([msg(0)], log=False, on_event=on_event)
        self.assertEqual((summary.ok, summary.delivery_complete), (False, False))

    def test_interruption_closes_files_and_leaves_an_incomplete_log(self):
        clock = FakeClock()
        source = ScriptSource([msg(0), KeyboardInterrupt()], clock)
        with self.assertRaises(KeyboardInterrupt):
            self.run_pipeline(source, clock=clock)
        self.assertEqual((source.closed, self.log._fd), (1, None))
        contents = read_run(self.tmp, self.log.run_id)
        self.assertEqual((codes(contents.events)[-1], contents.complete),
                         ("detection", False))

    def test_wrong_end_totals_are_not_called_complete(self):
        summary = self.run_pipeline([msg(0)])
        path = self.log.files[0]
        with open(path) as fh:
            lines = fh.readlines()
        with open(path, "w") as fh:
            fh.writelines(lines[:2] + lines[3:])  # delete one valid event
        self.assertFalse(self.saved(summary).complete)

    def test_invalid_setup_is_refused(self):
        engine, source = new_engine(), IterableSource([])

        def make(**changes):
            options = dict({"on_event": print}, **changes)
            return Pipeline(options.pop("engine", engine), options.pop("source", source),
                            options.pop("kind", "simulated"), **options)
        for bad in (0, -1, float("nan"), float("inf"), True, "5"):
            with self.subTest(bad), self.assertRaises(ValueError):
                make(no_input_after_s=bad)
        with self.assertRaises(ValueError):
            make(kind="road/fuzzing_attack_1")
        with self.assertRaises(ValueError):
            make(on_event=None)
        with self.assertRaises(ValueError):
            make(log=EventLog(self.tmp, new_engine().run_id))
        for changes in ({"engine": object()}, {"source": []}):
            with self.assertRaises(TypeError):
                make(**changes)
        finished = new_engine()
        finished.finish()
        with self.assertRaises(ValueError):
            make(engine=finished)
        used = Pipeline(new_engine(), source, "simulated", on_event=lambda e: None)
        used.run()
        with self.assertRaises(RuntimeError):
            used.run()


class RuntimeSchemaTests(unittest.TestCase):
    SCHEMA = SCHEMAS["runtime_status"]

    def setUp(self):
        self.example = json.loads(
            (COMPONENT / "examples" / "runtime_status_event.json").read_text())

    def test_example_and_draft_label(self):
        check_keywords(self.SCHEMA)
        self.assertEqual(problems(self.example), [])
        self.assertIn("DRAFT", self.SCHEMA["title"])
        self.assertIn("NOT the final contract", self.SCHEMA["description"])

    def test_phase1_definitions_are_shared_exactly(self):
        for name, value in self.SCHEMA["$defs"].items():
            self.assertEqual(value, SCHEMAS["event"]["$defs"][name])

    def test_runtime_and_phase1_events_cannot_be_confused(self):
        from circuit_component3.schema_check import errors
        self.assertTrue(errors(self.example, SCHEMAS["event"]))
        for item in new_engine().process(msg(0)).events + (new_engine().health(),):
            self.assertTrue(errors(item, self.SCHEMA))

    def test_schema_and_code_use_the_same_values(self):
        body = self.SCHEMA["properties"]["runtime"]["properties"]
        self.assertEqual(body["code"]["enum"], list(CODES))
        self.assertEqual(body["input_kind"]["enum"], list(INPUT_KINDS))
        self.assertEqual(body["end_reason"]["enum"], [None, *END_REASONS])
        self.assertEqual(body["counters"]["required"], list(COUNTERS))

    def test_wrong_combinations_are_rejected(self):
        changes = ({"security_assessment": "attack"}, {"silence_ms": None},
                   {"end_reason": "input_ended"}, {"input_kind": "road"},
                   {"code": "RUN_STARTED"}, {"code": "RUN_ENDED", "silence_ms": None},
                   {"code": "RUN_ENDED", "silence_ms": None, "end_reason": "source_error"},
                   {"code": "RUN_FAILED", "silence_ms": None, "end_reason": "input_ended"},
                   {"filename": "x"})
        for change in changes:
            with self.subTest(change):
                bad = copy.deepcopy(self.example)
                bad["runtime"].update(change)
                self.assertTrue(problems(bad))
        ended = copy.deepcopy(self.example)
        ended["runtime"].update(code="RUN_ENDED", silence_ms=None, end_reason="input_ended")
        self.assertEqual(problems(ended), [])


class ScopeTests(unittest.TestCase):
    def test_only_standard_library_and_component3_imports(self):
        allowed = {"collections", "enum", "json", "math", "os", "random", "re", "select",
                   "stat", "threading", "time", "typing", "unicodedata",
                   "circuit_component3"}
        files = list((COMPONENT / "component3_io").glob("*.py"))
        self.assertEqual(len(files), 10)
        for path in files:
            text = path.read_text()
            for node in ast.walk(ast.parse(text)):
                if isinstance(node, ast.Import):
                    names = {a.name.split(".")[0] for a in node.names}
                elif isinstance(node, ast.ImportFrom) and not node.level:
                    names = {node.module.split(".")[0]}
                else:
                    continue
                self.assertLessEqual(names, allowed, path.name)
            for word in (".reset(", "class RuleEngine", "sys.argv", "argparse"):
                self.assertNotIn(word, text, path.name)
            if path.name != "frozen_access.py":
                for word in ("_model_bytes", "_checked_files", "_import_checked"):
                    self.assertNotIn(word, text, path.name)


if __name__ == "__main__":
    unittest.main()
