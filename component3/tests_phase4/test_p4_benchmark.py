"""Benchmark tests. They check correctness and honesty, NEVER how fast it is."""
import ast
import contextlib
import copy
import getpass
import io
import json
import os
import platform
import re
import subprocess
import sys
import tempfile
import threading
import unittest
from collections import Counter
from pathlib import Path
from unittest import mock

import benchmark
from circuit_component3 import SafeEngine
from component3_bench import environment, measure, processes, report, stats, traffic
from component3_bench.measure import Expected, Problems, TimedQueue
from component3_io import (ENDED, WAITING, MalformedInput, PathRefused, encode_message,
                           parse_line)
from component3_io.frozen_access import model_ids
from p4_helpers import BASELINE, COMPONENT, ROOT, S, FakeNs, TempFolder


# The only computer details that may be saved. A new field, such as a computer
# name, must be reviewed and added here first.
ENVIRONMENT_FIELDS = {
    "system", "release", "macos_version", "machine", "cpu", "logical_cores", "memory_gb",
    "power_at_start", "load_average_at_start", "python", "python_implementation",
    "python_compiler", "component3_code_sha256", "model_profile"}


def text_values(value):
    """Every text value inside a result. Field names are not values."""
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for item in value.values():
            yield from text_values(item)
    elif isinstance(value, (list, tuple)):
        for item in value:
            yield from text_values(item)


def private_details(result, names=None, paths=None) -> list:
    """Find private names and paths without false alarms from parts of words.

    A name counts if it is a whole value, or a whole part of a path or an address
    (such as /Users/max/ or max@computer). Searching for the letters anywhere would
    find "max" in "max_us", and "release" in an ordinary field name.
    """
    if names is None:
        node = platform.node()
        names = (getpass.getuser(), node, node.split(".")[0], ROOT.name)
    if paths is None:
        paths = (str(Path.home()), str(ROOT))
    values, found = list(text_values(result)), []
    for name in filter(None, names):
        whole = re.compile(rf"(?:^|[/\\@]){re.escape(name)}(?:$|[/\\@])", re.IGNORECASE)
        if any(whole.search(value) for value in values):
            found.append(name)
    for path in paths:
        if path not in ("", os.sep) and any(path.casefold() in value.casefold()
                                            for value in values):
            found.append(path)
    return found


class TrafficTests(unittest.TestCase):
    def test_each_workload_gives_its_expected_detections(self):
        wanted = {"normal": set(), "r1_flood": {"R1"}, "r2_flood": {"R2"},
                  "mixed": {"R1", "R2", "R4"}, "soak": {"R1"}}
        self.assertEqual(set(wanted), {*traffic.WORKLOADS, traffic.SOAK})
        for name, rules in wanted.items():
            with self.subTest(name):
                problems = Problems()
                # 11 seconds also checks the join between two blocks.
                work = traffic.make_workload(BASELINE, name, 11)
                found = measure.expected_results(BASELINE, work, problems)
                self.assertEqual((set(found.rules), problems), (rules, []))
                self.assertEqual(found.rejected, 330 if name == "mixed" else 0)
                self.assertEqual(len(found.frames) + found.rejected, len(work.items))
                if name == "r1_flood":
                    self.assertEqual(found.rules["R1"], 11 * traffic.FLOOD_PER_S)
                if name == "r2_flood":  # all 67 IDs alert at every check from 1 s
                    self.assertEqual(found.rules["R2"] % 67, 0)
                    self.assertGreaterEqual(found.rules["R2"], 67 * 99)

    def test_normal_traffic_uses_every_known_id_at_close_to_its_normal_rate(self):
        ids = model_ids(BASELINE)
        counts = Counter(parse_line(i.line[:-1]).can_id
                         for i in traffic.make_block(BASELINE, "normal"))
        self.assertEqual(set(counts), {int(i, 16) for i in ids})
        for text_id, info in ids.items():
            want = traffic.BLOCK_US / info["median_gap_us"]
            self.assertLessEqual(abs(counts[int(text_id, 16)] - want), 0.5 + want * 1e-9)
        self.assertEqual(round(sum(counts.values()) / 10), 2239)

    def test_traffic_repeats_exactly_and_seeds_differ(self):
        for name in (*traffic.WORKLOADS, traffic.SOAK):
            one = traffic.make_block(BASELINE, name, 3)
            self.assertEqual(one, traffic.make_block(BASELINE, name, 3))
            self.assertNotEqual(one, traffic.make_block(BASELINE, name, 4))
            self.assertEqual([i.time_us for i in one], sorted(i.time_us for i in one))
            self.assertTrue(all(0 <= i.time_us < traffic.BLOCK_US for i in one))

    def test_blocks_join_without_a_gap_and_only_times_change(self):
        block = traffic.make_block(BASELINE, "normal")
        items = list(traffic.stream(block, 20))
        self.assertEqual(len(items), 2 * len(block))
        for first, later in zip(block, items[len(block):]):
            a, b = parse_line(first.line[:-1]), parse_line(later.line[:-1])
            self.assertEqual(b, a._replace(timestamp_us=a.timestamp_us + 10 * S))
            self.assertEqual(later, traffic.Item(b.timestamp_us, encode_message(b)))
        gaps = {}
        for item in items:
            m = parse_line(item.line[:-1])
            gaps.setdefault(m.can_id, []).append(m.timestamp_us)
        for times in gaps.values():  # each ID stays regular across the join
            steps = [b - a for a, b in zip(times, times[1:])]
            self.assertLessEqual(max(steps) - min(steps), 1)

    def test_bad_lines_move_correctly_too(self):
        block = traffic.make_block(BASELINE, "mixed")
        for item in traffic.stream(block, 20):
            value = parse_line(item.line[:-1])
            if isinstance(value, MalformedInput):
                self.assertEqual(item.line, b"not json\n")
            else:
                self.assertEqual(value.timestamp_us, item.time_us)

    def test_recording_and_in_memory_input_are_the_same(self):
        work = traffic.make_workload(BASELINE, "mixed", 3)
        self.assertEqual(tuple(parse_line(x) for x in work.data.split(b"\n")[:-1]),
                         work.inputs)
        self.assertTrue(all(i.time_us < 3 * S for i in work.items))
        with self.assertRaises(ValueError):
            traffic.make_block(BASELINE, "attack")


class StatsTests(unittest.TestCase):
    def test_nearest_rank_percentiles_by_hand(self):
        values = list(range(1, 11))
        for percent, want in ((1, 1), (50, 5), (51, 6), (90, 9), (95, 10), (99.9, 10)):
            self.assertEqual(stats.percentile(values, percent), want)
        thousand = list(range(1, 1001))
        self.assertEqual([stats.percentile(thousand, p) for _, p in stats.PERCENTILES],
                         [500, 950, 990, 999])
        self.assertEqual(stats.percentile([7], 50), 7)
        with self.assertRaises(ValueError):
            stats.percentile([], 50)

    def test_summary_keeps_the_worst_value(self):
        got = stats.summarise_ns([1000] * 99 + [5_000_000])
        self.assertEqual(got, {"count": 100, "p50_us": 1.0, "p95_us": 1.0, "p99_us": 1.0,
                               "p99_9_us": 5000.0, "max_us": 5000.0})
        self.assertIsNone(stats.summarise_ns([]))

    def test_repeated_runs_show_the_median_and_worst_run(self):
        runs = [{"count": 1, "max_us": v} for v in (1, 100, 2)]
        self.assertEqual(stats.across_runs(runs),
                         {"max_us": {"median_run": 2, "worst_run": 100}})
        self.assertEqual(stats.median([1, 2, 3, 10]), 2.5)
        self.assertIsNone(stats.across_runs([]))
        self.assertIsNone(stats.across_runs([runs[0], None]))

    def test_memory_rule_by_hand(self):
        def check(values):
            return stats.memory_growth([(k * 1000, v) for k, v in enumerate(values)])
        start_up = [5.0, 10.0]
        flat = check(start_up + [20.0] * 6)
        self.assertEqual((flat["difference_mb"], flat["possible_growth"]), (0, False))
        self.assertEqual(flat["slope_mb_per_million_messages"], 0)
        at_limit = check(start_up + [20.0] * 4 + [22.0] * 2)
        above = check(start_up + [20.0] * 4 + [22.1] * 2)
        self.assertEqual((at_limit["possible_growth"], above["possible_growth"]),
                         (False, True))
        line = check([20 + 0.5 * k for k in range(40)])
        self.assertEqual((line["slope_mb_per_million_messages"], line["possible_growth"]),
                         (500.0, True))
        self.assertFalse(check([30.0 - k for k in range(12)])["possible_growth"])
        self.assertEqual(stats.GROWTH_MB, 2.0)
        with self.assertRaises(ValueError):
            check([1.0] * 7)


class MeasurementTests(TempFolder, unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.work = traffic.make_workload(BASELINE, "mixed", 2)
        cls.expected = measure.expected_results(BASELINE, cls.work, Problems())

    def recording(self):
        path = self.tmp / "in.jsonl"
        path.write_bytes(self.work.data)
        return str(path)

    def test_all_layers_count_the_same_detections(self):
        problems, total = Problems(), sum(self.expected.rules.values())
        self.assertGreater(total, 100)
        runs = (measure.engine_run(BASELINE, self.expected.frames),
                measure.safe_run(BASELINE, self.work.inputs),
                measure.full_run(BASELINE, self.recording(), self.expected, problems, "x"))
        self.assertEqual(([r["events"] for r in runs], problems), ([total] * 3, []))
        self.assertTrue(all(r["wall_s"] > 0 for r in runs))
        self.assertGreater(runs[2]["log_bytes"], 10_000)

    def test_wrong_results_make_every_layer_invalid(self):
        wrong = Expected(self.expected.frames, {"R1": 1}, self.expected.rejected + 1)
        problems = Problems()
        measure.throughput(BASELINE, self.work, wrong, 1, problems)
        for text in ("engine: detections", "safe_engine: detections",
                     "full_path: detections", "full_path: saved detections",
                     "full_path: rejected messages"):
            self.assertTrue(any(text in p for p in problems), (text, problems))

    def test_a_different_safe_engine_result_is_found(self):
        real = SafeEngine.process

        def lose_detections(engine, message):
            result = real(engine, message)
            return result._replace(events=tuple(
                e for e in result.events if e["event_type"] != "detection"))
        problems = Problems()
        with mock.patch.object(measure.SafeEngine, "process", lose_detections):
            measure.expected_results(BASELINE, self.work, problems)
        self.assertEqual(len(problems), 1)
        self.assertIn("matches the frozen engine", problems[0])

    def test_bad_run_summaries_are_found(self):
        def summary(**changes):
            values = {"ok": True, "messages_rejected": 0, "events_not_logged": 0,
                      "input_dropped": 0, **changes}
            return mock.Mock(ok=values["ok"], messages_rejected=values["messages_rejected"],
                             counters=values)
        for changes in ({"ok": False}, {"messages_rejected": 1}, {"events_not_logged": 1},
                        {"input_dropped": 1}, {}):
            problems = Problems()
            measure.check_run(summary(**changes), Expected((), {}, 0), problems, "x")
            self.assertEqual(len(problems), len(changes), changes)

    def test_warm_up_is_left_out_and_slowest_speed_is_kept(self):
        walls = iter([100.0, 1.0, 4.0, 2.0] * 3)  # the first run of each layer is warm-up
        total = sum(self.expected.rules.values())

        def fake(*args):
            return {"wall_s": next(walls), "cpu_s": 1.0, "events": total}
        with mock.patch.object(measure, "engine_run", fake), \
                mock.patch.object(measure, "safe_run", fake), \
                mock.patch.object(measure, "full_run", fake):
            got = measure.throughput(BASELINE, self.work, self.expected, 3, Problems())
        n = len(self.work.inputs)
        for layer in ("safe_engine", "full_path"):
            self.assertEqual(
                (len(got[layer]["runs"]), got[layer]["messages_per_s_fastest"],
                 got[layer]["messages_per_s_median"], got[layer]["messages_per_s_slowest"]),
                (3, n, round(n / 2), round(n / 4)))
            self.assertEqual(got[layer]["times_workload_rate_slowest"], 0.5)

    def test_every_call_is_timed_once_in_order(self):
        seen = []
        got = measure.call_times(seen.append, [3, 1, 2])
        self.assertEqual((seen, got["count"]), ([3, 1, 2], 3))

    def test_call_time_is_the_difference_between_two_clock_reads(self):
        clock = FakeNs()
        with mock.patch.object(measure, "CLOCK", clock):
            got = measure.call_times(lambda ms: clock.sleep(ms / 1000), [1, 2, 50])
        self.assertEqual((got["p50_us"], got["max_us"]), (2000.0, 50_000.0))

    def test_gap_test_includes_the_longest_accepted_gap(self):
        from circuit_component3.validation import MAX_FORWARD_JUMP_US
        self.assertEqual(max(measure.GAPS_S) * S, MAX_FORWARD_JUMP_US)
        got = measure.gap_times(BASELINE, 2)
        self.assertEqual({k: v["count"] for k, v in got.items()},
                         {"1s": 2, "10s": 2, "60s": 2})
        with mock.patch.object(measure, "GAPS_S", (61,)), self.assertRaises(RuntimeError):
            measure.gap_times(BASELINE, 1)

    def test_rule_delays_use_traffic_time_and_never_change(self):
        one = measure.rule_delays(BASELINE)
        self.assertEqual(one, measure.rule_delays(BASELINE))
        self.assertEqual((one["R1"]["alerts"], one["R1"]["detection_ms"],
                          one["R1"]["next_message_wait_ms_max"]), (5, 0, 0))
        self.assertTrue(0 < one["R2"]["detection_ms"] <= 1000)
        self.assertGreater(one["R2"]["next_message_wait_ms_max"], 0)


class RealTimeTests(unittest.TestCase):
    def test_delay_includes_late_sending_and_queue_time(self):
        """Timing only the processing would report 1 ms here. The truth is 10 ms."""
        clock, source = FakeNs(), TimedQueue()
        with mock.patch.object(measure, "CLOCK", clock):
            due = clock.now
            clock.now += 2_000_000                        # sent 2 ms late
            source.submit("message", due)
            clock.now += 7_000_000                        # waits 7 ms in the queue
            self.assertEqual(source.receive(0), "message")
            self.assertEqual(source.current_due, due)
            clock.now += 1_000_000                        # takes 1 ms to process
            self.assertIs(source.receive(0), WAITING)
        self.assertEqual((list(source.responses), list(source.late)),
                         ([10_000_000], [2_000_000]))
        self.assertIsNone(source.current_due)

    def test_every_message_including_the_last_has_a_response_time(self):
        source = TimedQueue()
        for n in range(3):
            source.submit(n, 0)
        source.end()
        got = [source.receive(0) for _ in range(4)]
        self.assertEqual((got[:3], got[3]), ([0, 1, 2], ENDED))
        self.assertEqual((len(source.responses), source.received), (3, 3))

    def test_backlog_and_lost_messages_are_counted(self):
        source = TimedQueue(4)
        self.assertEqual([source.submit(n, 0) for n in range(6)], [True] * 4 + [False] * 2)
        source.receive(0)
        self.assertEqual((source.submitted, source.dropped, source.max_backlog), (4, 2, 3))
        source.close()
        self.assertEqual(source.dropped, 5)

    def test_sender_follows_the_plan_and_never_slows_down(self):
        clock = FakeNs()
        items = [traffic.Item(t, b"") for t in (0, 1000, 5000, 5000, 9000)]
        sent = []

        class Slow:
            ended = 0

            def submit(self, value, due):
                sent.append((value, due, clock.now))
                if value == "b":
                    clock.now += 6_000_000  # a 6 ms pause makes later messages late

            def end(self):
                self.ended += 1
        slow, start = Slow(), clock.now
        measure.send_on_time(slow, items, "abcde", start, clock=clock, sleep=clock.sleep)
        self.assertEqual([(v, d - start) for v, d, _ in sent],
                         [("a", 0), ("b", 1_000_000), ("c", 5_000_000), ("d", 5_000_000),
                          ("e", 9_000_000)])  # planned times do not move
        self.assertEqual([t - start for _, _, t in sent],
                         [0, 1_000_000, 7_000_000, 7_000_000, 9_000_000])
        self.assertEqual(slow.ended, 1)

    def test_sender_error_still_ends_the_queue(self):
        source = mock.Mock()
        source.submit.side_effect = RuntimeError
        with self.assertRaises(RuntimeError):
            measure.send_on_time(source, [traffic.Item(0, b"")], "a", 0)
        source.end.assert_called_once()

    def test_short_real_run_checks_everything(self):
        work = traffic.make_workload(BASELINE, "mixed", 1)
        problems = Problems()
        expected = measure.expected_results(BASELINE, work, problems)
        got = measure.real_time_run(BASELINE, work, expected, problems)
        self.assertEqual(problems, [])
        self.assertEqual((got["response"]["count"], got["sender_late"]["count"]),
                         (len(work.items), len(work.items)))
        # Alerts from finish() have no triggering message, so there may be fewer.
        self.assertTrue(0 < got["alert_delay"]["count"]
                        <= expected.rules["R1"] + expected.rules.get("R2", 0))
        self.assertEqual((got["lost_input"], got["failed_writes"]), (0, 0))

    def test_lost_input_and_wrong_detections_make_a_run_invalid(self):
        work = traffic.make_workload(BASELINE, "r1_flood", 1)
        expected = measure.expected_results(BASELINE, work, Problems())
        problems, real = Problems(), TimedQueue

        def stalled_sender(source, items, inputs, started, **_):
            for item, value in zip(items, inputs):  # sends everything at once
                source.submit(value, started)
            source.end()
        with mock.patch.object(measure, "TimedQueue", lambda: real(50)), \
                mock.patch.object(measure, "send_on_time", stalled_sender):
            got = measure.real_time_run(BASELINE, work, expected, problems)
        self.assertGreater(got["lost_input"], 0)
        for text in ("run was ok", "lost input", "detections", "messages analysed",
                     "responses measured"):
            self.assertTrue(any(text in p for p in problems), (text, problems))

    def test_alert_delay_starts_at_the_message_that_triggered_it(self):
        """A long pause in saving must be included in the alert delay."""
        work = traffic.make_workload(BASELINE, "soak", 1)
        expected = measure.expected_results(BASELINE, work, Problems())
        real, waited = measure.EventLog.append, threading.Event()

        def slow_append(log, event):
            if event["event_type"] == "detection" and not waited.is_set():
                waited.wait(0.1)
                waited.set()
            real(log, event)
        with mock.patch.object(measure.EventLog, "append", slow_append):
            got = measure.real_time_run(BASELINE, work, expected, Problems())
        self.assertGreaterEqual(got["alert_delay"]["max_us"], 95_000)
        self.assertGreaterEqual(got["response"]["max_us"], got["alert_delay"]["max_us"])
        self.assertGreater(got["max_backlog"], 50)


class ProcessTests(TempFolder, unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.work = traffic.make_workload(BASELINE, "mixed", 1)
        cls.expected = measure.expected_results(BASELINE, cls.work, Problems())

    def test_real_cli_is_measured_and_checked(self):
        problems = Problems()
        got = processes.replay_runs(self.work, self.expected, 1, problems)
        idle = processes.idle_run(1, problems)
        self.assertEqual(problems, [])
        for result in (got, idle):
            self.assertTrue(1 < result["peak_mb_max"] < 1000)
            self.assertGreater(result["cpu_s_median"], 0)

    def test_wrong_cli_results_are_found(self):
        wrong = Expected((), {"R1": 1}, 0)  # exit code 7 is now unexpected too
        problems = Problems()
        processes.replay_runs(self.work, wrong, 1, problems)
        self.assertTrue(any("exit code: got 7, expected 0" in p for p in problems))
        self.assertTrue(any("saved detections" in p for p in problems))

    def test_missing_log_is_found(self):
        for folder in (self.tmp, self.tmp / "missing"):
            problems = Problems()
            processes.check_saved(str(folder), {}, problems, "x")
            self.assertEqual(problems, ["x: no event log was created"])

    def test_short_long_run_sends_and_checks_everything(self):
        problems = Problems()
        got = processes.long_run(BASELINE, 20, 10, problems)
        self.assertEqual(problems, [])
        self.assertEqual((got["messages"], got["r1_alerts_expected"]),
                         (2 * len(traffic.make_block(BASELINE, traffic.SOAK)), 200))
        self.assertGreaterEqual(len(got["samples"]), 8)
        sent = [n for n, _ in got["samples"]]
        self.assertEqual(sent, sorted(set(sent)))
        self.assertTrue(all(1 < mb < 1000 for _, mb in got["samples"]))
        self.assertIsNotNone(got["growth"])

    def test_cli_that_stops_early_is_invalid(self):
        problems = Problems()
        stopped = [sys.executable, "-I", "-c", "import sys; sys.exit(3)"]
        with mock.patch.object(processes, "_command", lambda *a: stopped), \
                mock.patch.object(processes, "current_mb", lambda pid: 1.0):
            got = processes.long_run(BASELINE, 20, 10, problems)
        self.assertLess(got["messages"], 40_000)
        for text in ("stopped early", "exit code: got 3", "messages sent", "no event log"):
            self.assertTrue(any(text in p for p in problems), (text, problems))

    def test_current_memory_reads_the_right_process(self):
        self.assertTrue(1 < processes.current_mb(os.getpid()) < 5000)
        with mock.patch.object(processes.subprocess, "run",
                               return_value=mock.Mock(stdout=" 1000\n")) as run:
            self.assertEqual(processes.current_mb(42), 1.024)
        self.assertEqual(run.call_args[0][0], ["/bin/ps", "-o", "rss=", "-p", "42"])

    def child(self, code):
        process = subprocess.Popen([sys.executable, "-I", "-B", "-c", code],
                                   stdin=subprocess.PIPE, stdout=subprocess.PIPE, bufsize=0)

        def clean_up():
            if process.poll() is None:
                process.kill()
                process.wait()
            process.stdin.close()
            process.stdout.close()
        self.addCleanup(clean_up)
        return process

    def test_both_memory_measurements_see_a_known_100_mb(self):
        """A flat memory result means nothing if the measurement cannot see memory."""
        found = []
        for mb in (0, 100):
            process = self.child(f"import sys; x = b'x' * ({mb} * 10**6); "
                                 "sys.stdout.write('r'); sys.stdout.flush(); "
                                 "sys.stdin.read(1)")
            self.assertEqual(process.stdout.read(1), b"r")
            current = processes.current_mb(process.pid)
            process.stdin.write(b"x")
            code, usage = processes._wait(process)
            self.assertEqual(code, 0)
            found.append((current, processes.peak_mb(usage.ru_maxrss)))
        for small, large in zip(*found):
            self.assertTrue(90 <= large - small <= 110, found)

    def test_a_process_that_really_grows_is_flagged(self):
        process = self.child("import sys\nx = []\nwhile sys.stdin.read(1):\n"
                             "    x.append(b'y' * 500_000)\n"
                             "    sys.stdout.write('r')\n    sys.stdout.flush()")
        points = []
        for step in range(24):
            process.stdin.write(b"x")
            self.assertEqual(process.stdout.read(1), b"r")
            points.append((step, processes.current_mb(process.pid)))
        self.assertTrue(stats.memory_growth(points)["possible_growth"], points)

    def test_peak_memory_units(self):
        with mock.patch.object(processes.sys, "platform", "darwin"):
            self.assertEqual(processes.peak_mb(5_000_000), 5.0)
        with mock.patch.object(processes.sys, "platform", "linux"):
            self.assertEqual(processes.peak_mb(1000), 1.02)

    def test_partial_pipe_writes_are_completed(self):
        got = []

        def write(data):
            got.append(bytes(data[:3]))
            return len(got[-1])
        processes._send(mock.Mock(**{"stdin.write": write}), b"0123456789")
        self.assertEqual(b"".join(got), b"0123456789")


class EnvironmentTests(unittest.TestCase):
    def test_environment_has_what_is_needed_to_compare_results(self):
        env = environment.describe(BASELINE)
        for key in ("system", "machine", "cpu", "logical_cores", "memory_gb", "python",
                    "power_at_start", "load_average_at_start", "component3_code_sha256",
                    "model_profile"):
            self.assertIn(key, env)
        self.assertEqual(env["model_profile"], dict(BASELINE.profile))
        self.assertEqual(len(env["component3_code_sha256"]), 64)

    def test_personal_details_are_not_recorded(self):
        env = environment.describe(BASELINE)
        self.assertEqual(private_details(env), [])
        self.assertEqual(set(env), ENVIRONMENT_FIELDS)

    def test_a_unique_fake_identity_never_appears(self):
        """A made-up name cannot match by chance, so search for it everywhere."""
        fake = "zq7-private-name-x9"
        with mock.patch.object(getpass, "getuser", lambda: fake), \
                mock.patch.object(platform, "node", lambda: fake), \
                mock.patch.object(Path, "home", lambda: Path("/") / fake), \
                mock.patch.dict(os.environ, {"USER": fake, "LOGNAME": fake,
                                             "HOSTNAME": fake, "HOME": f"/{fake}"}):
            text = json.dumps(environment.describe(BASELINE))
        self.assertNotIn(fake, text)

    def test_real_leaks_are_still_found(self):
        leaks = ("max", "MAX", "/Users/max/project", "/home/Max", "C:\\Users\\max\\x",
                 "max@computer", "user@max")
        for value in leaks:
            for result in ({"a": value}, {"a": [{"b": [1, value]}]}, [value], value):
                with self.subTest(value=value, result=result):
                    self.assertEqual(private_details(result, ("max",), ()), ["max"])
        for value in ("/private/place", "saved in /Private/Place/file", "x/private/place"):
            with self.subTest(value):
                self.assertEqual(private_details({"a": value}, (), ("/private/place",)),
                                 ["/private/place"])
        self.assertEqual(private_details({"a": "my-mac.local"}, ("my-mac.local",), ()),
                         ["my-mac.local"])

    def test_ordinary_words_are_not_false_alarms(self):
        result = {"max_us": 5, "release": "25.6.0", "samples": ["Median / max", "maximum"],
                  "note": "the release uses Python; mark the maximum"}
        names = ("max", "sam", "ian", "mark", "release", "python", "", None)
        self.assertEqual(private_details(result, names, ("", os.sep)), [])

    def test_power_states_are_read_correctly(self):
        def power(batt, settings):
            with mock.patch.object(environment.sys, "platform", "darwin"), \
                    mock.patch.object(environment, "_ask",
                                      lambda *a: batt if "batt" in a else settings):
                return environment.power()
        self.assertEqual(power("Now drawing from 'Battery Power'", " lowpowermode  1\n"),
                         {"source": "battery", "low_power_mode": "on"})
        self.assertEqual(power("Now drawing from 'AC Power'", " lowpowermode  0\n"),
                         {"source": "mains", "low_power_mode": "off"})
        self.assertEqual(power("", ""),
                         {"source": "unknown", "low_power_mode": "unknown"})

    def test_missing_system_tools_do_not_stop_the_benchmark(self):
        self.assertEqual(environment._ask("/does/not/exist"), "")

    def test_code_checksum_changes_with_the_code(self):
        before = environment.code_sha256()
        self.assertEqual(before, environment.code_sha256())
        real = Path.read_bytes
        for name in ("rules", "safe_engine.py", "pipeline.py", "main.py", "measure.py",
                     "benchmark.py", "c3.py"):
            def changed(path, name=name):
                return real(path) + (b"x" if path.name == name else b"")
            with self.subTest(name), mock.patch.object(Path, "read_bytes", changed):
                same = environment.code_sha256() == before
                # rules.py is frozen, and has its own checksum in model_profile.
                self.assertEqual(same, name == "rules")


class QuickRunTests(TempFolder, unittest.TestCase):
    """One real quick run in its own process, shared by these tests."""
    result = None

    @classmethod
    def setUpClass(cls):
        cls.folder = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.folder.cleanup)
        cls.done = subprocess.run(
            [sys.executable, "-I", "-B",
             str(COMPONENT / "tests_phase4" / "guarded_benchmark.py"), "--quick",
             "--output-dir", cls.folder.name],
            capture_output=True, text=True, timeout=180, stdin=subprocess.DEVNULL)
        cls.files = sorted(Path(cls.folder.name).iterdir())
        for path in cls.files:
            if path.suffix == ".json":
                cls.result = json.loads(path.read_text())

    def test_quick_run_is_valid_and_saves_two_private_files(self):
        self.assertEqual(self.done.returncode, 0, self.done.stdout + self.done.stderr)
        self.assertIn("RESULT: VALID", self.done.stdout)
        self.assertEqual(sorted(p.suffix for p in self.files), [".json", ".md"])
        self.assertTrue(all(p.stat().st_mode & 0o777 == 0o600 for p in self.files))
        self.assertEqual((self.result["valid"], self.result["problems"]), (True, []))

    def test_every_required_measurement_is_saved(self):
        self.assertEqual(set(self.result["workloads"]), set(traffic.WORKLOADS))
        for name, w in self.result["workloads"].items():
            with self.subTest(name):
                for layer in report.LAYERS:
                    self.assertEqual(len(w["throughput"][layer]["runs"]), 2)
                for layer in ("engine", "safe_engine"):
                    for key in ("p50_us", "p95_us", "p99_us", "p99_9_us", "max_us"):
                        self.assertIn(key, w["call_times"][layer]["summary"])
                for key in ("response", "sender_late", "max_backlog", "lost_input",
                            "failed_writes"):
                    self.assertIsNotNone(w["real_time"][key])
                self.assertEqual(w["real_time"]["alert_delay"] is None, name == "normal")
                self.assertGreater(w["cli"]["peak_mb_max"], 0)
        self.assertGreater(self.result["long_run"]["messages"], 100_000)
        self.assertIn(self.result["long_run"]["growth"]["possible_growth"], (True, False))
        self.assertEqual(self.result["environment"]["component3_code_sha256"],
                         environment.code_sha256())

    def test_report_matches_the_saved_results_and_states_its_limits(self):
        text = next(p for p in self.files if p.suffix == ".md").read_text()
        self.assertEqual(text, report.to_markdown(self.result))
        for wanted in ("QUICK RUN", "NOT gateway results", "nothing about detection "
                       "accuracy", "no pass mark", "should have arrived",
                       "Extra cost of one call timer", "Power at start / end"):
            self.assertIn(wanted, text)

    def test_results_have_no_personal_details(self):
        report_text = next(p for p in self.files if p.suffix == ".md").read_text()
        self.assertEqual(private_details([self.result, report_text]), [])
        self.assertEqual(set(self.result["environment"]), ENVIRONMENT_FIELDS)
        # Common names and folder names must not cause false alarms.
        names = ("max", "sam", "ian", "mark", "dev", "release", "component3", "python")
        self.assertEqual(private_details([self.result, report_text], names, ()), [])

    def test_leaks_in_real_results_are_found(self):
        for leak in (getpass.getuser(), str(ROOT), str(Path.home() / "x")):
            changed = copy.deepcopy(self.result)
            changed["environment"]["cpu"] = leak
            with self.subTest(kind=len(leak)):
                self.assertTrue(private_details(changed))
        self.assertTrue(private_details(["text " + str(ROOT) + " text"]))

    def test_report_text_never_adds_an_identity(self):
        fake = "zq7-private-name-x9"
        with mock.patch.object(getpass, "getuser", lambda: fake), \
                mock.patch.object(platform, "node", lambda: fake), \
                mock.patch.dict(os.environ, {"USER": fake, "HOME": f"/{fake}"}):
            self.assertNotIn(fake, report.to_markdown(self.result))

    def changed(self, change):
        result = copy.deepcopy(self.result)
        change(result)
        return report.to_markdown(result)

    def test_invalid_results_cannot_look_valid(self):
        text = self.changed(lambda r: r.update(valid=False, problems=["lost alerts"]))
        self.assertIn("INVALID: do not use these results", text)
        self.assertIn("lost alerts", text)
        self.assertNotIn("**Valid:**", text)

    def test_memory_growth_is_clearly_reported(self):
        def grow(r):
            r["long_run"]["growth"]["possible_growth"] = True
        self.assertIn("**Possible memory growth", self.changed(grow))
        self.assertNotIn("within the limit", self.changed(grow))
        self.assertIn("could not be checked",
                      self.changed(lambda r: r["long_run"].update(growth=None)))

    def test_worst_run_is_shown_next_to_the_median_run(self):
        def slow(r):
            r["workloads"]["normal"]["real_time"]["response"]["max_us"] = {
                "median_run": 1_000.0, "worst_run": 98_765_000.0}
        self.assertIn("1.000 / 98,765.000", self.changed(slow))

    def test_saving_never_overwrites(self):
        with mock.patch.object(report, "uuid4", return_value=mock.Mock(hex="a" * 32)), \
                mock.patch.object(report, "datetime") as when:
            when.now.return_value.strftime.return_value = "time"
            first = report.save(self.result, self.tmp)
            before = [Path(p).read_bytes() for p in first]
            with self.assertRaises(FileExistsError):
                report.save({**self.result, "valid": False}, self.tmp)
        self.assertEqual([Path(p).read_bytes() for p in first], before)

    def test_results_cannot_be_saved_in_protected_folders(self):
        for folder in (ROOT / "reports", ROOT / "component3/docs", ROOT / "ROAD/x"):
            with self.assertRaises(PathRefused):
                report.save(self.result, folder)


class MainTests(TempFolder, unittest.TestCase):
    def main(self, *args):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = benchmark.main([*args, "--output-dir", str(self.tmp)])
        return code, out.getvalue()

    def test_invalid_result_is_saved_but_returns_1(self):
        bad = {"valid": False, "problems": ["lost alerts"]}
        with mock.patch.object(benchmark, "run", return_value=bad), \
                mock.patch.object(report, "to_markdown", return_value="INVALID\n"):
            code, out = self.main("--quick")
        self.assertEqual((code, len(list(self.tmp.iterdir()))), (1, 2))
        self.assertIn("PROBLEM: lost alerts", out)
        self.assertIn("RESULT: INVALID", out)
        self.assertNotIn("RESULT: VALID", out)

    def test_errors_return_1_and_save_nothing(self):
        with mock.patch.object(benchmark, "run", side_effect=RuntimeError("broken")):
            code, out = self.main("--quick")
        self.assertEqual((code, list(self.tmp.iterdir())), (1, []))
        self.assertIn("RESULT: FAILED (RuntimeError: broken)", out)

    def test_protected_folder_is_refused_before_a_long_run(self):
        out = io.StringIO()
        with mock.patch.object(benchmark, "run") as run, contextlib.redirect_stdout(out):
            self.assertEqual(benchmark.main(["--output-dir", str(ROOT / "reports")]), 1)
        run.assert_not_called()
        self.assertIn("PathRefused", out.getvalue())

    def test_code_changes_and_missing_memory_samples_make_a_run_invalid(self):
        nothing = {"growth": None}
        with mock.patch.object(benchmark, "WORKLOADS", {}), \
                mock.patch.object(processes, "idle_run", return_value={}), \
                mock.patch.object(processes, "long_run", return_value=nothing), \
                mock.patch.object(environment, "code_sha256", side_effect=["a", "b"]):
            result = benchmark.run(dict(benchmark.QUICK), say=lambda text: None)
        self.assertEqual((result["valid"], len(result["problems"])), (False, 2))
        self.assertIn("code changed", result["problems"][1])

    def test_full_and_quick_settings(self):
        self.assertEqual(set(benchmark.FULL), set(benchmark.QUICK))
        self.assertEqual((benchmark.FULL["quick"], benchmark.QUICK["quick"]),
                         (False, True))
        self.assertGreaterEqual(benchmark.FULL["repeats"], 5)
        self.assertGreaterEqual(benchmark.FULL["real_time_repeats"], 3)
        self.assertGreaterEqual(benchmark.FULL["gap_repeats"], 50)
        self.assertGreaterEqual(benchmark.FULL["long_run_seconds"], 2400)


class ScopeTests(unittest.TestCase):
    def test_only_standard_library_and_component3_imports(self):
        allowed = {"argparse", "array", "collections", "datetime", "gc", "hashlib", "json",
                   "math", "os", "pathlib", "platform", "random", "subprocess", "sys",
                   "tempfile", "threading", "time", "typing", "uuid", "circuit_component3",
                   "component3_io", "component3_bench"}
        files = [*(COMPONENT / "component3_bench").glob("*.py"), COMPONENT / "benchmark.py"]
        self.assertEqual(len(files), 8)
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
            for word in ("open_development_replay", "checked_split_reader",
                         "allow_" + "locked", "gc.disable", "class RuleEngine",
                         "platform.node", "getuser", "gethostname"):
                self.assertNotIn(word, text, path.name)


if __name__ == "__main__":
    unittest.main()
