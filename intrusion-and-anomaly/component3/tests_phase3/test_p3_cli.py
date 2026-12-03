"""End-to-end tests of the real CLI, with the real frozen model."""
import errno
import json
import os
import resource
import shutil
import signal
import subprocess
import sys
import threading
import time
import unittest
from unittest import mock

from component3_cli import early, main as cli, streams
from component3_io import ENDED, SCENARIOS, WAITING, PathRefused, read_run, simulate
from component3_io.frozen_access import model_ids
from p3_helpers import (BASELINE, COMPONENT, ROOT, S, TIMEOUT, Live, TempFolder, c3, codes,
                        command, detections, lines, msg, rules)


class BasicCommandTests(TempFolder, unittest.TestCase):
    def test_check_passes_and_writes_no_json(self):
        result = c3("check")
        self.assertEqual((result.code, result.out), (0, b""))
        self.assertEqual(result.err.count("PASS: simulated"), 4)
        for text in ("road-single-vehicle-rules-v1", "Not valid for other vehicles",
                     "does not measure accuracy", "not a real masquerade"):
            self.assertIn(text, result.err)

    def test_the_real_script_also_works_without_the_test_wrapper(self):
        done = subprocess.run([sys.executable, "-I", "-B", str(COMPONENT / "c3.py"), "check"],
                              capture_output=True, timeout=TIMEOUT, cwd=self.tmp)
        self.assertEqual((done.returncode, done.stdout), (0, b""))
        self.assertIn(b"CHECK PASSED", done.stderr)

    def test_help_explains_the_limits(self):
        result = c3("--help")
        self.assertEqual(result.code, 0)
        text = " ".join(result.out.decode().split())
        self.assertIn("It does NOT mean there was no attack", text)
        self.assertIn("cannot control CAN messages", text)

    def test_invalid_commands_return_2_and_write_no_events(self):
        for args in ((), ("attack",), ("simulate",), ("simulate", "attack"),
                     ("simulate", "normal", "--seconds", "7"),
                     ("simulate", "normal", "--seed", "x"),
                     ("simulate", "normal", "--speed", "0"),
                     ("simulate", "normal", "--speed", "nan"),
                     ("simulate", "normal", "--no-events"),
                     ("simulate", "normal", "--log-limit-mb", "5"),
                     ("simulate", "normal", "--messages-only", "--log-dir", "x"),
                     ("simulate", "normal", "--messages-only", "--speed", "1"),
                     ("simulate", "normal", "--no-input-after", "0"),
                     ("simulate", "normal", "--no-input-after", "inf"),
                     ("simulate", "normal", "--sec", "9"),  # no shortened options
                     ("replay",), ("replay", "--file", "a", "--development", "b"),
                     ("run", "--speed", "1"), ("run", "--log-limit-mb", "0"),
                     ("check", "--log-dir", "x")):
            with self.subTest(args):
                result = c3(*args)
                self.assertEqual((result.code, result.out), (2, b""))
                self.assertIn("usage:", result.err)


class SimulateAndReplayTests(TempFolder, unittest.TestCase):
    def test_each_scenario_gives_its_expected_result(self):
        self.assertEqual(set(SCENARIOS),
                         {"normal", "unknown_id", "high_rate", "payload_change"})
        for name in SCENARIOS:
            with self.subTest(name):
                result = c3("simulate", name)
                self.assertEqual(result.code, 0)  # alerts are not software failures
                events, found = result.events, rules(result.events)
                if name == "high_rate":
                    self.assertEqual(set(found), {"R2"})
                else:
                    self.assertEqual(found, {"R1": 5} if name == "unknown_id" else {})
                self.assertEqual((codes(events)[0], codes(events)[-1]),
                                 ("RUN_STARTED", "RUN_ENDED"))
                self.assertEqual({e["runtime"]["input_kind"] for e in events
                                  if e["event_type"] == "runtime_status"}, {"simulated"})
                self.assertIn("SIMULATED", result.err)
                self.assertIn("does not mean there was no attack", result.err)

    def test_restarts_repeat_detections_but_never_ids(self):
        first, second = (c3("simulate", "unknown_id").events for _ in range(2))
        self.assertEqual(detections(first), detections(second))
        ids = [e["event_id"] for e in first + second]
        self.assertEqual(len(ids), len(set(ids)))
        self.assertEqual(len({e["run_id"] for e in first + second}), 2)
        frozen_ids = [{e["detection"]["event_id"] for e in events
                       if e["event_type"] == "detection"} for events in (first, second)]
        self.assertFalse(frozen_ids[0] & frozen_ids[1])

    def test_log_and_output_have_exactly_the_same_events(self):
        result = c3("simulate", "high_rate", "--log-dir", self.tmp / "logs")
        saved = read_run(self.tmp / "logs", self.log_run())
        self.assertEqual((result.code, saved.complete), (0, True))
        self.assertEqual(list(saved.events), result.events)

    def test_no_events_saves_only_to_the_log(self):
        result = c3("simulate", "unknown_id", "--log-dir", self.tmp / "logs", "--no-events")
        saved = read_run(self.tmp / "logs", self.log_run())
        self.assertEqual((result.code, result.out), (0, b""))
        self.assertEqual((saved.complete, rules(saved.events)), (True, {"R1": 5}))
        self.assertIn("5 alerts", result.err)

    def test_saved_messages_replay_the_same_at_every_speed(self):
        messages = c3("simulate", "high_rate", "--messages-only", "--seed", "3")
        self.assertEqual(messages.code, 0)
        self.assertEqual(messages.out, lines(*simulate(BASELINE, "high_rate", 3)))
        path = self.tmp / "recording.jsonl"
        path.write_bytes(messages.out)
        expected = detections(c3("simulate", "high_rate", "--seed", "3").events)
        self.assertGreater(len(expected), 20)
        for speed in ("max", "1000", "20"):
            with self.subTest(speed=speed):
                result = c3("replay", "--file", path, "--speed", speed)
                self.assertEqual(result.code, 0)
                self.assertEqual(detections(result.events), expected)
                self.assertEqual(result.events[0]["runtime"]["input_kind"], "recording")
                self.assertNotIn(b"recording.jsonl", result.out)

    def test_two_real_processes_joined_by_a_pipe(self):
        first = subprocess.Popen(command("simulate", "unknown_id", "--messages-only"),
                                 stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        second = subprocess.run(command("run"), stdin=first.stdout, capture_output=True,
                                timeout=TIMEOUT)
        first.stdout.close()
        first.stderr.close()
        self.assertEqual((first.wait(TIMEOUT), second.returncode), (0, 0))
        events = [json.loads(line) for line in second.stdout.splitlines()]
        self.assertEqual(rules(events), {"R1": 5})
        self.assertEqual(events[0]["runtime"]["input_kind"], "stream")


class RunTests(TempFolder, unittest.TestCase):
    def test_information_only_rules_are_never_alerts(self):
        ids = model_ids(BASELINE)
        slow = next(int(i, 16) for i, v in ids.items() if v["group"] == "R3")

        def payload(can_id, change=0):
            value = int(ids[f"{can_id:03X}"]["constant_bits"]["8"]["value"], 16)
            return (value ^ change).to_bytes(8, "big")
        messages = [msg(k * 10_000, 0xD0, 8, payload(0xD0)) for k in range(150)]
        messages += [msg(1_500_000 + k * 1000, slow, 8, payload(slow)) for k in range(8)]
        messages += [msg(1_700_000 + k, 0xD0, 8, payload(0xD0, 2**64 - 1)) for k in range(3)]
        messages += [msg(5 * S, slow, 8, payload(slow))]
        result = c3("run", data=lines(*messages))
        self.assertEqual(result.code, 0)
        self.assertEqual(set(rules(result.events)), {"R3", "R4", "R6"})
        for event in result.events:
            if event["event_type"] == "detection":
                self.assertIs(event["detection"]["alert_enabled"], False)
                self.assertIsNone(event["alert_sent_time"])
        self.assertIn("0 alerts (R1 and R2)", result.err)

    def test_bad_input_is_separate_and_later_messages_still_work(self):
        data = (lines(msg(0)) + b"not json\n\xff\n\n"
                + b'{"timestamp_us":1,"can_id":-1,"dlc":0,"payload":"",'
                  b'"frame_type":"standard"}\n' + b"x" * 10_000 + b"\n" + lines(msg(1)))
        result = c3("run", data=data)
        self.assertEqual(result.code, cli.MESSAGES_REJECTED)
        self.assertEqual(rules(result.events), {"R1": 2})
        self.assertEqual(codes(result.events).count("input_fault"), 5)
        self.assertIn("7 received, 2 analysed, 5 rejected", result.err)
        self.assertIn("LINE_TOO_LONG 1, NOT_JSON 2, NOT_UTF8 1", result.err)

    def test_empty_input_finishes_without_claiming_safety(self):
        result = c3("run")
        self.assertEqual((result.code, codes(result.events)[-1]), (0, "RUN_ENDED"))
        self.assertIn("0 received", result.err)
        self.assertIn("does not mean there was no attack", result.err)

    def test_suspended_analysis_is_incomplete_even_though_input_ended(self):
        result = c3("run", data=lines(msg(0), msg(3600 * S)))
        self.assertEqual(result.code, cli.INCOMPLETE)
        for text in ("STATUS TIMESTAMP_JUMP", "analysis was suspended",
                     "Do not treat this as 'no attack'"):
            self.assertIn(text, result.err)

    def test_missing_input_is_reported_live_and_then_resumes(self):
        live = Live(self, "run", "--no-input-after", "0.2")
        live.wait_for(b'"code":"NO_INPUT"')
        live.send(lines(msg(0)))
        live.wait_for(b'"rule_id":"R1"')
        live.process.stdin.close()
        # communicate() cannot flush a closed stdin, so wait and read directly.
        out, err = live.process.stdout.read(), live.process.stderr.read()
        self.assertEqual(live.process.wait(TIMEOUT), 0)
        found = codes([json.loads(x) for x in (live.out + out).splitlines()])
        self.assertLess(found.index("NO_INPUT"), found.index("INPUT_RESUMED"))
        self.assertLess(found.index("INPUT_RESUMED"), found.index("detection"))
        self.assertIn(b"STATUS NO_INPUT", err)

    def test_events_arrive_while_input_is_still_open(self):
        live = Live(self, "run")
        for k in range(3):
            live.send(lines(msg(k)))
            live.wait_for(b'"rule_id":"R1"')
            self.assertIsNone(live.process.poll())


class RefusedInputTests(TempFolder, unittest.TestCase):
    def refused(self, result):
        self.assertEqual((result.code, result.out), (cli.INPUT_REFUSED, b""))
        self.assertIn("REFUSED input", result.err)

    def test_dataset_paths_are_refused_before_opening(self):
        """Only names that do not exist are used. The process guard is also active."""
        (self.tmp / "link").symlink_to(ROOT / "road" / "does_not_exist")
        (self.tmp / "folder").symlink_to(ROOT / "SynCAN-master")
        for path in (ROOT / "road/does_not_exist", ROOT / "ROAD/does_not_exist",
                     ROOT / "component3/../road/does_not_exist", self.tmp / "link",
                     self.tmp / "folder/does_not_exist"):
            with self.subTest(str(path)):
                self.refused(c3("replay", "--file", path))

    def test_unapproved_log_ids_are_refused(self):
        for entry_id in ("road/fuzzing_attack_2", "road/ambient_dyno_reverse",
                         "road/accelerator_attack_drive_1", "hcrl/DoS_dataset#dev",
                         "road/attacks/fuzzing_attack_1.log", ""):
            with self.subTest(entry_id):
                self.refused(c3("replay", "--development", entry_id))

    def test_missing_and_special_files_are_refused(self):
        for path in (self.tmp / "missing", self.tmp):
            self.refused(c3("replay", "--file", path))

    def test_redirected_files_are_refused(self):
        path = self.tmp / "input"
        path.write_bytes(lines(msg(0)))
        with open(path, "rb") as fh:
            done = subprocess.run(command("run"), stdin=fh, capture_output=True,
                                  timeout=TIMEOUT)
        self.assertEqual((done.returncode, done.stdout), (cli.INPUT_REFUSED, b""))

    def test_error_text_cannot_control_the_terminal(self):
        result = c3("replay", "--file", "missing\x1b[31m\nFAKE LINE")
        self.refused(result)
        self.assertTrue(all(c.isprintable() or c == "\n" for c in result.err))
        with mock.patch.object(streams, "write_all") as write:
            streams.say("a\x1b[31m\nb‮\x07é")
        self.assertEqual(write.call_args[0], (2, "a?[31m?b??é\n".encode()))

    def test_refused_input_does_not_create_a_log(self):
        c3("replay", "--file", self.tmp / "missing", "--log-dir", self.tmp / "logs")
        self.assertFalse((self.tmp / "logs").exists())


class OutputFailureTests(TempFolder, unittest.TestCase):
    def test_protected_log_folders_are_refused(self):
        (self.tmp / "link").symlink_to(ROOT / "reports")
        for folder in (ROOT / "reports", ROOT / "SRC/new", ROOT / "component3/tests",
                       ROOT / "road/new", self.tmp / "link/new"):
            with self.subTest(str(folder)):
                result = c3("simulate", "normal", "--log-dir", folder)
                self.assertEqual((result.code, result.out), (cli.OUTPUT_REFUSED, b""))
                self.assertIn("REFUSED output", result.err)

    def test_unusable_log_folder_is_refused(self):
        (self.tmp / "file").write_text("keep")
        result = c3("simulate", "normal", "--log-dir", self.tmp / "file")
        self.assertEqual((result.code, result.out), (cli.OUTPUT_REFUSED, b""))
        self.assertEqual((self.tmp / "file").read_text(), "keep")

    def test_output_cannot_be_added_to_a_protected_file(self):
        """The file is opened read-only here, so this test cannot change it."""
        for stream in ("stdout", "stderr"):
            with self.subTest(stream), open(ROOT / "reports/ml_report.md", "rb") as fh:
                pipes = {"stdout": subprocess.PIPE, "stderr": subprocess.PIPE, stream: fh}
                done = subprocess.run(command("simulate", "normal"), timeout=TIMEOUT,
                                      stdin=subprocess.DEVNULL, **pipes)
                self.assertEqual(done.returncode, cli.OUTPUT_REFUSED)

    def test_output_to_a_normal_outside_file_works(self):
        with open(self.tmp / "out", "wb") as fh:
            done = subprocess.run(command("simulate", "unknown_id"), stdout=fh,
                                  stderr=subprocess.PIPE, timeout=TIMEOUT)
        self.assertEqual(done.returncode, 0)
        events = [json.loads(x) for x in (self.tmp / "out").read_bytes().splitlines()]
        self.assertEqual(rules(events), {"R1": 5})

    def test_file_location_checks(self):
        path = self.tmp / "out"
        with open(path, "wb") as fh:
            self.assertEqual(os.path.realpath(streams.path_of(fh.fileno())), str(path))
            streams.check_output_stream(fh.fileno())
            for bad in (ROOT / "config/x", ROOT / "road/x", ROOT / "component3/c3.py"):
                with mock.patch.object(streams, "path_of", lambda fd: str(bad)), \
                        self.assertRaises(PathRefused):
                    streams.check_output_stream(fh.fileno())
            allowed = str(ROOT / "component3/output/events.jsonl")
            with mock.patch.object(streams, "path_of", lambda fd: allowed):
                streams.check_output_stream(fh.fileno())
            with mock.patch.object(streams, "path_of", side_effect=OSError), \
                    self.assertRaises(PathRefused):
                streams.check_output_stream(fh.fileno())
            os.link(path, self.tmp / "second")
            with self.assertRaisesRegex(PathRefused, "more than one name"):
                streams.check_output_stream(fh.fileno())

    def closed(self, shell_text, *args):
        """Use sh to really close a stream, and start the REAL script directly.

        The test wrapper imports other code first. That could take a closed
        stream's number, and hide whether c3.py protects itself. These commands
        use only made-up traffic and a temporary folder.
        """
        real = [sys.executable, "-I", "-B", str(COMPONENT / "c3.py"), *map(str, args)]
        return subprocess.run(["/bin/sh", "-c", f'exec "$@" {shell_text}', "sh", *real],
                              capture_output=True, timeout=TIMEOUT,
                              stdin=subprocess.DEVNULL)

    def test_closed_streams_can_never_be_replaced_by_another_file(self):
        logs = self.tmp / "logs"
        no_output = self.closed(">&-", "simulate", "unknown_id", "--log-dir", logs)
        self.assertEqual(no_output.returncode, cli.OUTPUT_REFUSED)
        self.assertIn(b"Standard output is closed", no_output.stderr)
        self.assertFalse(logs.exists())
        no_input = self.closed("<&-", "run")
        self.assertEqual(no_input.returncode, cli.INPUT_REFUSED)
        self.assertIn(b"Standard input is closed", no_input.stderr)
        self.assertEqual(self.closed("<&- >&- 2>&-", "check").returncode, 0)
        no_errors = self.closed("2>&-", "simulate", "unknown_id")
        self.assertEqual(no_errors.returncode, 0)
        self.assertEqual(rules([json.loads(x) for x in no_errors.stdout.splitlines()]),
                         {"R1": 5})
        log_only = self.closed("<&- >&- 2>&-", "simulate", "unknown_id", "--no-events",
                               "--log-dir", logs)
        saved = read_run(logs, self.log_run())
        self.assertEqual((log_only.returncode, saved.complete), (0, True))
        for path in logs.iterdir():  # JSON only: no status text went into the log
            for line in path.read_bytes().splitlines():
                json.loads(line)

    def test_closed_streams_are_filled_before_other_imports(self):
        """Python's random module opens a file during import, so order matters."""
        source = (COMPONENT / "c3.py").read_text()
        self.assertLess(source.index("CLOSED = fill_closed_streams()"),
                        source.index("from component3_cli.main"))
        code = (COMPONENT / "component3_cli/early.py").read_text()
        imports = [x for x in code.splitlines() if x.startswith(("import ", "from "))]
        self.assertEqual(imports, ["import os", "import sys"])
        self.assertEqual(early.OUTPUT_REFUSED, cli.OUTPUT_REFUSED)

    def test_a_number_already_taken_by_another_file_is_never_used(self):
        """Python shows None for a stream that was closed when Python started."""
        with mock.patch.object(early.os, "open") as opened, \
                mock.patch.object(early.os, "dup2") as replaced:
            for name, number in (("stdin", 0), ("stdout", 1)):
                with mock.patch.object(early.sys, name, None):
                    self.assertEqual(early.fill_closed_streams(), {number})
            with mock.patch.object(early.sys, "stderr", None), \
                    self.assertRaises(SystemExit) as caught:
                early.fill_closed_streams()
        self.assertEqual(caught.exception.code, cli.OUTPUT_REFUSED)
        opened.assert_not_called()
        replaced.assert_not_called()

    def broken_output(self, *extra):
        """Start a run whose output reader has already gone."""
        read, write = os.pipe()
        os.close(read)
        try:
            return subprocess.run(command("simulate", "unknown_id", *extra), stdout=write,
                                  stderr=subprocess.PIPE, timeout=TIMEOUT)
        finally:
            os.close(write)

    def test_broken_output_without_a_log_stops_the_run(self):
        done = self.broken_output()
        self.assertEqual(done.returncode, cli.INCOMPLETE)
        self.assertIn(b"no_working_output", done.stderr)
        self.assertNotIn(b"Traceback", done.stderr)
        self.assertNotIn(b"Exception ignored", done.stderr)

    def test_broken_output_with_a_log_keeps_every_event(self):
        done = self.broken_output("--log-dir", self.tmp / "logs")
        saved = read_run(self.tmp / "logs", self.log_run())
        self.assertEqual((done.returncode, saved.complete), (cli.INCOMPLETE, True))
        self.assertEqual(rules(saved.events), {"R1": 5})
        self.assertIn("OUTPUT_FAILED", codes(saved.events))
        self.assertIn(b"standard output is incomplete", done.stderr)

    def test_broken_output_for_messages_only_is_incomplete(self):
        done = self.broken_output("--messages-only")
        self.assertEqual(done.returncode, cli.INCOMPLETE)
        self.assertNotIn(b"Traceback", done.stderr)

    @staticmethod
    def limit_file_size():
        """A real operating system limit. Python ignores SIGXFSZ, so writes fail."""
        resource.setrlimit(resource.RLIMIT_FSIZE, (20_000, 20_000))

    def test_real_log_write_failure_still_delivers_every_event(self):
        result = c3("run", "--log-dir", self.tmp / "logs",
                    data=lines(*(msg(k) for k in range(100))),
                    preexec_fn=self.limit_file_size)
        self.assertEqual(result.code, cli.INCOMPLETE)
        self.assertEqual(rules(result.events), {"R1": 100})
        self.assertEqual(codes(result.events).count("EVENT_LOG_FAILED"), 1)
        self.assertIn("STATUS EVENT_LOG_FAILED", result.err)
        saved = read_run(self.tmp / "logs", self.log_run())
        self.assertEqual((saved.complete, saved.truncated_tail), (False, False))
        self.assertGreater(len(saved.events), 5)
        self.assertEqual(list(saved.events), result.events[:len(saved.events)])

    def test_log_only_failure_stops_instead_of_losing_alerts(self):
        result = c3("run", "--log-dir", self.tmp / "logs", "--no-events",
                    data=lines(*(msg(k) for k in range(5000))),
                    preexec_fn=self.limit_file_size)
        self.assertEqual((result.code, result.out), (cli.INCOMPLETE, b""))
        self.assertIn("no_working_output", result.err)
        self.assertNotIn("5000 received", result.err)

    def test_full_log_is_recorded_and_output_continues(self):
        result = c3("run", "--log-dir", self.tmp / "logs", "--log-limit-mb", "1",
                    data=lines(*(msg(k) for k in range(2000))))
        self.assertEqual(result.code, cli.INCOMPLETE)
        self.assertEqual(rules(result.events), {"R1": 2000})
        saved = read_run(self.tmp / "logs", self.log_run())
        self.assertEqual((codes(saved.events)[-1], saved.complete),
                         ("EVENT_LOG_FULL", False))
        size = sum(p.stat().st_size for p in (self.tmp / "logs").iterdir())
        self.assertLessEqual(size, 1_000_000)

    def test_slow_non_blocking_output_loses_nothing(self):
        read, write = os.pipe()
        os.set_blocking(write, False)
        process = subprocess.Popen(command("run"), stdin=subprocess.PIPE, stdout=write,
                                   stderr=subprocess.PIPE)
        os.close(write)
        process.stdin.write(lines(*(msg(k) for k in range(500))))
        process.stdin.close()
        time.sleep(0.5)  # give the pipe time to fill before reading starts
        with os.fdopen(read, "rb") as fh:
            events = [json.loads(line) for line in fh.read().splitlines()]
        process.stderr.read()
        process.stderr.close()
        self.assertEqual((process.wait(TIMEOUT), rules(events)), (0, {"R1": 500}))


class StopTests(TempFolder, unittest.TestCase):
    def start(self, *extra):
        live = Live(self, "run", "--log-dir", self.tmp / "logs", *extra)
        live.send(lines(msg(0)))
        live.wait_for(b'"rule_id":"R1"')
        return live

    def test_ctrl_c_and_sigterm_stop_cleanly(self):
        for number in (signal.SIGINT, signal.SIGTERM):
            with self.subTest(number=number):
                shutil.rmtree(self.tmp / "logs", ignore_errors=True)
                live = self.start()
                live.signal(number)
                result = live.finish()
                self.assertEqual(result.code, 128 + number)
                end = result.events[-1]["runtime"]
                self.assertEqual((end["code"], end["end_reason"]),
                                 ("RUN_ENDED", "stop_requested"))
                saved = read_run(self.tmp / "logs", self.log_run())
                self.assertEqual((saved.complete, list(saved.events)),
                                 (True, result.events))
                self.assertIn("STOPPED as requested", result.err)

    def test_input_that_ends_after_a_stop_request_is_not_a_normal_end(self):
        """In "A | B", Ctrl+C can stop A first and cut B's input short."""
        stop, inner = threading.Event(), mock.Mock(dropped=4)
        source = cli.StopAwareSource(inner, stop)
        inner.receive.side_effect = [ENDED, ENDED, "message"]
        self.assertIs(source.receive(1), ENDED)
        stop.set()
        self.assertIs(source.receive(1), WAITING)
        self.assertEqual((source.receive(1), source.dropped), ("message", 4))
        source.close()
        inner.close.assert_called_once()

    def test_ctrl_c_stops_a_slow_replay_without_waiting(self):
        path = self.tmp / "slow.jsonl"
        path.write_bytes(lines(msg(0), msg(50 * S)))
        live = Live(self, "replay", "--file", path, "--speed", "0.5")
        live.wait_for(b'"rule_id":"R1"')
        began = time.monotonic()
        live.signal()
        result = live.finish()
        self.assertEqual((result.code, rules(result.events)), (130, {"R1": 1}))
        self.assertLess(time.monotonic() - began, 10)

    def test_a_problem_is_more_important_than_ctrl_c(self):
        live = self.start()
        live.send(lines(msg(3600 * S)))
        live.wait_for(b'"reason_code":"TIMESTAMP_JUMP"')
        live.signal()
        self.assertEqual(live.finish().code, cli.INCOMPLETE)

    def test_ctrl_c_is_reported_before_rejected_messages(self):
        live = self.start()
        live.send(b"bad\n")
        live.wait_for(b'"INVALID_MESSAGE_STRUCTURE","message"')
        live.signal()
        result = live.finish()
        self.assertEqual(result.code, 130)
        self.assertIn("1 rejected", result.err)

    def test_second_ctrl_c_stops_a_run_with_blocked_output(self):
        path = self.tmp / "many.jsonl"
        path.write_bytes(lines(*(msg(k) for k in range(3000))))
        live = Live(self, "replay", "--file", path, "--log-dir", self.tmp / "logs")
        live.wait_for(b"Run ID", "stderr")
        # Nothing reads standard output. Wait until the log stops growing (blocked).
        size, same, deadline = -1, 0, time.monotonic() + TIMEOUT
        while same < 5 and time.monotonic() < deadline:
            time.sleep(0.1)
            new = sum(p.stat().st_size for p in (self.tmp / "logs").iterdir())
            same, size = (same + 1 if new == size and new else 0), new
        self.assertEqual(same, 5)
        live.signal()
        time.sleep(0.7)
        self.assertIsNone(live.process.poll())  # a clean stop is still blocked
        live.signal()
        self.assertEqual(live.process.wait(TIMEOUT), 130)
        self.assertIn(b"may be incomplete", live.process.stderr.read())
        self.assertFalse(read_run(self.tmp / "logs", self.log_run()).complete)

    def test_signal_settings_are_restored(self):
        before = [signal.getsignal(n) for n in (signal.SIGINT, signal.SIGTERM)]
        with self.assertRaises(ValueError):
            with cli._stop_signals(mock.Mock()):
                raise ValueError
        self.assertEqual([signal.getsignal(n) for n in (signal.SIGINT, signal.SIGTERM)],
                         before)


class BaselineTests(TempFolder, unittest.TestCase):
    def setUp(self):
        super().setUp()
        record = json.loads((ROOT / "config/rule_baseline_freeze.json").read_text())
        for relative in ["config/rule_baseline_freeze.json", *record["files"]]:
            target = self.tmp / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(ROOT / relative, target)
        for folder in ("circuit_component3", "component3_io", "component3_cli"):
            shutil.copytree(COMPONENT / folder, self.tmp / "component3" / folder,
                            ignore=shutil.ignore_patterns("__pycache__"))
        shutil.copyfile(COMPONENT / "c3.py", self.tmp / "component3" / "c3.py")

    def run_copy(self, *args):
        return subprocess.run([sys.executable, "-I", "-B",
                               str(self.tmp / "component3" / "c3.py"), *args],
                              capture_output=True, timeout=TIMEOUT,
                              stdin=subprocess.DEVNULL)

    def test_copy_works_without_datasets(self):
        self.assertEqual(self.run_copy("check").returncode, 0)

    def test_changed_or_missing_baseline_stops_every_command(self):
        rules_file = self.tmp / "src/circuit_ids/rules.py"
        model = self.tmp / "config/rule_model_road.json"
        marker = self.tmp / "changed_code_ran"
        original = rules_file.read_text()
        rules_file.write_text(f"open({str(marker)!r}, 'w').close()\n" + original)
        for args in (("check",), ("simulate", "normal"), ("run",),
                     ("simulate", "normal", "--messages-only"),
                     ("replay", "--development", "road/fuzzing_attack_1")):
            with self.subTest(args):
                done = self.run_copy(*args)
                self.assertEqual((done.returncode, done.stdout),
                                 (cli.BASELINE_REFUSED, b""))
                self.assertIn(b"REFUSED baseline", done.stderr)
        self.assertFalse(marker.exists())
        rules_file.write_text(original)
        model.unlink()
        done = self.run_copy("check")
        self.assertEqual(done.returncode, cli.BASELINE_REFUSED)
        self.assertIn(b"missing: config/rule_model_road.json", done.stderr)

    def test_missing_datasets_give_a_clear_error(self):
        done = self.run_copy("replay", "--development", "road/fuzzing_attack_1")
        self.assertEqual((done.returncode, done.stdout), (cli.INPUT_REFUSED, b""))
        self.assertIn(b"could not be opened", done.stderr)


class InternalTests(unittest.TestCase):
    def quiet(self):
        said = []
        patcher = mock.patch.object(cli, "say", said.append)
        patcher.start()
        self.addCleanup(patcher.stop)
        return said

    def test_unexpected_errors_return_1(self):
        said = self.quiet()
        with mock.patch.object(cli, "check_output_stream", side_effect=RuntimeError("x")):
            self.assertEqual(cli.main(["check"]), cli.INTERNAL_ERROR)
        self.assertIn("Do not treat this run as complete", said[-1])

    def test_interruption_during_startup_returns_130(self):
        self.quiet()
        with mock.patch.object(cli, "load_frozen_baseline", side_effect=KeyboardInterrupt):
            self.assertEqual(cli.main(["check"]), 130)

    def test_failed_self_test_is_not_a_success(self):
        said = self.quiet()
        normal = simulate(BASELINE, "normal")
        for wrong in ([], normal, [msg(0)], [msg(0, -1)]):
            with mock.patch.object(cli, "simulate", lambda *a: wrong):
                self.assertEqual(cli.main(["check"]), cli.INCOMPLETE)
            self.assertIn("CHECK FAILED", said[-1])

    def test_each_self_test_scenario_can_fail_on_its_own(self):
        """Break one scenario at a time, so another failure cannot hide it."""
        said = self.quiet()
        self.assertEqual(cli.main(["check"]), cli.OK)
        wrong = {"normal": "unknown_id", "unknown_id": "normal", "high_rate": "normal",
                 "payload_change": "high_rate"}
        self.assertEqual(set(wrong), set(SCENARIOS))
        for broken, replacement in wrong.items():
            with self.subTest(broken):
                said.clear()

                def swapped(baseline, name):
                    return simulate(baseline, replacement if name == broken else name)
                with mock.patch.object(cli, "simulate", swapped):
                    self.assertEqual(cli.main(["check"]), cli.INCOMPLETE)
                failed = [line for line in said if line.startswith("FAIL: simulated")]
                self.assertEqual(len(failed), 1)
                self.assertIn(f"simulated {broken}:", failed[0])

    def test_short_writes_are_completed_and_zero_writes_fail(self):
        written = []

        def short(fd, data):
            written.append(bytes(data[:3]))
            return len(written[-1])
        with mock.patch.object(streams.os, "write", short):
            streams.write_all(1, b"0123456789")
        self.assertEqual(b"".join(written), b"0123456789")
        with mock.patch.object(streams.os, "write", return_value=0), \
                self.assertRaises(OSError):
            streams.write_all(1, b"x")

    def test_status_text_failure_never_stops_detection(self):
        with mock.patch.object(streams, "write_all",
                               side_effect=OSError(errno.EPIPE, "broken")):
            streams.say("status")

    def test_exit_codes_are_different_and_documented(self):
        values = [cli.OK, cli.INTERNAL_ERROR, cli.USAGE_ERROR, cli.BASELINE_REFUSED,
                  cli.INPUT_REFUSED, cli.INCOMPLETE, cli.OUTPUT_REFUSED,
                  cli.MESSAGES_REJECTED]
        self.assertEqual(values, list(range(8)))
        guide = (COMPONENT / "docs/cli_v1.md").read_text()
        for code in [*values, 130, 143]:
            self.assertIn(f"| `{code}` |", guide)

    def test_there_are_no_unsafe_options(self):
        found = set()

        def collect(parser):
            for action in parser._actions:
                found.update(action.option_strings)
                if isinstance(action.choices, dict):
                    for sub in action.choices.values():
                        collect(sub)
        collect(cli.build_parser())
        self.assertEqual(found, {
            "-h", "--help", "--log-dir", "--no-events", "--log-limit-mb", "--speed",
            "--no-input-after", "--seed", "--seconds", "--messages-only", "--file",
            "--development"})

    def test_cli_has_no_unlock_network_or_hardware_code(self):
        for path in [*(COMPONENT / "component3_cli").glob("*.py"), COMPONENT / "c3.py",
                     COMPONENT / "check_development_logs.py"]:
            text = path.read_text()
            for word in ("allow_" + "locked", "import socket", "import subprocess",
                         "timed_" + "labels", ".reset("):
                self.assertNotIn(word, text, path.name)


if __name__ == "__main__":
    unittest.main()
