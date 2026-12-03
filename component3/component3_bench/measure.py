"""Measure each layer. Every run must also give exactly the expected results."""
import gc
import os
import tempfile
import threading
import time
from array import array
from collections import Counter
from typing import NamedTuple

from circuit_component3 import CanInput, SafeEngine
from component3_io import (ENDED, WAITING, EventLog, FileSource, MalformedInput, Pipeline,
                           QueueSource, Source, read_run, simulate)
from component3_io.simulator import START_US

from .stats import across_runs, median, summarise_ns

CLOCK = time.perf_counter_ns
GAPS_S = (1, 10, 60)    # 60 s is the longest gap that the input policy accepts


class Expected(NamedTuple):
    """Correct results for one workload, found before any timing."""
    frames: tuple           # valid messages only, as frozen CanFrames
    rules: dict
    rejected: int


class Problems(list):
    """Reasons why a benchmark is not valid."""

    def check(self, name: str, got, want) -> None:
        if got != want:
            self.append(f"{name}: got {got}, expected {want}")


def expected_results(baseline, workload, problems: Problems) -> Expected:
    """Run the frozen engine and SafeEngine untimed, and compare every detection."""
    safe, direct = SafeEngine(baseline, "expected"), baseline.new_engine("expected")
    frames, rules, rejected, same = [], Counter(), 0, True
    for item in workload.inputs:
        result = safe.process(item)
        if not result.accepted:
            rejected += 1
            continue
        frame = baseline.CanFrame(*item[:4])
        frames.append(frame)
        found = [e._asdict() for e in direct.process(frame)]
        same = same and found == [e["detection"] for e in result.detections]
        rules.update(e["rule_id"] for e in found)
    found = [e._asdict() for e in direct.finish()]
    same = same and found == [e["detection"] for e in safe.finish().detections]
    rules.update(e["rule_id"] for e in found)
    problems.check(f"{workload.name}: SafeEngine matches the frozen engine", same, True)
    return Expected(tuple(frames), dict(rules), rejected)


# ------------------------------------------------ throughput and call time

def _timed(work) -> dict:
    """Time work() with garbage collection left on, as in normal use."""
    gc.collect()
    cpu, wall = time.process_time_ns(), CLOCK()
    count = work()
    wall, cpu = CLOCK() - wall, time.process_time_ns() - cpu
    return {"wall_s": wall / 1e9, "cpu_s": cpu / 1e9, "events": count}


def engine_run(baseline, frames) -> dict:
    """The frozen RuleEngine alone, without a timer around each message."""
    def work():
        engine, count = baseline.new_engine("bench"), 0
        for frame in frames:
            count += len(engine.process(frame))
        return count + len(engine.finish())
    return _timed(work)


def safe_run(baseline, inputs) -> dict:
    """SafeEngine: input checks, the frozen engine and event creation."""
    def work():
        engine, count = SafeEngine(baseline), 0
        for item in inputs:
            count += len(engine.process(item).detections)
        return count + len(engine.finish().detections)
    return _timed(work)


def full_run(baseline, path, expected, problems, name) -> dict:
    """Read a recording, parse, check, detect, create JSON and save it to disk."""
    with tempfile.TemporaryDirectory() as folder:
        engine = SafeEngine(baseline)
        log, summary = EventLog(folder, engine.run_id), []

        def work():
            summary.append(Pipeline(engine, FileSource(path), "recording", log=log).run())
            return 0
        result = _timed(work)
        saved = read_run(folder, engine.run_id)
        result["events"] = sum(e["event_type"] == "detection" for e in saved.events)
        result["log_bytes"] = sum(os.path.getsize(f) for f in log.files)
    check_run(summary[0], expected, problems, name)
    rules = Counter(e["detection"]["rule_id"] for e in saved.events
                    if e["event_type"] == "detection")
    problems.check(f"{name}: saved detections", dict(rules), expected.rules)
    problems.check(f"{name}: complete log", saved.complete, True)
    result["failed_writes"] = summary[0].counters["events_not_logged"]
    return result


def check_run(summary, expected, problems, name) -> None:
    problems.check(f"{name}: run was ok", summary.ok, True)
    problems.check(f"{name}: rejected messages", summary.messages_rejected,
                   expected.rejected)
    problems.check(f"{name}: failed writes", summary.counters["events_not_logged"], 0)
    problems.check(f"{name}: lost input", summary.counters["input_dropped"], 0)


def call_times(process, items) -> dict:
    """Time every process() call. Reading the clock twice adds a small extra cost."""
    values = array("q")
    gc.collect()
    for item in items:
        began = CLOCK()
        process(item)
        values.append(CLOCK() - began)
    return summarise_ns(values)


def clock_cost_ns() -> int:
    """Typical time added by the two clock reads. It is never subtracted."""
    values = array("q")
    for _ in range(20_000):
        began = CLOCK()
        values.append(CLOCK() - began)
    return int(median(values))


def throughput(baseline, workload, expected, repeats, problems) -> dict:
    """Compare three layers with the same input. The first, warm-up run is not used."""
    out, total = {}, sum(expected.rules.values())
    with tempfile.TemporaryDirectory() as folder:
        path = os.path.join(os.path.realpath(folder), "recording.jsonl")
        with open(path, "wb") as fh:
            fh.write(workload.data)
        layers = {
            "engine": (len(expected.frames), lambda: engine_run(baseline, expected.frames)),
            "safe_engine": (len(workload.inputs),
                            lambda: safe_run(baseline, workload.inputs)),
            "full_path": (len(workload.inputs),
                          lambda: full_run(baseline, path, expected, problems,
                                           f"{workload.name} full_path")),
        }
        for layer, (messages, run) in layers.items():
            runs = [run() for _ in range(repeats + 1)][1:]
            for r in runs:
                problems.check(f"{workload.name} {layer}: detections", r["events"], total)
            speeds = [messages / r["wall_s"] for r in runs]
            out[layer] = {
                "messages": messages, "runs": runs,
                "messages_per_s_median": round(median(speeds)),
                "messages_per_s_slowest": round(min(speeds)),
                "messages_per_s_fastest": round(max(speeds)),
                "cpu_us_per_message_median":
                    round(median([r["cpu_s"] for r in runs]) * 1e6 / messages, 3),
                "times_workload_rate_slowest":
                    round(min(speeds) / (messages / workload.seconds), 1)}
    return out


def process_call_times(baseline, workload, expected, repeats) -> dict:
    """Time per call for the frozen engine and SafeEngine."""
    engine, safe = [], []
    for _ in range(repeats):
        engine.append(call_times(baseline.new_engine("bench").process, expected.frames))
        safe.append(call_times(SafeEngine(baseline).process, workload.inputs))
    return {"engine": {"runs": engine, "summary": across_runs(engine)},
            "safe_engine": {"runs": safe, "summary": across_runs(safe)}}


def gap_times(baseline, repeats) -> dict:
    """The cost of one message after a long gap. The engine must catch up on checks."""
    out = {}
    for gap in GAPS_S:
        values = array("q")
        for _ in range(repeats):
            engine = SafeEngine(baseline)
            engine.process(CanInput(0, 0x0D0, 8, bytes(8), "standard"))
            message = CanInput(gap * 1_000_000, 0x0D0, 8, bytes(8), "standard")
            began = CLOCK()
            accepted = engine.process(message).accepted
            values.append(CLOCK() - began)
            if not accepted:
                raise RuntimeError("an allowed gap was rejected")
        out[f"{gap}s"] = summarise_ns(values)
    return out


# --------------------------------------------------------------- alert delay

def rule_delays(baseline) -> dict:
    """Delays in TRAFFIC time. They are the same on every computer.

    detection_ms: from the first unusual message to the first alert's event time.
    next_message_wait_ms: from an alert's event time to the message that makes the
    engine run that check. R1 checks its own message, so its wait is always zero.
    """
    out = {}
    for scenario, rule in (("unknown_id", "R1"), ("high_rate", "R2")):
        engine, first, waits = SafeEngine(baseline), None, []
        for message in simulate(baseline, scenario):
            for event in engine.process(message).detections:
                found = event["detection"]
                if found["rule_id"] == rule:
                    first = found["event_time_us"] if first is None else first
                    waits.append((message.timestamp_us - found["event_time_us"]) * 1000)
        wait = summarise_ns(waits)
        out[rule] = {"scenario": scenario, "alerts": len(waits),
                     "detection_ms": round((first - START_US) / 1000, 3),
                     "next_message_wait_ms_p50": round(wait["p50_us"] / 1000, 3),
                     "next_message_wait_ms_max": round(wait["max_us"] / 1000, 3)}
    return out


class TimedQueue(Source):
    """A live queue that remembers when each message SHOULD have arrived.

    Timing from the planned time includes late sending and time spent in the
    queue. Timing from when the software picks up a message would hide both.
    """

    def __init__(self, max_messages: int = 10_000):
        self._queue = QueueSource(max_messages)
        self.submitted = self.received = self.max_backlog = 0
        self.responses = array("q")     # planned arrival -> processing and log finished
        self.late = array("q")          # planned arrival -> actually submitted
        self.current_due = None         # planned arrival of the message being processed

    @property
    def dropped(self) -> int:
        return self._queue.dropped

    def submit(self, item, due_ns: int) -> bool:
        self.late.append(CLOCK() - due_ns)
        accepted = self._queue.submit((item, due_ns))
        self.submitted += accepted
        return accepted

    def end(self) -> None:
        self._queue.end()

    def receive(self, timeout=None):
        if self.current_due is not None:  # the previous message is now finished
            self.responses.append(CLOCK() - self.current_due)
            self.current_due = None
        got = self._queue.receive(timeout)
        if got is WAITING or got is ENDED:
            return got
        self.received += 1
        self.max_backlog = max(self.max_backlog, self.submitted - self.received)
        item, self.current_due = got
        return item

    def close(self):
        self._queue.close()


def send_on_time(source, items, inputs, started_ns, *, clock=CLOCK, sleep=time.sleep):
    """Send every message at its planned time. Never slow down if analysis is slow."""
    try:
        for item, value in zip(items, inputs):
            due = started_ns + item.time_us * 1000
            while True:
                left = due - clock()
                if left <= 0:
                    break
                sleep(left / 1e9)
            source.submit(value, due)
    finally:
        source.end()


def real_time_run(baseline, workload, expected, problems) -> dict:
    """Live-style run at real speed, with a sender thread and an event log."""
    name, alerts, rules = f"{workload.name} real_time", array("q"), Counter()
    source, engine = TimedQueue(), SafeEngine(baseline)

    def on_event(event):
        # The pipeline saves each event to the log BEFORE calling this function.
        if event["event_type"] == "detection":
            rules[event["detection"]["rule_id"]] += 1
            if event["detection"]["alert_enabled"] and source.current_due is not None:
                alerts.append(CLOCK() - source.current_due)

    with tempfile.TemporaryDirectory() as folder:
        log = EventLog(folder, engine.run_id)
        pipeline = Pipeline(engine, source, "simulated", log=log, on_event=on_event)
        gc.collect()
        cpu, wall = time.process_time_ns(), CLOCK()
        sender = threading.Thread(target=send_on_time, daemon=True, args=(
            source, workload.items, workload.inputs, CLOCK() + 50_000_000))
        sender.start()
        summary = pipeline.run()
        sender.join()
        wall, cpu = CLOCK() - wall, time.process_time_ns() - cpu
    check_run(summary, expected, problems, name)
    problems.check(f"{name}: detections", dict(rules), expected.rules)
    problems.check(f"{name}: messages analysed", source.received, len(workload.items))
    problems.check(f"{name}: responses measured", len(source.responses),
                   len(workload.items))
    return {"response": summarise_ns(source.responses),
            "alert_delay": summarise_ns(alerts),
            "sender_late": summarise_ns(source.late),
            "max_backlog": source.max_backlog, "lost_input": summary.counters["input_dropped"],
            "failed_writes": summary.counters["events_not_logged"],
            # Includes the sender thread, so it is higher than analysis alone.
            "cpu_percent_of_one_core": round(100 * cpu / wall, 1)}


def real_time(baseline, workload, expected, repeats, problems) -> dict:
    runs = [real_time_run(baseline, workload, expected, problems) for _ in range(repeats)]
    return {"runs": runs,
            **{key: across_runs([r[key] for r in runs])
               for key in ("response", "alert_delay", "sender_late")},
            "max_backlog": max(r["max_backlog"] for r in runs),
            "lost_input": sum(r["lost_input"] for r in runs),
            "failed_writes": sum(r["failed_writes"] for r in runs),
            "cpu_percent_of_one_core_max": max(r["cpu_percent_of_one_core"] for r in runs)}
