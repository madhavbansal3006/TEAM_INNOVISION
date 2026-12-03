"""Measure the real CLI in its own process, including its memory.

A separate process leaves out the benchmark's own memory (traffic and timings).
"""
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from component3_io import parse_line, read_run

from .measure import Problems
from .stats import median, memory_growth
from .traffic import SOAK, make_block, stream, unknown_id

SCRIPT = Path(__file__).resolve().parents[1] / "c3.py"
PS = "/bin/ps"


def _command(*args) -> list:
    return [sys.executable, "-I", "-B", str(SCRIPT), *map(str, args)]


def peak_mb(max_rss: int) -> float:
    """macOS reports bytes; Linux reports KiB. One MB here is 1,000,000 bytes."""
    return round(max_rss * (1 if sys.platform == "darwin" else 1024) / 1e6, 2)


def _wait(process) -> tuple:
    """Wait for a process, and return (exit code, its own resource usage)."""
    _, status, usage = os.wait4(process.pid, 0)
    process.returncode = os.waitstatus_to_exitcode(status)
    return process.returncode, usage


def _measured(args, problems, name, want_code, **options) -> dict:
    began = time.perf_counter()
    process = subprocess.Popen(_command(*args), stdout=subprocess.DEVNULL,
                               stderr=subprocess.DEVNULL, **options)
    code, usage = _wait(process)
    wall = time.perf_counter() - began
    problems.check(f"{name}: exit code", code, want_code)
    return {"wall_s": wall, "cpu_s": usage.ru_utime + usage.ru_stime,
            "peak_mb": peak_mb(usage.ru_maxrss)}


def idle_run(repeats, problems) -> dict:
    """Start the CLI, check the baseline, read empty input and stop."""
    def once():
        read, write = os.pipe()
        os.close(write)
        try:
            return _measured(("run",), problems, "cli idle", 0, stdin=read)
        finally:
            os.close(read)
    return _summary([once() for _ in range(repeats)])


def replay_runs(workload, expected, repeats, problems) -> dict:
    """The complete CLI: start-up, recording, detection, and a log on disk."""
    runs, name = [], f"{workload.name} cli"
    for _ in range(repeats):
        with tempfile.TemporaryDirectory() as folder:
            folder = os.path.realpath(folder)
            path, logs = os.path.join(folder, "in.jsonl"), os.path.join(folder, "logs")
            with open(path, "wb") as fh:
                fh.write(workload.data)
            # Exit code 7 means that everything worked, but some input was rejected.
            runs.append(_measured(("replay", "--file", path, "--log-dir", logs,
                                   "--no-events"), problems, name,
                                  7 if expected.rejected else 0,
                                  stdin=subprocess.DEVNULL))
            check_saved(logs, expected.rules, problems, name)
    out = _summary(runs)
    out["messages_per_s_median"] = round(
        len(workload.items) / out["wall_s_median"])
    return out


def _summary(runs) -> dict:
    return {"runs": runs, "wall_s_median": round(median([r["wall_s"] for r in runs]), 4),
            "cpu_s_median": round(median([r["cpu_s"] for r in runs]), 4),
            "peak_mb_max": max(r["peak_mb"] for r in runs)}


def check_saved(folder, rules, problems: Problems, name) -> None:
    """The log must be complete, and have exactly the expected detections."""
    names = sorted(os.listdir(folder)) if os.path.isdir(folder) else []
    if not names:
        problems.append(f"{name}: no event log was created")
        return
    saved, found = read_run(folder, names[0][:36]), {}
    for event in saved.events:
        if event["event_type"] == "detection":
            rule = event["detection"]["rule_id"]
            found[rule] = found.get(rule, 0) + 1
    problems.check(f"{name}: complete log", saved.complete, True)
    problems.check(f"{name}: saved detections", found, rules)


def current_mb(pid: int) -> float:
    """Current (not peak) memory of another process. ps reports KiB."""
    done = subprocess.run([PS, "-o", "rss=", "-p", str(pid)], capture_output=True,
                          text=True, timeout=10, check=True)
    return int(done.stdout.strip()) * 1024 / 1e6


def long_run(baseline, seconds, samples, problems) -> dict:
    """Send hours of traffic through one real CLI process as fast as possible.

    This checks many messages, NOT hours of real time. A small pipe buffer between
    the processes means that memory samples can be slightly ahead of analysis.
    """
    name, block = "long run", make_block(baseline, SOAK)
    total = len(block) * seconds // 10
    wanted = unknown_id(baseline)
    unknown = sum(parse_line(item.line[:-1]).can_id == wanted
                  for item in block) * seconds // 10
    points, sent, batch, next_sample = [], 0, [], total / samples
    with tempfile.TemporaryDirectory() as folder:
        logs = os.path.join(os.path.realpath(folder), "logs")
        began = time.perf_counter()
        process = subprocess.Popen(
            _command("run", "--log-dir", logs, "--no-events"), stdin=subprocess.PIPE,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, bufsize=0)
        try:
            for item in stream(block, seconds):
                batch.append(item.line)
                if len(batch) == 500:
                    _send(process, b"".join(batch))
                    sent, batch = sent + len(batch), []
                    if sent >= next_sample:
                        points.append((sent, current_mb(process.pid)))
                        next_sample += total / samples
            _send(process, b"".join(batch))
            sent += len(batch)
        except OSError as err:
            problems.append(f"{name}: the CLI stopped early ({type(err).__name__})")
        finally:
            process.stdin.close()
            code, usage = _wait(process)
        wall = time.perf_counter() - began
        problems.check(f"{name}: exit code", code, 0)
        problems.check(f"{name}: messages sent", sent, total)
        check_saved(logs, {"R1": unknown}, problems, name)
        sizes = [os.path.getsize(os.path.join(logs, n)) for n in os.listdir(logs)] \
            if os.path.isdir(logs) else []
    return {"messages": sent, "traffic_hours": round(seconds / 3600, 3),
            "wall_s": round(wall, 1), "log_files": len(sizes), "log_bytes": sum(sizes),
            "r1_alerts_expected": unknown, "peak_mb": peak_mb(usage.ru_maxrss),
            "samples": [[n, round(mb, 2)] for n, mb in points],
            "growth": memory_growth(points) if len(points) >= 8 else None}


def _send(process, data: bytes) -> None:
    """Send everything, even if the pipe accepts only part of it at a time."""
    remaining = memoryview(data)
    while remaining:
        remaining = remaining[process.stdin.write(remaining):]
