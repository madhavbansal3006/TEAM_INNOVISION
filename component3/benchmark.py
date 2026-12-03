#!/usr/bin/env python3
"""Run the Component 3 benchmarks. See docs/benchmarks_v1.md.

Usage, from the project folder:
  python3 -I component3/benchmark.py            full run (about 10 minutes)
  python3 -I component3/benchmark.py --quick    software check only

It uses only made-up traffic and the standard library, and opens no datasets. It
saves a new JSON file and a new Markdown report, and never overwrites a file.

Exit codes: 0 = valid, 1 = invalid or failed, 2 = wrong option. A slow result is
not a failure, because no speed target has been agreed.
"""
import os
import sys

sys.dont_write_bytecode = True
sys.path.append(os.path.dirname(os.path.realpath(__file__)))

import argparse  # noqa: E402
from datetime import datetime, timezone  # noqa: E402

from circuit_component3 import load_frozen_baseline  # noqa: E402
from component3_bench import environment, measure, processes, report  # noqa: E402
from component3_bench.traffic import BLOCK_US, WORKLOADS, make_workload  # noqa: E402
from component3_io.paths import OUTPUT_FOLDER  # noqa: E402

FULL = {"quick": False, "seconds": 20, "repeats": 5, "real_time_seconds": 10,
        "real_time_repeats": 3, "gap_repeats": 50, "long_run_seconds": 2400,
        "long_run_samples": 100}
QUICK = {"quick": True, "seconds": 2, "repeats": 2, "real_time_seconds": 2,
         "real_time_repeats": 1, "gap_repeats": 3, "long_run_seconds": 60,
         "long_run_samples": 16}


def now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


def run(settings, say=print) -> dict:
    """Run everything. Any wrong result makes the whole benchmark invalid."""
    problems = measure.Problems()
    baseline = load_frozen_baseline()
    result = {"format": "component3-benchmark-1", "started_utc": now(),
              "settings": settings, "environment": environment.describe(baseline),
              "clock_cost_ns": measure.clock_cost_ns(), "workloads": {}}
    for name, description in WORKLOADS.items():
        say(f"{name}: preparing and checking expected results")
        workload = make_workload(baseline, name, settings["seconds"])
        expected = measure.expected_results(baseline, workload, problems)
        entry = result["workloads"][name] = {
            "description": description, "messages": len(workload.items),
            "messages_per_s": round(workload.rate), "expected_rules": expected.rules,
            "rejected": expected.rejected}
        say(f"{name}: speed")
        entry["throughput"] = measure.throughput(baseline, workload, expected,
                                                 settings["repeats"], problems)
        say(f"{name}: time per call")
        entry["call_times"] = measure.process_call_times(baseline, workload, expected,
                                                         settings["repeats"])
        say(f"{name}: complete CLI")
        entry["cli"] = processes.replay_runs(workload, expected, settings["repeats"],
                                             problems)
        say(f"{name}: real time")
        live = make_workload(baseline, name, settings["real_time_seconds"])
        entry["real_time"] = measure.real_time(
            baseline, live, measure.expected_results(baseline, live, problems),
            settings["real_time_repeats"], problems)
    say("gaps, rule delays and idle CLI")
    result["gap_call_times"] = measure.gap_times(baseline, settings["gap_repeats"])
    result["rule_delays"] = measure.rule_delays(baseline)
    result["cli_idle"] = processes.idle_run(settings["repeats"], problems)
    say("long run")
    if settings["long_run_seconds"] * 1_000_000 % BLOCK_US:
        raise ValueError("the long run must be a whole number of traffic blocks")
    result["long_run"] = processes.long_run(baseline, settings["long_run_seconds"],
                                            settings["long_run_samples"], problems)
    if result["long_run"]["growth"] is None:
        problems.append("long run: too few memory samples")
    if environment.code_sha256() != result["environment"]["component3_code_sha256"]:
        problems.append("Component 3 code changed during the benchmark")
    result["finished"] = {"utc": now(), "power": environment.power(),
                          "load_average": environment.load_average()}
    result["problems"] = list(problems)
    result["valid"] = not problems
    return result


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        prog="benchmark.py", allow_abbrev=False,
        description="Benchmark Component 3 with made-up traffic. Results are for this "
                    "computer only. They are not gateway or accuracy results.")
    parser.add_argument("--quick", action="store_true",
                        help="short software check; do not quote its numbers")
    parser.add_argument("--output-dir", metavar="FOLDER",
                        default=os.path.join(OUTPUT_FOLDER, "benchmarks"),
                        help="where to save the new report (inside the project, only "
                             "component3/output/ is allowed)")
    args = parser.parse_args(argv)
    try:
        # Check the folder first, so a long run is not wasted.
        report.prepare_output_folder(args.output_dir)
        result = run(dict(QUICK if args.quick else FULL),
                     say=lambda text: print(text, flush=True))
        paths = report.save(result, args.output_dir)
    except Exception as err:
        print(f"RESULT: FAILED ({type(err).__name__}: {err})")
        return 1
    for path in paths:
        print("Saved:", path)
    for problem in result["problems"]:
        print("PROBLEM:", problem)
    print("RESULT:", "VALID" if result["valid"] else "INVALID: do not use these results")
    return 0 if result["valid"] else 1


if __name__ == "__main__":
    sys.exit(main())
