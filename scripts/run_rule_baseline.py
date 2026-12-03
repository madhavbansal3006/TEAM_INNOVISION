#!/usr/bin/env python3
"""Build and check the ROAD rule baseline (approved plan, Sections 4-6).

Usage:
  python3 -I scripts/run_rule_baseline.py select <project_dir>
      Learn limits from TRAINING data, then choose settings on normal VALIDATION
      data only. Writes config/rule_model_road.json and
      reports/rule_selection_road.json.
  python3 -I scripts/run_rule_baseline.py dev <project_dir>
      Run DEVELOPMENT attacks to find coding errors only, never to change settings.
      Writes reports/rule_development_road.json.

This script never unlocks test data. It refuses to run after the freeze.
"""
import json
import os
import resource
import sys
import time
from multiprocessing import Pool

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))
from circuit_ids.evaluate import (by_rule_and_id, evaluate_attack,  # noqa: E402
                                  evaluate_normal, run_entry, times_for)
from circuit_ids.learn import learn  # noqa: E402
from circuit_ids.reader import SplitData  # noqa: E402
from circuit_ids.rules import OPTIONS, RULE_VERSION  # noqa: E402
from circuit_ids.scoring import score_normal  # noqa: E402

TRACK = "A"
MODEL = os.path.join("config", "rule_model_road.json")
FREEZE = os.path.join("config", "rule_baseline_freeze.json")
WORKERS = max(1, (os.cpu_count() or 2) - 2)


def save(path, value):
    with open(path, "w") as fh:
        json.dump(value, fh, indent=1)
        fh.write("\n")


def make_settings(options, enabled):
    """R6 is always diagnostic-only."""
    out = {r: {"enabled": enabled.get(r, True)} for r in ("R1", "R2", "R3", "R4", "R5")}
    out["R6"] = {"enabled": False}
    for rule, option in options.items():
        out[rule]["option"] = option
    return out


def try_option(job):
    """Run option number `index` of every rule on one normal validation entry."""
    root, entry_id, model, index = job
    data = SplitData(root)
    entry = data.entry(entry_id)
    if entry["purpose"] != "validation":
        raise SystemExit("settings may be chosen only on validation data")
    options = {r: o[min(index, len(o) - 1)] for r, o in OPTIONS.items()}
    alerts, _, _ = run_entry(data, entry_id, model, make_settings(options, {}))
    ids = by_rule_and_id(alerts)
    out = {}
    for rule in ("R1", "R2", "R3", "R4", "R5", "R6"):
        score = score_normal(times_for(alerts, rule), entry["start_us"], entry["end_us"])
        out[rule] = dict(score, alerts_by_id=ids.get(rule, {}))
    return index, entry_id, out


def normal_job(job):
    root, entry_id, model, settings = job
    return entry_id, evaluate_normal(SplitData(root), entry_id, model, settings)


def attack_job(job):
    root, entry_id, model, settings = job
    return entry_id, evaluate_attack(SplitData(root), entry_id, model, settings)


def select(root):
    data = SplitData(root)
    began = time.time()
    model = learn(data, TRACK, data.entry_ids(TRACK, "train"))
    learn_s = time.time() - began
    validation = data.entry_ids(TRACK, "validation")
    n_options = max(len(o) for o in OPTIONS.values())
    results = {}
    with Pool(WORKERS) as pool:
        jobs = [(root, e, model, i) for i in range(n_options) for e in validation]
        for index, entry_id, out in pool.imap_unordered(try_option, jobs):
            results[index, entry_id] = out

        tried, options, enabled = {}, {}, {}
        for rule in ("R1", "R2", "R3", "R4", "R5"):
            choices = OPTIONS.get(rule, [None])
            tried[rule] = []
            for index, option in enumerate(choices):
                by_entry = {e: results[index, e][rule] for e in validation}
                tried[rule].append({"option": option,
                                    "incidents": sum(x["incidents"] for x in by_entry.values()),
                                    "alerts": sum(x["alerts"] for x in by_entry.values()),
                                    "by_entry": by_entry})
            passing = [x["option"] for x in tried[rule] if x["incidents"] == 0]
            enabled[rule] = bool(passing)
            if rule in OPTIONS:  # otherwise diagnostic-only, at the least sensitive option
                options[rule] = passing[0] if passing else choices[-1]
        # R5 cannot run when the dataset has no original DLC.
        if not any(i["dlcs"] for i in model["ids"].values()):
            enabled["R5"] = False
        settings = make_settings(options, enabled)
        combined = dict(pool.map(normal_job,
                                 [(root, e, model, settings) for e in validation], 1))

    # One single-process run gives a fair speed figure.
    speed_entry = "road/ambient_dyno_drive_basic_short"
    began = time.time()
    _, _, n = run_entry(data, speed_entry, model, settings)
    seconds = time.time() - began
    peak = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    save(os.path.join(root, MODEL),
         {"rule_version": RULE_VERSION, "model": model, "settings": settings})
    save(os.path.join(root, "reports", "rule_selection_road.json"), {
        "rule_version": RULE_VERSION, "settings": settings,
        "r5_note": "not applicable to ROAD: the original DLC is unknown",
        "options_tried": tried,
        "combined_validation": combined,
        "combined_incidents": sum(x["combined"]["incidents"] for x in combined.values()),
        "performance": {
            "learning_seconds": round(learn_s, 1), "speed_entry": speed_entry,
            "frames": n, "seconds_including_file_reading": round(seconds, 2),
            "frames_per_second": round(n / seconds),
            # macOS reports bytes; Linux reports KiB. Includes learning.
            "peak_memory_mb_including_learning":
                round(peak / (1e6 if sys.platform == "darwin" else 1e3), 1)}})
    for rule in tried:
        print(rule, "enabled" if settings[rule]["enabled"] else "DIAGNOSTIC/NA",
              settings[rule].get("option"),
              [(x["option"], x["incidents"], x["alerts"]) for x in tried[rule]])
    print("combined incidents:", sum(x["combined"]["incidents"] for x in combined.values()))


def dev(root):
    with open(os.path.join(root, MODEL)) as fh:
        saved = json.load(fh)
    data = SplitData(root)
    entries = data.entry_ids(TRACK, "dev_attack")
    with Pool(WORKERS) as pool:
        results = dict(pool.map(attack_job, [(root, e, saved["model"], saved["settings"])
                                             for e in entries], 1))
    save(os.path.join(root, "reports", "rule_development_road.json"),
         {"purpose": "coding-error checks only; not a final result",
          "settings": saved["settings"], "entries": dict(sorted(results.items()))})
    for entry_id, r in sorted(results.items()):
        w = r["combined"]["windows"]
        print(entry_id, r["combined"]["event"],
              {k: v["event"]["status"] for k, v in r["by_rule"].items()},
              {k: w[k] for k in ("tp", "fn", "fp", "tn", "post", "post_with_alert",
                                 "ambiguous", "in_interval_without_injected")})


def main():
    if len(sys.argv) != 3 or sys.argv[1] not in ("select", "dev"):
        raise SystemExit(__doc__)
    root = os.path.abspath(sys.argv[2])
    if os.path.exists(os.path.join(root, FREEZE)):
        raise SystemExit("REFUSED: the rules are frozen.")
    {"select": select, "dev": dev}[sys.argv[1]](root)


if __name__ == "__main__":
    main()
