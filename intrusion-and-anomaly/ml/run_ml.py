#!/usr/bin/env python3
"""Run the approved ML plan, one stage at a time.

Usage:  .venv-ml/bin/python -I ml/run_ml.py <stage> <project_dir>

Stages, in order:
  train     TRAINING recordings only. Saves the made-up change list before any
            scoring, then runs checks A and B.
  validate  Opens normal VALIDATION data once, and only for methods that passed
            A and B. Saves the final decision.
  dev       Runs DEVELOPMENT attacks after the decision, to find coding errors.

No stage can open the final test data. All stages stop if the rules changed.
"""
import functools
import json
import os
import resource
import sys
import tempfile
import time
from collections import Counter
from multiprocessing import Pool

sys.dont_write_bytecode = True
os.environ["VECLIB_MAXIMUM_THREADS"] = "1"  # one maths thread per worker process
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [HERE, os.path.join(HERE, "..", "src")]

import numpy as np  # noqa: E402

from circuit_ids.alerts import active_time_us, group_incidents  # noqa: E402
from circuit_ids.evaluate import run_entry, times_for  # noqa: E402
from circuit_ids.freeze import verify_freeze  # noqa: E402
from circuit_ids.manifest import file_sha256  # noqa: E402
from circuit_ids.reader import SplitData  # noqa: E402
from circuit_ids.records import Label  # noqa: E402
from circuit_ids.scoring import (check_times, score_event, score_normal,  # noqa: E402
                                 score_windows)
from circuit_ml.crossval import IdData, nested  # noqa: E402
from circuit_ml.decide import (average_detected, choose_c, choose_method,  # noqa: E402
                               passes_b)
from circuit_ml.detector import PayloadDetector  # noqa: E402
from circuit_ml.models import METHODS, MULTIPLIERS, to_json  # noqa: E402
from circuit_ml.recordings import export_training, load_track  # noqa: E402
from circuit_ml.synthetic import PER_TYPE, TYPES, make_list, score_change  # noqa: E402

WORKERS = max(1, (os.cpu_count() or 2) - 2)
CHANGES = "reports/ml_synthetic_changes.json"
TRAINING = "reports/ml_training_checks.json"
VALIDATION_LOG = "reports/ml_validation_log.json"
VALIDATION = "reports/ml_validation_decision.json"
DEVELOPMENT = "reports/ml_development.json"
FREEZE = "ml/ml_freeze.json"


def model_path(method):
    return f"ml/models/{method}_road.json"


def read(root, rel):
    with open(os.path.join(root, rel)) as fh:
        return json.load(fh)


def write(root, rel, value, mode="w"):
    path = os.path.join(root, rel)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, mode) as fh:
        json.dump(value, fh, indent=1, allow_nan=False)
        fh.write("\n")


# ---------------------------------------------------------------- train

def id_job(job):
    """All left-out tests and made-up changes for one ID, with both methods."""
    folder, n, can_id, changes = job
    data = IdData([load_track(folder, r, can_id) for r in range(n)])
    out = {}
    for method in METHODS:
        got = nested(data, method)
        outer = {}
        for r, o in got["outer"].items():
            outer[r] = None if o is None else {
                "alerts": {c: [int(t) for t in o["alerts"][c]] for c in MULTIPLIERS},
                "base": o["base"], "set_by": o["set_by"],
                "checks": o["checks"], "not_scored": o["not_scored"]}
        final = got["final"] and {"model": to_json(got["final"]["model"]),
                                  "base": got["final"]["base"],
                                  "set_by": got["final"]["set_by"]}
        scored = {k: score_change(data.tracks[c["recording"]], c, got["outer"][c["recording"]])
                  for k, c in changes}
        out[method] = {"outer": outer, "final": final, "changes": scored}
    return can_id, out


def summarise_method(method, by_id, entries, spans, changes):
    names = {i: f"{i:03X}" for i in by_id}
    tests = {}
    for c in MULTIPLIERS:
        rows = {}
        for r, entry in enumerate(entries):
            pairs = [(t, i) for i, m in by_id.items() if m[method]["outer"][r]
                     for t in m[method]["outer"][r]["alerts"][c]]
            times = sorted(t for t, _ in pairs)
            rows[entry] = dict(score_normal(times, *spans[r]), alerts_by_id={
                names[i]: n for i, n in Counter(i for _, i in pairs).most_common()})
        tests[c] = rows
    incidents = {c: sum(x["incidents"] for x in tests[c].values()) for c in MULTIPLIERS}
    c_chosen = choose_c(incidents)

    coverage = {}
    for r, entry in enumerate(entries):
        covered = [m[method]["outer"][r] for m in by_id.values() if m[method]["outer"][r]]
        checks = sum(o["checks"] for o in covered)
        coverage[entry] = {
            "covered_ids": len(covered),
            "not_covered": sorted(names[i] for i, m in by_id.items()
                                  if not m[method]["outer"][r]),
            "not_scored_percent":
                round(100 * sum(o["not_scored"] for o in covered) / checks, 3) if checks else None}

    made_up = {}
    for c in MULTIPLIERS:
        status = {t: Counter() for t in TYPES}
        unchanged, not_covered = Counter(), 0
        for k, change in enumerate(changes):
            got = by_id[int(change["can_id"], 16)][method]["changes"][k][c]
            status[change["type"]][got["changed"]["status"]] += 1
            unchanged[got["unchanged"]["status"]] += 1
            not_covered += not got["covered"]
        total = PER_TYPE * len(entries)
        rates = {t: status[t]["detected"] / total for t in TYPES}
        made_up[c] = {"by_type": {t: dict(status[t]) for t in TYPES},
                      "detected_rate": rates, "average": average_detected(rates),
                      "same_traffic_unchanged": dict(unchanged),
                      "on_uncovered_ids": not_covered}
    check_a = c_chosen is not None
    check_b = check_a and passes_b(made_up[c_chosen]["average"])
    final_ids = {names[i]: m[method]["final"] for i, m in by_id.items()}
    used_c = c_chosen if check_a else MULTIPLIERS[-1]
    return {
        "outer_incidents_by_c": incidents, "chosen_c": c_chosen,
        "check_A_passed": check_a, "check_B_passed": check_b,
        "made_up_average_at_chosen_c": made_up[c_chosen]["average"] if check_a else None,
        "model_c": used_c,
        "model_c_note": "chosen by check A" if check_a else
                        "least sensitive option; information-only because check A failed",
        "outer_tests_by_c": tests, "coverage": coverage, "made_up_changes_by_c": made_up,
        "final_not_covered": sorted(i for i, f in final_ids.items() if not f),
        "final_limits_set_by": dict(Counter(entries[f["set_by"]]
                                            for f in final_ids.values() if f)),
        "final_limits": {i: {"base": f["base"], "limit": used_c * f["base"],
                             "set_by": entries[f["set_by"]]}
                         for i, f in final_ids.items() if f},
    }


def train(root):
    if os.path.exists(os.path.join(root, VALIDATION_LOG)):
        raise SystemExit("REFUSED: validation has started, so training choices are final.")
    began = time.time()
    data = SplitData(root)
    entries = data.entry_ids("A", "train")
    spans = [(data.entry(e)["start_us"], data.entry(e)["end_us"]) for e in entries]
    rules = read(root, "config/rule_model_road.json")["model"]["ids"]
    busy = sorted(int(i, 16) for i, v in rules.items() if v["group"] == "R2")
    with tempfile.TemporaryDirectory() as folder, Pool(WORKERS) as pool:
        factory = functools.partial(SplitData, root)
        pool.map(export_training, [(factory, e, busy, os.path.join(folder, f"{r}.npz"))
                                   for r, e in enumerate(entries)], 1)
        load = functools.lru_cache(maxsize=None)(lambda r, i: load_track(folder, r, i))
        made = make_list(entries, busy, load)  # saved BEFORE any model or score exists
        load.cache_clear()
        if os.path.exists(os.path.join(root, CHANGES)):
            if read(root, CHANGES) != made:
                raise SystemExit("REFUSED: the saved change list is different.")
        else:
            write(root, CHANGES, made, "x")
        print("change list SHA-256:", file_sha256(os.path.join(root, CHANGES)), flush=True)

        changes = made["changes"]
        jobs = [(folder, len(entries), i,
                 [(k, c) for k, c in enumerate(changes) if int(c["can_id"], 16) == i])
                for i in busy]
        by_id = dict(pool.imap_unordered(id_job, jobs))
    by_id = {i: by_id[i] for i in busy}

    report = {"entries": entries, "busy_ids": len(busy),
              "change_list_sha256": file_sha256(os.path.join(root, CHANGES)),
              "numpy": np.__version__, "redraws": made["redraws"], "methods": {}}
    for method in METHODS:
        s = summarise_method(method, by_id, entries, spans, changes)
        report["methods"][method] = s
        write(root, model_path(method), {
            "method": method, "version": "1.0", "c": s["model_c"],
            "ids": {f"{i:03X}": {"model": m[method]["final"]["model"],
                                 "limit": s["model_c"] * m[method]["final"]["base"]}
                    for i, m in by_id.items() if m[method]["final"]}})
    report["seconds"] = round(time.time() - began, 1)
    unit = 1e6 if sys.platform == "darwin" else 1e3
    report["largest_process_memory_mb"] = round(max(
        resource.getrusage(w).ru_maxrss
        for w in (resource.RUSAGE_SELF, resource.RUSAGE_CHILDREN)) / unit, 1)
    write(root, TRAINING, report)
    for method, s in report["methods"].items():
        print(method, "incidents by c:", s["outer_incidents_by_c"], "| chosen c:",
              s["chosen_c"], "| A:", s["check_A_passed"], "| B:", s["check_B_passed"],
              "| made-up average by c:",
              {c: round(v["average"], 3) for c, v in s["made_up_changes_by_c"].items()})


# ------------------------------------------------- validate and dev

def run_detector(data, entry_id, saved, enabled):
    """Live-style run. Returns alerts, segments, and scored/unscored check counts."""
    detector = PayloadDetector(saved, enabled, "offline")
    alerts, segments, segment, frames = [], [], None, 0

    def keep(events):
        alerts.extend((e.event_time_us, e.rule_id, e.can_id, e.alert_enabled) for e in events)

    began = time.process_time()
    for ref, frame in data.frames(entry_id):
        if ref.segment_id != segment:
            keep(detector.finish())
            detector.reset()
            segment = ref.segment_id
            segments.append([frame.elapsed_us, frame.elapsed_us])
        keep(detector.process(frame))
        segments[-1][1] = frame.elapsed_us
        frames += 1
    keep(detector.finish())
    total = detector.scored_checks + detector.unscored_checks
    return alerts, segments, {
        "frames": frames, "cpu_seconds_including_reading": round(time.process_time() - began, 2),
        "not_scored_percent": round(100 * detector.unscored_checks / total, 3) if total else None}


def validation_job(job):
    root, entry_id, method, saved, rules = job
    data = SplitData(root)
    entry = data.entry(entry_id)
    if entry["purpose"] != "validation":
        raise SystemExit("only validation data may be used here")
    alerts, _, stats = run_detector(data, entry_id, saved, True)
    span = entry["start_us"], entry["end_us"]
    rule_times = times_for(run_entry(data, entry_id, rules["model"], rules["settings"])[0])
    times = [a[0] for a in alerts]
    return entry_id, method, {
        "method_alone": score_normal(times, *span),
        "with_rules": score_normal(sorted(times + rule_times), *span),
        "alerts_by_id": {f"{i:03X}": n for i, n in
                         Counter(a[2] for a in alerts).most_common()}, **stats}


def validate(root):
    training = read(root, TRAINING)["methods"]
    ready = [m for m in METHODS
             if training[m]["check_A_passed"] and training[m]["check_B_passed"]]
    # Created before any validation data is opened. "x" makes a second run fail.
    write(root, VALIDATION_LOG, {
        "methods_allowed_to_open_validation": ready,
        "training_checks_sha256": file_sha256(os.path.join(root, TRAINING)),
        "models_sha256": {m: file_sha256(os.path.join(root, model_path(m)))
                          for m in METHODS}}, "x")
    results = {m: {} for m in ready}
    if ready:
        rules = read(root, "config/rule_model_road.json")
        entries = SplitData(root).entry_ids("A", "validation")
        jobs = [(root, e, m, read(root, model_path(m)), rules) for m in ready for e in entries]
        with Pool(WORKERS) as pool:
            for entry_id, method, result in pool.imap_unordered(validation_job, jobs):
                results[method][entry_id] = result
    decision = {}
    for m in METHODS:
        rows = results.get(m, {})
        incidents = sum(r["method_alone"]["incidents"] for r in rows.values()) if rows else None
        decision[m] = {"check_A_passed": training[m]["check_A_passed"],
                       "check_B_passed": training[m]["check_B_passed"],
                       "validation_opened": bool(rows), "validation_incidents": incidents,
                       "check_C_passed": incidents == 0,
                       "combined_incidents":
                           sum(r["with_rules"]["incidents"] for r in rows.values())
                           if rows else None,
                       "average": training[m]["made_up_average_at_chosen_c"],
                       "passed": m in ready and incidents == 0}
    chosen = choose_method(decision)
    write(root, VALIDATION, {"chosen_method": chosen, "decision": decision,
                             "validation_entries": results}, "x")
    print("Validation opened for:", ready or "no method", "| chosen method:", chosen)


def dev_job(job):
    root, entry_id, saved, rules, chosen = job
    data = SplitData(root)
    if data.entry(entry_id)["purpose"] != "dev_attack":
        raise SystemExit("only development attacks may be used here")
    rule_alerts, segments, frames = run_entry(data, entry_id, rules["model"], rules["settings"])
    sources = {"R1+R2": [(t, i) for t, _, i, on in rule_alerts if on]}
    stats = {}
    for method in METHODS:
        alerts, ml_segments, stats[method] = run_detector(
            data, entry_id, saved[method], method == chosen)
        if ml_segments != segments:
            raise RuntimeError("the rules and the payload method saw different segments")
        sources[method] = [(t, i) for t, _, i, _ in alerts]
    if chosen:
        sources["combined"] = sorted(sources["R1+R2"] + sources[chosen])

    injected, ambiguous = [], []
    for _, t, label in data.timed_labels(entry_id):
        if label == Label.INJECTED:
            injected.append(t)
        elif label == Label.AMBIGUOUS:
            ambiguous.append(t)
    start, end = data.injection_interval(entry_id)
    target, checks = data.injection_target(entry_id), check_times(segments)
    out = {}
    for name, pairs in sources.items():
        times = [t for t, _ in pairs]
        before = [t for t in times if t < start]
        out[name] = {
            "event": score_event(times, start, end, injected[0]),
            "supplementary_event_on_target_id": None if target is None else score_event(
                [t for t, i in pairs if i == target], start, end, injected[0]),
            "windows": score_windows(times, checks, injected, ambiguous, start, end),
            "incidents_before_attack": len(group_incidents(before)),
            "active_before_attack_us": active_time_us(before, start),
            "alerts_by_id_in_interval": {f"{i:03X}": n for i, n in Counter(
                i for t, i in pairs if start <= t <= end).most_common()}}
    return entry_id, {"frames": frames, "target_id": None if target is None else f"{target:03X}",
                      "interval_us": [start, end], "results": out, "detector_stats": stats}


def dev(root):
    chosen = read(root, VALIDATION)["chosen_method"]  # the decision must exist first
    saved = {m: read(root, model_path(m)) for m in METHODS}
    rules = read(root, "config/rule_model_road.json")
    entries = SplitData(root).entry_ids("A", "dev_attack")
    with Pool(WORKERS) as pool:
        results = dict(pool.map(dev_job, [(root, e, saved, rules, chosen) for e in entries], 1))
    write(root, DEVELOPMENT, {
        "purpose": "coding-error checks only; not a final result",
        "chosen_method": chosen, "entries": dict(sorted(results.items()))})
    for entry_id, r in sorted(results.items()):
        print(entry_id, {n: (x["event"]["status"], (x["supplementary_event_on_target_id"]
                                                    or {}).get("status"))
                         for n, x in r["results"].items()})


def main():
    stages = {"train": train, "validate": validate, "dev": dev}
    if len(sys.argv) != 3 or sys.argv[1] not in stages:
        raise SystemExit(__doc__)
    root = os.path.abspath(sys.argv[2])
    verify_freeze(root)  # the rule baseline must be unchanged before...
    if os.path.exists(os.path.join(root, FREEZE)):
        raise SystemExit("REFUSED: the ML work is frozen.")
    stages[sys.argv[1]](root)
    verify_freeze(root)  # ...and after every stage


if __name__ == "__main__":
    main()
