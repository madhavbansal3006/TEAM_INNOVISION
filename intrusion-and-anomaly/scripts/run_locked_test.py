#!/usr/bin/env python3
"""ONE-TIME final ROAD test on locked data. Needs the user's separate approval.

Usage:
  python3 -I scripts/run_locked_test.py <project_dir> --user-approved-locked-test

Order: check approval flag -> check freeze -> create the run log (refuses if one
exists) -> open locked data -> save every result. A failed run also uses up the
one attempt: keep its log and decide openly what to do next. Never delete it.
"""
import datetime
import json
import os
import platform
import sys
from multiprocessing import Pool

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))
from circuit_ids.evaluate import evaluate_attack, evaluate_normal  # noqa: E402
from circuit_ids.freeze import FREEZE, verify_freeze  # noqa: E402
from circuit_ids.manifest import file_sha256  # noqa: E402
from circuit_ids.reader import SplitData  # noqa: E402
from circuit_ids.summary import summarise_attacks, summarise_normal  # noqa: E402

APPROVAL_FLAG = "--user-approved-locked-test"
LOG = os.path.join("reports", "locked_test_road_log.json")
RESULTS = os.path.join("reports", "locked_test_road_results.json")


def now():
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


def run_one(job):
    root, entry_id, kind, saved = job
    evaluate = evaluate_normal if kind == "normal" else evaluate_attack
    return entry_id, kind, evaluate(SplitData(root), entry_id, saved["model"],
                                    saved["settings"], allow_locked=True)


def main(argv):
    if len(argv) != 2 or argv[1] != APPROVAL_FLAG:
        raise SystemExit("REFUSED: the locked test needs the user's separate approval.\n"
                         + __doc__)
    root = os.path.abspath(argv[0])
    frozen = verify_freeze(root)
    log_path, results_path = os.path.join(root, LOG), os.path.join(root, RESULTS)
    if os.path.exists(results_path):
        raise SystemExit("REFUSED: locked results already exist.")
    log = {"status": "started", "started_utc": now(), "command": sys.argv,
           "python": platform.python_version(),
           "freeze_sha256": file_sha256(os.path.join(root, FREEZE)),
           "frozen_files": frozen}
    try:
        with open(log_path, "x") as fh:  # created BEFORE any locked data is opened
            json.dump(log, fh, indent=1)
    except FileExistsError:
        raise SystemExit("REFUSED: the one-time locked test has already been started.")

    with open(os.path.join(root, "config", "rule_model_road.json")) as fh:
        saved = json.load(fh)
    data = SplitData(root)
    jobs = [(root, e, kind, saved)
            for purpose, kind in (("test_normal", "normal"), ("test_attack", "attack"))
            for e in data.entry_ids("A", purpose)]
    found = {"normal": {}, "attack": {}}
    with Pool(max(1, (os.cpu_count() or 2) - 2)) as pool:
        for entry_id, kind, result in pool.imap_unordered(run_one, jobs):
            found[kind][entry_id] = result
    with open(results_path, "x") as fh:
        json.dump({"normal_summary": summarise_normal(found["normal"]),
                   "attack_summary": summarise_attacks(found["attack"]),
                   "normal_entries": dict(sorted(found["normal"].items())),
                   "attack_entries": dict(sorted(found["attack"].items()))}, fh, indent=1)
        fh.write("\n")
    log.update(status="completed", finished_utc=now(),
               results_sha256=file_sha256(results_path))
    with open(log_path, "w") as fh:
        json.dump(log, fh, indent=1)
        fh.write("\n")
    print("Locked test complete. Results saved to", RESULTS)


if __name__ == "__main__":
    main(sys.argv[1:])
