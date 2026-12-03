#!/usr/bin/env python3
"""OPTIONAL software check: compare the 7 approved development logs with saved results.

Usage, from the project folder:  python3 -I component3/check_development_logs.py

This looks for accidental software changes. It is NOT a new accuracy test, and its
results must NEVER be used to change rules or settings. It needs the ROAD files,
so it is not part of verify_phase3.py. It writes nothing.

- The fixed list of 7 logs is replayed through the full Component 3 pipeline.
- Every other dataset file is blocked in this process. Locked data stays closed.
- Detection finishes BEFORE the saved attack times are used, and only for
  comparison, with the frozen scoring code. Dataset labels are never opened.
- Saved results and scoring code are used only after their checksums pass.
"""
import json
import os
import sys
from collections import Counter

sys.dont_write_bytecode = True
HERE = os.path.dirname(os.path.realpath(__file__))
sys.path.append(HERE)

from circuit_component3 import SafeEngine, load_frozen_baseline  # noqa: E402
from circuit_component3 import loader  # noqa: E402
from component3_io import (APPROVED_DEVELOPMENT_LOGS, Pipeline,  # noqa: E402
                           open_development_replay)
from component3_io.paths import DATASET_FOLDERS  # noqa: E402

RULES = ("R1", "R2", "R3", "R4", "R5", "R6")
EXPECTED_MISSES = {"road/reverse_light_off_attack_1_masquerade",
                   "road/reverse_light_on_attack_1_masquerade"}
WRITE_FLAGS = os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC | os.O_APPEND


def make_guard(allowed, opened):
    """Return an audit hook that allows only reading the approved log files."""
    folders = tuple(os.path.realpath(f).casefold() for f in DATASET_FOLDERS)

    def guard(event, args):
        if event not in ("open", "os.listdir", "os.scandir") or \
                not isinstance(args[0], (str, bytes, os.PathLike)):
            return
        path = os.path.realpath(os.fsdecode(args[0]))
        name = path.casefold()
        if any(name == f or name.startswith(f + os.sep) for f in folders):
            if event != "open" or path not in allowed or args[2] & WRITE_FLAGS:
                raise PermissionError(f"blocked dataset access: {path}")
            opened.add(path)
    return guard


def run_log(baseline, entry_id):
    """Replay one log. Return (summary, [(time, rule, can_id, enabled), ...])."""
    found = []

    def collect(event):
        if event["event_type"] == "detection":
            d = event["detection"]
            found.append((d["event_time_us"], d["rule_id"], d["can_id"],
                          d["alert_enabled"]))
    summary = Pipeline(SafeEngine(baseline), open_development_replay(entry_id),
                       "development_replay", on_event=collect).run()
    return summary, found


def count_by_rule_and_id(detections) -> dict:
    out = {}
    for (rule, can_id), n in Counter((r, i) for _, r, i, _ in detections).items():
        out.setdefault(rule, {})[f"{can_id:03X}"] = n
    return out


def compare(saved, messages, detections, score_event) -> list:
    """Return every difference from one saved development result."""
    bad = []

    def check(name, got, want):
        if got != want:
            bad.append(f"{name}: got {got}, saved {want}")

    start, end = saved["interval_us"]

    def score(keep):
        # The first injected frame is at the interval start in these logs. If it
        # were not, the saved delays would differ and this check would fail.
        return score_event([d[0] for d in detections if keep(d)], start, end, start)

    check("messages", messages, saved["frames"])
    check("counts by rule and ID before the attack",
          count_by_rule_and_id(d for d in detections if d[0] < start),
          saved["alerts_by_id_before"])
    check("counts by rule and ID during the attack",
          count_by_rule_and_id(d for d in detections if start <= d[0] <= end),
          saved["alerts_by_id_in_interval"])
    check("R1 + R2 result and first-alert delay", score(lambda d: d[3]),
          saved["combined"]["event"])
    for rule in RULES:
        check(f"{rule} result and first-alert delay", score(lambda d: d[1] == rule),
              saved["by_rule"][rule]["event"])
    if saved["target_id"] is not None:
        target = int(saved["target_id"], 16)
        check("R1 + R2 result on the attacked ID",
              score(lambda d: d[3] and d[2] == target),
              saved["supplementary_event_on_target_id"])
    return bad


def main() -> int:
    """Show a short error if the check cannot finish. That is never a pass."""
    try:
        return run_check()
    except Exception as err:
        print(f"RESULT: FAIL: the check could not finish ({type(err).__name__}: {err})")
        return 1


def run_check() -> int:
    baseline = load_frozen_baseline()
    contents = loader._checked_files(loader.PROJECT_ROOT)
    score_event = loader._import_checked(contents, ("scoring",))["scoring"].score_event
    saved = json.loads(contents["reports/rule_development_road.json"])
    model = json.loads(contents["config/rule_model_road.json"])
    manifest = {e["id"]: e for e in
                json.loads(contents["config/split_manifest.json"])["entries"]}
    if set(saved["entries"]) != set(APPROVED_DEVELOPMENT_LOGS) or \
            saved["settings"] != model["settings"]:
        print("FAIL: the saved results do not match the approved logs or frozen settings")
        return 1
    allowed = {os.path.realpath(os.path.join(loader.PROJECT_ROOT, manifest[i]["path"]))
               for i in APPROVED_DEVELOPMENT_LOGS}
    opened = set()
    sys.addaudithook(make_guard(allowed, opened))

    print("SOFTWARE CHECK ONLY: not new accuracy results. Never use them for tuning.")
    failed, missed = 0, set()
    for entry_id in APPROVED_DEVELOPMENT_LOGS:
        summary, detections = run_log(baseline, entry_id)
        want = saved["entries"][entry_id]
        bad = compare(want, summary.counters["items_received"], detections, score_event)
        if not summary.ok or summary.messages_rejected:
            bad.append("the run was incomplete, or messages were rejected")
        result = want["combined"]["event"]["status"]
        if result == "missed":
            missed.add(entry_id)
        failed += bool(bad)
        print(f"{'FAIL' if bad else 'MATCH'}: {entry_id}: {len(detections):,} events from "
              f"{summary.counters['items_received']:,} messages; saved result: {result}",
              *(f"\n  - {b}" for b in bad))
    if missed != EXPECTED_MISSES:
        failed += 1
        print(f"FAIL: the saved results have unexpected misses: {sorted(missed)}")
    if opened != allowed:
        failed += 1
        print("FAIL: the dataset files opened were not exactly the 7 approved logs")
    print(f"Dataset files opened: {len(opened)} (all approved development logs)"
          if opened <= allowed else "FAIL: an unapproved file was opened")
    print("Alert counts AFTER each attack were not saved, so they cannot be compared.")
    print("RESULT:", "FAIL" if failed else "PASS: all 7 logs match, including both "
                                           "expected misses")
    return int(bool(failed))


if __name__ == "__main__":
    sys.exit(main())
