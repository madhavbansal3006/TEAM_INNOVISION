#!/usr/bin/env python3
"""Describe payload behaviour in ROAD TRAINING data to support the ML plan.

Reads only Track A "train" entries. It trains no model, sets no threshold, and
never opens validation, attack or locked data.

Main question: if bits never change in four captures, do they also stay constant
in the fifth? ("Leave one capture out".) This file lives in ml/, not scripts/, so
the frozen rule baseline can still be verified.

Usage:  python3 -I ml/profile_payload.py <project_dir> <output.json>
"""
import json
import os
import sys
from collections import Counter, defaultdict
from multiprocessing import Pool

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))
sys.dont_write_bytecode = True
from circuit_ids.reader import SplitData  # noqa: E402

ALL_BITS = 2 ** 64 - 1


def first_pass(job):
    """Per-ID bits seen as 1 and as 0, message counts and repeated payloads."""
    root, entry_id = job
    ones, zeros = defaultdict(int), defaultdict(int)
    count, repeated, pairs, last = Counter(), Counter(), Counter(), {}
    segment = None
    for ref, frame in SplitData(root).frames(entry_id):
        if ref.segment_id != segment:
            segment, last = ref.segment_id, {}
        i, value = frame.can_id, int.from_bytes(frame.payload, "big")
        count[i] += 1
        ones[i] |= value
        zeros[i] |= ~value & ALL_BITS
        if i in last:
            pairs[i] += 1
            repeated[i] += last[i] == value
        last[i] = value
    return entry_id, dict(ones), dict(zeros), count, repeated, pairs


def second_pass(job):
    """Count held-out messages that change a bit constant in the other captures."""
    root, entry_id, fixed = job
    changed = Counter()
    for _, frame in SplitData(root).frames(entry_id):
        mask, value = fixed[frame.can_id]
        if (int.from_bytes(frame.payload, "big") ^ value) & mask:
            changed[frame.can_id] += 1
    return entry_id, changed


def main():
    root, dest = os.path.abspath(sys.argv[1]), sys.argv[2]
    data = SplitData(root)
    entries = data.entry_ids("A", "train")
    with Pool(min(len(entries), os.cpu_count() or 1)) as pool:
        first = {r[0]: r[1:] for r in pool.map(first_pass, [(root, e) for e in entries], 1)}
        ids = sorted(set().union(*(f[2] for f in first.values())))
        jobs = []
        for held in entries:
            fixed = {}
            for i in ids:
                ones = zeros = 0
                for e in entries:
                    if e != held:
                        ones |= first[e][0].get(i, 0)
                        zeros |= first[e][1].get(i, 0)
                fixed[i] = (ALL_BITS ^ (ones & zeros), ones)
            jobs.append((root, held, fixed))
        second = dict(pool.map(second_pass, jobs, 1))

    per_id = {}
    for i in ids:
        ones = zeros = 0
        for f in first.values():
            ones |= f[0].get(i, 0)
            zeros |= f[1].get(i, 0)
        pairs = sum(f[4][i] for f in first.values())
        per_id[f"{i:03X}"] = {
            "messages": sum(f[2][i] for f in first.values()),
            "changing_bits": bin(ones & zeros).count("1"),
            "repeated_payload_fraction":
                round(sum(f[3][i] for f in first.values()) / pairs, 4),
            "held_out_constant_bit_change_fraction": {
                e: round(second[e][i] / first[e][2][i], 6) for e in entries}}

    manifest = {e["id"]: e for e in data.manifest["entries"]}
    folds = {e: {"range_seconds": round((manifest[e]["end_us"] - manifest[e]["start_us"]) / 1e6, 1),
                 "messages": sum(first[e][2].values()),
                 "ids_with_any_new_bit_change": len(second[e]),
                 "messages_with_new_bit_change": sum(second[e].values())}
             for e in entries}
    with open(dest, "w") as fh:
        json.dump({"train_entries": entries, "held_out_folds": folds, "per_id": per_id},
                  fh, indent=1)
        fh.write("\n")


if __name__ == "__main__":
    main()
