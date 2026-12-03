#!/usr/bin/env python3
"""Describe normal ROAD TRAINING traffic to support the rule baseline plan.

Reads only Track A "train" entries. It never opens validation, attack or locked
data, and it sets no thresholds. (Durations come from the manifest, not the data.)

Usage:  python3 -I scripts/profile_training.py <project_dir> <output.json>
"""
import json
import math
import os
import sys
from array import array
from collections import Counter, defaultdict

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))
from circuit_ids.reader import SplitData  # noqa: E402

S = 1_000_000
WINDOWS_US = (S // 2, S, 2 * S, 5 * S)


def quantile(ordered, q):
    return ordered[int(q * (len(ordered) - 1))]


def main():
    data = SplitData(sys.argv[1])
    gaps = defaultdict(lambda: array("q"))     # per-ID time between messages
    ones, zeros = defaultdict(int), defaultdict(int)
    frames_per_id, seen_in = Counter(), defaultdict(set)
    counts = {w: defaultdict(list) for w in WINDOWS_US}  # non-zero window counts
    n_windows = Counter()
    one_second = []  # (entry, segment, window, per-ID counts) for silence checks
    train_ids = data.entry_ids("A", "train")

    for entry_id in train_ids:
        segment, start, last_time, last = None, 0, 0, {}
        current = {w: (0, Counter()) for w in WINDOWS_US}

        for ref, frame in data.frames(entry_id):
            t, can_id = frame.elapsed_us, frame.can_id
            if ref.segment_id != segment:  # new segment: forget everything
                segment, start, last = ref.segment_id, t, {}
                current = {w: (0, Counter()) for w in WINDOWS_US}
            for w in WINDOWS_US:
                index, tally = current[w]
                now = (t - start) // w
                if now != index:  # keep complete windows only
                    n_windows[w] += now - index
                    if w == S:
                        one_second.append((entry_id, segment, index, tally))
                        one_second.extend((entry_id, segment, k, Counter())
                                          for k in range(index + 1, now))
                    for i, n in tally.items():
                        counts[w][i].append(n)
                    tally = Counter()
                    current[w] = (now, tally)
                tally[can_id] += 1
            if can_id in last:
                gaps[can_id].append(t - last[can_id])
            last[can_id] = t
            frames_per_id[can_id] += 1
            seen_in[can_id].add(entry_id)
            value = int.from_bytes(frame.payload, "big")
            ones[can_id] |= value
            zeros[can_id] |= ~value & (2 ** 64 - 1)

    per_id = {}
    for can_id in sorted(frames_per_id):
        g = sorted(gaps[can_id])
        item = {"frames": frames_per_id[can_id], "train_entries": len(seen_in[can_id]),
                "period_ms": {name: quantile(g, q) / 1000 for name, q in
                              (("p01", .01), ("p50", .5), ("p99", .99), ("p999", .999),
                               ("max", 1))},
                "constant_bits": 64 - bin(ones[can_id] & zeros[can_id]).count("1"),
                "windows": {}}
        for w in WINDOWS_US:
            c = counts[w][can_id]
            c = sorted([0] * (n_windows[w] - len(c)) + c)
            item["windows"][f"{w / S:g}s"] = {"min": c[0], "p50": quantile(c, .5), "max": c[-1]}
        per_id[f"{can_id:03X}"] = item

    # When busy IDs (median >= 10 messages/s) go silent, do others go silent too?
    busy = [i for i, p in per_id.items() if p["windows"]["1s"]["p50"] >= 10]
    silent_windows, silent_by_entry, examples = Counter(), Counter(), []
    for entry_id, segment, index, tally in one_second:
        silent = [i for i in busy if not tally[int(i, 16)]]
        if silent:
            silent_windows[len(silent)] += 1
            silent_by_entry[entry_id] += 1
            if len(examples) < 60:
                examples.append({"entry": entry_id, "segment": segment, "window": index,
                                 "silent_busy_ids": len(silent), "frames": sum(tally.values()),
                                 "ids": silent[:5]})
    silence = {"busy_ids": len(busy), "windows_checked": len(one_second),
               "windows_with_silence": sum(silent_windows.values()),
               "windows_by_number_of_silent_busy_ids":
                   {str(k): v for k, v in sorted(silent_windows.items())},
               "windows_with_silence_by_entry": dict(silent_by_entry), "examples": examples}

    # Durations only. Zero alarms in T hours still allows a true rate of up to
    # -ln(0.05)/T per hour (one-sided 95% limit, Poisson assumption).
    exposure = {}
    for e in data.manifest["entries"]:
        if e["track"] in "AB" and e["kind"] == "normal" and e["purpose"] != "train":
            exposure.setdefault(f"{e['source']}/{e['purpose']}", 0)
            exposure[f"{e['source']}/{e['purpose']}"] += (e["end_us"] - e["start_us"]) / S
            if e["source"] == "road":
                key = f"road/{e['purpose']}/" + ("road" if "highway" in e["id"] else "dyno")
                exposure[key] = exposure.get(key, 0) + (e["end_us"] - e["start_us"]) / S
    result = {
        "train_entries": train_ids,
        "complete_windows": {f"{w / S:g}s": n_windows[w] for w in WINDOWS_US},
        "normal_exposure": {k: {"seconds": round(s, 1), "hours": round(s / 3600, 3),
                                "upper_95_per_hour_if_zero_alarms":
                                    round(-math.log(0.05) * 3600 / s, 1)}
                            for k, s in sorted(exposure.items())},
        "busy_id_silence_1s": silence,
        "per_id": per_id}
    with open(sys.argv[2], "w") as fh:
        json.dump(result, fh, indent=1)
        fh.write("\n")


if __name__ == "__main__":
    main()
