#!/usr/bin/env python3
"""Write the approved split (reconnaissance report, Section 10) as a locked manifest.

Usage:  python3 -I scripts/build_manifest.py <project_dir>

Refuses to replace an existing, different manifest. Changing the split must be a
deliberate, reviewed decision: never do it after looking at locked test results.
"""
import hashlib
import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))
from circuit_ids.manifest import LOCK, MANIFEST, check_manifest, road_family_and_run  # noqa: E402
from circuit_ids.parsers import parse_micros  # noqa: E402

S = 1_000_000
SEGMENT_GAP_US = S          # a pause longer than 1 s starts a new segment
BURST_GAP_US = S            # a new burst starts after > 1 s without a T frame
BURST_MARGIN_US = S         # normal context kept on each side of the burst split
DEV_BURSTS = 90             # first 30% of 300 bursts
HCRL = "9) Car-Hacking Dataset/"
HIGHWAY = "ambient_highway_street_driving_long"
ROAD_AMBIENT = {
    "train": ["ambient_dyno_drive_basic_long", "ambient_dyno_drive_extended_long",
              "ambient_dyno_idle_radio_infotainment", "ambient_dyno_exercise_all_bits"],
    "validation": ["ambient_dyno_drive_basic_short", "ambient_dyno_drive_extended_short",
                   "ambient_dyno_drive_radio_infotainment"],
    "test_normal": ["ambient_dyno_drive_benign_anomaly", "ambient_dyno_drive_winter",
                    "ambient_dyno_reverse", "ambient_highway_street_driving_diagnostics"],
}


def hcrl_layout(path):
    """Measure burst edges, attack-section end and shared-tail start (microseconds)."""
    bursts, first, previous, section_end, tail = [], None, None, None, None
    with open(path, "rb") as fh:
        for raw in fh:
            t = parse_micros(raw[:raw.index(b",")])
            first = t if first is None else first
            if previous is not None and t - previous > SEGMENT_GAP_US:
                if tail is not None:
                    raise SystemExit(f"{path}: expected exactly one long gap")
                section_end, tail = previous - first, t - first
            previous = t
            if raw.rstrip().endswith(b",T"):
                e = t - first
                if bursts and e - bursts[-1][1] <= BURST_GAP_US:
                    bursts[-1][1] = e
                else:
                    bursts.append([e, e])
    if len(bursts) != 300 or tail is None:
        raise SystemExit(f"{path}: layout differs from the inspected file")
    return bursts, section_end, tail


def build(root, stats):
    traffic = {p: f for p, f in stats["files"].items() if "rows" in f}
    span = {p: round(f["time"]["span_s"] * S) for p, f in traffic.items()}
    entries, ranges, tails = [], [], {}

    def add(track, source, fmt, path, purpose, kind, start=0, end=None, part=""):
        capture = os.path.splitext(os.path.basename(path))[0]
        end = span[path] + 1 if end is None else end
        to_eof = end == span[path] + 1
        entries.append({
            "id": f"{source}/{capture}" + (f"#{part}" if part else ""),
            "track": track, "source": source, "capture_id": capture, "format": fmt,
            "path": path, "purpose": purpose, "kind": kind,
            "start_us": start, "end_us": end,
            "expected_rejected_rows": traffic[path]["malformed_rows"] if to_eof else 0})

    def exclude(path, start, end, reason):
        ranges.append({"path": path, "start_us": start, "end_us": end, "reason": reason})

    # Track A: ROAD raw logs
    for purpose, names in ROAD_AMBIENT.items():
        for name in names:
            add("A", "road", "road_log", f"road/ambient/{name}.log", purpose, "normal")
    path = f"road/ambient/{HIGHWAY}.log"
    add("A", "road", "road_log", path, "validation", "normal", 0, 753 * S, "validation")
    exclude(path, 753 * S, 813 * S, "60 s guard gap")
    add("A", "road", "road_log", path, "train", "normal", 813 * S, None, "train")
    for path in sorted(p for p in traffic if p.startswith("road/attacks/")):
        family, run = road_family_and_run(path)
        if family == "accelerator":
            add("A", "road", "road_log", path, "case_study", "compromised")
        else:
            dev = run == 1 and family in ("fuzzing", "max_speedometer",
                                          "reverse_light_off", "reverse_light_on")
            add("A", "road", "road_log", path,
                "dev_attack" if dev else "test_attack", "attack")

    # Track B: Car-Hacking
    path = HCRL + "normal_run_data.txt"
    cut = span[path] * 7 // 10
    add("B", "hcrl", "hcrl_txt", path, "train", "normal", 0, cut, "train")
    exclude(path, cut, cut + 10 * S, "10 s guard gap")
    add("B", "hcrl", "hcrl_txt", path, "validation", "normal", cut + 10 * S, None, "validation")
    for name in ("DoS", "Fuzzy", "gear", "RPM"):
        path = f"{HCRL}{name}_dataset.csv"
        bursts, section_end, tail = hcrl_layout(os.path.join(root, path))
        tails[path] = tail
        dev_end = bursts[DEV_BURSTS - 1][1] + BURST_MARGIN_US
        test_start = bursts[DEV_BURSTS][0] - BURST_MARGIN_US
        add("B", "hcrl", "hcrl_csv", path, "dev_attack", "attack", 0, dev_end, "dev")
        exclude(path, dev_end, test_start, "guard gap between bursts 90 and 91")
        add("B", "hcrl", "hcrl_csv", path, "test_attack", "attack",
            test_start, section_end + 1, "test")
        exclude(path, section_end + 1, tail, "recording gap (contains no rows)")
        if name == "DoS":
            add("B", "hcrl", "hcrl_csv", path, "test_normal", "normal", tail, None, "tail")
        else:
            exclude(path, tail, span[path] + 1, "duplicate shared tail (DoS copy is used)")

    # Track C: SynCAN. Split is fixed now; the parser is deferred.
    syn = "SynCAN-master/"
    for n in (1, 2):
        add("C", "syncan", "syncan_csv", f"{syn}train_{n}.csv", "train", "normal")
    path, cut = f"{syn}train_3.csv", span[f"{syn}train_3.csv"] + 1 - 60 * S
    add("C", "syncan", "syncan_csv", path, "train", "normal", 0, cut)
    exclude(path, cut, span[path] + 1, "60 s guard gap before train_4")
    add("C", "syncan", "syncan_csv", f"{syn}train_4.csv", "validation", "normal")
    add("C", "syncan", "syncan_csv", f"{syn}test_normal.csv", "test_normal", "normal")
    for name in ("continuous", "flooding", "plateau", "playback", "suppress"):
        add("C", "syncan", "syncan_csv", f"{syn}test_{name}.csv", "test_attack", "attack")

    used = {e["path"] for e in entries}

    def why(path):
        if path.startswith("road/signal_extractions/ambient/") and "_attack_" in path:
            return "attack file misplaced in an ambient folder; never use as normal"
        if path.startswith("road/signal_extractions/"):
            return "decoded copy of a ROAD raw capture; not part of the approved raw track"
        if path.endswith("normal_run_data/normal_run_data.txt"):
            return "byte-identical duplicate of the normal log"
        raise SystemExit(f"Unplanned traffic file: {path}")

    meta = "road/attacks/capture_metadata.json"
    return {
        "schema_version": 1,
        "approved_split": "reports/dataset_reconnaissance.md, Section 10",
        "time_unit": "microseconds since the first row of each file; ranges are [start, end)",
        "segment_gap_us": SEGMENT_GAP_US,
        "entries": entries,
        "excluded_ranges": ranges,
        "excluded_files": [{"path": p, "reason": why(p)}
                           for p in sorted(traffic) if p not in used],
        "shared_tail_start_us": tails,
        "files": {p: {"sha256": traffic[p]["sha256"], "bytes": traffic[p]["bytes"],
                      "rows": traffic[p]["rows"], "span_us": span[p]} for p in sorted(used)},
        "support_files": {meta: {"sha256": stats["files"][meta]["sha256"]}},
    }


def main():
    root = os.path.abspath(sys.argv[1])
    with open(os.path.join(root, "reports", "dataset_recon_stats.json")) as fh:
        manifest = build(root, json.load(fh))
    check_manifest(manifest)
    text = json.dumps(manifest, indent=1) + "\n"
    target, lock = os.path.join(root, MANIFEST), os.path.join(root, LOCK)
    digest = hashlib.sha256(text.encode()).hexdigest()
    if os.path.exists(target) or os.path.exists(lock):
        old = open(target, encoding="utf-8").read() if os.path.exists(target) else None
        old_lock = open(lock).read().split()[:1] if os.path.exists(lock) else None
        if old != text or old_lock != [digest]:
            raise SystemExit("REFUSED: an existing manifest or lock differs. "
                             "Review the change before replacing it.")
        print("Manifest already exists and is identical; nothing written.")
        return
    with open(target, "w", encoding="utf-8") as fh:
        fh.write(text)
    with open(lock, "w") as fh:
        fh.write(f"{digest}  {os.path.basename(MANIFEST)}\n")
    print(f"Wrote {len(manifest['entries'])} entries; SHA-256 {digest}")


if __name__ == "__main__":
    main()
