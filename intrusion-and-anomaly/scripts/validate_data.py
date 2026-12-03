#!/usr/bin/env python3
"""Check the manifest, parsers and labels against every Track A and B row.

Usage:  python3 -I scripts/validate_data.py <project_dir>

Writes reports/data_validation.json and exits with an error if any check fails.
Expected values come from dataset_recon.py, which has its own parsing code.

Locked test files ARE read here, but only to check integrity and label counts.
No feature, threshold or score is calculated.
"""
import hashlib
import json
import os
import sys
from collections import Counter
from itertools import zip_longest
from multiprocessing import Pool

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))
from circuit_ids.manifest import file_sha256, load_manifest  # noqa: E402
from circuit_ids.reader import ReadStats, SplitData, scan_entry  # noqa: E402
from circuit_ids.records import Label  # noqa: E402

# From reports/dataset_reconnaissance.md, Section 6.4
MASQUERADE_INJECTED_TOTAL = 30744
DECODED_INJECTED_TOTAL = 30728
FUZZING = {1: (592, 0), 2: (352, 1), 3: (115, 1)}  # (injected, ambiguous)


def check_entry(job):
    """Read frames and labels separately, and prove that they line up 1:1."""
    root, entry_id = job
    data, stats = SplitData(root), ReadStats()
    labels, misaligned, dlc_errors, bursts, last_t = Counter(), 0, 0, 0, None
    for item, truth in zip_longest(data.frames(entry_id, allow_locked=True, stats=stats),
                                   data.labels(entry_id, allow_locked=True)):
        if item is None or truth is None or item[0] != truth[0]:
            misaligned += 1
            continue
        frame, label = item[1], truth[1]
        labels[label.name] += 1
        dlc_errors += frame.dlc is not None and frame.dlc != len(frame.payload)
        if label == Label.INJECTED:
            bursts += last_t is None or frame.elapsed_us - last_t > 1_000_000
            last_t = frame.elapsed_us
    return entry_id, {"emitted": stats.emitted, "placeholder": stats.placeholder,
                      "rejected": stats.rejected, "segments": stats.segments,
                      "labels": dict(labels), "misaligned": misaligned,
                      "dlc_errors": dlc_errors, "injection_bursts": bursts}


def count_excluded(job):
    """Count rows in an excluded range of a Track A or B file."""
    root, entry, gap = job
    stats = ReadStats()
    for _ in scan_entry(root, entry, gap, stats):
        pass
    return entry["path"], entry["start_us"], stats.emitted + stats.placeholder + stats.rejected


def hash_file(job):
    root, rel = job
    return rel, file_sha256(os.path.join(root, rel))


def hash_tail(job):
    """Hash the raw rows after the long gap (>1 s) in one Car-Hacking CSV."""
    root, rel = job
    sha, previous, in_tail = hashlib.sha256(), None, False
    with open(os.path.join(root, rel), "rb") as fh:
        for raw in fh:
            t = float(raw[:raw.index(b",")])
            in_tail = in_tail or (previous is not None and t - previous > 1)
            previous = t
            if in_tail:
                sha.update(raw)
    return rel, sha.hexdigest()


def compare_decoded(job):
    """Compare our masquerade labels with ROAD's decoded CSV, row by row."""
    root, entry = job
    data = SplitData(root)
    ours = [(frame.can_id, label == Label.INJECTED) for (_, frame), (_, label) in
            zip(data.frames(entry["id"], True), data.labels(entry["id"], True))]
    theirs = []
    path = os.path.join(root, "road/signal_extractions/attacks", entry["capture_id"] + ".csv")
    with open(path) as fh:
        next(fh)
        for line in fh:
            label, _, can_id, _ = line.split(",", 3)
            theirs.append((int(can_id), label == "1"))
    injected = [i for i, row in enumerate(ours) if row[1]]
    different = [i for i, (a, b) in enumerate(zip(ours, theirs)) if a[1] != b[1]]
    edges = {injected[0], injected[-1]}
    return entry["capture_id"], {
        "same_rows_and_ids": [r[0] for r in ours] == [r[0] for r in theirs],
        "decoded_injected": sum(r[1] for r in theirs),
        "different": len(different),
        "different_not_edge_or_not_raw_only":
            sum(i not in edges or not ours[i][1] for i in different)}


def main():
    root = os.path.abspath(sys.argv[1])
    manifest = load_manifest(root)  # also runs every leakage check
    with open(os.path.join(root, "reports", "dataset_recon_stats.json")) as fh:
        recon = json.load(fh)
    entries = [e for e in manifest["entries"] if e["track"] in "AB"]
    by_path = {}
    for e in entries:
        by_path.setdefault(e["path"], []).append(e)
    size = lambda rel: -os.path.getsize(os.path.join(root, rel))  # noqa: E731
    excluded = [dict(by_path[r["path"]][0], id="excluded", kind="excluded",
                     start_us=r["start_us"], end_us=r["end_us"], expected_rejected_rows=0)
                for r in manifest["excluded_ranges"] if r["path"] in by_path]
    masquerades = [e for e in entries if e["capture_id"].endswith("_masquerade")]
    hashes = list(manifest["files"]) + list(manifest["support_files"])

    with Pool(max(1, (os.cpu_count() or 2) - 2)) as pool:
        digests = dict(pool.imap_unordered(hash_file, [(root, p) for p in
                                                       sorted(hashes, key=size)]))
        found = dict(pool.imap_unordered(
            check_entry, [(root, e["id"]) for e in sorted(entries, key=lambda e: size(e["path"]))]))
        skipped = pool.map(count_excluded,
                           [(root, x, manifest["segment_gap_us"]) for x in excluded], 1)
        decoded = dict(pool.map(compare_decoded, [(root, e) for e in masquerades], 1))
        tails = dict(pool.map(hash_tail, [(root, p) for p in manifest["shared_tail_start_us"]], 1))

    checks = []

    def check(name, actual, expected):
        checks.append({"check": name, "passed": actual == expected,
                       "actual": actual, "expected": expected})

    expected_sha = {p: f["sha256"] for group in ("files", "support_files")
                    for p, f in manifest[group].items()}
    check("files whose SHA-256 differs from the manifest",
          sorted(p for p in hashes if digests[p] != expected_sha[p]), [])
    check("frame/label pairs that do not line up", sum(f["misaligned"] for f in found.values()), 0)
    check("frames whose DLC differs from the payload length",
          sum(f["dlc_errors"] for f in found.values()), 0)

    # Every row in every file must be used, dropped as FFF, rejected or excluded.
    wrong = []
    for path, group in by_path.items():
        got = sum(found[e["id"]][k] for e in group for k in ("emitted", "placeholder", "rejected"))
        got += sum(n for p, _, n in skipped if p == path)
        want = recon["files"][path]["rows"] + recon["files"][path]["malformed_rows"]
        if got != want:
            wrong.append([path, got, want])
    check("files with unaccounted rows", wrong, [])
    check("total rejected rows (the one truncated line)",
          sum(f["rejected"] for f in found.values()), 1)
    check("ROAD FFF rows dropped, outside the guard gap", [
        e["id"] for e in entries if e["source"] == "road" and len(by_path[e["path"]]) == 1
        and found[e["id"]]["placeholder"] != recon["files"][e["path"]]["rows_id_over_7ff"]], [])
    check("whole ROAD captures with an unexpected segment count", [
        e["id"] for e in entries if e["source"] == "road" and len(by_path[e["path"]]) == 1
        and found[e["id"]]["segments"] != recon["files"][e["path"]]["time"]["gaps_over_1s"] + 1], [])
    check("normal entries with any label other than NOT_INJECTED", [
        e["id"] for e in entries if e["kind"] == "normal"
        and set(found[e["id"]]["labels"]) != {"NOT_INJECTED"}], [])
    check("accelerator captures with any label other than UNLABELLED", [
        e["id"] for e in entries if e["kind"] == "compromised"
        and set(found[e["id"]]["labels"]) != {"UNLABELLED"}], [])

    def count(entry_id, label):
        return found[entry_id]["labels"].get(label, 0)

    injected = {e["capture_id"]: count(e["id"], "INJECTED") for e in masquerades}
    check("masquerade logs", len(masquerades), 13)
    check("masquerade/original injected counts that differ", [
        c for c, n in injected.items()
        if n != count("road/" + c.replace("_masquerade", ""), "INJECTED")], [])
    check("masquerade injected counts that differ from the first scan", [
        c for c, n in injected.items() if n != recon["files"][f"road/attacks/{c}.log"]
        ["injection_check"]["pattern_match_in_interval"]], [])
    check("total injected frames in masquerade logs", sum(injected.values()),
          MASQUERADE_INJECTED_TOTAL)
    for run, expected in FUZZING.items():
        eid = f"road/fuzzing_attack_{run}"
        check(f"fuzzing run {run}: [injected, ambiguous]",
              [count(eid, "INJECTED"), count(eid, "AMBIGUOUS")], list(expected))
    check("total ambiguous frames",
          sum(f["labels"].get("AMBIGUOUS", 0) for f in found.values()), 2)

    check("decoded CSVs whose rows or IDs do not match the raw log",
          [c for c, d in decoded.items() if not d["same_rows_and_ids"]], [])
    check("total injected rows in decoded CSVs",
          sum(d["decoded_injected"] for d in decoded.values()), DECODED_INJECTED_TOTAL)
    check("decoded/raw label differences", sum(d["different"] for d in decoded.values()), 16)
    check("differences that are NOT a first/last injected frame missing from the CSV",
          sum(d["different_not_edge_or_not_raw_only"] for d in decoded.values()), 0)

    for path in manifest["shared_tail_start_us"]:
        capture = os.path.splitext(os.path.basename(path))[0]
        dev, test = f"hcrl/{capture}#dev", f"hcrl/{capture}#test"
        check(f"{capture}: T rows in dev + test", count(dev, "INJECTED") + count(test, "INJECTED"),
              recon["files"][path]["labels"]["T"])
        check(f"{capture}: bursts in [dev, test]",
              [found[dev]["injection_bursts"], found[test]["injection_bursts"]], [90, 210])
    check("different versions of the shared tail", len(set(tails.values())), 1)
    check("rows in the one tail used", found["hcrl/DoS_dataset#tail"]["emitted"], 891068)

    passed = all(c["passed"] for c in checks)
    with open(os.path.join(root, "reports", "data_validation.json"), "w") as fh:
        json.dump({"passed": passed, "checks": checks,
                   "excluded_rows": [{"path": p, "start_us": s, "rows": n}
                                     for p, s, n in skipped],
                   "entries": dict(sorted(found.items()))}, fh, indent=1)
        fh.write("\n")
    for c in checks:
        print("PASS" if c["passed"] else "FAIL", "-", c["check"], "->", c["actual"])
    print(f"{sum(c['passed'] for c in checks)}/{len(checks)} checks passed")
    sys.exit(not passed)


if __name__ == "__main__":
    main()
