#!/usr/bin/env python3
"""Read-only profiling of the CIRCUIT CAN datasets (standard library only).

Every data file is opened in "rb" mode and streamed line by line. Nothing is
extracted, changed or trained. The only output is one JSON file of measured facts.

Usage:  python3 -I scripts/dataset_recon.py <project_dir> <output.json>
"""
import hashlib
import json
import os
import sys
import zlib
from collections import Counter, defaultdict, deque
from multiprocessing import Pool

# A classic CAN frame has at least 44 bits before bit stuffing (47 with the
# inter-frame space). Even at the 1 Mbit/s maximum, two frames on ONE bus cannot
# start < 44 us apart. We use 40 us as a conservative "impossible gap" limit.
IMPOSSIBLE_GAP_S = 40e-6
LONG_GAP_S = 1.0


class Clock:
    """Tracks timestamp order, range and gaps. `unit` = seconds per time unit."""

    def __init__(self, unit=1.0):
        self.unit, self.first, self.prev = unit, None, None
        self.lo, self.hi = float("inf"), float("-inf")
        self.backwards = self.equal = self.impossible = self.long = 0
        self.long_examples = []

    def add(self, t):
        if self.prev is None:
            self.first = t
        else:
            d = (t - self.prev) * self.unit
            if d < 0:
                self.backwards += 1
            elif d == 0:
                self.equal += 1
            if 0 <= d < IMPOSSIBLE_GAP_S:
                self.impossible += 1
            if abs(d) > LONG_GAP_S:
                self.long += 1
                if len(self.long_examples) < 10:
                    self.long_examples.append(
                        {"after_elapsed_s": round((self.prev - self.first) * self.unit, 3),
                         "gap_s": round(d, 3)})
        self.prev = t
        self.lo, self.hi = min(self.lo, t), max(self.hi, t)

    def result(self):
        if self.first is None:
            return {}
        return {"first": self.first, "min": self.lo, "max": self.hi,
                "span_s": round((self.hi - self.lo) * self.unit, 6),
                "backwards_steps": self.backwards, "equal_steps": self.equal,
                "gaps_under_40us": self.impossible, "gaps_over_1s": self.long,
                "gap_examples": self.long_examples}


def lines_of(path, sha):
    """Yield (line_number, raw_line) while hashing exactly the bytes we read."""
    with open(path, "rb") as fh:
        for n, raw in enumerate(fh, 1):
            sha.update(raw)
            yield n, raw


def note_bad(out, n, raw):
    out["malformed_rows"] += 1
    if len(out["malformed_examples"]) < 5:
        out["malformed_examples"].append(
            {"line": n, "text": raw[:120].decode("utf-8", "replace").rstrip()})


def new_out():
    return {"rows": 0, "header": None, "malformed_rows": 0, "malformed_examples": []}


def scan_hcrl_csv(path, sha):
    """Car-Hacking attack CSV: ts,id,dlc,<dlc payload bytes>,flag (no header)."""
    out, clock = new_out(), Clock()
    flags, dlc, injected, t_dlc = Counter(), Counter(), Counter(), Counter()
    ids = Counter()
    for n, raw in lines_of(path, sha):
        p = raw.strip().split(b",")
        try:
            t, can_id, d, flag = float(p[0]), int(p[1], 16), int(p[2]), p[-1]
            if len(p) != d + 4 or flag not in (b"R", b"T"):
                raise ValueError
        except (ValueError, IndexError):
            note_bad(out, n, raw)
            continue
        out["rows"] += 1
        clock.add(t)
        ids[can_id] += 1
        flags[flag.decode()] += 1
        dlc[d] += 1
        if flag == b"T":
            injected[can_id] += 1
            t_dlc[d] += 1
    out.update(time=clock.result(), labels=flags, dlc=dlc, injected_dlc=t_dlc, n_ids=len(ids),
               max_id=hex(max(ids)), n_injected_ids=len(injected),
               top_injected_ids={f"{k:04x}": v for k, v in injected.most_common(5)})
    return out


def scan_hcrl_txt(path, sha):
    """Car-Hacking normal log: 'Timestamp: t ID: id 000 DLC: n b0 b1 ...'."""
    out, clock, ids, dlc = new_out(), Clock(), Counter(), Counter()
    for n, raw in lines_of(path, sha):
        p = raw.split()
        try:
            if p[0] != b"Timestamp:" or p[2] != b"ID:" or p[5] != b"DLC:":
                raise ValueError
            t, can_id, d = float(p[1]), int(p[3], 16), int(p[6])
            if len(p) != 7 + d:
                raise ValueError
        except (ValueError, IndexError):
            note_bad(out, n, raw)
            continue
        out["rows"] += 1
        clock.add(t)
        ids[can_id] += 1
        dlc[d] += 1
    out.update(time=clock.result(), dlc=dlc, n_ids=len(ids), max_id=hex(max(ids)))
    return out


def scan_syncan(path, sha):
    """SynCAN: Label,Time(ms),ID,1-4 signals. Rows are ragged; header optional."""
    out, clock = new_out(), Clock(unit=1e-3)
    labels, ids, widths = Counter(), Counter(), defaultdict(Counter)
    label1_ids = Counter()
    lo, hi, empty = float("inf"), float("-inf"), 0
    segments, prev = [], "0"
    for n, raw in lines_of(path, sha):
        p = raw.strip().split(b",")
        if n == 1 and p[0] == b"Label":
            out["header"] = raw.decode().strip()
            continue
        try:
            label, t, can_id = p[0].decode(), float(p[1]), p[2].decode()
            if label not in ("0", "1") or not can_id.startswith("id"):
                raise ValueError
            empty += p[3:].count(b"")
            vals = [float(x) for x in p[3:] if x]
        except (ValueError, IndexError):
            note_bad(out, n, raw)
            continue
        out["rows"] += 1
        clock.add(t)
        labels[label] += 1
        ids[can_id] += 1
        widths[can_id][len(vals)] += 1
        if vals:
            lo, hi = min(lo, min(vals)), max(hi, max(vals))
        if label == "1":
            label1_ids[can_id] += 1
            if prev == "0":
                segments.append([t, t])
            segments[-1][1] = t
        prev = label
    durations = sorted((b - a) / 1000 for a, b in segments)
    out.update(time=clock.result(), labels=labels, ids=ids, label1_ids=label1_ids,
               signals_per_id=widths, signal_min=lo, signal_max=hi, empty_fields=empty,
               attack_segments=len(segments),
               attack_segment_s=([round(durations[0], 3),
                                  round(durations[len(durations) // 2], 3),
                                  round(durations[-1], 3)] if durations else None))
    return out


def scan_road_log(path, sha, meta):
    """ROAD candump log: (ts) can0 ID#HEX. Labels come from metadata, not rows."""
    out, clock = new_out(), Clock()
    ids, nbytes, channels = Counter(), Counter(), Counter()
    meta = meta or {}
    interval, pattern = meta.get("injection_interval"), meta.get("injection_data_str")
    target = meta.get("injection_id")
    any_id = target == "XXX"
    target_id = int(target, 16) if target and not any_id else None
    fixed = [(i, c) for i, c in enumerate(pattern or "") if c != "X"]
    hits = {"in_interval_rows": 0, "target_id_in_interval": 0,
            "pattern_match_in_interval": 0, "pattern_match_outside": 0}
    hit_ids = Counter()
    for n, raw in lines_of(path, sha):
        try:
            ts, chan, frame = raw.split()
            id_txt, data = frame.decode().split("#")
            t, can_id = float(ts[1:-1]), int(id_txt, 16)
            if len(data) % 2:
                raise ValueError
            int(data or "0", 16)
        except ValueError:
            note_bad(out, n, raw)
            continue
        out["rows"] += 1
        clock.add(t)
        ids[can_id] += 1
        nbytes[len(data) // 2] += 1
        channels[chan.decode()] += 1
        if interval:
            # Interval limits are rounded to 1 us, so compare rounded values.
            inside = interval[0] <= round(t - clock.first, 6) <= interval[1]
            hits["in_interval_rows"] += inside
            if any_id or can_id == target_id:
                hits["target_id_in_interval"] += inside
                if len(data) == len(pattern) and all(data[i] == c for i, c in fixed):
                    hits["pattern_match_in_interval" if inside
                         else "pattern_match_outside"] += 1
                    if inside:
                        hit_ids[can_id] += 1
    out.update(time=clock.result(), n_ids=len(ids), max_id=hex(max(ids)),
               rows_id_over_7ff=sum(v for k, v in ids.items() if k > 0x7FF),
               ids_over_7ff=[hex(k) for k in ids if k > 0x7FF],
               payload_bytes=nbytes, channels=channels)
    if interval:
        hits["distinct_ids_matching"] = len(hit_ids)
        out["injection_check"] = hits
    out["metadata_elapsed_s"] = meta.get("elapsed_sec")
    return out


def scan_road_signals(path, sha, meta):
    """ROAD decoded CSV: Label,Time(s),ID(decimal),Signal_1..Signal_22."""
    out, clock = new_out(), Clock()
    labels, ids, label1_ids, widths = Counter(), Counter(), Counter(), Counter()
    first1 = last1 = None
    for n, raw in lines_of(path, sha):
        p = raw.rstrip(b"\r\n").split(b",")
        if n == 1 and p[0] == b"Label":
            out["header"] = raw.decode().strip()
            continue
        try:
            label, t, can_id = p[0].decode(), float(p[1]), int(p[2])
        except (ValueError, IndexError):
            note_bad(out, n, raw)
            continue
        out["rows"] += 1
        clock.add(t)
        labels[label] += 1
        ids[can_id] += 1
        widths[len(p)] += 1
        if label not in ("0", "0.0"):
            label1_ids[can_id] += 1
            first1, last1 = (t if first1 is None else first1), t
    out.update(time=clock.result(), labels=labels, n_ids=len(ids),
               max_id=hex(max(ids)), columns=widths,
               label1_ids={hex(k): v for k, v in label1_ids.items()},
               label1_span_s=[first1, last1],
               metadata_interval_s=(meta or {}).get("injection_interval"))
    return out


def scan(job):
    root, rel, meta = job
    path, sha = os.path.join(root, rel), hashlib.sha256()
    name = os.path.basename(rel)
    if rel.startswith("SynCAN") and name.endswith(".csv"):
        out = scan_syncan(path, sha)
    elif "Car-Hacking" in rel and name.endswith(".csv"):
        out = scan_hcrl_csv(path, sha)
    elif "Car-Hacking" in rel and name.endswith(".txt"):
        out = scan_hcrl_txt(path, sha)
    elif rel.startswith("road") and name.endswith(".log"):
        out = scan_road_log(path, sha, meta)
    elif rel.startswith("road/signal_extractions") and name.endswith(".csv"):
        out = scan_road_signals(path, sha, meta)
    else:
        for _ in lines_of(path, sha):
            pass
        out = {}
    out["bytes"], out["sha256"] = os.path.getsize(path), sha.hexdigest()
    return rel, out


def hcrl_keys(path):
    """Hash each Car-Hacking row without its R/T flag; also keep T-row hashes."""
    keys, attack, rows = set(), set(), 0
    with open(path, "rb") as fh:
        for raw in fh:
            body, _, flag = raw.strip().rpartition(b",")
            k = hash(body)
            keys.add(k)
            rows += 1
            if flag == b"T":
                attack.add(k)
    return keys, attack, rows


def hcrl_overlap(root, rels):
    """Exact rows (timestamp+ID+DLC+payload) shared between attack files."""
    data = {os.path.basename(r): hcrl_keys(os.path.join(root, r)) for r in rels}
    names, result = sorted(data), {"within_file_duplicates": {}, "pairs": []}
    for a in names:
        result["within_file_duplicates"][a] = data[a][2] - len(data[a][0])
    for i, a in enumerate(names):
        for b in names[i + 1:]:
            shared = data[a][0] & data[b][0]
            result["pairs"].append({
                "a": a, "b": b, "shared_rows": len(shared),
                "pct_of_a": round(100 * len(shared) / len(data[a][0]), 3),
                "pct_of_b": round(100 * len(shared) / len(data[b][0]), 3),
                "shared_T_in_a": len(shared & data[a][1]),
                "shared_T_in_b": len(shared & data[b][1]),
                "label_conflicts": len((shared & data[a][1]) ^ (shared & data[b][1]))})
    return result


def road_row(raw):
    """Return (absolute_time, b"ID#DATA") for one candump line."""
    ts, _, frame = raw.split()
    return float(ts[1:-1]), frame


def masquerade_check(root, rels):
    """Is each ROAD *_masquerade.log its original with some rows removed?

    Each capture has its own artificial start date, so absolute timestamps never
    match between files. We compare (elapsed microseconds, frame) instead. Both
    captures must start at elapsed 0, i.e. with the same first frame.
    """
    def rows(path):
        first = None
        with open(path, "rb") as fh:
            for raw in fh:
                t, frame = road_row(raw)
                first = t if first is None else first
                yield round((t - first) * 1e6), frame

    result = {}
    for rel in sorted(rels):
        if not rel.endswith("_masquerade.log"):
            continue
        masq = rows(os.path.join(root, rel))
        want, kept, removed, removed_ids = next(masq), 0, 0, Counter()
        for row in rows(os.path.join(root, rel.replace("_masquerade", ""))):
            # Allow 2 us because float timestamps of this size round slightly.
            if want and row[1] == want[1] and abs(row[0] - want[0]) <= 2:
                kept, want = kept + 1, next(masq, None)
            else:
                removed += 1
                removed_ids[row[1].split(b"#")[0].decode()] += 1
        result[os.path.basename(rel)] = {
            "is_pure_subset": want is None, "rows_kept": kept,
            "rows_removed": removed, "removed_ids": dict(removed_ids.most_common(5))}
    return result


def hcrl_segments(root, rels):
    """Split each attack CSV at its one long gap and describe both parts."""
    result = {}
    for rel in sorted(rels):
        parts, prev = [], None
        with open(os.path.join(root, rel), "rb") as fh:
            for raw in fh:
                t = float(raw[:raw.index(b",")])
                if prev is None or t - prev > LONG_GAP_S:
                    parts.append({"start": t, "rows": 0, "T": 0, "t_bursts": 0,
                                  "sha": hashlib.sha256(), "last_t": None})
                part = parts[-1]
                part["rows"] += 1
                part["end"] = t
                part["sha"].update(raw)
                if raw.rstrip().endswith(b"T"):
                    part["T"] += 1
                    # New burst = no injected frame seen for more than 1 second.
                    if part["last_t"] is None or t - part["last_t"] > LONG_GAP_S:
                        part["t_bursts"] += 1
                    part["last_t"] = t
                prev = t
        result[os.path.basename(rel)] = [
            {"start": p["start"], "duration_s": round(p["end"] - p["start"], 3),
             "rows": p["rows"], "T_rows": p["T"], "T_bursts": p["t_bursts"],
             "sha256": p["sha"].hexdigest()} for p in parts]
    return result


def hcrl_baseline(root, rels, normal_rel):
    """Compare normal (R) ID/DLC baselines between the normal log and attack CSVs."""
    base = defaultdict(Counter)
    with open(os.path.join(root, normal_rel), "rb") as fh:
        for raw in fh:
            p = raw.split()
            if len(p) >= 7:
                base[int(p[3], 16)][int(p[6])] += 1
    result = {"normal_ids": {f"{k:04x}": dict(v) for k, v in sorted(base.items())}}
    for rel in sorted(rels):
        seen, payloads, t_known = defaultdict(Counter), set(), 0
        with open(os.path.join(root, rel), "rb") as fh:
            for raw in fh:
                p = raw.strip().split(b",")
                can_id = int(p[1], 16)
                if p[-1] == b"T":
                    payloads.add(b",".join(p[3:-1]))
                    t_known += can_id in base
                else:
                    seen[can_id][int(p[2])] += 1
        result[os.path.basename(rel)] = {
            "n_R_ids": len(seen),
            "R_ids_not_in_normal": {f"{k:04x}": dict(seen[k]) for k in sorted(set(seen) - set(base))},
            "normal_ids_missing_from_R": [f"{k:04x}" for k in sorted(set(base) - set(seen))],
            "R_ids_with_new_dlc": {f"{k:04x}": dict(seen[k]) for k in sorted(set(seen) & set(base))
                                   if set(seen[k]) - set(base[k])},
            "distinct_T_payloads": len(payloads), "T_rows_using_normal_id": t_known,
            "R_rows_on_0316_043f": [sum(seen[0x316].values()), sum(seen[0x43f].values())]}
    return result


def road_extra(root, rels):
    """FFF payloads, ID-set stability, timing jitter, fuzz edges, hidden overlap."""
    result = {"fff_payloads": Counter(), "id_sets_differ": {}, "shared_content": []}
    reference, prints = None, {}
    for rel in sorted(rels, key=lambda r: ("/attacks/" in r, r)):
        name = os.path.basename(rel)
        ids, window, keys = set(), deque(maxlen=32), set()
        with open(os.path.join(root, rel), "rb") as fh:
            for raw in fh:
                frame = raw[raw.rindex(b" ") + 1:].strip()
                can_id, data = frame.split(b"#")
                ids.add(can_id)
                if can_id == b"FFF":
                    result["fff_payloads"][data.decode()] += 1
                # Fingerprint 32 consecutive frames (IDs + payloads, no time) at
                # points chosen by content, so cropped copies still line up.
                window.append(frame)
                if len(window) == 32 and zlib.crc32(frame) & 63 == 0:
                    keys.add(hash(tuple(window)))
        prints[name] = keys
        reference = reference or ids
        if ids != reference:
            result["id_sets_differ"][name] = {
                "extra": len(ids - reference),
                "missing": sorted(i.decode() for i in reference - ids)}
    names = sorted(prints)
    for i, a in enumerate(names):
        for b in names[i + 1:]:
            shared = len(prints[a] & prints[b])
            if shared:
                result["shared_content"].append(
                    {"a": a, "b": b, "shared_fingerprints": shared,
                     "pct_of_smaller": round(100 * shared / min(len(prints[a]), len(prints[b])), 2)})
    result["shared_content"].sort(key=lambda x: -x["pct_of_smaller"])

    # Per-ID period jitter for the 5 busiest IDs in one gap-free normal capture.
    last, deltas = {}, defaultdict(list)
    with open(os.path.join(root, "road/ambient/ambient_dyno_drive_basic_short.log"), "rb") as fh:
        for raw in fh:
            t, frame = road_row(raw)
            can_id = frame[:3].decode()
            if can_id in last:
                deltas[can_id].append(t - last[can_id])
            last[can_id] = t
    result["timing_ms_basic_short"] = {}
    for can_id in sorted(deltas, key=lambda k: -len(deltas[k]))[:6]:
        d = sorted(deltas[can_id])
        result["timing_ms_basic_short"][can_id] = {
            q: round(d[int(f * (len(d) - 1))] * 1e3, 3)
            for q, f in (("p01", .01), ("p50", .5), ("p99", .99))}

    # All-FF frames that fall just outside the documented fuzzing interval.
    with open(os.path.join(root, "road/attacks/capture_metadata.json")) as fh:
        meta = json.load(fh)
    result["fuzz_frames_outside_interval"] = {}
    for n in (1, 2, 3):
        name = f"fuzzing_attack_{n}"
        lo, hi = meta[name]["injection_interval"]
        first, odd = None, []
        with open(os.path.join(root, f"road/attacks/{name}.log"), "rb") as fh:
            for raw in fh:
                t, frame = road_row(raw)
                first = t if first is None else first
                e = round(t - first, 6)
                if frame.endswith(b"#FFFFFFFFFFFFFFFF") and not lo <= e <= hi:
                    odd.append([e, frame.decode()])
        result["fuzz_frames_outside_interval"][name] = {"interval": [lo, hi], "frames": odd}
    return result


def main():
    root, dest = os.path.abspath(sys.argv[1]), sys.argv[2]
    tops = [d for d in os.listdir(root)
            if d in ("road", "SynCAN-master") or "Car-Hacking" in d]
    rels = []
    for top in tops:
        for base, _, files in os.walk(os.path.join(root, top)):
            rels += [os.path.relpath(os.path.join(base, f), root)
                     for f in files if f != ".DS_Store"]
    meta = {}
    for kind in ("ambient", "attacks"):
        with open(os.path.join(root, "road", kind, "capture_metadata.json")) as fh:
            meta.update(json.load(fh))
    jobs = [(root, r, meta.get(os.path.splitext(os.path.basename(r))[0])
             if r.startswith("road") else None) for r in rels]
    jobs.sort(key=lambda j: -os.path.getsize(os.path.join(root, j[1])))
    files = {}
    with Pool(max(1, (os.cpu_count() or 2) - 2)) as pool:
        for rel, out in pool.imap_unordered(scan, jobs):
            files[rel] = out
            print("done", rel, flush=True)

    by_sha = defaultdict(list)
    for rel, out in files.items():
        by_sha[out["sha256"]].append(rel)
    hcrl = [r for r in rels if "Car-Hacking" in r and r.endswith(".csv")]
    normal = next(r for r in rels if r.endswith("Dataset/normal_run_data.txt"))
    logs = [r for r in rels if r.startswith("road") and r.endswith(".log")]
    report = {
        "files": dict(sorted(files.items())),
        "identical_files": sorted(sorted(v) for v in by_sha.values() if len(v) > 1),
        "road_masquerade": masquerade_check(root, logs),
        "road_extra": road_extra(root, logs),
        "car_hacking_overlap": hcrl_overlap(root, hcrl),
        "car_hacking_segments": hcrl_segments(root, hcrl),
        "car_hacking_baseline": hcrl_baseline(root, hcrl, normal),
    }
    with open(dest, "w") as fh:
        json.dump(report, fh, indent=1, sort_keys=False)
    print("wrote", dest)


if __name__ == "__main__":
    main()
