"""Load the approved split and refuse to continue if it could leak data."""
import hashlib
import json
import os
import re
from collections import defaultdict

from .records import LeakageError

MANIFEST = os.path.join("config", "split_manifest.json")
LOCK = os.path.join("config", "split_manifest.sha256")

S = 1_000_000  # microseconds per second
KIND_BY_PURPOSE = {"train": "normal", "validation": "normal", "test_normal": "normal",
                   "dev_attack": "attack", "test_attack": "attack",
                   "case_study": "compromised"}
LOCKED_PURPOSES = {"test_normal", "test_attack", "case_study"}
# Folders each track may read. ROAD's decoded folder is deliberately absent.
ALLOWED_FOLDERS = {"A": ("road/ambient/", "road/attacks/"),
                   "B": ("9) Car-Hacking Dataset/",),
                   "C": ("SynCAN-master/",)}
HELD_OUT_FAMILIES = {"correlated_signal", "max_engine_coolant_temp"}
MIN_GUARD_US = {("A", "normal"): 60 * S, ("B", "normal"): 10 * S, ("B", "attack"): 1 * S}


def base_capture(path: str) -> str:
    """Same name for a ROAD original and its masquerade version."""
    name = os.path.splitext(path)[0]
    return name[:-len("_masquerade")] if name.endswith("_masquerade") else name


def road_family_and_run(path: str):
    """'..._attack_2_masquerade.log' -> (family, 2); coolant has no run number."""
    m = re.fullmatch(r"(.+?)_attack(?:_(?:drive_|reverse_)?(\d))?",
                     os.path.basename(base_capture(path)))
    return (m.group(1), int(m.group(2) or 0)) if m else (None, 0)


def find_problems(m: dict) -> list:
    """Return every split problem found (an empty list means it passed)."""
    bad, files, entries = [], m["files"], m["entries"]
    excluded = {x["path"] for x in m["excluded_files"]}
    by_path, by_base, by_sha = defaultdict(list), defaultdict(list), defaultdict(set)

    ids = [e["id"] for e in entries]
    if len(ids) != len(set(ids)):
        bad.append("duplicate entry IDs")

    for e in entries:
        eid, path, purpose = e["id"], e["path"], e["purpose"]
        if os.path.isabs(path) or ".." in path.split("/") or "\\" in path:
            bad.append(f"{eid}: unsafe path")
        if path not in files:
            bad.append(f"{eid}: file is not in the allow-list")
            continue
        if path in excluded:
            bad.append(f"{eid}: file is also marked excluded")
        if not path.startswith(ALLOWED_FOLDERS.get(e["track"], ("\0",))):
            bad.append(f"{eid}: folder is not allowed for track {e['track']}")
        if KIND_BY_PURPOSE.get(purpose) != e["kind"]:
            bad.append(f"{eid}: kind {e['kind']!r} cannot have purpose {purpose!r}")
        if e["kind"] == "normal" and "attack" in path.lower():
            bad.append(f"{eid}: attack file used as normal data")
        if not 0 <= e["start_us"] < e["end_us"] <= files[path]["span_us"] + 1:
            bad.append(f"{eid}: invalid time range")
        if e["track"] == "A":
            family, run = road_family_and_run(path)
            if family == "accelerator" and purpose != "case_study":
                bad.append(f"{eid}: accelerator captures are case studies only")
            elif family in HELD_OUT_FAMILIES and purpose != "test_attack":
                bad.append(f"{eid}: held-out attack family must stay locked")
            elif family and family != "accelerator" and run > 1 and purpose != "test_attack":
                bad.append(f"{eid}: attack runs 2 and 3 must stay locked")
        by_path[path].append(e)
        by_base[base_capture(path)].append(e)
        by_sha[files[path]["sha256"]].add(path)

    for paths in by_sha.values():
        if len(paths) > 1:
            bad.append(f"identical files are both used: {sorted(paths)}")

    for base, group in by_base.items():
        if len({e["path"] for e in group}) > 1 and len({e["purpose"] for e in group}) > 1:
            bad.append(f"{base}: original and masquerade are in different splits")

    for path, group in by_path.items():
        group = sorted(group, key=lambda e: e["start_us"])
        for a, b in zip(group, group[1:]):
            gap = b["start_us"] - a["end_us"]
            if gap < 0:
                bad.append(f"{path}: {a['id']} and {b['id']} overlap")
            elif a["purpose"] != b["purpose"]:
                need = max(MIN_GUARD_US.get((x["track"], x["kind"]), 0) for x in (a, b)) \
                    if a["kind"] == b["kind"] else S
                if gap < need:
                    bad.append(f"{path}: guard gap is {gap} us, needs {need} us")
        # Every microsecond must be used or explicitly excluded: nothing vanishes.
        ranges = [(e["start_us"], e["end_us"]) for e in group]
        ranges += [(r["start_us"], r["end_us"]) for r in m["excluded_ranges"]
                   if r["path"] == path]
        cursor = 0
        for start, end in sorted(ranges):
            if start != cursor:
                bad.append(f"{path}: time range has a hole or overlap at {cursor} us")
                break
            cursor = end
        else:
            if cursor != files[path]["span_us"] + 1:
                bad.append(f"{path}: end of file is not accounted for")

    tail_users = [e for e in entries
                  if e["path"] in m["shared_tail_start_us"]
                  and e["end_us"] > m["shared_tail_start_us"][e["path"]]]
    if len(tail_users) != 1 or tail_users[0]["purpose"] != "test_normal":
        bad.append("the shared Car-Hacking tail must be used exactly once, as test_normal")

    for e in entries:
        if e["path"].endswith("SynCAN-master/train_3.csv") and \
                files[e["path"]]["span_us"] - e["end_us"] < 60 * S - 1:
            bad.append("SynCAN train_3 needs a 60 s guard before train_4")
    return bad


def check_manifest(m: dict) -> None:
    problems = find_problems(m)
    if problems:
        raise LeakageError("Split check failed:\n- " + "\n- ".join(problems))


def file_sha256(path: str) -> str:
    sha = hashlib.sha256()
    with open(path, "rb") as fh:
        for block in iter(lambda: fh.read(1 << 20), b""):
            sha.update(block)
    return sha.hexdigest()


def load_manifest(root: str) -> dict:
    """Load the manifest only if it is unchanged AND passes every split check."""
    path = os.path.join(root, MANIFEST)
    with open(os.path.join(root, LOCK)) as fh:
        expected = fh.read().split()[0]
    if file_sha256(path) != expected:
        raise LeakageError("split_manifest.json changed after approval")
    with open(path, encoding="utf-8") as fh:
        manifest = json.load(fh)
    check_manifest(manifest)
    return manifest
