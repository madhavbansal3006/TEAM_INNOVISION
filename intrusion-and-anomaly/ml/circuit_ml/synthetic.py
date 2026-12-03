"""Made-up payload changes (plan, Section 6). These are NOT real attacks.

The list is created and saved before any scoring. It does not use a model, any
score, or any attack data. Message times and counts never change.
"""
import random

import numpy as np

from circuit_ids.scoring import score_event

from .features import S, window_features
from .models import MULTIPLIERS, alert_scores, raw_scores
from .recordings import ready_checks

SEED = 20261130
TYPES = ("freeze", "fixed_byte", "replay")
PER_TYPE = 20
LENGTH_US = 5 * S
BEFORE_US = 2 * S          # scored traffic required before the change
REPLAY_AGE_US = 60 * S
MAX_DRAWS = 1000


def changing_bytes(tracks):
    """Bytes of one ID that change across the given (fitting) recordings."""
    ones = zeros = np.uint64(0)
    for track in tracks:
        if len(track.payloads):
            ones |= np.bitwise_or.reduce(track.payloads)
            zeros |= np.bitwise_or.reduce(~track.payloads)
    both = int(ones & zeros)
    return [b for b in range(8) if (both >> (8 * (7 - b))) & 0xFF]


def valid_starts(track):
    """Possible start times: enough scored traffic before, and 5 s afterwards."""
    out = []
    for segment in track.segments:
        checks, part = ready_checks(segment), track.segment_slice(segment)
        if not len(checks):
            continue
        times = track.times[part]
        counts = np.searchsorted(times, checks, side="right") - \
            np.searchsorted(times, checks - S, side="right")
        not_scored = np.concatenate([[0], np.cumsum(counts < 5)])
        # Every check in [start - 2 s, start) must be scored.
        low = np.searchsorted(checks, checks - BEFORE_US, side="left")
        here = np.arange(len(checks))
        good = ((checks - BEFORE_US >= checks[0])
                & (not_scored[here] == not_scored[low])
                & (checks + LENGTH_US <= segment[1]))
        out.extend((int(t), segment) for t in checks[good])
    return out


def apply_change(track, change):
    """Return (slice of changed messages, their new payloads)."""
    start = change["start_us"]
    first, last = np.searchsorted(track.times, [start, start + LENGTH_US])
    part = slice(int(first), int(last))
    old = track.payloads[part]
    if change["type"] == "freeze":
        new = np.full(len(old), track.payloads[first - 1], dtype=np.uint64)
    elif change["type"] == "fixed_byte":
        shift = np.uint64(8 * (7 - change["byte"]))
        mask = np.uint64(0xFF) << shift
        new = (old & ~mask) | (np.uint64(change["value"]) << shift)
    else:
        source = change["source_index"]
        new = track.payloads[source:source + len(old)].copy()
    return part, new


def make_list(entries, busy_ids, load):
    """Draw 20 changes of each type for each recording, or fail loudly.

    load(recording_index, can_id) returns a Track.
    """
    rng, changes = random.Random(SEED), []
    redraws = {"no_valid_start": 0, "no_changing_byte": 0,
               "no_replay_source": 0, "payload_unchanged": 0}
    starts = {}

    for recording, entry_id in enumerate(entries):
        for kind in TYPES:
            made = 0
            for _ in range(MAX_DRAWS):
                if made == PER_TYPE:
                    break
                can_id = rng.choice(busy_ids)
                track = load(recording, can_id)
                if (recording, can_id) not in starts:
                    starts[recording, can_id] = valid_starts(track)
                options = starts[recording, can_id]
                if not options:
                    redraws["no_valid_start"] += 1
                    continue
                start, segment = rng.choice(options)
                change = {"entry": entry_id, "recording": recording,
                          "can_id": f"{can_id:03X}", "type": kind, "start_us": start}
                if kind == "fixed_byte":
                    others = [load(r, can_id) for r in range(len(entries)) if r != recording]
                    usable = changing_bytes(others)
                    if not usable:
                        redraws["no_changing_byte"] += 1
                        continue
                    change.update(byte=rng.choice(usable), value=rng.randrange(256))
                elif kind == "replay":
                    a, b = np.searchsorted(track.times, [start, start + LENGTH_US])
                    seg_start = track.segment_slice(segment).start
                    # The last copied message must be at least 60 s before the change.
                    stop = np.searchsorted(track.times, start - REPLAY_AGE_US, side="right")
                    highest_source = int(stop - (b - a))
                    if b == a or highest_source < seg_start:
                        redraws["no_replay_source"] += 1
                        continue
                    change["source_index"] = rng.randrange(int(seg_start), highest_source + 1)
                part, new = apply_change(track, change)
                old = track.payloads[part]
                different = np.flatnonzero(new != old)
                if not len(different):
                    redraws["payload_unchanged"] += 1
                    continue
                change["first_changed_us"] = int(track.times[part][different[0]])
                change["messages"], change["messages_changed"] = len(old), len(different)
                changes.append(change)
                made += 1
            if made != PER_TYPE:
                raise RuntimeError(f"could not make enough {kind} changes for {entry_id}")
    return {"seed": SEED, "redraws": redraws, "changes": changes}


def score_change(track, change, outer):
    """Score one change at every approved c, plus the same unchanged traffic.

    outer is the ID's outer-test result, or None if the method does not cover it.
    """
    start, end = change["start_us"], change["start_us"] + LENGTH_US - 1
    if outer is None:
        missed = {"status": "missed", "delay_us": None}
        return {c: {"changed": missed, "unchanged": missed, "covered": False}
                for c in MULTIPLIERS}
    segment = next(s for s in track.segments if s[0] <= start <= s[1])
    checks = ready_checks(segment)
    # Start 4 s early: enough for the 2 s before-check and the 3-score history.
    checks = checks[(checks >= start - 4 * S) & (checks <= end)]
    low, high = np.searchsorted(track.times, [max(segment[0], start - 5 * S), end + 1])
    times, payloads = track.times[low:high], track.payloads[low:high]
    part, new = apply_change(track, change)
    edited = payloads.copy()
    edited[part.start - low:part.stop - low] = new

    result = {c: {"covered": True} for c in MULTIPLIERS}
    for name, values in (("changed", edited), ("unchanged", payloads)):
        features, _ = window_features(times, values, checks)
        scores = alert_scores(raw_scores(outer["model"], features))
        with np.errstate(invalid="ignore"):
            for c in MULTIPLIERS:
                hits = [int(t) for t in checks[scores > c * outer["base"]]]
                result[c][name] = score_event(hits, start, end, change["first_changed_us"])
    return result
