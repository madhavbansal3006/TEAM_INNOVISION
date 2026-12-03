"""Learn per-ID limits from approved TRAINING entries only."""
from array import array
from collections import Counter, defaultdict

from .records import LeakageError
from .rules import S, SecondWindow

R2_MIN_MEDIAN = 5  # messages per back-to-back 1 s window, counting empty windows


def middle(ordered):
    """Lower median, matching scripts/profile_training.py."""
    return ordered[(len(ordered) - 1) // 2]


def learn(data, track: str, entry_ids: list) -> dict:
    """Return a JSON-ready model. Refuses anything except all training entries."""
    if set(entry_ids) != set(data.entry_ids(track, "train")):
        raise LeakageError("limits must use exactly the approved training entries")
    frames, gaps = Counter(), defaultdict(lambda: array("q"))
    dlcs, peak = defaultdict(set), Counter()
    ones, zeros = defaultdict(int), defaultdict(int)
    block_counts, n_blocks = defaultdict(list), 0

    for entry_id in entry_ids:
        segment, window, last_time = None, None, None
        start, block, tally, last_seen = 0, 0, Counter(), {}
        for ref, frame in data.frames(entry_id):
            t, can_id, dlc, payload = frame
            if ref.segment_id != segment:
                if window is not None:
                    _update_peaks(window, last_time + 1, peak)
                segment, window, start = ref.segment_id, SecondWindow(t), t
                block, tally, last_seen = 0, Counter(), {}
            _update_peaks(window, t, peak)
            window.add(can_id)
            last_time = t
            # Back-to-back windows decide the R2/R3 groups (complete windows only).
            now = (t - start) // S
            if now != block:
                n_blocks += now - block
                for i, n in tally.items():
                    block_counts[i].append(n)
                block, tally = now, Counter()
            tally[can_id] += 1

            frames[can_id] += 1
            if can_id in last_seen:
                gaps[can_id].append(t - last_seen[can_id])
            last_seen[can_id] = t
            if dlc is not None:
                dlcs[can_id].add(dlc)
            size, value = len(payload), int.from_bytes(payload, "big")
            ones[can_id, size] |= value
            zeros[can_id, size] |= ~value & ((1 << 8 * size) - 1)
        if window is not None:
            _update_peaks(window, last_time + 1, peak)

    ids = {}
    for can_id in sorted(frames):
        counts = block_counts[can_id]
        counts = sorted([0] * (n_blocks - len(counts)) + counts)
        frequent = bool(counts) and middle(counts) >= R2_MIN_MEDIAN
        ids[f"{can_id:03X}"] = {
            "group": "R2" if frequent else "R3",
            "max_count_1s": peak[can_id],
            "median_gap_us": middle(sorted(gaps[can_id])) if gaps[can_id] else None,
            "dlcs": sorted(dlcs[can_id]),
            "constant_bits": {
                str(size): {"mask": f"{((1 << 8 * size) - 1) ^ (ones[i, size] & zeros[i, size]):X}",
                            "value": f"{ones[i, size]:X}"}
                for i, size in sorted(ones) if i == can_id and size}}
    return {"model_version": 1, "track": track, "trained_on": sorted(entry_ids), "ids": ids}


def _update_peaks(window, before_us, peak):
    for _ in window.advance(before_us):
        if window.ready:
            for can_id, n in window.totals.items():
                if n > peak[can_id]:
                    peak[can_id] = n
