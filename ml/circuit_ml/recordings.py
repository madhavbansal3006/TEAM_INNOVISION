"""Compact per-ID copies of approved ROAD TRAINING recordings (kept temporarily)."""
import os
from array import array

import numpy as np

from circuit_ids.records import LeakageError
from circuit_ids.scoring import check_times

from .features import PAYLOAD_BYTES, S


class Track:
    """One ID in one recording: times, payloads and the recording's segments."""

    def __init__(self, times, payloads, segments):
        self.times, self.payloads = times, payloads
        self.segments = [tuple(int(v) for v in s) for s in segments]

    def segment_slice(self, segment):
        first, last = segment
        return slice(*np.searchsorted(self.times, [first, last + 1]))


def ready_checks(segment):
    """Check times with a full 1 s of history, on the live detector's schedule."""
    first, _ = segment
    return np.array([t for t in check_times([segment]) if t >= first + S], dtype=np.int64)


def export_training(job):
    """Write one training entry to a compact file. Refuses any other data."""
    data_factory, entry_id, busy_ids, path = job
    data = data_factory()
    if entry_id not in data.entry_ids("A", "train"):
        raise LeakageError("only approved training entries may be exported")
    times = {i: array("q") for i in busy_ids}
    payloads = {i: array("Q") for i in busy_ids}
    segments, segment = [], None
    for ref, frame in data.frames(entry_id):
        t, can_id, _, payload = frame
        if ref.segment_id != segment:
            segment = ref.segment_id
            segments.append([t, t])
        segments[-1][1] = t
        if can_id in times:
            if len(payload) != PAYLOAD_BYTES:
                raise ValueError("ROAD payloads must have 8 bytes")
            times[can_id].append(t)
            payloads[can_id].append(int.from_bytes(payload, "big"))
    arrays = {"segments": np.array(segments, dtype=np.int64)}
    for i in busy_ids:
        arrays[f"t{i}"] = np.array(times[i], dtype=np.int64)
        arrays[f"p{i}"] = np.array(payloads[i], dtype=np.uint64)
    np.savez(path, **arrays)
    return entry_id


def load_track(folder, index, can_id) -> Track:
    with np.load(os.path.join(folder, f"{index}.npz"), allow_pickle=False) as data:
        return Track(data[f"t{can_id}"], data[f"p{can_id}"], data["segments"])
