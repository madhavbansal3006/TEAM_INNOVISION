"""The normal way to read data: by entry ID, through the approved manifest.

    data = SplitData(project_dir)
    for ref, frame in data.frames("road/ambient_dyno_drive_basic_long"):
        ...  # give only `frame` to a detector

Frames and labels come from separate methods. Evaluation code joins them by `ref`.
"""
import json
import os
from typing import Iterator, Optional, Tuple

from .labels import label_hcrl, label_road, rule_from_metadata
from .manifest import LOCKED_PURPOSES, file_sha256, load_manifest
from .parsers import PARSERS, ROAD_PLACEHOLDER_ID, RawRow
from .records import CanFrame, DataQualityError, FrameRef, Label, LeakageError

ROAD_ATTACK_METADATA = "road/attacks/capture_metadata.json"


class ReadStats:
    """What happened to each in-range row, so nothing is dropped silently."""

    def __init__(self):
        self.emitted = self.placeholder = self.rejected = self.segments = 0


def scan_entry(root: str, entry: dict, segment_gap_us: int,
               stats: ReadStats) -> Iterator[Tuple[FrameRef, int, RawRow]]:
    """Internal: yield (ref, elapsed_us, raw row), including the hidden flag."""
    if entry["format"] not in PARSERS:
        raise NotImplementedError(f"No parser yet for {entry['format']} (Track C is deferred)")
    parse = PARSERS[entry["format"]]
    start, end = entry["start_us"], entry["end_us"]
    allowed_rejects = entry["expected_rejected_rows"]
    first = previous = previous_in_range = None
    with open(os.path.join(root, entry["path"]), "rb") as fh:
        for number, raw in enumerate(fh, 1):
            try:
                row = parse(raw)
            except ValueError as err:
                stats.rejected += 1
                if stats.rejected > allowed_rejects:
                    raise DataQualityError(
                        f"{entry['path']} line {number}: {err}") from err
                continue
            if first is None:
                first = row.time_us
            if previous is not None and row.time_us < previous:
                raise DataQualityError(f"{entry['path']} line {number}: time goes backwards")
            previous = row.time_us
            elapsed = row.time_us - first
            if elapsed >= end:
                break
            if elapsed < start:
                continue
            if entry["kind"] == "normal" and row.flag == "T":
                raise LeakageError(f"{entry['id']} line {number}: injected frame in normal data")
            # Placeholder rows still prove the recorder was running, so they count
            # when looking for recording gaps, but they are never emitted.
            if previous_in_range is None or row.time_us - previous_in_range > segment_gap_us:
                stats.segments += 1
            previous_in_range = row.time_us
            if entry["format"] == "road_log" and row.can_id == ROAD_PLACEHOLDER_ID:
                stats.placeholder += 1
                continue
            stats.emitted += 1
            yield (FrameRef(entry["source"], entry["capture_id"], entry["id"],
                            stats.segments - 1, number), elapsed, row)
    if stats.rejected != allowed_rejects:
        raise DataQualityError(f"{entry['path']}: expected {allowed_rejects} rejected rows, "
                               f"found {stats.rejected}")


class SplitData:
    """Checked, read-only access to the approved split."""

    def __init__(self, root: str):
        self.root = os.path.abspath(root)
        self.manifest = load_manifest(self.root)
        self._entries = {e["id"]: e for e in self.manifest["entries"]}
        self._verified = set()

    def entry_ids(self, track: str, purpose: str) -> list:
        return [e["id"] for e in self._entries.values()
                if e["track"] == track and e["purpose"] == purpose]

    def frames(self, entry_id: str, allow_locked: bool = False,
               stats: Optional[ReadStats] = None) -> Iterator[Tuple[FrameRef, CanFrame]]:
        entry = self._open(entry_id, allow_locked)
        return ((ref, CanFrame(elapsed, row.can_id, row.dlc, row.payload))
                for ref, elapsed, row in self._scan(entry, stats))

    def labels(self, entry_id: str,
               allow_locked: bool = False) -> Iterator[Tuple[FrameRef, Label]]:
        """For evaluation code only; never call this from a detector."""
        return ((ref, label) for ref, _, label in self.timed_labels(entry_id, allow_locked))

    def timed_labels(self, entry_id: str, allow_locked: bool = False
                     ) -> Iterator[Tuple[FrameRef, int, Label]]:
        """Like labels(), plus each frame's time. Evaluation code only."""
        entry = self._open(entry_id, allow_locked)
        if entry["format"] != "road_log":
            return ((ref, t, label_hcrl(row)) for ref, t, row in self._scan(entry, None))
        if entry["kind"] == "normal":
            return ((ref, t, Label.NOT_INJECTED) for ref, t, _ in self._scan(entry, None))
        rule = self._road_rule(entry)
        return ((ref, t, label_road(rule, t, row)) for ref, t, row in self._scan(entry, None))

    def injection_interval(self, entry_id: str,
                           allow_locked: bool = False) -> Tuple[int, int]:
        """ROAD attack interval in microseconds. Evaluation code only."""
        entry = self._open(entry_id, allow_locked)
        if entry["format"] != "road_log" or entry["kind"] != "attack":
            raise ValueError("only ROAD injection captures have one attack interval")
        rule = self._road_rule(entry)
        return rule.start_us, rule.end_us

    def injection_target(self, entry_id: str, allow_locked: bool = False) -> Optional[int]:
        """ROAD attacked CAN ID, or None for fuzzing. Evaluation code only."""
        self.injection_interval(entry_id, allow_locked)  # same access checks
        return self._road_rule(self._entries[entry_id]).target_id

    def entry(self, entry_id: str) -> dict:
        """A copy of one manifest entry (its description, not its data)."""
        return dict(self._entries[entry_id])

    def _road_rule(self, entry):
        self._verify(ROAD_ATTACK_METADATA)
        with open(os.path.join(self.root, ROAD_ATTACK_METADATA)) as fh:
            return rule_from_metadata(json.load(fh)[entry["capture_id"]])

    def _scan(self, entry, stats):
        return scan_entry(self.root, entry, self.manifest["segment_gap_us"],
                          stats or ReadStats())

    def _open(self, entry_id: str, allow_locked: bool) -> dict:
        if entry_id not in self._entries:
            raise LeakageError(f"{entry_id!r} is not in the approved split")
        entry = self._entries[entry_id]
        if entry["purpose"] in LOCKED_PURPOSES and not allow_locked:
            raise LeakageError(f"{entry_id!r} is locked ({entry['purpose']}); "
                               "use allow_locked=True only for final evaluation")
        self._verify(entry["path"])
        return entry

    def _verify(self, rel: str) -> None:
        """Check the file's full SHA-256 the first time it is used."""
        if rel in self._verified:
            return
        info = self.manifest["files"].get(rel) or self.manifest["support_files"][rel]
        if file_sha256(os.path.join(self.root, rel)) != info["sha256"]:
            raise DataQualityError(f"{rel} is not the file we inspected")
        self._verified.add(rel)
