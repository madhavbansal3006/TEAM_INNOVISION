"""Speed control, and replay of the approved ROAD development logs.

Speed changes only WHEN a message is delivered. It never changes messages, their
timestamps or their order.
"""
import time
from typing import Iterator, Optional

from circuit_component3 import CanInput
from circuit_component3.validation import check_message

from .frozen_access import checked_split_reader
from .sources import ENDED, WAITING, IterableSource, Source

# Fixed on purpose. These are development logs, never final test data.
APPROVED_DEVELOPMENT_LOGS = (
    "road/fuzzing_attack_1",
    "road/max_speedometer_attack_1",
    "road/max_speedometer_attack_1_masquerade",
    "road/reverse_light_off_attack_1",
    "road/reverse_light_off_attack_1_masquerade",
    "road/reverse_light_on_attack_1",
    "road/reverse_light_on_attack_1_masquerade",
)


MIN_SPEED, MAX_SPEED = 0.01, 1000.0  # extreme values could make a wait endless


class ReplayRefused(Exception):
    """The requested replay is not approved, or its data is not as expected."""


class PacedSource(Source):
    """Deliver another source's messages at real time (1.0) or another speed.

    Invalid messages are delivered immediately and never change the schedule, so
    one bad timestamp cannot pause a replay for hours. If analysis falls behind,
    messages are delivered as soon as possible, and max_lag_s records the delay.
    """

    def __init__(self, source: Source, speed: float = 1.0, *, clock=time.monotonic,
                 sleep=time.sleep):
        if type(speed) not in (int, float) or not MIN_SPEED <= speed <= MAX_SPEED:
            raise ValueError(f"speed must be a number from {MIN_SPEED} to {MAX_SPEED:g}")
        self._source, self._speed = source, float(speed)
        self._clock, self._sleep = clock, sleep
        self._pending, self._due = None, 0.0
        self._first_us: Optional[int] = None
        self._last_us: Optional[int] = None
        self._started = 0.0
        self.max_lag_s = 0.0

    @property
    def dropped(self) -> int:
        return self._source.dropped

    def receive(self, timeout=None):
        deadline = None if timeout is None else self._clock() + timeout
        if self._pending is None:
            item = self._source.receive(timeout)
            if item is WAITING or item is ENDED:
                return item
            if check_message(item, self._last_us) is not None:
                return item  # SafeEngine will report the fault
            if self._first_us is None:
                self._first_us, self._started = item.timestamp_us, self._clock()
            self._last_us = item.timestamp_us
            self._pending = item
            self._due = self._started + \
                (item.timestamp_us - self._first_us) / 1_000_000 / self._speed
        while True:
            now = self._clock()
            if now >= self._due:
                self.max_lag_s = max(self.max_lag_s, now - self._due)
                item, self._pending = self._pending, None
                return item
            if deadline is not None and now >= deadline:
                return WAITING
            wait = self._due - now
            self._sleep(wait if deadline is None else min(wait, deadline - now))

    def close(self):
        self._source.close()


def open_development_replay(entry_id: str) -> Source:
    """Open one approved ROAD development log by its ID, never by a path.

    The fixed list is checked BEFORE any reader or file is opened. The frozen
    reader then checks the split and the file's SHA-256. Labels are never read.
    """
    if type(entry_id) is not str or entry_id not in APPROVED_DEVELOPMENT_LOGS:
        raise ReplayRefused("Only the 7 approved ROAD development logs can be replayed.")
    try:
        data = checked_split_reader()
        entry = data.entry(entry_id)
        if (entry["track"], entry["purpose"], entry["format"]) != \
                ("A", "dev_attack", "road_log"):
            raise ReplayRefused("The split no longer lists this as a development log.")
        frames = data.frames(entry_id)
    except ReplayRefused:
        raise
    except Exception as err:
        raise ReplayRefused(f"The development log could not be opened "
                            f"({type(err).__name__}: {err})") from err
    return IterableSource(_as_inputs(frames))


def _as_inputs(frames) -> Iterator[CanInput]:
    """Pass on only message fields, never the file, row or label information."""
    for ref, frame in frames:
        if ref.segment_id != 0:
            # The saved evaluation reset the detector here. We never reset silently.
            raise ReplayRefused("The development log has an unexpected recording gap.")
        yield CanInput(frame.elapsed_us, frame.can_id, frame.dlc, frame.payload, "standard")
