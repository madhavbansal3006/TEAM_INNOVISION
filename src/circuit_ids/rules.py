"""Rules R1-R6. They read CanFrames and return DetectionEvents. Nothing else.

The engine uses current and past frames only. It cannot send, forward, block or
change CAN messages.
"""
from collections import Counter, deque
from typing import Iterator, List
from uuid import uuid4

from .alerts import SEVERITY, DetectionEvent
from .records import CanFrame

RULE_VERSION = "1.0"
S = 1_000_000
STEP_US = S // 10
STEPS_PER_WINDOW = 10  # 10 steps x 0.1 s = 1 s window
HISTORY = 5            # R3 uses 5 gaps; R4 uses 5 messages

# Approved options, most to least sensitive. Percentages avoid decimal rounding.
OPTIONS = {"R2": [100, 110, 125, 150],  # m, in percent
           "R3": [70, 60, 50, 40],      # f, in percent
           "R4": [1, 2, 3]}             # k messages out of the last 5


class SecondWindow:
    """Message counts per ID over (t - 1 s, t], updated every 0.1 s.

    Learning and detection both use this class, so their counts mean the same.
    """

    def __init__(self, start_us: int):
        # The first step ends AT start_us, so a frame exactly at the start is not
        # counted in the first full window (start, start + 1 s].
        self.next_tick = start_us
        self.totals = Counter()
        self._current = Counter()
        self._steps = deque()
        self._n_ticks = -1

    @property
    def ready(self) -> bool:
        return self._n_ticks >= STEPS_PER_WINDOW

    def advance(self, before_us: int) -> Iterator[int]:
        """Yield each check time strictly before before_us, with totals updated.

        A frame exactly at a check time is added first, so it is included.
        """
        while self.next_tick < before_us:
            self._steps.append(self._current)
            self.totals.update(self._current)
            self._current = Counter()
            if len(self._steps) > STEPS_PER_WINDOW:
                self.totals.subtract(self._steps.popleft())
            self._n_ticks += 1
            tick, self.next_tick = self.next_tick, self.next_tick + STEP_US
            if self._n_ticks > 0:  # checks begin 0.1 s after the start
                yield tick

    def add(self, can_id: int) -> None:
        self._current[can_id] += 1


def r2_limit(max_count: int, percent: int) -> int:
    """ceil(m x highest training count), using whole numbers only."""
    return -(-max_count * percent // 100)


class RuleEngine:
    """Feed frames in time order with process(); call finish() at the end.

    settings example:
        {"R1": {"enabled": True}, "R2": {"enabled": True, "option": 110}, ...}
    """

    def __init__(self, model: dict, settings: dict, engine_id: str = ""):
        self._enabled = {r: settings[r]["enabled"] for r in SEVERITY}
        if self._enabled["R6"]:
            raise ValueError("R6 is diagnostic-only")
        for rule, options in OPTIONS.items():
            if settings[rule]["option"] not in options:
                raise ValueError(f"{rule} option was not approved")
        self._engine_id, self._n_events = engine_id or uuid4().hex, 0
        self._f = settings["R3"]["option"]
        self._k = settings["R4"]["option"]
        self._known, self._r2, self._r3, self._bits, self._dlcs = set(), {}, {}, {}, {}
        for text, info in model["ids"].items():
            can_id = int(text, 16)
            self._known.add(can_id)
            if info["group"] == "R2":
                self._r2[can_id] = r2_limit(info["max_count_1s"], settings["R2"]["option"])
            elif info["median_gap_us"] is not None:
                self._r3[can_id] = info["median_gap_us"]
            for length, bits in info["constant_bits"].items():
                self._bits[can_id, int(length)] = (int(bits["mask"], 16), int(bits["value"], 16))
            if info["dlcs"]:
                self._dlcs[can_id] = frozenset(info["dlcs"])
        self.reset()

    def reset(self) -> None:
        """Clear message history but keep learned limits.

        For recorded data only (new entry or recording gap). In live use, silence
        must NOT call this, because silence may be part of an attack.
        """
        self._window = None
        self._last_time = None
        self._last_seen, self._gaps, self._changed = {}, {}, {}
        self._r3_new = set()   # R3 IDs with a message since the last check
        self._sending = set()  # R2-group IDs currently sending (R6 diagnostic)

    def process(self, frame: CanFrame) -> List[DetectionEvent]:
        if type(frame) is not CanFrame:
            raise TypeError("rules accept only CanFrame")
        t, can_id, dlc, payload = frame
        out: List[DetectionEvent] = []
        if self._window is None:
            self._window = SecondWindow(t)
        elif t < self._last_time:
            raise ValueError("frames must be in time order")
        elif self._window.next_tick < t:
            self._checks(t, out)
        self._last_time = t

        if can_id not in self._known:
            self._emit(out, t, "R1", can_id, {"measured": "unknown ID"})
            return out
        self._window.add(can_id)

        if can_id in self._r3:
            if can_id in self._last_seen:
                self._gaps.setdefault(can_id, deque(maxlen=HISTORY)).append(
                    t - self._last_seen[can_id])
            self._last_seen[can_id] = t
            self._r3_new.add(can_id)

        bits = self._bits.get((can_id, len(payload)))
        if bits:
            difference = (int.from_bytes(payload, "big") ^ bits[1]) & bits[0]
            history = self._changed.get(can_id)
            if difference or history:
                if history is None:
                    history = self._changed[can_id] = deque(maxlen=HISTORY)
                history.append(difference)
                n = sum(1 for d in history if d)
                if n >= self._k:
                    changed = 0
                    for d in history:
                        changed |= d
                    self._emit(out, t, "R4", can_id, {
                        "measured": n, "limit": self._k, "messages": HISTORY,
                        "changed_bits": f"{changed:0{2 * len(payload)}X}"})
                elif n == 0:
                    del self._changed[can_id]  # back to normal

        allowed = self._dlcs.get(can_id)
        if allowed and dlc is not None and dlc not in allowed:
            self._emit(out, t, "R5", can_id, {"measured": dlc, "limit": sorted(allowed)})
        return out

    def finish(self) -> List[DetectionEvent]:
        """Run the remaining checks up to and including the last frame's time."""
        out: List[DetectionEvent] = []
        if self._window is not None:
            self._checks(self._last_time + 1, out)
        return out

    def _checks(self, before_us: int, out: List[DetectionEvent]) -> None:
        for tick in self._window.advance(before_us):
            if self._window.ready:
                totals = self._window.totals
                for can_id, limit in self._r2.items():
                    n = totals[can_id]
                    if n > limit:
                        self._emit(out, tick, "R2", can_id,
                                   {"measured": n, "limit": limit, "window_us": S})
                    if n > 0:
                        self._sending.add(can_id)
                    elif can_id in self._sending:
                        self._sending.remove(can_id)
                        self._emit(out, tick, "R6", can_id, {"measured": 0, "window_us": S})
            if self._r3_new:
                for can_id in sorted(self._r3_new):
                    gaps = self._gaps.get(can_id, ())
                    if len(gaps) == HISTORY:
                        middle, normal = sorted(gaps)[HISTORY // 2], self._r3[can_id]
                        if middle * 100 < self._f * normal:
                            self._emit(out, tick, "R3", can_id, {
                                "measured": middle, "limit": self._f * normal / 100,
                                "messages": HISTORY + 1})
                self._r3_new.clear()

    def _emit(self, out, t, rule, can_id, evidence) -> None:
        self._n_events += 1
        out.append(DetectionEvent(f"{self._engine_id}-{self._n_events}", t, rule,
                                  RULE_VERSION, can_id, SEVERITY[rule], evidence,
                                  self._enabled[rule]))
