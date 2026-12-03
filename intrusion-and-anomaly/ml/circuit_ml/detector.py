"""Live-style payload detector: CanFrames in, DetectionEvents out. Nothing else.

It uses current and past frames only, and cannot send, forward, block or change
CAN messages.
"""
from collections import deque
from typing import List
from uuid import uuid4

import numpy as np

from circuit_ids.alerts import DetectionEvent
from circuit_ids.records import CanFrame
from circuit_ids.rules import SecondWindow

from .features import PAYLOAD_BYTES, WINDOW_US, feature_name, window_features
from .models import CONSECUTIVE, from_json, raw_scores, squared_errors

VERSION = "1.0"


class PayloadDetector:
    """saved = {"method": "M1" or "B0", "ids": {"0D0": {"model": {...}, "limit": x}}}"""

    def __init__(self, saved: dict, enabled: bool, engine_id: str = ""):
        self.method, self._enabled = saved["method"], bool(enabled)
        self._models = {int(i, 16): (from_json(v["model"]), float(v["limit"]))
                        for i, v in sorted(saved["ids"].items())}
        if any(m["method"] != self.method for m, _ in self._models.values()):
            raise ValueError("model method does not match")
        self._engine_id, self._n_events = engine_id or uuid4().hex, 0
        self.scored_checks = self.unscored_checks = 0
        self.reset()

    def reset(self) -> None:
        """Clear history between recorded entries or segments ONLY.

        Live silence must never call this: it may be part of an attack.
        """
        self._clock, self._last_time = None, None
        self._messages = {i: deque() for i in self._models}
        self._recent = {i: deque(maxlen=CONSECUTIVE) for i in self._models}

    def process(self, frame: CanFrame) -> List[DetectionEvent]:
        if type(frame) is not CanFrame:
            raise TypeError("the detector accepts only CanFrame")
        t, can_id, _, payload = frame
        out: List[DetectionEvent] = []
        if self._clock is None:
            self._clock = SecondWindow(t)  # the rules' check times and warm-up
        elif t < self._last_time:
            raise ValueError("frames must be in time order")
        else:
            self._checks(t, out)
        self._last_time = t
        messages = self._messages.get(can_id)
        if messages is not None:
            if len(payload) == PAYLOAD_BYTES:
                messages.append((t, int.from_bytes(payload, "big")))
            else:  # unknown layout: not scored until enough 8-byte messages arrive
                messages.clear()
        return out

    def finish(self) -> List[DetectionEvent]:
        """Run remaining checks up to and including the last frame's time."""
        out: List[DetectionEvent] = []
        if self._clock is not None:
            self._checks(self._last_time + 1, out)
        return out

    def _checks(self, before_us: int, out: List[DetectionEvent]) -> None:
        for t in self._clock.advance(before_us):
            for can_id, (model, limit) in self._models.items():
                messages, recent = self._messages[can_id], self._recent[can_id]
                while messages and messages[0][0] <= t - WINDOW_US:
                    messages.popleft()
                if not self._clock.ready:
                    continue
                features, counts = window_features([m[0] for m in messages],
                                                   [m[1] for m in messages], [t])
                score = raw_scores(model, features)[0]
                if np.isnan(score):
                    self.unscored_checks += 1
                    recent.clear()
                    continue
                self.scored_checks += 1
                recent.append(float(score))
                if len(recent) == CONSECUTIVE and min(recent) > limit:
                    errors = squared_errors(model, features)[0]
                    top = np.argsort(-errors, kind="stable")[:3]
                    self._n_events += 1
                    out.append(DetectionEvent(
                        f"{self._engine_id}-{self._n_events}", t, self.method, VERSION,
                        can_id, "medium",
                        {"measured": min(recent), "limit": limit, "messages": int(counts[0]),
                         "window_us": WINDOW_US,
                         "top_features": [feature_name(int(model["kept"][i])) for i in top]},
                        self._enabled))
