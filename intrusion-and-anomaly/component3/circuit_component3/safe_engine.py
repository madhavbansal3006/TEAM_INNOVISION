"""A safe wrapper around the frozen RuleEngine.

Valid messages go to the frozen engine unchanged and in the same order. Invalid
messages never reach it. The wrapper never resets the engine, sorts messages,
repairs values or creates messages.

Use one SafeEngine per run and from one thread only.
"""
import copy
import re
from collections import Counter
from typing import NamedTuple, Optional, Tuple
from uuid import uuid4

from .events import EventBuilder, new_id
from .loader import FrozenBaseline
from .validation import FAULT_MESSAGES, check_message

# A single late message does not suspend analysis. This many in a row, with no
# accepted message between them, suggests that the source clock moved backwards.
BACKWARDS_LIMIT = 10

ACTIVE_RULES = ("R1", "R2")
INFORMATIONAL_RULES = ("R3", "R4", "R6")
DISABLED_RULES = ("R5",)

STATUSES = ("active", "suspended", "failed", "stopped")
REASONS = {
    "NORMAL": ("none", "Valid messages are being analysed."),
    "TIMESTAMP_JUMP": (
        "check_time_source",
        "A timestamp jumped forward by more than 60 s. Messages are not analysed until "
        "one fits the current timeline. If the jump is real, start a new run."),
    "REPEATED_BACKWARDS_TIME": (
        "check_time_source",
        "Timestamps keep going backwards. Messages are not analysed until one fits the "
        "current timeline. If the time change is real, start a new run."),
    "TIMELINE_RESUMED": (
        "none", "A message fits the current timeline again. Analysis resumed without a reset."),
    "DETECTOR_ERROR": (
        "start_new_run",
        "The frozen detector or its result failed. Its state may be incomplete, so this "
        "run cannot continue. Any results from the failed call were not returned."),
    "RUN_FINISHED": ("start_new_run", "This run has finished."),
}


class DetectorFailedError(RuntimeError):
    """The detector failed earlier in this run. Start a new run."""


class RunClosedError(RuntimeError):
    """This run has finished. Start a new run."""


class ProcessResult(NamedTuple):
    """All new events, in order. The properties keep the three types separate."""
    accepted: bool
    events: Tuple[dict, ...]

    def _of(self, event_type: str) -> Tuple[dict, ...]:
        return tuple(e for e in self.events if e["event_type"] == event_type)

    @property
    def detections(self) -> Tuple[dict, ...]:
        return self._of("detection")

    @property
    def input_faults(self) -> Tuple[dict, ...]:
        return self._of("input_fault")

    @property
    def health_events(self) -> Tuple[dict, ...]:
        return self._of("health_status")


class SafeEngine:
    """Check messages, run the frozen rules and return Component 3 events."""

    def __init__(self, baseline: FrozenBaseline, engine_id: Optional[str] = None):
        """engine_id only sets the frozen event prefix. Normally, leave it out.

        Reusing an engine_id can repeat detection.event_id, so use the outer event_id
        to identify events. The outer event_id and run_id are always new.
        """
        if type(baseline) is not FrozenBaseline:
            raise TypeError("baseline must come from load_frozen_baseline()")
        if engine_id is None:
            engine_id = uuid4().hex
        elif type(engine_id) is not str or not re.fullmatch(r"[A-Za-z0-9._-]{1,64}", engine_id):
            raise ValueError("engine_id must be 1-64 letters, digits, '.', '_' or '-'")
        self._CanFrame = baseline.CanFrame
        self._engine = baseline.new_engine(engine_id)
        self._builder = EventBuilder(new_id(), baseline.profile)
        self._status, self._reason = "active", "NORMAL"
        self._last_accepted_us: Optional[int] = None
        self._backwards = 0
        self._counts = Counter()
        self._faults = Counter({code: 0 for code in FAULT_MESSAGES})

    @property
    def run_id(self) -> str:
        return self._builder.run_id

    @property
    def status(self) -> str:
        return self._status

    def process(self, message) -> ProcessResult:
        """Check one message. If it is valid, give it to the frozen engine once."""
        self._require_open()
        self._counts["received"] += 1
        fault = check_message(message, self._last_accepted_us)
        if fault is not None:
            return self._reject(fault)

        frame = self._CanFrame(message.timestamp_us, message.can_id, message.dlc,
                               message.payload)
        events, health = self._run_detector(lambda: self._engine.process(frame))
        if health is not None:
            return ProcessResult(False, (health,))
        self._counts["accepted"] += 1
        self._last_accepted_us = message.timestamp_us
        self._backwards = 0
        if self._status == "suspended":
            resumed = self._change("active", "TIMELINE_RESUMED")
            self._reason = "NORMAL"
            return ProcessResult(True, (resumed, *self._wrap(events)))
        return ProcessResult(True, self._wrap(events))

    def finish(self) -> ProcessResult:
        """Run the frozen engine's final checks and close this run. Call once."""
        self._require_open()
        events, health = self._run_detector(self._engine.finish)
        if health is not None:
            return ProcessResult(False, (health,))
        detections = self._wrap(events)
        return ProcessResult(True, (*detections, self._change("stopped", "RUN_FINISHED")))

    def health(self) -> dict:
        """Return the current status. This never runs or changes the detector."""
        action, message = REASONS[self._reason]
        return self._builder.health({
            "status": self._status, "reason_code": self._reason, "message": message,
            "recommended_action": action,
            "last_accepted_time_us": self._last_accepted_us,
            "active_rules": list(ACTIVE_RULES),
            "informational_rules": list(INFORMATIONAL_RULES),
            "disabled_rules": list(DISABLED_RULES), "ml_enabled": False,
            "counters": {
                "messages_received": self._counts["received"],
                "messages_accepted": self._counts["accepted"],
                "messages_rejected": self._counts["rejected"],
                "detector_errors": self._counts["errors"],
                "detection_events": self._counts["detections"],
                "alert_events": self._counts["alerts"],
                "input_faults": dict(self._faults)}})

    # ------------------------------------------------------------ internal

    def _require_open(self) -> None:
        if self._status == "failed":
            raise DetectorFailedError("the detector failed; start a new run")
        if self._status == "stopped":
            raise RunClosedError("this run has finished; start a new run")

    def _change(self, status: str, reason: str) -> dict:
        self._status, self._reason = status, reason
        return self.health()

    def _reject(self, fault) -> ProcessResult:
        """Record the fault. The engine and its reference time do not change."""
        self._counts["rejected"] += 1
        self._faults[fault.code] += 1
        events = [self._builder.input_fault(fault, self._counts["received"],
                                            self._last_accepted_us)]
        if fault.code == "TIMESTAMP_BACKWARDS":
            self._backwards += 1
        if self._status == "active":
            if fault.code == "TIMESTAMP_JUMP":
                events.append(self._change("suspended", "TIMESTAMP_JUMP"))
            elif self._backwards >= BACKWARDS_LIMIT:
                events.append(self._change("suspended", "REPEATED_BACKWARDS_TIME"))
        return ProcessResult(False, tuple(events))

    def _run_detector(self, call):
        """Return (copied frozen fields, None), or (None, health event) on failure.

        Copying is inside the try, so a bad result also becomes a clear failure.
        """
        try:
            return [copy.deepcopy(e._asdict()) for e in call()], None
        except Exception:
            # This is a module failure, not an input fault or a detection.
            self._counts["errors"] += 1
            return None, self._change("failed", "DETECTOR_ERROR")
        except BaseException:  # for example, Ctrl+C in the middle of the engine
            self._counts["errors"] += 1
            self._status, self._reason = "failed", "DETECTOR_ERROR"
            raise

    def _wrap(self, detections) -> Tuple[dict, ...]:
        wrapped = tuple(self._builder.detection(d) for d in detections)
        self._counts["detections"] += len(wrapped)
        self._counts["alerts"] += sum(e["detection"]["alert_enabled"] for e in wrapped)
        return wrapped
