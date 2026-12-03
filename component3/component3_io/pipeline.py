"""Run one source through SafeEngine, and save or deliver every event.

The pipeline never changes messages or detections, and never resets the engine.
It also reports missing input, lost input and failed output.
"""
import math
import threading
import time
from collections import Counter
from typing import Callable, NamedTuple, Optional, Tuple

from circuit_component3 import SafeEngine

from .event_log import EventLog, EventLogError, LogFullError
from .formats import MalformedInput
from .runtime_events import COUNTERS, INPUT_KINDS, RuntimeEventBuilder
from .sources import ENDED, WAITING, Source

POLL_S = 0.5            # longest wait before checking for a stop request
DROP_REPORT_S = 1.0     # report growing input loss at most this often


class RunSummary(NamedTuple):
    run_id: str
    end_reason: str
    # ok: normal end, analysis not suspended, no lost input, every output worked.
    # It does NOT mean "no attack", or that no messages were rejected.
    ok: bool
    suspended_at_end: bool            # later messages may not have been analysed
    messages_rejected: int            # each one also has an input_fault event
    engine_status: str
    log_complete: Optional[bool]      # None means that this output was not used
    delivery_complete: Optional[bool]
    counters: dict
    malformed_reasons: dict
    log_files: Tuple[str, ...]


class Pipeline:
    """Use once. Give it an event log, an on_event function, or both.

    - Each event is saved before it is delivered, and all events stay in order.
    - If one output fails, it is reported through the other, and analysis goes on.
      If no output still works, the run stops, so alerts cannot be lost unseen.
    - no_input_after_s is a health limit, not a detection threshold. It uses a
      clock that cannot go backwards, and never runs or changes the detector.
    - To stop cleanly, set stop_event. Ctrl+C is passed to the caller, and the log
      then has no end record, so read_run() reports it as incomplete.
    - on_event runs in this thread, so a slow function also delays analysis.
    """

    def __init__(self, engine: SafeEngine, source: Source, input_kind: str, *,
                 log: Optional[EventLog] = None,
                 on_event: Optional[Callable[[dict], None]] = None,
                 no_input_after_s: float = 5.0,
                 stop_event: Optional[threading.Event] = None, clock=time.monotonic):
        if type(engine) is not SafeEngine:
            raise TypeError("engine must be a SafeEngine")
        if engine.status in ("failed", "stopped"):
            raise ValueError("this engine's run is over; create a new SafeEngine")
        if not isinstance(source, Source):
            raise TypeError("source must be a Source")
        if input_kind not in INPUT_KINDS:
            raise ValueError(f"input_kind must be one of: {', '.join(INPUT_KINDS)}")
        if log is None and on_event is None:
            raise ValueError("at least one output is needed: log or on_event")
        if log is not None and (type(log) is not EventLog or log.run_id != engine.run_id):
            raise ValueError("log must be an EventLog for this engine's run_id")
        if type(no_input_after_s) not in (int, float) or \
                not math.isfinite(no_input_after_s) or no_input_after_s <= 0:
            raise ValueError("no_input_after_s must be a positive number")
        self._engine, self._source = engine, source
        self._log, self._on_event = log, on_event
        self._log_ok, self._deliver_ok = log is not None, on_event is not None
        self._no_input_s = float(no_input_after_s)
        self._stop = stop_event if stop_event is not None else threading.Event()
        self._clock = clock
        self._counts = Counter({name: 0 for name in COUNTERS})
        self._malformed = Counter()
        # health() uses a sequence number, so keep this event and emit it first.
        # Discarding it would look like a missing event.
        self._first_health = engine.health()
        self._builder = RuntimeEventBuilder(engine.run_id,
                                            self._first_health["model_profile"], input_kind)
        self._reported_drops, self._last_drop_report = 0, -math.inf
        self._rejected = 0
        self._used = False

    def run(self) -> RunSummary:
        if self._used:
            raise RuntimeError("a Pipeline can run only once")
        self._used = True
        try:
            return self._run()
        except BaseException:
            for close in (self._source.close, self._log.close if self._log else None):
                try:
                    if close is not None:
                        close()
                except Exception:
                    pass  # keep the original error
            raise

    # ------------------------------------------------------------ internal

    def _run(self) -> RunSummary:
        self._status("RUN_STARTED")
        self._emit(self._first_health)
        reason = self._read_input()
        suspended = self._engine.status == "suspended"  # finish() would hide this
        if self._engine.status not in ("failed", "stopped"):
            for event in self._engine.finish().events:
                self._emit(event)
        if self._engine.status == "failed":
            reason = "detector_failed"
        try:
            self._source.close()
        except Exception:
            self._status("SOURCE_ERROR")
            if reason in ("input_ended", "stop_requested"):
                reason = "source_error"
        self._report_drops(force=True)
        if not self._has_output():
            reason = reason if reason in ("detector_failed", "source_error") \
                else "no_working_output"
        normal = reason in ("input_ended", "stop_requested")
        self._status("RUN_ENDED" if normal else "RUN_FAILED", end_reason=reason)
        if self._log is not None:
            try:
                self._log.close()
            except EventLogError:
                if self._log_ok:  # otherwise, this failure was already reported
                    self._log_ok = False
                    self._status("EVENT_LOG_FAILED")

        log_complete = None if self._log is None else \
            self._log_ok and not self._counts["events_not_logged"]
        delivery_complete = None if self._on_event is None else \
            self._deliver_ok and not self._counts["events_not_delivered"]
        ok = (normal and not suspended and log_complete is not False and delivery_complete is not False
              and not self._counts["input_dropped"])
        return RunSummary(self._engine.run_id, reason, ok, suspended, self._rejected,
                          self._engine.status, log_complete, delivery_complete,
                          dict(self._counts), dict(self._malformed),
                          self._log.files if self._log is not None else ())

    def _read_input(self) -> str:
        """Process input until something ends the run, and return the reason."""
        last_input, silent = self._clock(), False
        while True:
            if not self._has_output():
                return "no_working_output"
            if self._stop.is_set():
                return "stop_requested"
            left = self._no_input_s - (self._clock() - last_input)
            timeout = POLL_S if silent else max(0.0, min(POLL_S, left))
            try:
                item = self._source.receive(timeout)
            except Exception:
                self._status("SOURCE_ERROR")
                return "source_error"
            now = self._clock()
            self._report_drops()
            if item is ENDED:
                return "input_ended"
            if item is WAITING:
                if not silent and now - last_input >= self._no_input_s:
                    silent = True
                    self._status("NO_INPUT", silence_ms=int((now - last_input) * 1000))
                continue
            self._counts["items_received"] += 1
            if silent:
                silent = False
                self._status("INPUT_RESUMED", silence_ms=int((now - last_input) * 1000))
            last_input = now
            if type(item) is MalformedInput:
                self._counts["malformed_inputs"] += 1
                self._malformed[item.reason] += 1
            result = self._engine.process(item)
            self._rejected += len(result.input_faults)
            for event in result.events:
                self._emit(event)
            if self._engine.status == "failed":
                return "detector_failed"

    def _has_output(self) -> bool:
        return self._log_ok or self._deliver_ok

    def _report_drops(self, force: bool = False) -> None:
        dropped = self._source.dropped
        self._counts["input_dropped"] = dropped
        now = self._clock()
        if dropped > self._reported_drops and \
                (force or now - self._last_drop_report >= DROP_REPORT_S):
            self._reported_drops, self._last_drop_report = dropped, now
            self._status("INPUT_DROPPED")

    def _status(self, code: str, **details) -> None:
        self._emit(self._builder.build(code, self._counts, **details))

    def _emit(self, event: dict, final: bool = False) -> None:
        """Save, then deliver. Report each output's first failure through the other."""
        self._counts["events_produced"] += 1
        problems = []
        if self._log is not None:
            saved = False
            if self._log_ok or final:
                try:
                    (self._log.append_final if final else self._log.append)(event)
                    saved = True
                except EventLogError as err:
                    self._log_ok = False
                    if not final:
                        problems.append("EVENT_LOG_FULL" if isinstance(err, LogFullError)
                                        else "EVENT_LOG_FAILED")
            self._counts["events_logged" if saved else "events_not_logged"] += 1
        if self._on_event is not None:
            delivered = False
            if self._deliver_ok:
                try:
                    self._on_event(event)
                    delivered = True
                except Exception:
                    self._deliver_ok = False
                    problems.append("OUTPUT_FAILED")
            self._counts["events_delivered" if delivered else "events_not_delivered"] += 1
        for code in problems:
            # A full log has reserved space for exactly one final record.
            self._emit(self._builder.build(code, self._counts),
                       final=code == "EVENT_LOG_FULL")
