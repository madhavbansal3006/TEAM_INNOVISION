"""Phase 2 test tools. Messages are made up; no datasets are used."""
import json
import math
import tempfile
from pathlib import Path

from circuit_component3 import CanInput, SafeEngine, load_frozen_baseline
from circuit_component3.schema_check import errors
from component3_io import WAITING, Source

ROOT = Path(__file__).resolve().parents[2]
COMPONENT = ROOT / "component3"
S = 1_000_000
BASELINE = load_frozen_baseline()
SCHEMAS = {name: json.loads((COMPONENT / "schemas" / f"{name}_v1.schema.json").read_text())
           for name in ("event", "runtime_status")}


def msg(t=0, can_id=0x7AB, dlc=0, payload=b"", frame_type="standard"):
    """A message with an unknown ID, so each valid one gives exactly one R1 event."""
    return CanInput(t, can_id, dlc, payload, frame_type)


def new_engine(engine_id=None):
    return SafeEngine(BASELINE, engine_id)


def problems(event):
    kind = "runtime_status" if event["event_type"] == "runtime_status" else "event"
    return errors(event, SCHEMAS[kind])


def codes(events):
    """Short names: the runtime code, or the event type for Phase 1 events."""
    return [e["runtime"]["code"] if e["event_type"] == "runtime_status"
            else e["event_type"] for e in events]


class FakeClock:
    def __init__(self):
        self.now, self.sleeps = 100.0, []

    def __call__(self):
        return self.now

    def sleep(self, seconds):
        # Fail quickly, so that an endless or impossible wait cannot hang the tests.
        if not math.isfinite(seconds) or not 0 <= seconds <= 10_000 or \
                len(self.sleeps) >= 100_000:
            raise AssertionError(f"impossible or endless wait: {seconds}")
        self.sleeps.append(seconds)
        self.now += seconds


class Wait:
    """Script step: nothing arrives for this many seconds."""

    def __init__(self, seconds):
        self.seconds = seconds


class ScriptSource(Source):
    """Plays a list of messages, waits and errors using a fake clock."""

    def __init__(self, steps, clock, close_error=None):
        self.steps, self.clock, self.closed = list(steps), clock, 0
        self.close_error = close_error

    def receive(self, timeout=None):
        from component3_io import ENDED
        if not self.steps:
            return ENDED
        step = self.steps[0]
        if isinstance(step, Wait):
            used = min(step.seconds, timeout)
            self.clock.now += used
            step.seconds -= used
            if step.seconds <= 1e-9:
                self.steps.pop(0)
            return WAITING
        self.steps.pop(0)
        if isinstance(step, BaseException):
            raise step
        if callable(step):
            return step()
        return step

    def close(self):
        self.closed += 1
        if self.close_error:
            raise self.close_error


class TempFolder:
    """Mixin: a temporary folder outside the project, with its real path."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name).resolve()
