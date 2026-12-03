"""Phase 4 test tools. All traffic is made up; no datasets are used."""
import tempfile
from pathlib import Path

from circuit_component3 import load_frozen_baseline

ROOT = Path(__file__).resolve().parents[2]
COMPONENT = ROOT / "component3"
S = 1_000_000
BASELINE = load_frozen_baseline()


class TempFolder:
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name).resolve()


class FakeNs:
    """A nanosecond clock that moves only when told to."""

    def __init__(self):
        self.now, self.sleeps = 1_000_000_000, []

    def __call__(self):
        return self.now

    def sleep(self, seconds):
        if not 0 <= seconds < 100 or len(self.sleeps) > 10_000:
            raise AssertionError(f"impossible or endless wait: {seconds}")
        self.sleeps.append(seconds)
        self.now += round(seconds * 1e9)
