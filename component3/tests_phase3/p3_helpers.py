"""Tools for testing the real CLI in separate processes. No datasets are used."""
import json
import os
import select
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from circuit_component3 import CanInput, load_frozen_baseline
from circuit_component3.schema_check import errors
from component3_io import encode_message

ROOT = Path(__file__).resolve().parents[2]
COMPONENT = ROOT / "component3"
GUARDED = COMPONENT / "tests_phase3" / "guarded_c3.py"
S = 1_000_000
BASELINE = load_frozen_baseline()
SCHEMAS = {name: json.loads((COMPONENT / "schemas" / f"{name}_v1.schema.json").read_text())
           for name in ("event", "runtime_status")}
TIMEOUT = 30


def command(*args):
    return [sys.executable, "-I", "-B", str(GUARDED), *map(str, args)]


def msg(t=0, can_id=0x7AB, dlc=0, payload=b""):
    """An unknown ID, so each accepted message gives exactly one R1 alert."""
    return CanInput(t, can_id, dlc, payload, "standard")


def lines(*messages) -> bytes:
    return b"".join(encode_message(m) for m in messages)


class Result:
    def __init__(self, code, out, err):
        self.code, self.out, self.err = code, out, err.decode()
        if code == 99 or "GUARD BLOCKED" in self.err:
            raise AssertionError(f"the safety guard blocked the CLI: {self.err}")

    @property
    def events(self):
        """Every output line must be one complete, valid event."""
        if self.out and not self.out.endswith(b"\n"):
            raise AssertionError("unfinished output line")
        found = [json.loads(line) for line in self.out.splitlines()]
        for event in found:
            kind = "runtime_status" if event["event_type"] == "runtime_status" else "event"
            problems = errors(event, SCHEMAS[kind])
            if problems:
                raise AssertionError(problems)
        return found


def c3(*args, data=b"", **options):
    """Run the CLI with piped input, and wait for it to finish."""
    done = subprocess.run(command(*args), input=data, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, timeout=TIMEOUT, **options)
    return Result(done.returncode, done.stdout, done.stderr)


def codes(events):
    return [e["runtime"]["code"] if e["event_type"] == "runtime_status"
            else e["event_type"] for e in events]


def detections(events):
    """Frozen detection fields, without the random event ID."""
    return [{k: v for k, v in e["detection"].items() if k != "event_id"}
            for e in events if e["event_type"] == "detection"]


def rules(events):
    out = {}
    for d in detections(events):
        out[d["rule_id"]] = out.get(d["rule_id"], 0) + 1
    return out


class Live:
    """A running CLI process. It is always stopped, even if a test fails."""

    def __init__(self, test, *args, read_output=True, **options):
        self.process = subprocess.Popen(
            command(*args), stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, bufsize=0, **options)
        self.out = b""
        test.addCleanup(self._cleanup)

    def _cleanup(self):
        if self.process.poll() is None:
            self.process.kill()
            self.process.wait(TIMEOUT)
        for stream in (self.process.stdin, self.process.stdout, self.process.stderr):
            stream.close()

    def send(self, data: bytes):
        self.process.stdin.write(data)

    def wait_for(self, text: bytes, stream="stdout"):
        """Read until text appears. This avoids guessing with fixed delays."""
        pipe = getattr(self.process, stream)
        seen, deadline = b"", time.monotonic() + TIMEOUT
        while text not in seen:
            left = deadline - time.monotonic()
            if left <= 0 or not select.select([pipe], [], [], left)[0]:
                raise AssertionError(f"timed out waiting for {text!r}; saw {seen[-300:]!r}")
            data = os.read(pipe.fileno(), 65536)
            if not data:
                raise AssertionError(f"ended before {text!r}; saw {seen[-300:]!r}")
            seen += data
        if stream == "stdout":
            self.out += seen

    def signal(self, number=signal.SIGINT):
        self.process.send_signal(number)

    def finish(self) -> Result:
        out, err = self.process.communicate(timeout=TIMEOUT)
        return Result(self.process.returncode, self.out + out, err)


class TempFolder:
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name).resolve()

    def log_run(self):
        """The run_id of the only log in the temporary logs folder."""
        names = sorted(p.name for p in (self.tmp / "logs").glob("*.jsonl"))
        return names[0][:36] if names else None
