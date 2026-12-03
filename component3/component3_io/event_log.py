"""Append-only JSON Lines event logs, one event per line.

- Existing files are never opened for writing, overwritten or deleted.
- Every event is kept, up to a fixed storage limit. Old events are never removed
  to make space.
- After an event cannot be saved, the log stops. It never skips one event and
  continues, because that would hide a gap. The pipeline reports the failure.

Each line goes to the operating system straight away, so it normally survives a
program crash. Files are synced when they rotate or close, not after every event,
so a power failure could still lose recent events.
"""
import json
import os
import re
from typing import NamedTuple, Optional, Tuple

from .paths import check_not_dataset, open_regular_input, prepare_output_folder

RUN_ID = r"[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}"
MIN_FILE_BYTES = 8192
FINAL_RESERVE_BYTES = 4096  # kept free so that a full log can say it is full


class EventLogError(Exception):
    """An event could not be saved. The log has stopped."""


class LogFullError(EventLogError):
    """The storage limit was reached. The event was not saved."""


class LogCorruptError(Exception):
    """A saved log is damaged, or some of its files are missing."""


class LogContents(NamedTuple):
    events: Tuple[dict, ...]
    complete: bool          # True only if the run's final totals match
    truncated_tail: bool    # an unfinished last line was ignored


def _encode(event: dict) -> bytes:
    # ASCII output means that text inside an event can never create a new line.
    return json.dumps(event, allow_nan=False, ensure_ascii=True,
                      separators=(",", ":")).encode("ascii") + b"\n"


class EventLog:
    """The log for one run: <run_id>-00001.jsonl, <run_id>-00002.jsonl, ..."""

    def __init__(self, folder, run_id: str, *, max_file_bytes: int = 10_000_000,
                 max_total_bytes: int = 100_000_000):
        if type(run_id) is not str or not re.fullmatch(RUN_ID, run_id):
            raise ValueError("run_id must be a lowercase UUID4")
        for value in (max_file_bytes, max_total_bytes):
            if type(value) is not int:
                raise TypeError("size limits must be whole numbers")
        if max_file_bytes < MIN_FILE_BYTES or \
                max_total_bytes < max(max_file_bytes, 2 * MIN_FILE_BYTES):
            raise ValueError("a file needs at least 8192 bytes. The total limit must be "
                             "at least 16384 bytes and no smaller than one file")
        self.run_id = run_id
        self._folder = prepare_output_folder(folder)
        self._max_file, self._max_total = max_file_bytes, max_total_bytes
        self._fd: Optional[int] = None
        self._file_bytes = self._total_bytes = 0
        self._files = []
        self._state = "open"  # open, full, failed or closed
        self._open_next()

    @property
    def files(self) -> Tuple[str, ...]:
        return tuple(self._files)

    @property
    def state(self) -> str:
        return self._state

    def append(self, event: dict) -> None:
        """Save one event, or raise EventLogError and stop the log."""
        self._save(event, "open", self._max_total - FINAL_RESERVE_BYTES)

    def append_final(self, event: dict) -> None:
        """After LogFullError only: use the reserved space to record that it is full."""
        self._save(event, "full", self._max_total)
        self._state = "closed"

    def close(self) -> None:
        """Sync and close the file. Calling it again does nothing."""
        if self._fd is None:
            return
        try:
            self._sync_and_close()
        except OSError as err:
            self._state = "failed"
            raise EventLogError(f"the log could not be closed safely "
                                f"({type(err).__name__})") from err
        if self._state == "open":
            self._state = "closed"

    # ------------------------------------------------------------ internal

    def _save(self, event, needed_state, limit) -> None:
        if self._state != needed_state or self._fd is None:
            raise EventLogError(f"the log is {self._state}; this event was not saved")
        try:
            if event["run_id"] != self.run_id:
                raise ValueError("the event belongs to another run")
            line = _encode(event)
            if len(line) > self._max_file:
                raise ValueError("the event is larger than one log file")
            if self._total_bytes + len(line) > limit:
                if needed_state == "open":
                    self._state = "full"
                raise LogFullError("the log reached its storage limit; "
                                   "this event was not saved")
            if self._file_bytes + len(line) > self._max_file:
                self._sync_and_close()
                self._open_next()
            self._write(line)
        except LogFullError:
            raise
        except Exception as err:
            self._state = "failed"
            raise EventLogError(f"the event could not be saved "
                                f"({type(err).__name__}: {err})") from err
        except BaseException:  # for example, Ctrl+C during a write
            self._state = "failed"
            raise

    def _open_next(self) -> None:
        path = os.path.join(self._folder, f"{self.run_id}-{len(self._files) + 1:05d}.jsonl")
        # O_EXCL fails if anything, including a link, already has this name.
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_APPEND | \
            getattr(os, "O_CLOEXEC", 0)
        try:
            self._fd = os.open(path, flags, 0o600)
        except OSError as err:
            self._state = "failed"
            raise EventLogError(f"a new log file could not be created "
                                f"({type(err).__name__}). Existing files are never "
                                "overwritten.") from err
        self._files.append(path)
        self._file_bytes = 0

    def _write(self, line: bytes) -> None:
        """Write a whole line. If that fails, try to remove the partial line."""
        remaining = memoryview(line)
        try:
            while remaining:
                written = os.write(self._fd, remaining)
                if written <= 0:
                    raise OSError("nothing was written")
                remaining = remaining[written:]
        except BaseException:
            try:
                os.ftruncate(self._fd, self._file_bytes)
            except OSError:
                pass  # read_run() will find and report the unfinished line
            raise
        self._file_bytes += len(line)
        self._total_bytes += len(line)

    def _sync_and_close(self) -> None:
        fd, self._fd = self._fd, None
        try:
            os.fsync(fd)
        finally:
            os.close(fd)


def _refuse_constant(_):
    raise ValueError("NaN and infinity are not valid JSON")


def read_run(folder, run_id: str) -> LogContents:
    """Read and check every file for one run.

    Damage raises LogCorruptError. An unfinished last line, which a crash can
    cause, is ignored and shown by truncated_tail; complete is then False.
    """
    if type(run_id) is not str or not re.fullmatch(RUN_ID, run_id):
        raise ValueError("run_id must be a lowercase UUID4")
    real = check_not_dataset(folder)
    numbered = {}
    for name in os.listdir(real):
        match = re.fullmatch(re.escape(run_id) + r"-([0-9]{5,})\.jsonl", name)
        if match:
            numbered[int(match.group(1))] = name
    if sorted(numbered) != list(range(1, len(numbered) + 1)) or not numbered:
        raise LogCorruptError("log files are missing, or their numbers are wrong")

    events, seen, truncated = [], set(), False
    for number in sorted(numbered):
        name = numbered[number]
        with os.fdopen(open_regular_input(os.path.join(real, name)), "rb") as fh:
            lines = fh.read().split(b"\n")
        tail = lines.pop()
        if tail:
            if number != len(numbered):
                raise LogCorruptError(f"{name}: unfinished line before a later file")
            truncated = True
        for line_number, line in enumerate(lines, 1):
            where = f"{name} line {line_number}"
            try:
                event = json.loads(line.decode("ascii"), parse_constant=_refuse_constant)
                event_id, event_run = event["event_id"], event["run_id"]
            except (ValueError, KeyError, TypeError, RecursionError) as err:
                raise LogCorruptError(f"{where}: not a valid event") from err
            if event_run != run_id:
                raise LogCorruptError(f"{where}: the event belongs to another run")
            if type(event_id) is not str or event_id in seen:
                raise LogCorruptError(f"{where}: missing or repeated event_id")
            seen.add(event_id)
            events.append(event)
    return LogContents(tuple(events), not truncated and _is_complete(events), truncated)


def _is_complete(events) -> bool:
    """The last event must be the run's end, and its saved total must match."""
    if not events or events[-1].get("event_type") != "runtime_status":
        return False
    body = events[-1].get("runtime")
    if type(body) is not dict or body.get("code") not in ("RUN_ENDED", "RUN_FAILED"):
        return False
    counters = body.get("counters")
    return (type(counters) is dict and counters.get("events_logged") == len(events) - 1
            and counters.get("events_not_logged") == 0)
