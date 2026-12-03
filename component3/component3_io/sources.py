"""One input interface for made-up messages, recordings, pipes and live adapters.

receive(timeout) returns a message, WAITING (nothing arrived in time) or ENDED.
Sources never sort, repair or create messages.
"""
import os
import select
import threading
import time
from collections import deque
from enum import Enum
from typing import Iterable, Optional

from .formats import LineDecoder
from .paths import check_stream, open_regular_input

READ_BYTES = 65536


class _Signal(Enum):
    WAITING = "waiting"
    ENDED = "ended"


WAITING, ENDED = _Signal.WAITING, _Signal.ENDED


class SourceClosed(RuntimeError):
    """The live source no longer accepts messages."""


class Source:
    """Base interface. `dropped` counts messages lost before they could be read."""
    dropped = 0

    def receive(self, timeout: Optional[float] = None):
        raise NotImplementedError

    def close(self) -> None:
        pass


class IterableSource(Source):
    """Messages already in memory, such as simulator output."""

    def __init__(self, items: Iterable):
        self._items = iter(items)

    def receive(self, timeout=None):
        return next(self._items, ENDED)

    def close(self):
        close = getattr(self._items, "close", None)
        if close is not None:
            close()


class FileSource(Source):
    """A Component 3 JSON Lines recording. Dataset paths are refused."""

    def __init__(self, path):
        self._fd: Optional[int] = open_regular_input(path)
        self._decoder, self._ready, self._ended = LineDecoder(), deque(), False

    def receive(self, timeout=None):
        while not self._ready and not self._ended:
            if self._fd is None:
                raise SourceClosed("this recording is closed")
            data = os.read(self._fd, READ_BYTES)
            self._ready.extend(self._decoder.feed(data) if data else self._decoder.finish())
            self._ended = not data
        return self._ready.popleft() if self._ready else ENDED

    def close(self):
        if self._fd is not None:
            fd, self._fd = self._fd, None
            os.close(fd)


class PipeSource(Source):
    """JSON Lines from a pipe, socket or terminal, such as standard input.

    It uses select(), not a background thread, so the pipeline can still check
    for missing input. This needs macOS or Linux. It never closes the caller's fd.
    """

    def __init__(self, fd: int = 0):
        check_stream(fd)
        self._fd, self._decoder = fd, LineDecoder()
        self._ready, self._ended = deque(), False

    def receive(self, timeout=None):
        deadline = None if timeout is None else time.monotonic() + timeout
        while not self._ready and not self._ended:
            wait = None if deadline is None else max(0.0, deadline - time.monotonic())
            if not select.select([self._fd], [], [], wait)[0]:
                return WAITING
            try:
                data = os.read(self._fd, READ_BYTES)
            except BlockingIOError:
                continue
            self._ready.extend(self._decoder.feed(data) if data else self._decoder.finish())
            self._ended = not data
            if not self._ready and deadline is not None and time.monotonic() >= deadline:
                return ENDED if self._ended else WAITING
        return self._ready.popleft() if self._ready else ENDED


class QueueSource(Source):
    """A bounded, thread-safe queue for a future live adapter.

    This is only the software interface. It has NOT been connected to or tested
    with CAN hardware. When full, submit() drops the NEW message, returns False
    and counts it, because waiting could delay a live CAN reader.
    """

    def __init__(self, max_messages: int = 10_000):
        if type(max_messages) is not int or max_messages < 1:
            raise ValueError("max_messages must be a positive whole number")
        self._max, self._items = max_messages, deque()
        self._closed, self._changed = False, threading.Condition()

    def submit(self, message) -> bool:
        with self._changed:
            if self._closed:
                raise SourceClosed("this source is closed")
            if len(self._items) >= self._max:
                self.dropped += 1
                return False
            self._items.append(message)
            self._changed.notify()
            return True

    def end(self) -> None:
        """The adapter has finished. Messages already queued will still be read."""
        with self._changed:
            self._closed = True
            self._changed.notify_all()

    def receive(self, timeout=None):
        with self._changed:
            if not self._changed.wait_for(lambda: self._items or self._closed, timeout):
                return WAITING
            return self._items.popleft() if self._items else ENDED

    def close(self):
        """Stop the source. Unread messages are counted as dropped."""
        with self._changed:
            self._closed = True
            self.dropped += len(self._items)
            self._items.clear()
            self._changed.notify_all()
