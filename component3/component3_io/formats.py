"""Component 3 message lines: one JSON object per line (draft input format).

{"timestamp_us":0,"can_id":208,"dlc":8,"payload":"0011223344556677","frame_type":"standard"}

Parsing checks only the line's structure. SafeEngine still checks every value.
"""
import json
import re
from typing import List, NamedTuple, Union

from circuit_component3 import CanInput
from circuit_component3.validation import check_message

MAX_LINE_BYTES = 4096
FIELDS = CanInput._fields


class MalformedInput(NamedTuple):
    """A line that could not become a message.

    SafeEngine reports it as INVALID_MESSAGE_STRUCTURE, so it is never ignored.
    """
    reason: str


REASONS = ("LINE_TOO_LONG", "NOT_UTF8", "NOT_JSON", "DUPLICATE_FIELD", "WRONG_FIELDS",
           "BAD_PAYLOAD")


class _DuplicateField(ValueError):
    pass


def _no_duplicates(pairs):
    out = dict(pairs)
    if len(out) != len(pairs):
        raise _DuplicateField
    return out


def _refuse_constant(_):
    raise ValueError("NaN and infinity are not valid JSON")


def parse_line(raw: bytes) -> Union[CanInput, MalformedInput]:
    """Parse one line without its newline. It never raises for bad content."""
    if len(raw) > MAX_LINE_BYTES:
        return MalformedInput("LINE_TOO_LONG")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return MalformedInput("NOT_UTF8")
    try:
        value = json.loads(text, object_pairs_hook=_no_duplicates,
                           parse_constant=_refuse_constant)
    except _DuplicateField:
        return MalformedInput("DUPLICATE_FIELD")
    except (ValueError, RecursionError):
        return MalformedInput("NOT_JSON")
    if type(value) is not dict or set(value) != set(FIELDS):
        return MalformedInput("WRONG_FIELDS")
    payload = value["payload"]
    if type(payload) is not str or not re.fullmatch(r"(?:[0-9A-Fa-f]{2})*", payload):
        return MalformedInput("BAD_PAYLOAD")
    value["payload"] = bytes.fromhex(payload)
    return CanInput(**value)


def encode_message(message: CanInput) -> bytes:
    """Encode one valid message as a line, including its newline."""
    fault = check_message(message, None)
    if fault is not None:
        raise ValueError(f"cannot encode an invalid message: {fault.code}")
    value = message._asdict()
    value["payload"] = message.payload.hex()
    return json.dumps(value, separators=(",", ":")).encode("ascii") + b"\n"


class LineDecoder:
    """Turn byte chunks into messages. Chunk sizes never change the result."""

    def __init__(self):
        self._buffer, self._too_long = bytearray(), False

    def feed(self, data: bytes) -> List:
        *complete, rest = data.split(b"\n")
        out = []
        for part in complete:
            self._add(part)
            out.append(self._end_line())
        self._add(rest)
        return out

    def finish(self) -> List:
        """Return a final line that has no newline, if there is one."""
        return [self._end_line()] if self._buffer or self._too_long else []

    def _add(self, part: bytes) -> None:
        if not self._too_long:
            if len(self._buffer) + len(part) > MAX_LINE_BYTES:
                self._too_long = True  # keep none of it; skip to the next newline
                self._buffer.clear()
            else:
                self._buffer += part

    def _end_line(self):
        item = MalformedInput("LINE_TOO_LONG") if self._too_long else \
            parse_line(bytes(self._buffer))
        self._buffer.clear()
        self._too_long = False
        return item
