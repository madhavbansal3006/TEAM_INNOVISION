"""Check one message before it can reach the frozen detector.

An input fault means "this message could not be analysed". It is NOT evidence
of an attack, and it does not show that there was no attack.

The timestamp limits below protect the input. They are not detection thresholds
and were not chosen using attack data. See docs/input_policy_v1.md.
"""
import math
from typing import NamedTuple, Optional

MAX_STANDARD_ID = 0x7FF
MAX_PAYLOAD_BYTES = 8
MAX_TIMESTAMP_US = 2 ** 53 - 1          # largest integer that is exact in all JSON readers
MAX_FORWARD_JUMP_US = 60 * 1_000_000    # exactly 60 s is accepted
MAX_OBSERVED_CHARS = 100

FRAME_TYPES = ("standard", "extended", "remote", "error", "fd")

FAULT_MESSAGES = {
    "INVALID_MESSAGE_STRUCTURE": "The message is not a complete CanInput.",
    "UNSUPPORTED_DATA_TYPE": "A field has an unsupported data type.",
    "UNSUPPORTED_EXTENDED_FRAME": "Extended 29-bit CAN frames are not supported.",
    "UNSUPPORTED_FRAME_TYPE": "Only classic standard data frames are supported.",
    "NEGATIVE_CAN_ID": "The CAN ID is negative.",
    "CAN_ID_OUT_OF_RANGE": "The CAN ID is above the standard 11-bit maximum (0x7FF).",
    "INVALID_DLC": "The DLC must be 0 to 8, or None if it was not recorded.",
    "PAYLOAD_TOO_LARGE": "The payload is larger than 8 bytes.",
    "PAYLOAD_DLC_MISMATCH": "The payload length does not match the DLC.",
    "INVALID_TIMESTAMP_TYPE": "The timestamp must be a whole number of microseconds.",
    "NON_FINITE_TIMESTAMP": "The timestamp is NaN or infinite.",
    "TIMESTAMP_OUT_OF_RANGE": "The timestamp is negative or above the supported maximum.",
    "TIMESTAMP_BACKWARDS": "The timestamp is earlier than the last accepted message.",
    "TIMESTAMP_JUMP": "The timestamp is more than 60 s after the last accepted message.",
}


class CanInput(NamedTuple):
    """One message from a future input adapter.

    frame_type is required, so an adapter cannot forget to identify extended
    frames. dlc may be None only when the source did not record it.
    """
    timestamp_us: int
    can_id: int
    dlc: Optional[int]
    payload: bytes
    frame_type: str


class InputFault(NamedTuple):
    code: str
    field: Optional[str]
    observed: str
    message_time_us: Optional[int]


def describe(value) -> str:
    """Describe an untrusted value briefly, without calling any of its own code."""
    kind = type(value)
    if value is None or kind is bool or kind is float:
        text = repr(value)
    elif kind is int:
        text = str(value) if value.bit_length() <= 128 else \
            f"int with {value.bit_length()} bits"
    elif kind is str:
        text = f"str with {len(value)} characters: {ascii(value[:32])}"
    elif kind is bytes or kind is bytearray or kind is tuple or kind is list or kind is dict:
        text = f"{kind.__name__} with length {len(value)}"
    else:
        # Read the name through Python's own descriptor. kind.__name__ could run code
        # if an object has a custom metaclass.
        text = f"unsupported type {ascii(type.__dict__['__name__'].__get__(kind)[:64])}"
    return text[:MAX_OBSERVED_CHARS]


def _is_valid_time(value) -> bool:
    return type(value) is int and 0 <= value <= MAX_TIMESTAMP_US


def check_message(message, last_accepted_us: Optional[int]) -> Optional[InputFault]:
    """Return the first fault, or None if the message is valid.

    Exact types are required: bool is not an integer here, and subclasses (which
    could contain their own code) are refused. Nothing is converted or repaired.
    """
    if type(message) is not CanInput or len(message) != len(CanInput._fields):
        return InputFault("INVALID_MESSAGE_STRUCTURE", None, describe(message), None)
    timestamp, can_id, dlc, payload, frame_type = message
    known_time = timestamp if _is_valid_time(timestamp) else None

    def fault(code, field, value):
        return InputFault(code, field, describe(value), known_time)

    if type(frame_type) is not str:
        return fault("UNSUPPORTED_DATA_TYPE", "frame_type", frame_type)
    if frame_type == "extended":
        return fault("UNSUPPORTED_EXTENDED_FRAME", "frame_type", frame_type)
    if frame_type != "standard":
        return fault("UNSUPPORTED_FRAME_TYPE", "frame_type", frame_type)

    if type(can_id) is not int:
        return fault("UNSUPPORTED_DATA_TYPE", "can_id", can_id)
    if can_id < 0:
        return fault("NEGATIVE_CAN_ID", "can_id", can_id)
    if can_id > MAX_STANDARD_ID:
        return fault("CAN_ID_OUT_OF_RANGE", "can_id", can_id)

    if dlc is not None and type(dlc) is not int:
        return fault("UNSUPPORTED_DATA_TYPE", "dlc", dlc)
    if type(payload) is not bytes:
        return fault("UNSUPPORTED_DATA_TYPE", "payload", payload)
    if dlc is not None and not 0 <= dlc <= MAX_PAYLOAD_BYTES:
        return fault("INVALID_DLC", "dlc", dlc)
    if len(payload) > MAX_PAYLOAD_BYTES:
        return fault("PAYLOAD_TOO_LARGE", "payload", payload)
    if dlc is not None and dlc != len(payload):
        return fault("PAYLOAD_DLC_MISMATCH", "payload", payload)

    if type(timestamp) is float and not math.isfinite(timestamp):
        return fault("NON_FINITE_TIMESTAMP", "timestamp_us", timestamp)
    if type(timestamp) is not int:
        return fault("INVALID_TIMESTAMP_TYPE", "timestamp_us", timestamp)
    if not _is_valid_time(timestamp):
        return fault("TIMESTAMP_OUT_OF_RANGE", "timestamp_us", timestamp)
    if last_accepted_us is not None:
        if timestamp < last_accepted_us:
            return fault("TIMESTAMP_BACKWARDS", "timestamp_us", timestamp)
        if timestamp - last_accepted_us > MAX_FORWARD_JUMP_US:
            return fault("TIMESTAMP_JUMP", "timestamp_us", timestamp)
    return None
