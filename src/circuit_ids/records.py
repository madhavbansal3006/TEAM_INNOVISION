"""Small shared data types."""
from enum import IntEnum
from typing import NamedTuple, Optional


class LeakageError(Exception):
    """Data would be used in a way that breaks the approved split."""


class DataQualityError(Exception):
    """A file does not look like the file we inspected."""


class CanFrame(NamedTuple):
    """The ONLY object a detector should receive. No label, no file identity.

    elapsed_us is for calculating time differences. It is not a model feature.
    dlc is None when the source did not store it (ROAD).
    """
    elapsed_us: int
    can_id: int
    dlc: Optional[int]
    payload: bytes


class FrameRef(NamedTuple):
    """Bookkeeping that ties a frame to its label. Never use it as a feature."""
    source: str
    capture_id: str
    entry_id: str
    segment_id: int
    row: int  # line number in the original file, starting at 1


class Label(IntEnum):
    UNLABELLED = -2    # no frame-level truth exists; do not score
    AMBIGUOUS = -1     # truth is unclear; do not score
    NOT_INJECTED = 0   # in attack captures this does NOT mean "clean traffic"
    INJECTED = 1
