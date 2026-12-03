"""Turn ROAD metadata and Car-Hacking flags into frame labels."""
import re
from typing import NamedTuple, Optional, Pattern

from .parsers import RawRow
from .records import DataQualityError, Label

FUZZING_ID = "XXX"


class InjectionRule(NamedTuple):
    start_us: int
    end_us: int
    target_id: Optional[int]  # None = any ID (fuzzing)
    pattern: Pattern


def rule_from_metadata(meta: dict) -> Optional[InjectionRule]:
    """Build a rule; None means there is no frame-level truth (accelerator)."""
    values = [meta[k] for k in ("injection_interval", "injection_id", "injection_data_str")]
    if all(v is None for v in values):
        return None
    if any(v is None for v in values):
        raise DataQualityError("incomplete injection metadata")
    (start, end), target, data = values
    if not re.fullmatch(r"[0-9A-FX]{16}", data) or not start < end:
        raise DataQualityError("unexpected injection metadata")
    return InjectionRule(
        round(start * 1_000_000), round(end * 1_000_000),
        None if target == FUZZING_ID else int(target, 16),
        re.compile(data.replace("X", "[0-9A-F]")))


def label_road(rule: Optional[InjectionRule], elapsed_us: int, row: RawRow) -> Label:
    """Injected = inside interval AND target ID AND payload pattern.

    EDGE RULE: both interval ends are INCLUDED, compared in whole microseconds.
    Fuzzing rows with the pattern but outside the interval are AMBIGUOUS.
    """
    if rule is None:
        return Label.UNLABELLED
    if rule.target_id is not None and row.can_id != rule.target_id:
        return Label.NOT_INJECTED
    inside = rule.start_us <= elapsed_us <= rule.end_us
    if not inside and rule.target_id is not None:
        return Label.NOT_INJECTED
    if not rule.pattern.fullmatch(row.payload.hex().upper()):
        return Label.NOT_INJECTED
    return Label.INJECTED if inside else Label.AMBIGUOUS


def label_hcrl(row: RawRow) -> Label:
    return Label.INJECTED if row.flag == "T" else Label.NOT_INJECTED
