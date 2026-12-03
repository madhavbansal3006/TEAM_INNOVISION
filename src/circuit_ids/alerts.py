"""Detection events for Component 4, plus incident grouping.

Events carry information only. There is deliberately no block, forward or
recommended-action field.
"""
from typing import Iterable, List, NamedTuple, Tuple

S = 1_000_000
ACTIVE_US = 1 * S          # each alert stays active for [time, time + 1 s)
MERGE_US = 2 * S           # alerts at most this far apart join one incident
MAX_INCIDENT_US = 10 * S   # then a new incident starts, so one cannot last forever

SEVERITY = {"R1": "high", "R2": "high", "R3": "medium",
            "R4": "medium", "R5": "high", "R6": "info"}


class DetectionEvent(NamedTuple):
    event_id: str
    event_time_us: int
    rule_id: str
    rule_version: str
    can_id: int
    severity: str       # fixed level, not a probability
    evidence: dict
    alert_enabled: bool  # False = diagnostic-only


def group_incidents(times: Iterable[int]) -> List[Tuple[int, int, int]]:
    """Group sorted alert times into (first, last, alert_count) incidents."""
    incidents = []
    for t in times:
        if incidents:
            first, last, n = incidents[-1]
            if t < last:
                raise ValueError("alert times must be sorted")
            if t - last <= MERGE_US and t - first < MAX_INCIDENT_US:
                incidents[-1] = (first, t, n + 1)
                continue
        incidents.append((t, t, 1))
    return incidents


def active_time_us(times: Iterable[int], end_us: int) -> int:
    """Total time with any alert active, counting overlaps once, up to end_us."""
    total, covered_until = 0, None
    for t in times:
        start = t if covered_until is None else max(t, covered_until)
        stop = min(t + ACTIVE_US, end_us)
        if stop > start:
            total += stop - start
        covered_until = t + ACTIVE_US if covered_until is None \
            else max(covered_until, t + ACTIVE_US)
    return total
