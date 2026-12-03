"""Scoring defined in reports/rule_baseline_plan.md, Sections 3 and 5.

Plain functions on times and labels, so they can be tested by hand. Evaluation
only: a detector must never import this module.
"""
from bisect import bisect_left, bisect_right
from typing import List, Optional, Tuple

from .alerts import ACTIVE_US, S, active_time_us, group_incidents
from .rules import STEP_US


def score_normal(times: List[int], start_us: int, end_us: int) -> dict:
    """False-alarm results for one normal entry covering [start_us, end_us)."""
    incidents = group_incidents(times)
    return {"duration_us": end_us - start_us, "alerts": len(times),
            "incidents": len(incidents),
            "active_us": active_time_us(times, end_us)}


def score_event(times: List[int], start: int, end: int, first_injected: int) -> dict:
    """One attack event. Both interval ends are included."""
    # An alert at time a is active for [a, a + 1 s). It overlaps the second
    # before the attack when start - 2 s < a < start.
    i = bisect_right(times, start - S - ACTIVE_US)
    if i < len(times) and times[i] < start:
        return {"status": "confounded", "delay_us": None}
    i = bisect_left(times, start)
    if i < len(times) and times[i] <= end:
        return {"status": "detected", "delay_us": times[i] - first_injected}
    return {"status": "missed", "delay_us": None}


def check_times(segments: List[Tuple[int, int]]) -> List[int]:
    """The 0.1 s check times in each (first, last) segment, as the engine uses."""
    return [t for first, last in segments for t in range(first + STEP_US, last + 1, STEP_US)]


def score_windows(times: List[int], checks: List[int], injected: List[int],
                  ambiguous: List[int], start: int, end: int) -> dict:
    """Score the 1 s window (t - 1 s, t] at each check time t."""
    def any_in_window(values, t):
        return bisect_right(values, t) > bisect_right(values, t - S)

    c = dict.fromkeys(("tp", "fn", "fp", "tn", "ambiguous", "post", "post_with_alert",
                       "in_interval_without_injected"), 0)
    for t in checks:
        alert = any_in_window(times, t)  # same as "an alert is active at t"
        if any_in_window(ambiguous, t):
            c["ambiguous"] += 1
        elif any_in_window(injected, t):
            c["tp" if alert else "fn"] += 1
        elif t < start:
            c["fp" if alert else "tn"] += 1
        elif t > end:
            c["post"] += 1
            c["post_with_alert"] += alert
        else:
            c["in_interval_without_injected"] += 1
    c["precision"] = ratio(c["tp"], c["tp"] + c["fp"])
    c["recall"] = ratio(c["tp"], c["tp"] + c["fn"])
    c["f1"] = ratio(2 * c["tp"], 2 * c["tp"] + c["fp"] + c["fn"])
    return c


def ratio(top: int, bottom: int) -> Optional[float]:
    """None means "n/a": the score cannot be calculated."""
    return top / bottom if bottom else None
