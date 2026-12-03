"""Simple statistics with clear definitions. Nothing is estimated or smoothed."""
import math
from typing import Dict, List, Optional, Sequence, Tuple

# Chosen BEFORE any long run. Memory is reported as growing if the last quarter's
# median is more than this far above the second quarter's median.
GROWTH_MB = 2.0
PERCENTILES = (("p50", 50.0), ("p95", 95.0), ("p99", 99.0), ("p99_9", 99.9))


def percentile(ordered: Sequence[float], percent: float) -> float:
    """Nearest-rank percentile: always a real measured value, never interpolated."""
    if not ordered:
        raise ValueError("no values")
    # Rounding first stops, for example, 99.9% of 1000 from becoming rank 1000.
    rank = max(1, math.ceil(round(percent * len(ordered) / 100, 9)))
    return ordered[rank - 1]


def summarise_ns(values: Sequence[int]) -> Optional[Dict[str, float]]:
    """Summarise nanosecond timings in microseconds, or None if there are none."""
    if not len(values):
        return None
    ordered = sorted(values)
    out = {"count": len(ordered)}
    for name, percent in PERCENTILES:
        out[f"{name}_us"] = round(percentile(ordered, percent) / 1000, 3)
    out["max_us"] = round(ordered[-1] / 1000, 3)
    return out


def median(values: Sequence[float]) -> float:
    """Middle value, or the mean of the two middle values."""
    ordered = sorted(values)
    if not ordered:
        raise ValueError("no values")
    half = len(ordered) // 2
    return ordered[half] if len(ordered) % 2 else (ordered[half - 1] + ordered[half]) / 2


def across_runs(runs: List[Optional[dict]]) -> Optional[dict]:
    """Combine repeated runs without averaging percentiles or hiding the worst run."""
    if not runs or any(run is None for run in runs):
        return None
    return {key: {"median_run": round(median([run[key] for run in runs]), 3),
                  "worst_run": max(run[key] for run in runs)}
            for key in runs[0] if key != "count"}


def memory_growth(samples: List[Tuple[int, float]]) -> dict:
    """Check (messages, MB) samples for growth, using the rule fixed above.

    The first quarter is start-up and is ignored. The slope uses the rest, and is
    only extra information: it does not decide the result.
    """
    if len(samples) < 8:
        raise ValueError("at least 8 memory samples are needed")
    quarter = len(samples) // 4
    second = median([mb for _, mb in samples[quarter:2 * quarter]])
    last = median([mb for _, mb in samples[-quarter:]])
    late = samples[quarter:]
    mean_x = sum(x for x, _ in late) / len(late)
    mean_y = sum(y for _, y in late) / len(late)
    spread = sum((x - mean_x) ** 2 for x, _ in late)
    slope = sum((x - mean_x) * (y - mean_y) for x, y in late) / spread if spread else 0.0
    return {"second_quarter_median_mb": round(second, 2),
            "last_quarter_median_mb": round(last, 2),
            "difference_mb": round(last - second, 2),
            "slope_mb_per_million_messages": round(slope * 1e6, 3),
            "limit_mb": GROWTH_MB, "possible_growth": last - second > GROWTH_MB}
