"""Summarise evaluation results without hiding weak groups. Evaluation only."""
import math

from .manifest import road_family_and_run

HOUR_US = 3600 * 1_000_000


def poisson_upper_95(n: int) -> float:
    """One-sided 95% upper limit for the expected count after seeing n events."""
    low, high = 0.0, 10.0 + 5.0 * n
    for _ in range(100):
        mid = (low + high) / 2
        term = total = math.exp(-mid)
        for i in range(1, n + 1):
            term *= mid / i
            total += term
        low, high = (mid, high) if total > 0.05 else (low, mid)
    return high


def summarise_normal(results: dict) -> dict:
    """Pool entries in total and by dynamometer/road, as the plan requires."""
    groups = {"all": list(results.values())}
    for entry_id, r in results.items():
        groups.setdefault("road" if "highway" in entry_id else "dyno", []).append(r)
    out = {}
    for name, rows in groups.items():
        n = sum(r["combined"]["incidents"] for r in rows)
        hours = sum(r["combined"]["duration_us"] for r in rows) / HOUR_US
        out[name] = {
            "hours": round(hours, 4),
            "recorded_hours_excluding_gaps":
                round(sum(r["recorded_us"] for r in rows) / HOUR_US, 4),
            "incidents": n, "incidents_per_hour": round(n / hours, 2),
            "upper_95_per_hour": round(poisson_upper_95(n) / hours, 1),
            "time_in_alert_percent": round(
                100 * sum(r["combined"]["active_us"] for r in rows) / (hours * HOUR_US), 3)}
    return out


def summarise_attacks(results: dict) -> dict:
    """Count events by attack type, with originals and masquerades separate."""
    groups = {}
    for entry_id, r in sorted(results.items()):
        family, _ = road_family_and_run(entry_id)
        version = "masquerade" if entry_id.endswith("_masquerade") else "original"
        groups.setdefault(f"{family} / {version}", []).append(r)
    out = {}
    for name, rows in groups.items():
        events = [r["combined"]["event"] for r in rows]
        delays = sorted(e["delay_us"] for e in events if e["status"] == "detected")
        half = len(delays) // 2
        median = None if not delays else (
            delays[half] if len(delays) % 2 else (delays[half - 1] + delays[half]) / 2)
        targets = [r["supplementary_event_on_target_id"] for r in rows]
        out[name] = {
            "events": len(events),
            **{s: sum(e["status"] == s for e in events)
               for s in ("detected", "confounded", "missed")},
            "median_delay_s": None if median is None else median / 1e6,
            "max_delay_s": delays[-1] / 1e6 if delays else None,
            "supplementary_detected_on_target_id": None if None in targets else
                sum(t["status"] == "detected" for t in targets)}
    return out
