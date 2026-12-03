"""Run the rules on approved entries and score them. Evaluation code only."""
from collections import Counter

from .alerts import SEVERITY
from .records import Label
from .rules import RuleEngine
from .scoring import check_times, score_event, score_normal, score_windows


def run_entry(data, entry_id, model, settings, allow_locked=False):
    """Return (compact alerts, segments, frame_count).

    Compact alert = (time, rule, can_id, enabled). Only `frame` reaches the engine.
    """
    engine = RuleEngine(model, settings, engine_id="offline")
    alerts, segments, segment, n = [], [], None, 0

    def keep(events):
        alerts.extend((e.event_time_us, e.rule_id, e.can_id, e.alert_enabled) for e in events)

    for ref, frame in data.frames(entry_id, allow_locked=allow_locked):
        if ref.segment_id != segment:
            keep(engine.finish())
            engine.reset()
            segment = ref.segment_id
            segments.append([frame.elapsed_us, frame.elapsed_us])
        keep(engine.process(frame))
        segments[-1][1] = frame.elapsed_us
        n += 1
    keep(engine.finish())
    return alerts, segments, n


def times_for(alerts, rule=None):
    """Alert times for one rule (enabled or not), or for all ENABLED rules."""
    return [t for t, r, _, enabled in alerts if (r == rule if rule else enabled)]


def by_rule_and_id(alerts):
    """Count alerts for each rule and ID, e.g. {"R4": {"0D0": 12}}."""
    out = {}
    for (rule, can_id), n in Counter((r, i) for _, r, i, _ in alerts).most_common():
        out.setdefault(rule, {})[f"{can_id:03X}"] = n
    return out


def evaluate_normal(data, entry_id, model, settings, allow_locked=False):
    entry = data.entry(entry_id)
    alerts, segments, n = run_entry(data, entry_id, model, settings, allow_locked)
    span = entry["start_us"], entry["end_us"]
    return {"frames": n, "recorded_us": sum(b - a for a, b in segments),
            "combined": score_normal(times_for(alerts), *span),
            "by_rule": {r: score_normal(times_for(alerts, r), *span) for r in SEVERITY},
            "alerts_by_id": by_rule_and_id(alerts)}


def evaluate_attack(data, entry_id, model, settings, allow_locked=False):
    alerts, segments, n = run_entry(data, entry_id, model, settings, allow_locked)
    injected, ambiguous = [], []
    for ref, time_us, label in data.timed_labels(entry_id, allow_locked=allow_locked):
        if label == Label.INJECTED:
            injected.append(time_us)
        elif label == Label.AMBIGUOUS:
            ambiguous.append(time_us)
    start, end = data.injection_interval(entry_id, allow_locked=allow_locked)
    checks = check_times(segments)

    def score(times):
        return {"event": score_event(times, start, end, injected[0]),
                "windows": score_windows(times, checks, injected, ambiguous, start, end)}

    # Supplementary only: the approved primary score accepts an alert on any ID.
    # This shows whether an enabled rule also alerted on the attacked ID itself.
    target = data.injection_target(entry_id, allow_locked=allow_locked)
    on_target = None if target is None else score_event(
        [t for t, _, can_id, enabled in alerts if enabled and can_id == target],
        start, end, injected[0])

    return {"frames": n, "injected_frames": len(injected), "interval_us": [start, end],
            "target_id": None if target is None else f"{target:03X}",
            "supplementary_event_on_target_id": on_target,
            "combined": score(times_for(alerts)),
            "by_rule": {r: score(times_for(alerts, r)) for r in SEVERITY},
            "alerts_by_id_in_interval": by_rule_and_id(
                [a for a in alerts if start <= a[0] <= end]),
            "alerts_by_id_before": by_rule_and_id([a for a in alerts if a[0] < start])}
