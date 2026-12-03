"""Nested tests that leave out whole recordings (plan, Section 5), for one ID.

A model never scores a recording that was used to fit it, and an outer test
recording never affects its own model or limit.
"""
import numpy as np

from .features import window_features
from .models import (METHODS, MIN_LIMIT, MULTIPLIERS, alert_scores, fit, highest,
                     raw_scores)
from .recordings import ready_checks


class IdData:
    """Features for every ready check, plus back-to-back windows for fitting."""

    def __init__(self, tracks):
        self.tracks, self.checks, self.features, self.fit_rows = tracks, [], [], []
        for track in tracks:
            checks, features, rows = [], [], []
            for segment in track.segments:
                c, part = ready_checks(segment), track.segment_slice(segment)
                x, _ = window_features(track.times[part], track.payloads[part], c)
                checks.append(c)
                features.append(x)
                rows.append(x[::10])  # every 10th check = back-to-back 1 s windows
            self.checks.append(checks)
            self.features.append(features)
            self.fit_rows.append(np.concatenate(rows))

    def fit(self, recordings, method):
        return fit(np.concatenate([self.fit_rows[r] for r in sorted(recordings)]), method)

    def score(self, model, recording):
        """Return (check times, alert scores), never mixing segments."""
        times = np.concatenate(self.checks[recording])
        scores = [alert_scores(raw_scores(model, x)) for x in self.features[recording]]
        return times, np.concatenate(scores)


def limit_from(values):
    """Highest normal score and which recording set it, or None if not usable."""
    found = [(v, r) for r, v in values.items() if v is not None]
    if len(found) != len(values):
        return None  # a recording had no score, so there is no fair limit
    value, recording = max(found, key=lambda x: (x[0], -x[1]))
    return (value, recording) if value > MIN_LIMIT else None


def nested(data, method):
    """Run every left-out test for one ID.

    Returns {"outer": {recording: None or {...}}, "final": None or {...}}.
    """
    if method not in METHODS:
        raise ValueError("unknown method")
    everyone = range(len(data.tracks))
    # Fitting without {h, j} gives the inner score of j for outer h, and vice versa.
    inner = {}
    for h in everyone:
        for j in everyone:
            if h < j:
                model = data.fit(set(everyone) - {h, j}, method)
                for outer, scored in ((h, j), (j, h)):
                    inner[outer, scored] = None if model is None else \
                        highest(data.score(model, scored)[1])
    result, left_out_max = {"outer": {}, "final": None}, {}
    for h in everyone:
        model = data.fit(set(everyone) - {h}, method)
        left_out_max[h] = None
        result["outer"][h] = None
        if model is None:
            continue
        times, scores = data.score(model, h)
        left_out_max[h] = highest(scores)
        base = limit_from({j: inner[h, j] for j in everyone if j != h})
        if base is None:
            continue
        with np.errstate(invalid="ignore"):  # NaN (not scored) is never > limit
            alerts = {c: times[scores > c * base[0]] for c in MULTIPLIERS}
        result["outer"][h] = {"model": model, "base": base[0], "set_by": base[1],
                              "alerts": alerts, "checks": len(scores),
                              "not_scored": int(sum(np.isnan(x[:, 0]).sum()
                                                    for x in data.features[h]))}
    base = limit_from(left_out_max)
    final = data.fit(everyone, method)
    if final is not None and base is not None:
        result["final"] = {"model": final, "base": base[0], "set_by": base[1]}
    return result
