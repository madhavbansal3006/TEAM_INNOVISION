"""Fit and score one ID. M1 and B0 differ only in the PCA step."""
import json

import numpy as np

METHODS = ("M1", "B0")
VARIANCE_KEPT = 0.95      # fixed in the plan; not tuned
CONSTANT_STD = 1e-9       # at or below this, a feature did not change: drop it
CONSECUTIVE = 3           # alert score = lowest of three consecutive scores
MIN_LIMIT = 1e-12         # a (near) zero limit would alert on rounding noise
MULTIPLIERS = (1.0, 1.25, 1.5, 2.0)  # approved c, most to least sensitive


def multiply(a, b):
    """Matrix product with a strict check for real numerical errors.

    On the Apple M5 used here, NumPy 2.0.2 with Apple's maths library gives false
    "divide by zero", "overflow" and "invalid" warnings. Results were checked
    against Python's exact math.fsum (see the unit test). This hides only those
    warnings; any input or output that is not finite still stops the run.
    """
    with np.errstate(divide="ignore", over="ignore", invalid="ignore"):
        out = a @ b
    if not (np.isfinite(a).all() and np.isfinite(b).all() and np.isfinite(out).all()):
        raise FloatingPointError("matrix values are not finite")
    return out


def fit(features, method: str):
    """Return a model dict, or None if this ID cannot be covered."""
    if method not in METHODS:
        raise ValueError("unknown method")
    x = features[~np.isnan(features[:, 0])]
    if len(x) < 2:
        return None
    mean, std = x.mean(axis=0), x.std(axis=0)
    kept = np.flatnonzero(std > CONSTANT_STD)
    if not len(kept):
        return None
    model = {"method": method, "kept": kept, "mean": mean[kept], "std": std[kept],
             "components": None}
    if method == "M1":
        z = (x[:, kept] - model["mean"]) / model["std"]
        values, vectors = np.linalg.eigh(multiply(z.T, z) / len(z))
        values, vectors = np.clip(values[::-1], 0, None), vectors[:, ::-1]
        share = np.cumsum(values) / values.sum()
        n = int(np.searchsorted(share, VARIANCE_KEPT - 1e-12)) + 1
        if n >= len(kept):
            return None  # PCA keeps everything, so there is no error to score
        model["components"] = vectors[:, :n].T.copy()
    return model


def squared_errors(model, features):
    """Per-feature squared error. Their mean is the score."""
    z = (features[:, model["kept"]] - model["mean"]) / model["std"]
    if model["components"] is not None:
        z = z - multiply(multiply(z, model["components"].T), model["components"])
    return z ** 2


def raw_scores(model, features):
    """Mean squared error for each row; NaN rows stay NaN (not scored)."""
    out = np.full(len(features), np.nan)
    ok = ~np.isnan(features[:, 0])
    if ok.any():
        out[ok] = squared_errors(model, features[ok]).mean(axis=1)
    return out


def alert_scores(raw):
    """Lowest of three consecutive scores. Any NaN restarts the count.

    Call once per recording segment so that segments never mix.
    """
    out = np.full(len(raw), np.nan)
    if len(raw) >= CONSECUTIVE:
        stacked = np.stack([raw[i:len(raw) - CONSECUTIVE + 1 + i] for i in range(CONSECUTIVE)])
        out[CONSECUTIVE - 1:] = stacked.min(axis=0)  # min keeps NaN
    return out


def highest(scores):
    """Highest scored value, or None if nothing was scored."""
    scored = scores[~np.isnan(scores)]
    return float(scored.max()) if len(scored) else None


def to_json(model) -> dict:
    out = {"method": model["method"], "kept": [int(i) for i in model["kept"]],
           "mean": model["mean"].tolist(), "std": model["std"].tolist(),
           "components": None}
    if model["components"] is not None:
        out["components"] = model["components"].tolist()
    return out


def from_json(data) -> dict:
    """Load and check a model. JSON cannot run code, unlike pickle."""
    if isinstance(data, str):
        data = json.loads(data)
    kept = np.array(data["kept"], dtype=np.int64)
    model = {"method": data["method"], "kept": kept,
             "mean": np.array(data["mean"], dtype=float),
             "std": np.array(data["std"], dtype=float), "components": None}
    if data["components"] is not None:
        model["components"] = np.array(data["components"], dtype=float)
    shapes_ok = (data["method"] in METHODS and len(kept)
                 and model["mean"].shape == model["std"].shape == kept.shape
                 and (model["std"] > 0).all()
                 and (data["method"] == "M1") == (model["components"] is not None)
                 and (model["components"] is None
                      or model["components"].shape[1:] == kept.shape))
    if not shapes_ok:
        raise ValueError("invalid saved model")
    return model
