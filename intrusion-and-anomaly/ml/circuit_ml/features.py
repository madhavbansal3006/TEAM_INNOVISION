"""Payload features. Training, left-out tests and live checks ALL use this code."""
import numpy as np

S = 1_000_000
WINDOW_US = S
MIN_MESSAGES = 5
PAYLOAD_BYTES = 8
BITS = 64
N_FEATURES = 2 * BITS  # 64 bit averages, then 64 bit flip rates


def to_bits(payloads) -> np.ndarray:
    """Turn uint64 payloads into rows of 64 bits (byte 0, most significant bit first)."""
    values = np.asarray(payloads, dtype=np.uint64)
    return np.unpackbits(values.astype(">u8").view(np.uint8).reshape(-1, PAYLOAD_BYTES), axis=1)


def window_features(times, payloads, checks):
    """Features of one ID for the window (t - 1 s, t] at each check time t.

    Returns (features, message_counts). Rows with fewer than MIN_MESSAGES are NaN,
    meaning "not scored". Message count is never a feature. A bit flip counts only
    when both messages are in the window.
    """
    times = np.asarray(times, dtype=np.int64)
    checks = np.asarray(checks, dtype=np.int64)
    low = np.searchsorted(times, checks - WINDOW_US, side="right")
    high = np.searchsorted(times, checks, side="right")
    counts = high - low
    out = np.full((len(checks), N_FEATURES), np.nan)
    ok = counts >= MIN_MESSAGES
    if ok.any():
        bits = to_bits(payloads)
        ones = np.zeros((len(times) + 1, BITS), dtype=np.int32)
        np.cumsum(bits, axis=0, dtype=np.int32, out=ones[1:])
        # flips[k] = flips among the first k messages (k - 1 neighbouring pairs).
        flips = np.zeros((len(times) + 1, BITS), dtype=np.int32)
        np.cumsum(bits[1:] != bits[:-1], axis=0, dtype=np.int32, out=flips[2:])
        lo, hi, n = low[ok], high[ok], counts[ok][:, None]
        out[ok, :BITS] = (ones[hi] - ones[lo]) / n
        out[ok, BITS:] = (flips[hi] - flips[lo + 1]) / (n - 1)
    return out, counts


def feature_name(index: int) -> str:
    kind = "average" if index < BITS else "flip rate"
    bit = index % BITS
    return f"byte {bit // 8} bit {7 - bit % 8} {kind}"
