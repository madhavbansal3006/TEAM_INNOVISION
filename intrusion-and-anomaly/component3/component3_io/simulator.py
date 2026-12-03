"""Repeatable MADE-UP traffic for software tests and demos.

It uses normal IDs, timing and constant bits from the frozen model. It does not
read datasets, or use attack data, IDs, values or times. It is simpler and more
regular than real traffic, so its results say NOTHING about accuracy.
"""
import random
from typing import List

from circuit_component3 import CanInput
from circuit_component3.loader import FrozenBaseline

from .frozen_access import model_ids

S = 1_000_000
SCENARIOS = {
    "normal": "Regular made-up traffic.",
    "unknown_id": "Five messages use an ID that the model does not know (R1).",
    "high_rate": "One known ID sends extra messages for 3 seconds (R2).",
    "payload_change": "One known ID's payload changes for 3 seconds with the same timing. "
                      "R1 and R2 cannot see this. It is NOT a real masquerade attack.",
}
START_US, END_US = 3 * S, 6 * S  # when the unusual behaviour happens
BITS = 2 ** 64 - 1


def simulate(baseline: FrozenBaseline, scenario: str, seed: int = 1,
             seconds: int = 10) -> List[CanInput]:
    """Return made-up messages. The same inputs always give the same messages.

    Each scenario starts with the same normal traffic, so only its stated change
    differs from "normal" when the seed and length match.
    """
    if scenario not in SCENARIOS:
        raise ValueError(f"unknown scenario; choose from {', '.join(SCENARIOS)}")
    if type(seed) is not int:
        raise TypeError("seed must be a whole number")
    if type(seconds) is not int or not 8 <= seconds <= 600:
        raise ValueError("seconds must be a whole number from 8 to 600")

    ids = model_ids(baseline)
    fast = [i for i, v in sorted(ids.items())
            if v["group"] == "R2" and 9_000 <= v["median_gap_us"] <= 110_000]
    slow = [i for i, v in sorted(ids.items())
            if v["group"] == "R3" and 900_000 <= v["median_gap_us"] <= 1_100_000]
    chosen = fast[:8] + slow[:2]
    target = next(i for i in chosen if ids[i]["median_gap_us"] <= 20_000)
    rng = random.Random(seed)

    def payload(text_id: str) -> bytes:
        bits = ids[text_id]["constant_bits"]["8"]
        mask, value = int(bits["mask"], 16), int(bits["value"], 16)
        return ((value & mask) | (rng.getrandbits(64) & ~mask & BITS)).to_bytes(8, "big")

    messages = []
    for text_id in chosen:
        gap = ids[text_id]["median_gap_us"]
        for t in range(rng.randrange(gap), seconds * S, gap):
            messages.append(CanInput(t, int(text_id, 16), 8, payload(text_id), "standard"))

    if scenario == "unknown_id":
        unknown = next(i for i in range(0x7FF, -1, -1) if f"{i:03X}" not in ids)
        messages += [CanInput(START_US + k * S // 2, unknown, 8, bytes(8), "standard")
                     for k in range(5)]
    elif scenario == "high_rate":
        gap = ids[target]["median_gap_us"] // 4  # about five times the normal rate in total
        messages += [CanInput(t, int(target, 16), 8, payload(target), "standard")
                     for t in range(START_US, END_US, gap)]
    elif scenario == "payload_change":
        bits = ids[target]["constant_bits"]["8"]
        mask, value = int(bits["mask"], 16), int(bits["value"], 16)
        # Set every normally changing bit to 1. Keep constant bits and all times.
        fixed = ((value & mask) | (~mask & BITS)).to_bytes(8, "big")
        messages = [m._replace(payload=fixed)
                    if m.can_id == int(target, 16) and START_US <= m.timestamp_us < END_US
                    else m for m in messages]
    return sorted(messages, key=lambda m: m.timestamp_us)  # stable: ties keep their order
