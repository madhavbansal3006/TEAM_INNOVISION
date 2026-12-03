"""Repeatable MADE-UP benchmark traffic. It uses no dataset or attack data.

All 105 known IDs send at close to their normal rates (about 2,240 messages/s).
Traffic is a 10-second block that repeats without a gap at the join, so long runs
need little memory.
"""
import random
from typing import Iterator, List, NamedTuple, Tuple

from circuit_component3 import CanInput
from component3_io import encode_message, parse_line
from component3_io.frozen_access import model_ids

S = 1_000_000
BLOCK_US = 10 * S
BITS = 2 ** 64 - 1
FLOOD_PER_S = 2000      # extra unknown-ID messages per second in r1_flood

WORKLOADS = {
    "normal": "All 105 known IDs at close to their normal rates. No detections.",
    "r1_flood": f"Normal traffic plus {FLOOD_PER_S:,} unknown-ID messages/s.",
    "r2_flood": "Every R2 ID sends above its limit, which gives the most R2 events.",
    "mixed": "Normal traffic plus unknown IDs, one fast ID, changed payloads and bad "
             "input.",
}
SOAK = "soak"           # normal traffic plus 10 unknown-ID messages/s, for long runs


class Item(NamedTuple):
    """One input line. Bad lines keep their exact bytes."""
    time_us: int
    line: bytes


def unknown_id(baseline) -> int:
    """The highest 11-bit ID that the model does not know."""
    ids = model_ids(baseline)
    return next(i for i in range(0x7FF, -1, -1) if f"{i:03X}" not in ids)


def _times(count: int, rng) -> Iterator[int]:
    """count evenly spaced times in one block, including across the repeat."""
    phase = rng.randrange(max(1, BLOCK_US // count))
    return (phase + k * BLOCK_US // count for k in range(count))


def make_block(baseline, name: str, seed: int = 1) -> List[Item]:
    """Build one 10-second block. The same name and seed give the same bytes."""
    if name not in WORKLOADS and name != SOAK:
        raise ValueError(f"unknown workload: {name}")
    ids, rng, out = model_ids(baseline), random.Random(seed), []

    def payload(text_id: str, change_constant: bool = False) -> bytes:
        bits = ids[text_id]["constant_bits"]["8"]
        mask, value = int(bits["mask"], 16), int(bits["value"], 16)
        if change_constant:
            value ^= mask
        return ((value & mask) | (rng.getrandbits(64) & ~mask & BITS)).to_bytes(8, "big")

    def add(count, can_id, make_payload):
        for t in _times(count, rng):
            out.append(Item(t, encode_message(
                CanInput(t, can_id, 8, make_payload(), "standard"))))

    # In "mixed", the first busy ID is too fast (R2). Every message from the second
    # has changed constant bits (R4, which needs 3 of the last 5 messages).
    fast, changed = [i for i, v in sorted(ids.items())
                     if v["group"] == "R2" and v["median_gap_us"] <= 20_000][:2]

    for text_id, info in sorted(ids.items()):
        if name == "r2_flood" and info["group"] == "R2":
            # 1.25 times the training maximum, plus 1. This is above the 1.1 limit.
            count = (-(-info["max_count_1s"] * 125 // 100) + 1) * 10
        else:
            count = max(1, round(BLOCK_US / info["median_gap_us"]))
        change = name == "mixed" and text_id == changed
        add(count, int(text_id, 16), lambda i=text_id, c=change: payload(i, c))

    extra = {"r1_flood": FLOOD_PER_S, "mixed": 200, SOAK: 10}.get(name, 0)
    if extra:
        add(extra * 10, unknown_id(baseline), lambda: bytes(8))
    if name == "mixed":
        add(4000, int(fast, 16), lambda: payload(fast))
        for k, t in enumerate(_times(300, rng)):  # 30 input faults per second
            bad = b"not json\n" if k % 2 else (
                b'{"timestamp_us":%d,"can_id":-1,"dlc":0,"payload":"",'
                b'"frame_type":"standard"}\n' % t)
            out.append(Item(t, bad))
    return sorted(out, key=lambda item: item.time_us)


_PREFIX = b'{"timestamp_us":'


def _shift(item: Item, offset: int) -> Item:
    """Move a line to a later block by changing only its timestamp."""
    old = _PREFIX + b"%d," % item.time_us
    if item.line.startswith(old):
        return Item(item.time_us + offset,
                    _PREFIX + b"%d," % (item.time_us + offset) + item.line[len(old):])
    return Item(item.time_us + offset, item.line)  # "not json" has no timestamp


def stream(block: List[Item], seconds: int) -> Iterator[Item]:
    """Repeat a block for this many seconds of traffic, without storing it all."""
    end = seconds * S
    for offset in range(0, end, BLOCK_US):
        for item in block:
            if item.time_us + offset >= end:
                return
            yield _shift(item, offset)


class Workload(NamedTuple):
    name: str
    seconds: int
    items: Tuple[Item, ...]
    inputs: tuple           # parsed messages, including malformed ones
    data: bytes             # the same input as a recording file

    @property
    def rate(self) -> float:
        return len(self.items) / self.seconds


def make_workload(baseline, name: str, seconds: int, seed: int = 1) -> Workload:
    items = tuple(stream(make_block(baseline, name, seed), seconds))
    return Workload(name, seconds, items,
                    tuple(parse_line(item.line[:-1]) for item in items),
                    b"".join(item.line for item in items))
