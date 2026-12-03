"""Strict one-line parsers. Each returns a RawRow or raises ValueError."""
from typing import NamedTuple, Optional

MAX_STANDARD_ID = 0x7FF
ROAD_PLACEHOLDER_ID = 0xFFF
HEX = frozenset(b"0123456789abcdefABCDEF")


class RawRow(NamedTuple):
    time_us: int
    can_id: int
    dlc: Optional[int]
    payload: bytes
    flag: Optional[str]  # Car-Hacking "R"/"T" only; never passed to detectors


def parse_micros(text: bytes) -> int:
    """Convert b'12.345' to whole microseconds without floating-point rounding."""
    whole, dot, frac = text.partition(b".")
    if not whole.isdigit() or (dot and not frac.isdigit()) or len(frac) > 6:
        raise ValueError("bad timestamp")
    return int(whole) * 1_000_000 + int(frac.ljust(6, b"0"))


def parse_hex(text: bytes, length: int) -> int:
    if len(text) != length or not HEX.issuperset(text):
        raise ValueError("bad hex field")
    return int(text, 16)


def _standard_id(text: bytes) -> int:
    can_id = parse_hex(text, 4)
    if can_id > MAX_STANDARD_ID:
        raise ValueError("CAN ID is above 0x7FF")
    return can_id


def _dlc(text: bytes) -> int:
    if len(text) != 1 or text not in b"012345678":
        raise ValueError("bad DLC")
    return int(text)


def parse_road_log(raw: bytes) -> RawRow:
    """(1030000009.191851) can0 6E0#595945450000FFFF"""
    stamp, channel, frame = raw.split()
    if channel != b"can0" or stamp[:1] != b"(" or stamp[-1:] != b")":
        raise ValueError("not a ROAD candump row")
    id_text, hash_mark, data = frame.partition(b"#")
    can_id = parse_hex(id_text, 3)
    if can_id > MAX_STANDARD_ID and can_id != ROAD_PLACEHOLDER_ID:
        raise ValueError("CAN ID is above 0x7FF")
    if not hash_mark:
        raise ValueError("missing #")
    parse_hex(data, 16)
    # ROAD always stores 8 bytes, so the original DLC is unknown.
    return RawRow(parse_micros(stamp[1:-1]), can_id, None, bytes.fromhex(data.decode()), None)


def parse_hcrl_csv(raw: bytes) -> RawRow:
    """1478195721.905736,02b0,5,ff,7f,00,05,49,R  (row length depends on DLC)"""
    parts = raw.strip().split(b",")
    if len(parts) < 4:
        raise ValueError("too few fields")
    dlc = _dlc(parts[2])
    if len(parts) != dlc + 4 or parts[-1] not in (b"R", b"T"):
        raise ValueError("field count or flag does not match")
    payload = bytes(parse_hex(p, 2) for p in parts[3:3 + dlc])
    return RawRow(parse_micros(parts[0]), _standard_id(parts[1]), dlc, payload,
                  parts[-1].decode())


def parse_hcrl_txt(raw: bytes) -> RawRow:
    """Timestamp: 1479121434.850202  ID: 0350  000  DLC: 8  05 28 ... a2"""
    parts = raw.split()
    if (len(parts) < 7 or parts[0] != b"Timestamp:" or parts[2] != b"ID:"
            or parts[4] != b"000" or parts[5] != b"DLC:"):
        raise ValueError("not a Car-Hacking normal row")
    dlc = _dlc(parts[6])
    if len(parts) != dlc + 7:
        raise ValueError("byte count does not match DLC")
    payload = bytes(parse_hex(p, 2) for p in parts[7:])
    return RawRow(parse_micros(parts[1]), _standard_id(parts[3]), dlc, payload, None)


PARSERS = {"road_log": parse_road_log,
           "hcrl_csv": parse_hcrl_csv,
           "hcrl_txt": parse_hcrl_txt}
