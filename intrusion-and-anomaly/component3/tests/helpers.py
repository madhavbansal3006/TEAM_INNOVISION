"""Shared test tools. Messages are made up in memory; no datasets are used."""
import importlib
import json
import sys
from pathlib import Path

from circuit_component3 import CanInput, SafeEngine, load_frozen_baseline

ROOT = Path(__file__).resolve().parents[2]
COMPONENT = ROOT / "component3"
S = 1_000_000
BASELINE = load_frozen_baseline()
SCHEMA = json.loads((COMPONENT / "schemas" / "event_v1.schema.json").read_text())
SAVED = json.loads((ROOT / "config" / "rule_model_road.json").read_text())
IDS = SAVED["model"]["ids"]


def normal_payload(can_id: int) -> bytes:
    """A made-up payload that keeps every bit that was constant in training."""
    return int(IDS[f"{can_id:03X}"]["constant_bits"]["8"]["value"], 16).to_bytes(8, "big")


def msg(t=0, can_id=0x0D0, dlc=8, payload=None, frame_type="standard"):
    if payload is None:
        payload = normal_payload(can_id) if f"{can_id:03X}" in IDS else bytes(8)
    return CanInput(t, can_id, dlc, payload, frame_type)


def new_safe(engine_id=None):
    return SafeEngine(BASELINE, engine_id)


def original_engine(engine_id):
    """The frozen engine imported normally from src/, NOT through our loader.

    Using a separate import means a loader mistake cannot affect both sides.
    """
    source = str(ROOT / "src")
    if source not in sys.path:
        sys.path.append(source)
    rules = importlib.import_module("circuit_ids.rules")
    records = importlib.import_module("circuit_ids.records")
    return rules.RuleEngine(SAVED["model"], SAVED["settings"], engine_id), records.CanFrame
