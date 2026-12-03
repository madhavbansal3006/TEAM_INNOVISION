"""Record and check the exact files used for the one-time locked test."""
import json
import os

from .manifest import file_sha256
from .records import LeakageError

FREEZE = os.path.join("config", "rule_baseline_freeze.json")
FIXED = ["config/rule_model_road.json", "config/split_manifest.json",
         "config/split_manifest.sha256", "reports/rule_baseline_plan.md",
         "reports/rule_selection_road.json", "reports/rule_development_road.json"]
FOLDERS = ["src/circuit_ids", "scripts", "tests"]


def frozen_paths(root: str) -> list:
    """Every Python file plus the fixed model, split, plan and evidence files."""
    paths = list(FIXED)
    for folder in FOLDERS:
        paths += [f"{folder}/{name}" for name in os.listdir(os.path.join(root, folder))
                  if name.endswith(".py")]
    return sorted(paths)


def snapshot(root: str) -> dict:
    return {p: file_sha256(os.path.join(root, p)) for p in frozen_paths(root)}


def verify_freeze(root: str) -> dict:
    """Stop if a frozen file changed, disappeared, or a Python file was added."""
    path = os.path.join(root, FREEZE)
    if not os.path.exists(path):
        raise LeakageError("the rules are not frozen")
    with open(path) as fh:
        frozen = json.load(fh)["files"]
    current = snapshot(root)
    changed = sorted(p for p in set(frozen) | set(current) if frozen.get(p) != current.get(p))
    if changed:
        raise LeakageError(f"files changed after the freeze: {changed}")
    return frozen
