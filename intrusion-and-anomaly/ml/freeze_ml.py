#!/usr/bin/env python3
"""Freeze the ML result, including a failed one. Never replaces a freeze.

Usage:
  .venv-ml/bin/python -I ml/freeze_ml.py freeze <project_dir>
  .venv-ml/bin/python -I ml/freeze_ml.py check  <project_dir>
"""
import glob
import json
import os
import platform
import sys

sys.dont_write_bytecode = True
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [HERE, os.path.join(HERE, "..", "src")]

import numpy as np  # noqa: E402

from circuit_ids.freeze import FREEZE as RULE_FREEZE  # noqa: E402
from circuit_ids.freeze import verify_freeze  # noqa: E402
from circuit_ids.manifest import file_sha256, load_manifest  # noqa: E402

FREEZE = "ml/ml_freeze.json"
FIXED = ["ml/requirements.txt", "ml/models/M1_road.json", "ml/models/B0_road.json",
         "reports/ml_plan.md", "reports/ml_training_profile.json",
         "reports/ml_synthetic_changes.json", "reports/ml_training_checks.json",
         "reports/ml_validation_log.json", "reports/ml_validation_decision.json",
         "reports/ml_development.json", "config/split_manifest.json",
         "config/split_manifest.sha256", RULE_FREEZE]


def snapshot(root):
    """Fixed files plus every Python file under ml/ (but not .venv-ml/)."""
    code = [os.path.relpath(p, root)
            for p in glob.glob(os.path.join(root, "ml", "**", "*.py"), recursive=True)]
    return {p: file_sha256(os.path.join(root, p)) for p in sorted(FIXED + code)}


def changes(frozen, current):
    return sorted(p for p in set(frozen) | set(current) if frozen.get(p) != current.get(p))


def main():
    if len(sys.argv) != 3 or sys.argv[1] not in ("freeze", "check"):
        raise SystemExit(__doc__)
    root = os.path.abspath(sys.argv[2])
    verify_freeze(root)   # the rule baseline must be unchanged
    load_manifest(root)   # the split must still pass its checks
    target, current = os.path.join(root, FREEZE), snapshot(root)
    if sys.argv[1] == "freeze":
        try:
            with open(target, "x") as fh:
                json.dump({"python": platform.python_version(), "numpy": np.__version__,
                           "platform": platform.platform(), "files": current}, fh, indent=1)
                fh.write("\n")
        except FileExistsError:
            raise SystemExit("REFUSED: an ML freeze already exists.")
    with open(target) as fh:
        saved = json.load(fh)
    changed = changes(saved["files"], current)
    if changed or saved["numpy"] != np.__version__:
        raise SystemExit(f"FAILED: changed after the freeze: {changed or 'NumPy version'}")
    print(f"ML freeze valid: {len(current)} files. SHA-256 of freeze file: "
          f"{file_sha256(target)}")


if __name__ == "__main__":
    main()
