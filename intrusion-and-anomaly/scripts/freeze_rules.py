#!/usr/bin/env python3
"""Freeze the rule baseline before the locked test. Never replaces a freeze.

Usage:  python3 -I scripts/freeze_rules.py <project_dir>
"""
import json
import os
import platform
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))
from circuit_ids.freeze import FREEZE, snapshot  # noqa: E402
from circuit_ids.manifest import file_sha256, load_manifest  # noqa: E402


def main():
    if len(sys.argv) != 2:
        raise SystemExit(__doc__)
    root = os.path.abspath(sys.argv[1])
    load_manifest(root)  # the split must still pass every check
    target = os.path.join(root, FREEZE)
    try:
        with open(target, "x") as fh:  # "x" fails if the file already exists
            json.dump({"python": platform.python_version(), "files": snapshot(root)},
                      fh, indent=1)
            fh.write("\n")
    except FileExistsError:
        raise SystemExit("REFUSED: a freeze already exists.")
    print("Frozen. SHA-256 of freeze file:", file_sha256(target))


if __name__ == "__main__":
    main()
