#!/usr/bin/env python3
"""Verify Phases 1 and 2, and the frozen work. This is not the detector's CLI.

Usage, from the project folder:  python3 -I component3/verify_phase2.py

It uses only Python's standard library, needs no datasets and writes nothing in
the project. It also proves that the 17 approved Phase 1 files are unchanged. It
reuses Phase 1's guard, and adds one that ignores capital letters, because most
Macs treat ROAD/ and road/ as the same folder. Like Phase 1's guard, it covers
this process only and is not a security sandbox.
"""
import hashlib
import json
import os
import sys
import unittest
from pathlib import Path

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
sys.path += [str(HERE), str(HERE / "tests"), str(HERE / "tests_phase2")]

import verify_phase1 as p1  # noqa: E402

PHASE1_RECORD_SHA256 = "570ab5366a2b86ebab4b0d0390509494b721a960fb5df3b11f9ea53d135937fd"
PLAIN_DATASETS = tuple(d.casefold() for d in p1.DATASETS)


def case_guard(event, args):
    """Block dataset access even when the capital letters are different."""
    if event not in ("open", "os.listdir", "os.scandir") or \
            not isinstance(args[0], (str, bytes, os.PathLike)):
        return
    path = os.path.realpath(os.fsdecode(args[0]))
    if any(p1.inside(path.casefold(), d) for d in PLAIN_DATASETS):
        p1.blocked.append(f"{event}: {path}")
        raise PermissionError(f"blocked by verify_phase2.py: {event}: {path}")


def check_case_guard() -> list:
    """Use a name that does not exist, so nothing real can be opened."""
    path = os.path.join(str(p1.ROOT), "ROAD", "__guard_check_does_not_exist__")
    try:
        open(path)
        bad = ["not blocked: different capital letters"]
    except PermissionError:
        bad = []
    except OSError as err:
        bad = [f"not blocked: different capital letters ({type(err).__name__})"]
    p1.blocked.clear()
    return bad


def check_phase1_files() -> list:
    """Check the saved checksum list itself, and then every file in it."""
    path = HERE / "phase1_checksums.json"
    if not path.is_file() or \
            hashlib.sha256(path.read_bytes()).hexdigest() != PHASE1_RECORD_SHA256:
        return ["phase1_checksums.json (known checksum)"]
    files = json.loads(path.read_text())["files"]
    print(f"  checked {len(files)} approved Phase 1 files")
    bad = [name for name, want in files.items() if not (HERE / name).is_file()
           or hashlib.sha256((HERE / name).read_bytes()).hexdigest() != want]
    for folder in ("circuit_component3", "tests"):
        found = {f"{folder}/{p.name}" for p in (HERE / folder).glob("*.py")}
        bad += [f"{name} (added)" for name in sorted(found - set(files))]
    return bad


def main() -> int:
    sys.addaudithook(p1.guard)
    failed = False

    def step(name, problems):
        nonlocal failed
        failed = failed or bool(problems)
        print(f"{'FAIL' if problems else 'PASS'}: {name}", *(f"\n  - {p}" for p in problems))

    step("safety guard blocks real problems and allows temporary files", p1.check_guard())
    sys.addaudithook(case_guard)
    step("dataset guard ignores capital letters", check_case_guard())
    step("frozen rule, locked-result and ML evidence before the tests", p1.check_preserved())
    step("approved Phase 1 files before the tests", check_phase1_files())
    if failed:
        print("RESULT: FAIL (tests were not run)")
        return 1

    for phase, folder in ((1, "tests"), (2, "tests_phase2")):
        suite = unittest.TestLoader().discover(str(HERE / folder))
        result = unittest.TextTestRunner(stream=sys.stdout, verbosity=1).run(suite)
        ok = result.wasSuccessful() and result.testsRun > 0 and not result.skipped
        step(f"Phase {phase} tests ({result.testsRun} run, {len(result.skipped)} skipped)",
             [] if ok else ["see the output above"])

    step("same frozen evidence after the tests", p1.check_preserved())
    step("same approved Phase 1 files after the tests", check_phase1_files())
    step("no blocked dataset access or project changes", p1.blocked)
    print("RESULT:", "FAIL" if failed else "PASS")
    return int(failed)


if __name__ == "__main__":
    sys.exit(main())
