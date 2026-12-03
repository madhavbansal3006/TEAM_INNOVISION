#!/usr/bin/env python3
"""Verify Phases 1 to 3, and the frozen work, with one command.

Usage, from the project folder:  python3 -I component3/verify_phase3.py

It uses only Python's standard library, needs no datasets and writes nothing in
the project. It also proves that the approved Phase 1 and 2 files are unchanged.

This process has the safety guards. The Phase 3 tests also start real CLI
processes, and almost all of them load the same guards inside. The exceptions are
one "check" run and the closed-stream tests, which need the real script and use
only made-up traffic, and copies in temporary folders that have no datasets. The guards are safety checks, not a security sandbox.

The optional 7-log check needs ROAD files, so it is separate:
python3 -I component3/check_development_logs.py
"""
import hashlib
import json
import sys
import unittest
from pathlib import Path

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
sys.path += [str(HERE), *(str(HERE / d) for d in ("tests", "tests_phase2", "tests_phase3"))]

import verify_phase2 as p2  # noqa: E402

PHASE2_RECORD_SHA256 = "e8bd7d1d8a2b2ddb1f8b7a9ee2ad86d492f871250396ee20cd5ec8e0e33bae48"


def check_phase2_files() -> list:
    """Check the saved checksum list itself, and then every file in it."""
    path = HERE / "phase2_checksums.json"
    if not path.is_file() or \
            hashlib.sha256(path.read_bytes()).hexdigest() != PHASE2_RECORD_SHA256:
        return ["phase2_checksums.json (known checksum)"]
    files = json.loads(path.read_text())["files"]
    print(f"  checked {len(files)} approved Phase 2 files")
    bad = [name for name, want in files.items() if not (HERE / name).is_file()
           or hashlib.sha256((HERE / name).read_bytes()).hexdigest() != want]
    for folder in ("component3_io", "tests_phase2"):
        found = {f"{folder}/{p.name}" for p in (HERE / folder).glob("*.py")}
        bad += [f"{name} (added)" for name in sorted(found - set(files))]
    return bad


def main() -> int:
    sys.addaudithook(p2.p1.guard)
    failed = False

    def step(name, problems):
        nonlocal failed
        failed = failed or bool(problems)
        print(f"{'FAIL' if problems else 'PASS'}: {name}", *(f"\n  - {p}" for p in problems),
              flush=True)

    step("safety guard blocks real problems and allows temporary files",
         p2.p1.check_guard())
    sys.addaudithook(p2.case_guard)
    step("dataset guard ignores capital letters", p2.check_case_guard())
    step("frozen rule, locked-result and ML evidence before the tests",
         p2.p1.check_preserved())
    step("approved Phase 1 files before the tests", p2.check_phase1_files())
    step("approved Phase 2 files before the tests", check_phase2_files())
    if failed:
        print("RESULT: FAIL (tests were not run)")
        return 1

    for phase, folder in ((1, "tests"), (2, "tests_phase2"), (3, "tests_phase3")):
        suite = unittest.TestLoader().discover(str(HERE / folder))
        result = unittest.TextTestRunner(stream=sys.stdout, verbosity=1).run(suite)
        ok = result.wasSuccessful() and result.testsRun > 0 and not result.skipped
        step(f"Phase {phase} tests ({result.testsRun} run, {len(result.skipped)} skipped)",
             [] if ok else ["see the output above"])

    step("same frozen evidence after the tests", p2.p1.check_preserved())
    step("same approved Phase 1 files after the tests", p2.check_phase1_files())
    step("same approved Phase 2 files after the tests", check_phase2_files())
    step("no blocked dataset access or project changes", p2.p1.blocked)
    print("RESULT:", "FAIL" if failed else "PASS")
    return int(failed)


if __name__ == "__main__":
    sys.exit(main())
