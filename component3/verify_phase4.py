#!/usr/bin/env python3
"""Verify Phases 1 to 4, and the frozen work, with one command.

Usage, from the project folder:  python3 -I component3/verify_phase4.py

It uses only Python's standard library, needs no datasets and writes nothing in
the project. It also proves that the approved Phase 1 to 3 files are unchanged.
The Phase 4 tests check that the benchmark is correct and honest. They NEVER
check speed, so a slow or busy computer should not make them fail.

This process and almost all the processes it tests have safety guards. CLI
processes started by the benchmark do not, but they use only made-up traffic in
temporary folders. See verify_phase3.py for the other exceptions. The guards are
safety checks, not a security sandbox.
"""
import hashlib
import json
import sys
import unittest
from pathlib import Path

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
TESTS = ((1, "tests"), (2, "tests_phase2"), (3, "tests_phase3"), (4, "tests_phase4"))
sys.path += [str(HERE), *(str(HERE / folder) for _, folder in TESTS)]

import verify_phase3 as p3  # noqa: E402

p2 = p3.p2
PHASE3_RECORD_SHA256 = "870ea20d44286a8c77a11e451f0d1421aa8dd6dd544b74d6d9df988b147fc94d"


def check_phase3_files() -> list:
    """Check the saved checksum list itself, and then every file in it."""
    path = HERE / "phase3_checksums.json"
    if not path.is_file() or \
            hashlib.sha256(path.read_bytes()).hexdigest() != PHASE3_RECORD_SHA256:
        return ["phase3_checksums.json (known checksum)"]
    files = json.loads(path.read_text())["files"]
    print(f"  checked {len(files)} approved Phase 3 files")
    bad = [name for name, want in files.items() if not (HERE / name).is_file()
           or hashlib.sha256((HERE / name).read_bytes()).hexdigest() != want]
    for folder in ("component3_cli", "tests_phase3"):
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

    def check_files(when):
        step(f"frozen rule, locked-result and ML evidence {when} the tests",
             p2.p1.check_preserved())
        for phase, check in ((1, p2.check_phase1_files), (2, p3.check_phase2_files),
                             (3, check_phase3_files)):
            step(f"approved Phase {phase} files {when} the tests", check())

    step("safety guard blocks real problems and allows temporary files",
         p2.p1.check_guard())
    sys.addaudithook(p2.case_guard)
    step("dataset guard ignores capital letters", p2.check_case_guard())
    check_files("before")
    if failed:
        print("RESULT: FAIL (tests were not run)")
        return 1

    for phase, folder in TESTS:
        suite = unittest.TestLoader().discover(str(HERE / folder))
        result = unittest.TextTestRunner(stream=sys.stdout, verbosity=1).run(suite)
        ok = result.wasSuccessful() and result.testsRun > 0 and not result.skipped
        step(f"Phase {phase} tests ({result.testsRun} run, {len(result.skipped)} skipped)",
             [] if ok else ["see the output above"])

    check_files("after")
    step("no blocked dataset access or project changes", p2.p1.blocked)
    print("RESULT:", "FAIL" if failed else "PASS")
    return int(failed)


if __name__ == "__main__":
    sys.exit(main())
