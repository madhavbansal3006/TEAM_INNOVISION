#!/usr/bin/env python3
"""Verify the whole Component 3 standalone release with one command.

Usage, from the project folder:  python3 -I component3/verify_phase5.py

It uses only Python's standard library, needs no datasets and writes nothing in
the project. It checks:
  - the 3 known checksums, both freezes, and the approved Phase 1 to 4 files
  - the release checksum list, before and after the tests
  - all the Phase 1 to 5 tests, including following the guides in a clean copy

This process has safety guards. Some test processes do not, such as the guide
commands, but they use made-up traffic and temporary folders without datasets.
See verify_phase3.py and verify_phase4.py for the other exceptions. The guards are
safety checks, not a security sandbox.
"""
import hashlib
import json
import sys
import unittest
from pathlib import Path

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
TESTS = tuple((n, "tests" if n == 1 else f"tests_phase{n}") for n in range(1, 6))
sys.path += [str(HERE), *(str(HERE / folder) for _, folder in TESTS)]

import verify_phase4 as p4  # noqa: E402

p3, p2 = p4.p3, p4.p2
PHASE4_RECORD_SHA256 = "48c367a62a82337a9669cea90176a43586068b5c2042d89c428338346dd2d5ba"


def check_phase4_files() -> list:
    """Check the saved checksum list itself, and then every file in it."""
    path = HERE / "phase4_checksums.json"
    if not path.is_file() or \
            hashlib.sha256(path.read_bytes()).hexdigest() != PHASE4_RECORD_SHA256:
        return ["phase4_checksums.json (known checksum)"]
    files = json.loads(path.read_text())["files"]
    print(f"  checked {len(files)} approved Phase 4 files")
    bad = [name for name, want in files.items() if not (HERE / name).is_file()
           or hashlib.sha256((HERE / name).read_bytes()).hexdigest() != want]
    for folder in ("component3_bench", "tests_phase4"):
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
                             (3, p4.check_phase3_files), (4, check_phase4_files)):
            step(f"approved Phase {phase} files {when} the tests", check())

    step("safety guard blocks real problems and allows temporary files",
         p2.p1.check_guard())
    sys.addaudithook(p2.case_guard)
    step("dataset guard ignores capital letters", p2.check_case_guard())
    check_files("before")
    import release  # imported after the guards are active
    step("release checksum list before the tests", release.check())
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
    step("release checksum list after the tests", release.check())
    step("no blocked dataset access or project changes", p2.p1.blocked)
    print("SHA-256 of the release checksum list:", release.list_sha256(release.ROOT))
    print("RESULT:", "FAIL" if failed else "PASS")
    return int(failed)


if __name__ == "__main__":
    sys.exit(main())
