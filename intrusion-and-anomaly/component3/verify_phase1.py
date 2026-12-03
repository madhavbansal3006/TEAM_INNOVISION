#!/usr/bin/env python3
"""Verify Phase 1 and the frozen work. This is not the detector's CLI.

Usage, from the project folder:  python3 -I component3/verify_phase1.py

It uses only Python's standard library and writes nothing in the project. It
checks the saved evidence before and after the tests. While this process runs,
it also blocks opening or listing the dataset folders and changing project files.
The block covers Python calls in this process, not the short child processes
started by two tests. Those children do not open datasets, and Python's -B option
stops them writing .pyc files. This is a safety check, not a security sandbox.
"""
import fcntl
import hashlib
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
DATASETS = tuple(str(ROOT / d) for d in ("road", "SynCAN-master", "9) Car-Hacking Dataset"))
PINNED = {
    "config/rule_baseline_freeze.json":
        "e35a135602583d8e3f9dddef638b87f5f006dd73ef47045ec49e89564913f60e",
    "reports/locked_test_road_results.json":
        "fce9fcd03c3d749b0ed0a3abc3f4552a830f72a952a120964c800e916d816cdc",
    "ml/ml_freeze.json":
        "7b6ee0688f5b5eef61082a7fe7faaf4d36c7abc5c9338034123dfbe45ebf6dda",
}
WRITE_FLAGS = os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC | os.O_APPEND
blocked = []


def inside(path, folder) -> bool:
    return path == folder or path.startswith(folder + os.sep)


# For each change: the positions of its paths and their matching dir_fd values.
# Python can name a file relative to an open folder (dir_fd), not the current one.
CHANGES = {"os.remove": ((0, 1),), "os.rmdir": ((0, 1),), "os.mkdir": ((0, 2),),
           "os.chmod": ((0, 2),), "os.truncate": ((0, None),),
           "os.rename": ((0, 2), (1, 3)), "os.link": ((0, 2), (1, 3)),
           "os.symlink": ((1, 2),)}  # position 0 is only the link's target text


def folder_of(fd: int) -> str:
    """The real path of an open folder. Raises an error if it cannot be found."""
    if hasattr(fcntl, "F_GETPATH"):  # macOS
        return os.fsdecode(fcntl.fcntl(fd, fcntl.F_GETPATH, bytes(1024)).split(b"\0")[0])
    return os.readlink(f"/proc/self/fd/{fd}")  # Linux


def real_path(value, dir_fd=-1):
    """Return the real path, or None if value is already an open file number."""
    if not isinstance(value, (str, bytes, os.PathLike)):
        return None
    path = os.fsdecode(value)
    if not os.path.isabs(path) and isinstance(dir_fd, int) and dir_fd >= 0:
        path = os.path.join(folder_of(dir_fd), path)
    # Resolve the folder, not the last name, so removing a link checks the link itself.
    folder, name = os.path.split(os.path.abspath(path))
    return os.path.join(os.path.realpath(folder), name)


def guard(event, args):
    """Python audit hook: stop dataset access and changes to the project."""
    if event in CHANGES:
        items = [(args[i], args[fd] if fd is not None else -1, True)
                 for i, fd in CHANGES[event]]
    elif event == "open":
        items = [(args[0], -1, bool(args[2] & WRITE_FLAGS))]
    elif event in ("os.listdir", "os.scandir"):
        items = [(args[0] if args[0] is not None else ".", -1, False)]
    else:
        return
    for value, dir_fd, writes in items:
        try:
            path = real_path(value, dir_fd)
        except OSError:
            path = "unknown"
        if path is None:
            continue
        # For files that are opened, also follow a link in the last name.
        paths = {path} if event in CHANGES else {path, os.path.realpath(path)}
        if path == "unknown" or any(
                inside(q, d) for q in paths for d in DATASETS) or \
                (writes and any(inside(q, str(ROOT)) for q in paths)):
            blocked.append(f"{event}: {path}")
            raise PermissionError(f"blocked by verify_phase1.py: {event}: {path}")


def check_guard() -> list:
    """Prove that the guard blocks real problems but allows temporary files.

    It uses only names that do not exist, so nothing real is touched even if the
    guard does not work.
    """
    name, bad = "__guard_check_does_not_exist__", []
    with tempfile.TemporaryDirectory() as tmp:
        link = os.path.join(tmp, "link")
        os.symlink(DATASETS[0], link)  # only creates a link in the temporary folder
        project_fd, tmp_fd = os.open(HERE, os.O_RDONLY), os.open(tmp, os.O_RDONLY)
        try:
            must_block = {
                "dataset read": lambda: open(os.path.join(DATASETS[0], name)),
                "dataset listing": lambda: os.listdir(os.path.join(DATASETS[1], name)),
                "dataset read through a link": lambda: open(os.path.join(link, name)),
                "project delete": lambda: os.remove(HERE / name),
                "project delete using dir_fd": lambda: os.remove(name, dir_fd=project_fd),
                "project rename": lambda: os.rename(HERE / name, HERE / (name + "2")),
                "project file opened for writing": lambda: os.open(HERE / name, os.O_WRONLY),
            }
            for label, action in must_block.items():
                try:
                    action()
                    bad.append(f"not blocked: {label}")
                except PermissionError as err:
                    if "blocked by verify_phase1.py" not in str(err):
                        bad.append(f"wrong error for {label}: {err}")
                except OSError as err:
                    bad.append(f"not blocked: {label} ({type(err).__name__})")
            try:
                os.remove(name, dir_fd=tmp_fd)  # allowed, but the file does not exist
            except FileNotFoundError:
                pass
            except PermissionError as err:
                bad.append(f"temporary file was blocked: {err}")
        finally:
            os.close(project_fd)
            os.close(tmp_fd)
    if len(blocked) != len(must_block):
        bad.append(f"expected {len(must_block)} blocked actions, found {len(blocked)}")
    blocked.clear()
    return bad


def sha256(relative: str) -> str:
    return hashlib.sha256((ROOT / relative).read_bytes()).hexdigest()


def check_preserved() -> list:
    """Return every difference from the saved, frozen work."""
    bad = [f"{p} (known checksum)" for p, want in PINNED.items()
           if not (ROOT / p).is_file() or sha256(p) != want]
    if bad:
        return bad  # do not trust freeze records that have changed
    for record in ("config/rule_baseline_freeze.json", "ml/ml_freeze.json"):
        files = json.loads((ROOT / record).read_text())["files"]
        bad += [p for p, want in files.items()
                if not (ROOT / p).is_file() or sha256(p) != want]
        print(f"  checked {len(files)} files listed in {record}")
    # The ML freeze covers every Python file under ml/, so look for added ones.
    listed = json.loads((ROOT / "ml/ml_freeze.json").read_text())["files"]
    added = {p.relative_to(ROOT).as_posix() for p in (ROOT / "ml").rglob("*.py")} - set(listed)
    return bad + [f"{p} (added)" for p in sorted(added)]


def main() -> int:
    sys.addaudithook(guard)
    # Appended, not first, so nothing here can replace a standard library module.
    sys.path += [str(HERE), str(HERE / "tests")]
    failed = False

    def step(name, problems):
        nonlocal failed
        failed = failed or bool(problems)
        print(f"{'FAIL' if problems else 'PASS'}: {name}", *(f"\n  - {p}" for p in problems))

    step("safety guard blocks real problems and allows temporary files", check_guard())
    step("frozen rule, locked-result and ML evidence before the tests", check_preserved())
    try:
        from circuit_component3 import load_frozen_baseline
        load_frozen_baseline()
        problems = []
    except Exception as err:
        problems = [f"{type(err).__name__}: {err}"]
    step("freeze-safe loader, including the original verify_freeze()", problems)
    if failed:
        print("RESULT: FAIL (tests were not run)")
        return 1

    suite = unittest.defaultTestLoader.discover(str(HERE / "tests"))
    result = unittest.TextTestRunner(stream=sys.stdout, verbosity=2).run(suite)
    ok = result.wasSuccessful() and result.testsRun > 0
    step(f"Phase 1 tests ({result.testsRun} run, {len(result.skipped)} skipped)",
         [] if ok and not result.skipped else ["see the output above"])
    step("same frozen evidence after the tests", check_preserved())
    step("no blocked dataset access or project changes", blocked)
    print("RESULT:", "FAIL" if failed else "PASS")
    return int(failed)


if __name__ == "__main__":
    sys.exit(main())
