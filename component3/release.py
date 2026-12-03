#!/usr/bin/env python3
"""Check or copy the Component 3 standalone release. See README.md.

Usage, from the project folder:
  python3 -I component3/release.py check         check every file in the release
  python3 -I component3/release.py copy FOLDER   make a clean copy in a NEW folder
  python3 -I component3/release.py make          maintainers: create the checksum
                                                 list (never replaces one)

The release has only the files in RELEASE_SHA256SUMS.txt. It never includes
datasets, .venv-ml, new event logs, or reports/dataset_reconnaissance.md (which has
dataset sample rows). Standard tools can check the same list. From the project
folder, run:
  shasum -a 256 -c component3/RELEASE_SHA256SUMS.txt

The list cannot protect itself. Compare its own SHA-256 with a copy saved
somewhere else. Exit codes: 0 = OK, 1 = problem, 2 = wrong option.
"""
import os
import sys

sys.dont_write_bytecode = True
HERE = os.path.dirname(os.path.realpath(__file__))
sys.path.append(HERE)

import argparse  # noqa: E402
import contextlib  # noqa: E402
import hashlib  # noqa: E402
import io  # noqa: E402
import json  # noqa: E402
import re  # noqa: E402
from pathlib import Path, PurePosixPath  # noqa: E402

from circuit_component3 import load_frozen_baseline  # noqa: E402
from component3_io.paths import (DATASET_FOLDERS, check_not_dataset,  # noqa: E402
                                 is_inside)
from verify_phase1 import PINNED, check_preserved  # noqa: E402

ROOT = Path(HERE).parent
LIST = "component3/RELEASE_SHA256SUMS.txt"
FREEZES = ("config/rule_baseline_freeze.json", "ml/ml_freeze.json")
# Useful evidence that neither freeze covers. One Phase 3 test needs ml_report.md.
EXTRA = ("reports/locked_test_road_log.json", "reports/locked_test_road_report.md",
         "reports/ml_report.md")
NEVER = ("reports/dataset_reconnaissance.md",)
CODE_FOLDERS = ("component3", "src", "scripts", "tests", "ml")
IGNORED = {".DS_Store", "__pycache__"}


class ReleaseProblem(Exception):
    """The release is not safe to use or copy."""


def release_paths(root: Path) -> list:
    """Choose every file that belongs in the release, by clear rules."""
    paths = set(EXTRA) | set(PINNED)
    for record in FREEZES:
        paths |= set(json.loads((root / record).read_text())["files"])
    for path in (root / "component3").rglob("*"):
        name = path.relative_to(root).as_posix()
        if path.is_file() and not IGNORED & set(path.parts) and name != LIST \
                and not name.startswith("component3/output/"):
            paths.add(name)
    # From the output folder, include only the approved first benchmark results.
    approved = json.loads((root / "component3/phase4_checksums.json").read_text())["files"]
    paths |= {f"component3/{name}" for name in approved if name.startswith("output/")}
    return sorted(paths)


def check_name(name: str) -> None:
    """Refuse unsafe names and anything that must never be shared."""
    parts = PurePosixPath(name).parts
    datasets = {os.path.basename(d).casefold() for d in DATASET_FOLDERS}
    if not parts or name.startswith("/") or ".." in parts or "\\" in name \
            or PurePosixPath(name).as_posix() != name:
        raise ReleaseProblem(f"unsafe path in the list: {name!r}")
    if parts[0].casefold() in datasets or parts[0].casefold() == ".venv-ml" \
            or name.casefold() in NEVER:
        raise ReleaseProblem(f"this file must never be in the release: {name}")


def read_file(root: Path, name: str) -> bytes:
    """Read one release file. Links are refused: they could point anywhere."""
    check_name(name)
    path = root
    for part in PurePosixPath(name).parts:
        path = path / part
        if path.is_symlink():
            raise ReleaseProblem(f"links are not allowed: {name}")
    if not path.is_file():
        raise ReleaseProblem(f"missing: {name}")
    return path.read_bytes()


def make_text(root: Path) -> str:
    """The list, in the format that 'shasum -a 256 -c' can check."""
    return "".join(f"{hashlib.sha256(read_file(root, name)).hexdigest()}  {name}\n"
                   for name in release_paths(root))


def read_list(root: Path) -> dict:
    """Read the list strictly. Anything unexpected is an error."""
    try:
        text = read_file(root, LIST).decode("utf-8")
    except UnicodeDecodeError as err:
        raise ReleaseProblem("the checksum list is not valid text") from err
    if not text.endswith("\n"):
        raise ReleaseProblem("the checksum list is incomplete")
    found = {}
    for number, line in enumerate(text[:-1].split("\n"), 1):
        match = re.fullmatch(r"([0-9a-f]{64})  (\S(?:.*\S)?)", line)
        if not match or not line.isprintable():
            raise ReleaseProblem(f"line {number} of the checksum list is not valid")
        check_name(match.group(2))
        if match.group(2) in found:
            raise ReleaseProblem(f"listed twice: {match.group(2)}")
        found[match.group(2)] = match.group(1)
    return found


def list_problems(root: Path) -> list:
    """Compare every listed file with its checksum, and look for added files."""
    try:
        listed = read_list(root)
    except ReleaseProblem as err:
        return [str(err)]
    problems = []
    for name, want in listed.items():
        try:
            if hashlib.sha256(read_file(root, name)).hexdigest() != want:
                problems.append(f"changed: {name}")
        except ReleaseProblem as err:
            problems.append(str(err))
    try:
        expected = set(release_paths(root))
    except (OSError, ValueError, KeyError) as err:
        return problems + [f"the release rules could not be checked ({err})"]
    problems += [f"not in the list: {name}" for name in sorted(expected - set(listed))]
    problems += [f"should not be in the list: {name}"
                 for name in sorted(set(listed) - expected)]
    for folder in CODE_FOLDERS:
        for path in (root / folder).rglob("*.py"):
            name = path.relative_to(root).as_posix()
            if name not in listed and f"not in the list: {name}" not in problems:
                problems.append(f"added code file: {name}")
    return problems


def check(root: Path = ROOT) -> list:
    """Check the list, both freezes, the three known checksums, and the loader."""
    problems = list_problems(root)
    if root == ROOT:
        with contextlib.redirect_stdout(io.StringIO()):
            problems += [f"frozen evidence: {p}" for p in check_preserved()]
        try:
            load_frozen_baseline()
        except Exception as err:
            problems.append(f"the frozen baseline did not load ({err})")
    return problems


def copy(root: Path, destination: str) -> Path:
    """Copy only listed files to a new folder outside the project."""
    target = Path(check_not_dataset(destination))
    if is_inside(str(target), (str(root),)):
        raise ReleaseProblem("choose a folder outside the project")
    listed = read_list(root)
    try:
        target.mkdir()  # fails if it already exists, so nothing is overwritten
    except FileExistsError:
        raise ReleaseProblem("that folder already exists; choose a new name") from None
    except FileNotFoundError:
        raise ReleaseProblem("the folder that should contain it does not exist") from None
    try:
        for name, want in [*listed.items(), (LIST, None)]:
            data = read_file(root, name)
            # Check the exact bytes being copied, in case the file just changed.
            if want is not None and hashlib.sha256(data).hexdigest() != want:
                raise ReleaseProblem(f"changed while copying: {name}")
            path = target / name
            path.parent.mkdir(parents=True, exist_ok=True)
            with open(path, "xb") as fh:
                fh.write(data)
        problems = list_problems(target)
        if problems:
            raise ReleaseProblem("the copy is not correct: " + "; ".join(problems[:5]))
    except BaseException:
        print(f"The copy is INCOMPLETE. Delete it and do not use it: {target}")
        raise
    return target


def list_sha256(root: Path) -> str:
    return hashlib.sha256(read_file(root, LIST)).hexdigest()


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        prog="release.py", allow_abbrev=False,
        description="Check or copy the Component 3 standalone release.")
    commands = parser.add_subparsers(dest="command", required=True, metavar="COMMAND")
    commands.add_parser("check", allow_abbrev=False, help="check every release file")
    copying = commands.add_parser("copy", allow_abbrev=False,
                                  help="make a clean copy without datasets")
    copying.add_argument("folder", help="a NEW folder outside the project")
    commands.add_parser("make", allow_abbrev=False,
                        help="maintainers only: create the checksum list")
    args = parser.parse_args(argv)
    try:
        if args.command == "make":
            text = make_text(ROOT)
            try:
                with open(ROOT / LIST, "x", encoding="utf-8") as fh:
                    fh.write(text)
            except FileExistsError:
                raise ReleaseProblem("a checksum list already exists and will not be "
                                     "replaced") from None
            print(f"Created {LIST} with {text.count(chr(10))} files.")
        problems = check()
        if problems:
            for problem in problems:
                print("PROBLEM:", problem)
            print("RESULT: FAIL: do not use or share this release")
            return 1
        print(f"Checked {len(read_list(ROOT))} files, both freezes, the 3 known "
              "checksums and the frozen model.")
        if args.command == "copy":
            print("Clean copy:", copy(ROOT, args.folder))
        print("SHA-256 of the checksum list:", list_sha256(ROOT))
        print("Compare this value with a copy saved somewhere else.")
        print("RESULT: PASS")
        return 0
    except Exception as err:
        print(f"RESULT: FAIL ({type(err).__name__}: {err})")
        return 1


if __name__ == "__main__":
    sys.exit(main())
