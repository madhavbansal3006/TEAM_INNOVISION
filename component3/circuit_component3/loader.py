"""Load the frozen ROAD rule baseline only after proving that it is unchanged.

Order matters:
1. Read the freeze record and compare its SHA-256 with the value fixed below.
   The original verify_freeze() cannot do this: an edited freeze record would
   agree with equally edited files.
2. Read every frozen file once and compare it with the freeze record. No frozen
   code has run at this point.
3. Run the frozen code from those same checked bytes. This never uses .pyc caches
   and never adds src/ to sys.path, so neither can replace the checked code.
4. Run the original, unchanged verify_freeze() as a second check. It also finds
   Python files added to the frozen folders.

There is deliberately no path option and no environment variable: only the
baseline in this project can be loaded. This protects against accidents and
changed files. It cannot protect against someone who can also edit this loader.
"""
import hashlib
import importlib
import importlib.abc
import importlib.util
import json
import sys
import threading
from pathlib import Path
from types import MappingProxyType
from typing import Mapping
from uuid import uuid4

EXPECTED_FREEZE_SHA256 = "e35a135602583d8e3f9dddef638b87f5f006dd73ef47045ec49e89564913f60e"
FREEZE_PATH = "config/rule_baseline_freeze.json"
MODEL_PATH = "config/rule_model_road.json"
CODE_FOLDER = "src/circuit_ids"
PROJECT_ROOT = Path(__file__).resolve().parents[2]

PROFILE_ID = "road-single-vehicle-rules-v1"
PROFILE_NOTE = ("Learned from one vehicle in the ROAD dataset. Not valid for other "
                "vehicles without separate training and testing.")

_import_lock = threading.RLock()


class BaselineError(Exception):
    """The frozen baseline could not be loaded."""


class BaselineMissingError(BaselineError):
    """A required file is missing or cannot be read."""


class BaselineIntegrityError(BaselineError):
    """A file does not match the approved frozen baseline."""


class FrozenBaseline:
    """The checked baseline. Create it only with load_frozen_baseline()."""

    __slots__ = ("CanFrame", "DetectionEvent", "_RuleEngine", "_model_bytes", "_profile")

    def __init__(self, records, alerts, rules, model_bytes: bytes, profile: dict):
        self.CanFrame = records.CanFrame
        self.DetectionEvent = alerts.DetectionEvent
        self._RuleEngine = rules.RuleEngine
        self._model_bytes = model_bytes
        self._profile = MappingProxyType(profile)

    @property
    def profile(self) -> Mapping:
        """Read-only description of the ROAD-specific model."""
        return self._profile

    def new_engine(self, engine_id: str):
        """Create a frozen RuleEngine from a fresh copy of the checked model."""
        saved = json.loads(self._model_bytes)
        return self._RuleEngine(saved["model"], saved["settings"], engine_id)


def load_frozen_baseline() -> FrozenBaseline:
    """Check and load this project's frozen baseline, or raise BaselineError."""
    return _load_from(PROJECT_ROOT)


def _read(root: Path, relative: str) -> bytes:
    try:
        return (root / relative).read_bytes()
    except FileNotFoundError:
        raise BaselineMissingError(f"Required frozen file is missing: {relative}") from None
    except OSError as err:
        raise BaselineMissingError(
            f"Required frozen file cannot be read: {relative} ({type(err).__name__})") from err


def _checked_files(root: Path) -> dict:
    """Return {relative path: bytes} after checking every frozen file."""
    record = _read(root, FREEZE_PATH)
    if hashlib.sha256(record).hexdigest() != EXPECTED_FREEZE_SHA256:
        raise BaselineIntegrityError(
            f"{FREEZE_PATH} does not match the approved freeze checksum. Nothing was loaded.")
    expected = json.loads(record)["files"]
    contents, changed = {}, []
    for relative in sorted(expected):
        contents[relative] = _read(root, relative)
        if hashlib.sha256(contents[relative]).hexdigest() != expected[relative]:
            changed.append(relative)
    if changed:
        raise BaselineIntegrityError(
            f"Frozen files have changed: {', '.join(changed)}. Nothing was loaded.")
    return contents


class _CheckedImporter(importlib.abc.MetaPathFinder, importlib.abc.Loader):
    """Import one private package using only checked source bytes."""

    def __init__(self, package: str, contents: dict):
        self.package, self.contents = package, contents

    def _path(self, fullname: str) -> str:
        name = "__init__" if fullname == self.package else fullname[len(self.package) + 1:]
        return f"{CODE_FOLDER}/{name}.py"

    def find_spec(self, fullname, path=None, target=None):
        if fullname != self.package and not fullname.startswith(self.package + "."):
            return None
        if self._path(fullname) not in self.contents:
            return None
        return importlib.util.spec_from_loader(fullname, self,
                                               is_package=fullname == self.package)

    def create_module(self, spec):
        return None  # use Python's normal module object

    def exec_module(self, module):
        path = self._path(module.__name__)
        code = compile(self.contents[path], f"<checked {path}>", "exec", dont_inherit=True)
        exec(code, module.__dict__)


def _import_checked(contents: dict, names: tuple) -> dict:
    """Import modules under a unique private name, separate from circuit_ids."""
    package = f"_component3_frozen_{uuid4().hex}"
    importer = _CheckedImporter(package, contents)
    with _import_lock:
        sys.meta_path.insert(0, importer)
        try:
            return {name: importlib.import_module(f"{package}.{name}") for name in names}
        except BaseException:
            for loaded in [m for m in sys.modules
                           if m == package or m.startswith(package + ".")]:
                del sys.modules[loaded]
            raise
        finally:
            sys.meta_path.remove(importer)


def _load_from(root: Path) -> FrozenBaseline:
    """Internal. The checksum is fixed, so no other baseline can pass. Tests use
    this with a temporary copy of the frozen files."""
    contents = _checked_files(root)
    try:
        modules = _import_checked(contents, ("records", "alerts", "rules", "freeze"))
    except Exception as err:
        raise BaselineError(f"The checked frozen code could not start "
                            f"({type(err).__name__}: {err})") from err
    try:
        modules["freeze"].verify_freeze(str(root))
    except Exception as err:
        raise BaselineIntegrityError(
            f"The original freeze check failed ({type(err).__name__}: {err})") from err

    model_bytes = contents[MODEL_PATH]
    profile = {
        "profile_id": PROFILE_ID,
        "vehicle_specific": True,
        "scope_note": PROFILE_NOTE,
        "rule_version": json.loads(model_bytes)["rule_version"],
        "freeze_sha256": EXPECTED_FREEZE_SHA256,
        "model_sha256": hashlib.sha256(model_bytes).hexdigest(),
    }
    return FrozenBaseline(modules["records"], modules["alerts"], modules["rules"],
                          model_bytes, profile)
