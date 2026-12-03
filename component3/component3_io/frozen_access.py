"""The only place where Phase 2 uses Phase 1 internals.

Keeping them here makes the link easy to review. Both functions use only bytes
that passed the Phase 1 integrity checks.
"""
import json

from circuit_component3 import loader
from circuit_component3.loader import PROJECT_ROOT, FrozenBaseline


def model_ids(baseline: FrozenBaseline) -> dict:
    """A fresh copy of the learned per-ID values, used only by the simulator."""
    if type(baseline) is not FrozenBaseline:
        raise TypeError("baseline must come from load_frozen_baseline()")
    return json.loads(baseline._model_bytes)["model"]["ids"]


def checked_split_reader():
    """Open the frozen dataset reader from checked source code."""
    contents = loader._checked_files(PROJECT_ROOT)
    modules = loader._import_checked(contents, ("reader", "freeze"))
    modules["freeze"].verify_freeze(str(PROJECT_ROOT))
    return modules["reader"].SplitData(str(PROJECT_ROOT))
