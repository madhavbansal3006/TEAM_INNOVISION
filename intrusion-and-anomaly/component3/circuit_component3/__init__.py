"""CIRCUIT Component 3 standalone module, Phase 1: safe core.

It wraps the frozen rule detector without copying or changing it. It only reads
messages and reports information. It cannot send, forward, block or change CAN
messages.

    from circuit_component3 import CanInput, SafeEngine, load_frozen_baseline

    engine = SafeEngine(load_frozen_baseline())
    result = engine.process(CanInput(0, 0x0D0, 8, bytes(8), "standard"))
"""
from .loader import (BaselineError, BaselineIntegrityError, BaselineMissingError,
                     load_frozen_baseline)
from .safe_engine import DetectorFailedError, RunClosedError, SafeEngine
from .validation import CanInput

__all__ = ["BaselineError", "BaselineIntegrityError", "BaselineMissingError", "CanInput",
           "DetectorFailedError", "RunClosedError", "SafeEngine", "load_frozen_baseline"]
