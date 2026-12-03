"""Build Component 3 events (DRAFT contract; see docs/event_schema_v1.md).

event_type keeps three different things apart:
  detection      output from the frozen rules
  input_fault    a message that could not be analysed
  health_status  the state of this module
"""
from datetime import datetime, timezone
from typing import Mapping, Optional
from uuid import uuid4

from .validation import FAULT_MESSAGES, InputFault

SCHEMA_VERSION = "1.0-draft"


def new_id() -> str:
    """Return a random UUID4 (122 random bits from the operating system).

    It needs no counter, clock or saved state, so restarting cannot repeat a
    sequence. A collision is theoretically possible but extremely unlikely.
    """
    return str(uuid4())


def utc_now() -> str:
    """Computer clock time in UTC. It is never used for detection."""
    return datetime.now(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")


class EventBuilder:
    """Adds the same outer fields to every event in one run."""

    def __init__(self, run_id: str, profile: Mapping):
        self.run_id, self._profile, self._sequence = run_id, dict(profile), 0

    def _wrap(self, event_type: str, body: dict) -> dict:
        self._sequence += 1
        return {"schema_version": SCHEMA_VERSION, "event_type": event_type,
                "event_id": new_id(), "run_id": self.run_id,
                "sequence": self._sequence,  # shows order and gaps; it is not the ID
                "emitted_time": utc_now(), "model_profile": dict(self._profile), **body}

    def detection(self, detection: dict) -> dict:
        """Wrap a copy of all eight frozen fields, names and values unchanged."""
        event = self._wrap("detection", {"detection": detection})
        # Information-only results (R3, R4, R6) are not alerts.
        event["alert_sent_time"] = event["emitted_time"] if detection["alert_enabled"] else None
        return event

    def input_fault(self, fault: InputFault, message_number: int,
                    last_accepted_us: Optional[int]) -> dict:
        return self._wrap("input_fault", {"fault": {
            "code": fault.code, "message": FAULT_MESSAGES[fault.code],
            "field": fault.field, "observed": fault.observed,
            "message_number": message_number,
            "message_time_us": fault.message_time_us,
            "last_accepted_time_us": last_accepted_us,
            "passed_to_detector": False,
            "security_assessment": "not_assessed"}})

    def health(self, body: dict) -> dict:
        return self._wrap("health_status", {"health": body})
