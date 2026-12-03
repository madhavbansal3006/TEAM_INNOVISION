"""Runtime status events: the state of input, output and the run itself.

They are separate from Phase 1's three event types, whose format is unchanged.
A runtime event is never a detection. Missing input does not prove an attack,
and it does not prove that there was no attack.
"""
from typing import Mapping, Optional

from circuit_component3.events import new_id, utc_now

RUNTIME_SCHEMA_VERSION = "runtime-1.0-draft"

INPUT_KINDS = ("simulated", "recording", "development_replay", "stream", "live")
END_REASONS = ("input_ended", "stop_requested", "source_error", "detector_failed",
               "no_working_output")

CODES = {
    "RUN_STARTED": "The run started.",
    "RUN_ENDED": "The run ended normally.",
    "RUN_FAILED": "The run stopped because of a problem. Its results may be incomplete.",
    "NO_INPUT": "No input has arrived for the set time. Nothing was analysed during this "
                "time. The cause is unknown.",
    "INPUT_RESUMED": "Input is arriving again. The detector was not reset.",
    "INPUT_DROPPED": "Some input was lost before it could be analysed.",
    "SOURCE_ERROR": "The input source failed. Later input was not analysed.",
    "EVENT_LOG_FULL": "The event log reached its storage limit. Later events are not saved.",
    "EVENT_LOG_FAILED": "The event log failed. At least one event may not be saved.",
    "OUTPUT_FAILED": "The event receiver failed. Later events are not sent to it.",
}
COUNTERS = ("items_received", "malformed_inputs", "input_dropped", "events_produced",
            "events_logged", "events_not_logged", "events_delivered",
            "events_not_delivered")


class RuntimeEventBuilder:
    def __init__(self, run_id: str, profile: Mapping, input_kind: str):
        self._run_id, self._profile, self._kind = run_id, dict(profile), input_kind
        self._sequence = 0

    def build(self, code: str, counters: Mapping, *, silence_ms: Optional[int] = None,
              end_reason: Optional[str] = None) -> dict:
        """Counters show totals from BEFORE this event."""
        self._sequence += 1
        return {"schema_version": RUNTIME_SCHEMA_VERSION, "event_type": "runtime_status",
                "event_id": new_id(), "run_id": self._run_id,
                # Separate from Phase 1's sequence, so neither one has false gaps.
                "runtime_sequence": self._sequence,
                "emitted_time": utc_now(), "model_profile": dict(self._profile),
                "runtime": {"code": code, "message": CODES[code], "input_kind": self._kind,
                            "security_assessment": "not_assessed",
                            "silence_ms": silence_ms, "end_reason": end_reason,
                            "counters": {name: counters[name] for name in COUNTERS}}}
