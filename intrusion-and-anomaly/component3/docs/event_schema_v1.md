# Component 3 Event Schema v1 (DRAFT)

**Status: draft Component 3 contract for future integration.** It is not the final event contract for the whole CIRCUIT system. The other component owners have not agreed to it, and it may change before integration.

- **Formal schema:** [`event_v1.schema.json`](../schemas/event_v1.schema.json) (JSON Schema 2020-12)
- **Schema version:** `1.0-draft`
- **Examples from real wrapper output:** [detection](../examples/detection_event.json), [input fault](../examples/input_fault_event.json), [health status](../examples/health_status_event.json)

Events are Python dictionaries that can be saved as JSON. Phase 1 does not write, log or send them.

## Three event types

| `event_type` | Extra fields | Meaning |
|---|---|---|
| `detection` | `detection`, `alert_sent_time` | A result from a frozen rule |
| `input_fault` | `fault` | A message that could not be analysed. **It is not a detection or proof of an attack.** |
| `health_status` | `health` | The wrapper's status. **It is not a detection.** |

Always check `event_type` first. Each type has different fields, and the schema rejects mixed types or extra fields.

`ProcessResult` also keeps the types separate in `detections`, `input_faults` and `health_events`. Its `events` field has all events in order.

## Fields in every event

| Field | Meaning |
|---|---|
| `schema_version` | `1.0-draft` |
| `event_type` | One of the three types above |
| `event_id` | A new random UUID4 for each event. **Use this ID to identify an event.** |
| `run_id` | A new random UUID4 for each `SafeEngine` |
| `sequence` | Starts at 1 in each run. Shows event order and gaps; **it is not an ID**. |
| `emitted_time` | When the wrapper created the event, using the computer's UTC clock |
| `model_profile` | The checked model and its limits (see below) |

### Unique IDs

`event_id` and `run_id` use Python's `uuid.uuid4()`. It uses 122 random bits from the operating system, so it does not need a counter, clock or saved file. A restart cannot repeat an ID sequence. No random ID can be guaranteed unique, but a collision is extremely unlikely. Anything that stores events should still reject duplicate IDs.

### Model profile

| Field | Meaning |
|---|---|
| `profile_id` | `road-single-vehicle-rules-v1` |
| `vehicle_specific` | Always `true` |
| `scope_note` | States that the model came from one ROAD vehicle and is not valid for others without separate training and testing |
| `rule_version` | The frozen rule version |
| `freeze_sha256` | SHA-256 of the approved freeze record |
| `model_sha256` | SHA-256 of the saved model |

The profile describes **the model, not the input**. It is the same for every input, so it does not reveal a recording's filename, label or source. Adding this profile was an explicit Phase 1 requirement. The earlier frozen plan says dataset names must not appear in live output. This draft makes one exception: it names ROAD as the **training source** so the model is not mistaken for a general vehicle model. The Component 4 owner should review this.

## Detection events

`detection` keeps all eight frozen `DetectionEvent` fields, with the same names and values:

| Field | Meaning |
|---|---|
| `event_id` | The frozen engine's event ID. It may repeat if a caller reuses `engine_id`. **Use the outer `event_id` instead.** |
| `event_time_us` | The message or rule-check time, in input microseconds. It is **not** clock time or when the alert was sent. |
| `rule_id`, `rule_version` | The rule that produced the result |
| `can_id` | CAN ID as a number; for example, `0x0D0` is `208` |
| `severity` | Fixed severity level, **not a probability** |
| `evidence` | Evidence for that rule (see below) |
| `alert_enabled` | `true` for alerts; `false` for information-only results |

`alert_sent_time` is the same as `emitted_time` when `alert_enabled` is `true`. Otherwise, it is `null`. In Phase 1, it means **the wrapper created the alert to return it to the caller**. It does not prove that another component received it.

| Rule | Status | Severity | Evidence |
|---|---|---|---|
| R1 | **Active** | `high` | `measured`: `"unknown ID"` |
| R2 | **Active** | `high` | `measured` messages, `limit`, `window_us` |
| R3 | Information-only | `medium` | `measured` gap, `limit` (both in µs), `messages` |
| R4 | Information-only | `medium` | `measured`, `limit`, `messages`, `changed_bits` (hex) |
| R5 | **Off** | – | It cannot produce events because the model has no learned DLCs, so it is not in the schema. |
| R6 | Information-only | `info` | `measured`: `0`, `window_us` |

ML is off. The schema rejects invalid combinations, such as R4 with `alert_enabled: true`. R2 can create an event every 0.1 s during one problem, so **events are not the same as incidents**. Phase 1 does not group or remove events.

## Input fault events

| Field | Meaning |
|---|---|
| `code`, `message` | Fixed fault code and explanation. See the [input policy](input_policy_v1.md). |
| `field` | The field with the problem, or `null` if the whole message is invalid |
| `observed` | A short, safe description (up to 100 characters). Payload contents are never copied. |
| `message_number` | The message's position in this run, starting at 1 and including rejected messages |
| `message_time_us` | The message's timestamp if it is a valid whole number in range; otherwise `null` |
| `last_accepted_time_us` | The last accepted timestamp, or `null` if there is none |
| `passed_to_detector` | Always `false` |
| `security_assessment` | Always `not_assessed`. It means neither "attack" nor "safe". |

## Health status events

| `status` | Reason codes | What it means |
|---|---|---|
| `active` | `NORMAL`, `TIMELINE_RESUMED` | Valid messages are being analysed. |
| `suspended` | `TIMESTAMP_JUMP`, `REPEATED_BACKWARDS_TIME` | Messages outside the current timeline are **not being analysed**. Check the time source. |
| `failed` | `DETECTOR_ERROR` | The detector may be in an incomplete state. Start a new run. |
| `stopped` | `RUN_FINISHED` | The run is complete. Start a new run to continue. |

Health events are returned when the status changes. `health()` also returns the current status at any time, without running the detector. Phase 1 has no background timer, so **it cannot report silence on its own**. `active` does not mean that messages are still arriving.

Health events also include:
- `reason_code`, `message` and `recommended_action`
- `last_accepted_time_us`
- active, information-only and disabled rules, plus `ml_enabled: false`
- counts of received, accepted and rejected messages, detector errors, detections and alerts
- a count for each fault code, including zeros

`messages_accepted + messages_rejected` equals `messages_received`, unless the detector fails while processing a message. That message is neither accepted nor rejected. `detector_errors` also counts a failure during `finish()`, which does not involve a new message. After a detector failure, results from that call are unavailable.

## What the schema cannot check

- It checks each event separately, so it cannot prove that IDs are unique or that sequences have no gaps.
- It checks date and time formats and ranges, but not every calendar date. For example, it accepts 31 February.
- It cannot check that `alert_sent_time` equals `emitted_time`, or that counts add up. Tests check both.
- [`schema_check.py`](../circuit_component3/schema_check.py) supports **only the JSON Schema features used here**. Unsupported features stop with an error instead of being ignored. It is used for tests, **not to check every live event**. Before integration, also check the schema with a full JSON Schema 2020-12 validator. Phase 1 could not do this without installing a package.
