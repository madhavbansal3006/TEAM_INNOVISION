# Component 3 Input and Timestamp Policy v1 (DRAFT)

The wrapper checks every message **before** it can reach the frozen detector.

An input fault means **"this message could not be analysed"**. It does not confirm an attack, and it does not show that there was no attack.

## Input format

| `CanInput` field | Required value |
|---|---|
| `timestamp_us` | Whole microseconds, from 0 to 2⁵³ − 1 |
| `can_id` | Integer from 0 to `0x7FF` |
| `dlc` | Integer from 0 to 8, or `None` only if the source did not record it |
| `payload` | `bytes`, from 0 to 8 bytes |
| `frame_type` | `"standard"`. It has no default, so adapters cannot forget to identify extended frames. |

- **Types must match exactly.** `True` is not accepted as `1`, and subclasses and `bytearray` are rejected. Nothing is converted, shortened or repaired.
- **If the DLC is known, it must match the payload length.** `None` skips only this check. Adapters must not use it to hide a known mismatch.
- **Only classic standard data frames are supported.** Adapters must correctly identify extended, remote, error and CAN FD frames. The wrapper cannot recognise a frame with the wrong label, such as a short CAN FD frame marked `"standard"`.
- **DLC 9–15:** classic CAN can send these values with 8 data bytes. This version rejects them as `INVALID_DLC`. A future adapter must not change the value without recording that it did so.
- **ROAD placeholder `0xFFF`:** this is above the standard limit, so it becomes an input fault. Only a future ROAD-specific adapter may remove it, as the original ROAD reader did.

## Fault codes

Checks run in the order below. **Each invalid message gets one fault: the first problem found.** For example, if a message has both an invalid CAN ID and a timestamp jump, only the CAN ID fault is reported.

| Code | Cause |
|---|---|
| `INVALID_MESSAGE_STRUCTURE` | The message is not a complete `CanInput`. |
| `UNSUPPORTED_DATA_TYPE` | `frame_type`, `can_id`, `dlc` or `payload` has the wrong type. This is checked for each field in turn. |
| `UNSUPPORTED_EXTENDED_FRAME` | Extended 29-bit frame |
| `UNSUPPORTED_FRAME_TYPE` | Remote, error, CAN FD or unknown frame type |
| `NEGATIVE_CAN_ID` | CAN ID is below 0 |
| `CAN_ID_OUT_OF_RANGE` | Standard CAN ID is above `0x7FF` |
| `INVALID_DLC` | DLC is outside 0–8 |
| `PAYLOAD_TOO_LARGE` | Payload has more than 8 bytes |
| `PAYLOAD_DLC_MISMATCH` | Payload length does not match the DLC |
| `NON_FINITE_TIMESTAMP` | Timestamp is NaN or infinite |
| `INVALID_TIMESTAMP_TYPE` | Timestamp is not an integer. This includes normal floats, text and `bool`. |
| `TIMESTAMP_OUT_OF_RANGE` | Timestamp is negative or above 2⁵³ − 1 |
| `TIMESTAMP_BACKWARDS` | Timestamp is earlier than the last accepted message |
| `TIMESTAMP_JUMP` | Timestamp is more than 60 s after the last accepted message |

For every invalid message:
1. It is **not passed to the frozen detector**.
2. A separate `input_fault` event is returned, and its counter increases.
3. The detector state and last accepted time do not change.
4. The run continues, so the next message can still be analysed if it is valid.

## Timestamp policy

Timestamps must come from the input's own consistent clock. **The computer's clock is never used for detection.**

| Situation | What happens |
|---|---|
| First valid message | Its time starts the timeline. It may be 0 or a Unix time in microseconds. |
| Same time as the last accepted message | Accepted, as in the frozen detector |
| Up to **60 s** later, including exactly 60 s | Accepted |
| **More than 60 s** later | Rejected before the detector runs. If the wrapper is `active`, it becomes `suspended` and returns a health event. |
| Earlier than the last accepted message | Rejected; the last accepted time does not change |
| **10 backwards messages** with no accepted message between them | If the wrapper is `active`, it becomes `suspended` |
| A valid message fits the timeline again | Accepted. If the wrapper was `suspended`, it becomes `active` **without a reset**. |

Other faults do not count towards the 10 backwards messages or reset the count. More timestamp faults while `suspended` are still counted, but do not return another health event.

**A rejected timestamp never becomes the new reference time.** One bad time jump therefore cannot cause later correct messages to be rejected.

### Why 60 seconds?

This is an **input safety limit, not a detection threshold**. The frozen engine runs each missed 0.1 s check in a single `process()` call. On this Mac, a 60 s gap took about 4 ms and an hour took about 234 ms. A jump from 0 to a current Unix timestamp would take an estimated 33 hours. The 60 s limit keeps this work bounded while allowing short pauses. It was not chosen or tuned using attack data. These are single measurements on one Mac, so test the limit on the gateway.

Repeated gaps of just under 60 s would pass, and each could take several milliseconds. Phase 1 does not limit how often this can happen.

### If the time change is real

If the input clock really moves ahead, or traffic stops for more than 60 s, later messages may keep being rejected. The wrapper stays visibly `suspended`. **It does not analyse those messages, guess a new timeline or reset the detector.**

To continue after checking the cause, the caller must deliberately create a new `SafeEngine`. This starts a new run with a new `run_id` and **empty detector history**. The caller should keep the earlier events and record why it started a new run. This is important because silence or clock problems could be related to an attack.

### If the first timestamp is wrong

The first valid timestamp has no earlier message to check against:
- **Too late:** correct messages are rejected as backwards. After 10, the status changes to `suspended`.
- **Too early:** the first correct message may be rejected as a jump. If so, the status changes to `suspended`.

In either case, check the time source before starting a new run.

### Messages in the wrong order

Late messages are rejected. The wrapper **never sorts messages or creates missing ones**. Changing live message order could change detection results.

## Detector errors

If the frozen detector, or the step that copies its results, unexpectedly fails:
- The status becomes `failed`, with the reason `DETECTOR_ERROR`. **This is not reported as an input fault or an attack.**
- Further calls to `process()` or `finish()` raise `DetectorFailedError`, because the detector may be in an incomplete state.
- Results from the failed call are unavailable. **Do not treat this as "no detections".**

If Ctrl+C or another system-level interruption happens inside this step, the status also becomes `failed`. The interruption is passed on to the caller, so no health event is returned. The caller can still use `health()`.

## Valid messages

Each valid message reaches the frozen detector **exactly once, unchanged and in the same order**. Invalid messages do not change later results. Tests compare the wrapper with the frozen detector using the same valid messages and engine ID.

Important limits:
- The detector checks time only when a message arrives or `finish()` is called. It cannot detect complete silence while waiting, and Phase 1 has no silence timer.
- A valid message is **not necessarily safe**. The frozen rules still miss masquerade attacks (0 of 10 detected in the locked ROAD test).
