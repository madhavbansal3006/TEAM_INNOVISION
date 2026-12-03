# Component 3 Input and Output v1 (DRAFT)

**Status: draft Component 3 design for future integration.** It is not final for the whole CIRCUIT system. Phase 2 does not connect to Components 1, 2 or 4, or to CAN hardware.

```text
simulator / recording / pipe / live queue / approved development log
                                  |
                    (optional speed control)
                                  v
     Pipeline --> Phase 1 SafeEngine --> frozen rules
         |
         +--> event log (JSON Lines)   saved first
         +--> on_event function        delivered second
```

Phase 1 code and its three event types are unchanged. Phase 2 adds `runtime_status`, which has [its own schema](../schemas/runtime_status_v1.schema.json) and an [example from a real run](../examples/runtime_status_event.json).

## Using it from Python

There is no CLI yet; that is Phase 3. This example saves events from made-up traffic. Run it from the project folder:

```python
import sys
sys.path.append("component3")
from circuit_component3 import SafeEngine, load_frozen_baseline
from component3_io import EventLog, IterableSource, Pipeline, simulate

baseline = load_frozen_baseline()
engine = SafeEngine(baseline)
log = EventLog("component3/output", engine.run_id)
source = IterableSource(simulate(baseline, "unknown_id"))
print(Pipeline(engine, source, "simulated", log=log).run())
```

Use each `SafeEngine`, source and `Pipeline` for **one run only**. A new run starts with no message history.

## Input sources

| Source | Use |
|---|---|
| `IterableSource` | Messages already in memory, such as simulator output |
| `FileSource` | A Component 3 JSON Lines recording |
| `PipeSource` | JSON Lines from a pipe, socket or terminal, such as standard input (macOS or Linux) |
| `QueueSource` | A limited, thread-safe queue for a future live adapter. **It has not been connected to or tested with CAN hardware.** |
| `open_development_replay()` | One of 7 approved ROAD development logs, chosen by ID |
| `PacedSource` | Adds speed control to another source |

Each source returns a message, `WAITING` or `ENDED`. Sources **never sort, repair or create messages**. When a `QueueSource` is full, it drops the **new** message, returns `False` and counts the loss. The pipeline reports lost input and marks the run as not OK. Any messages left in the queue when a run stops are also counted as lost. Unread messages in files or pipes are not counted.

### Message lines

Each line is one JSON object with exactly these fields:

```json
{"timestamp_us":0,"can_id":208,"dlc":8,"payload":"0011223344556677","frame_type":"standard"}
```

- `payload` uses hex digits. Values must follow the [input policy](input_policy_v1.md). Use `null` for `dlc` only if the source did not record it.
- Lines can have up to 4,096 bytes, not counting the newline. Extra, missing or duplicate fields are rejected. So are `NaN` and infinity.
- Each bad line becomes **one** `INVALID_MESSAGE_STRUCTURE` input fault. **Blank lines also count as bad lines.** The run summary counts each reason: `LINE_TOO_LONG`, `NOT_UTF8`, `NOT_JSON`, `DUPLICATE_FIELD`, `WRONG_FIELDS` or `BAD_PAYLOAD`.
- Reading continues with the next line. A final line without a newline is still read.

This is not a `candump` reader. The frozen ROAD reader is used only for approved development logs.

## Path safety

User-chosen paths **cannot open dataset folders**. This includes paths with `..`, symbolic links or different capital letters. On most Macs, `ROAD/x` opens `road/x`, and `realpath()` does not correct it. The checks therefore compare **folder identities** as well as names. They run before the input file is opened.

- Input files must be normal files with only one name. Files with extra hard links are refused because their other names could be in a dataset folder.
- **Files cannot be redirected to standard input** (`< file`). The shell opens the file before these checks can run. Pipes are allowed.
- Inside the project, logs can be saved **only in `component3/output/`**. They can also be saved outside the project.

**Limits:** these checks prevent mistakes but are not a security sandbox. They cannot recognise a copied dataset file, or data sent through a pipe, such as `cat file | ...`. The original dataset formats are not valid message lines, so they would produce input faults, but a converted copy could be accepted. The checks also cannot fully protect against someone who changes folders while they run.

## Replay

Development replay accepts only these fixed IDs:

| Attack type | Approved IDs |
|---|---|
| Fuzzing | `road/fuzzing_attack_1` |
| Max speedometer | `road/max_speedometer_attack_1`, `road/max_speedometer_attack_1_masquerade` |
| Reverse light off | `road/reverse_light_off_attack_1`, `road/reverse_light_off_attack_1_masquerade` |
| Reverse light on | `road/reverse_light_on_attack_1`, `road/reverse_light_on_attack_1_masquerade` |

- **All other IDs are refused before any reader or file is opened.** This includes locked, training and validation data. There is no path or unlock option.
- For approved IDs, the checked frozen reader confirms the split and the file's SHA-256. **Labels, filenames and row numbers are not passed on.** The frozen reader also removes ROAD's `FFF` placeholder messages.
- Replay stops if it finds an unexpected recording gap, instead of resetting the detector.
- Results from these logs help find software errors. They are **not new accuracy results and must not be used for tuning**.

`PacedSource(source, speed)` uses `1.0` for real time, `2.0` for twice as fast and `0.5` for half speed. Speeds from 0.01 to 1000 are allowed. Leave it out to run at full speed. **Speed never changes messages, timestamps, their order or detections.** Runtime events can differ: for example, a real-time gap can cause `NO_INPUT`.

Invalid messages are delivered immediately and do not change the schedule, so a bad timestamp cannot stop replay for hours. If processing falls behind, messages are delivered as soon as possible, and `max_lag_s` records the longest delay. Timing is approximate and depends on the operating system.

## Simulator

`simulate()` creates **repeatable, made-up traffic**. The same baseline, scenario, seed and length always give the same messages. It uses IDs, timing and constant bits from the frozen model, and **does not read datasets or use attack data**.

| Scenario | What changes | Expected result at the default 10 s length |
|---|---|---|
| `normal` | Nothing | No detections |
| `unknown_id` | 5 messages use an unknown ID | 5 R1 alerts |
| `high_rate` | One known ID sends extra messages for 3 s | R2 alerts |
| `payload_change` | One known ID's payload changes for 3 s; timing stays the same | **No detections** |

**`payload_change` is not a real masquerade attack.** It shows that R1 and R2 do not check this kind of payload change. The simulator is much simpler than real traffic, so its results **say nothing about accuracy**.

## Event logs

`EventLog` saves one event per line in files such as `<run_id>-00001.jsonl`.

| Rule | What happens |
|---|---|
| **No overwriting** | A file is created only if nothing already has that name. Existing files are never opened for writing. |
| **Access** | New files can be read and written only by their owner (`0600`). |
| **Rotation** | A new file starts when the next event does not fit. Default limit: 10,000,000 bytes per file |
| **Storage limit** | Default limit: 100,000,000 bytes per run. **Older events are never deleted.** 4,096 bytes are reserved to record that the log is full. |
| **Failed save** | The log stops, the failure is counted, and the pipeline reports it through another working output. |
| **Partial line** | The log tries to remove it. If that fails, `read_run()` finds it. |

Each line goes to the operating system straight away, so it normally survives a program crash. Files are synced when they rotate or close, **not after every event**. A power failure could still lose recent events, and macOS `fsync()` does not always force data onto the physical drive. The log does not sync the folder itself.

`read_run()` checks that file numbers, JSON and event IDs are valid, and that events belong to the same run. **It does not check events against a JSON Schema.** It returns:
- `events`: every saved event, unchanged and in order
- `complete`: `True` only if the final event is `RUN_ENDED` or `RUN_FAILED` and its saved totals match
- `truncated_tail`: `True` if it ignored an unfinished last line, for example after a crash

Other damage raises `LogCorruptError`. `complete` means that **the log is complete, not that analysis succeeded**: a complete log can end with `RUN_FAILED`. Logs have no cryptographic signature, so `read_run()` cannot detect every deliberate change.

Each raw event is kept, so one problem can create many R1 or R2 events. **Phase 2 does not group them into incidents.**

## Pipeline

The pipeline needs an event log, an `on_event` function, or both. It saves each event **before** sending it to `on_event`.

| Problem | What happens |
|---|---|
| **One output fails** | The other output reports the failure, and analysis continues. |
| **No output works** | The run stops, so alerts cannot be lost without anyone knowing. The returned summary shows the problem. |
| **The input source fails** | `SOURCE_ERROR` is emitted, and the run ends with `RUN_FAILED`. |
| **The detector fails** | Phase 1 reports a health event, and the run ends with `RUN_FAILED`. |
| **Input is missing** | `NO_INPUT` is emitted once, after 5 s by default. `INPUT_RESUMED` is emitted when input returns. |

- **Missing input:** `NO_INPUT` **does not show whether there was an attack**. It never creates messages, runs the detector or resets it. The time is measured with a clock that cannot go backwards. `no_input_after_s` can be changed; it is **a health setting, not a detection threshold**. A bad line still counts as input. Input that is already ready, such as a full-speed recording, never causes `NO_INPUT`.
- **Resuming after a long gap:** Phase 1 still applies its 60 s timestamp limit. `INPUT_RESUMED` means **input is arriving again, not that it is being analysed**. Check for a Phase 1 `suspended` health event too.
- **Stopping:** set `stop_event` to stop cleanly. The pipeline checks it at least every 0.5 s while it waits for input from the supplied live or pipe sources. A slow `on_event` function can delay stopping. Ctrl+C is passed to the caller without a final record, so the log is reported as incomplete. Phase 3 will handle Ctrl+C in the CLI.
- **Slow receivers:** `on_event` runs in the same thread as the detector, so a slow function delays analysis. A full live queue may then drop messages, and the pipeline will report it. An exception marks that output as failed. **The pipeline cannot interrupt a function that never returns.**

### Run summary

`ok` is `True` only if the run ended normally, analysis was not suspended at the end, no input loss was recorded, and every output worked. **It does not mean "no attack", or that every message was accepted.** Also check `messages_rejected`, `malformed_reasons`, `suspended_at_end` and the events.

## Runtime status events

| Code | Meaning |
|---|---|
| `RUN_STARTED`, `RUN_ENDED`, `RUN_FAILED` | The run started, ended normally or stopped because of a problem. `end_reason` gives the reason it ended. |
| `NO_INPUT`, `INPUT_RESUMED` | Input stopped or returned. `silence_ms` shows how long it had been missing. |
| `INPUT_DROPPED` | Some live input was lost. Counts are reported at most once per second, plus once at the end if needed. |
| `SOURCE_ERROR` | The input source failed. |
| `EVENT_LOG_FULL`, `EVENT_LOG_FAILED` | The log is full or failed. |
| `OUTPUT_FAILED` | The `on_event` function failed. |

- `event_id` is a random UUID4. `runtime_sequence` is separate from the `sequence` in Phase 1 events, so neither one shows false gaps.
- `input_kind` gives only the type of input (`simulated`, `recording`, `development_replay`, `stream` or `live`). **It never gives a filename, dataset name or label.** The caller chooses it, and the pipeline cannot confirm it. Always use `simulated` for made-up traffic and `development_replay` for development logs.
- `security_assessment` is always `not_assessed`.
- `counters` shows totals from **before** that event. `RUN_ENDED` is created before the log closes. If closing then fails, `EVENT_LOG_FAILED` goes to `on_event`, if it still works, and the run summary shows the problem.
