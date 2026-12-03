# Component 3 Command Line v1 (DRAFT)

The CLI runs the approved Phase 1 and 2 code. It **reports information only** and cannot send, forward, block or change CAN messages. It has no options to unlock data, change rules or turn on ML. **The model is for one ROAD vehicle only.**

Run commands from the project folder. You need macOS or Linux, and Python 3.9 or later. Nothing needs to be installed. The CLI has been tested only on macOS with Python 3.9.6.

```bash
python3 -I component3/c3.py check
```

## Commands

| Command | Use |
|---|---|
| `check` | Checks the frozen baseline and runs a short self-test. It needs no datasets and does not measure accuracy. |
| `simulate SCENARIO` | Analyses repeatable, made-up traffic: `normal`, `unknown_id`, `high_rate` or `payload_change`. `--seed` and `--seconds` (8–600) change the traffic. |
| `simulate SCENARIO --messages-only` | Writes the made-up **messages** without analysing them. They can be piped to `run` or saved as a recording. |
| `replay --file PATH` | Analyses a Component 3 JSON Lines recording. Dataset files are refused. |
| `replay --development ID` | Analyses one of the 7 approved ROAD development logs. See `replay --help` for their IDs. |
| `run` | Analyses messages from a **pipe** on standard input. Files cannot be redirected with `<`. **CAN hardware is not supported.** |

`simulate` and `replay` also accept `--speed`. Use `max` (the default), `1` for real time, or any value from 0.01 to 1000. Speed does not change detections.

### Examples

Analyse made-up traffic and also save the events:

```bash
python3 -I component3/c3.py simulate unknown_id --log-dir component3/output
```

Pipe made-up messages into `run`:

```bash
python3 -I component3/c3.py simulate high_rate --messages-only | python3 -I component3/c3.py run
```

In `payload_change`, R1 and R2 raise no alerts because they cannot see this kind of change. **It is not a real masquerade attack.**

## Output

| Where | What |
|---|---|
| **Standard output** | JSON only, one event per line. With `--messages-only`, it contains messages instead. `check` writes nothing here. |
| **Standard error** | Status, errors and a final summary for people. Control characters are replaced with `?`. The wording may change, so programs should use JSON and exit codes instead. |

Standard output can contain four event types: `detection`, `input_fault`, `health_status` and `runtime_status`. They use the [Phase 1](event_schema_v1.md) and [Phase 2](input_output_v1.md) formats. A detection is an alert only when `alert_enabled` is `true`.

| Option (for `simulate`, `replay` and `run`) | Use |
|---|---|
| `--log-dir FOLDER` | Also saves events to a new log file. Inside the project, only `component3/output/` is allowed. |
| `--no-events` | Saves events only to the log, not to standard output. It needs `--log-dir`. |
| `--log-limit-mb MB` | Sets the storage limit for this run's log, from 1 to 10,000 MB (default: 100). 1 MB is 1,000,000 bytes. |
| `--no-input-after SECONDS` | Reports missing input after 0.1–86,400 seconds (default: 5). **This is a health setting, not a detection threshold.** |

If one output fails, the other continues. If no output works, the run stops. With `--no-events`, status changes are saved in the log but are not shown while the CLI runs. The final summary is still shown.

A slow reader of standard output **delays analysis**. If the reader stops completely, analysis pauses too, and missing input cannot be reported until it continues. If a write to standard output fails, its last line may be incomplete, so readers should ignore a last line without a newline. An event log handles this separately (see the Phase 2 guide).

### Protected output

The CLI refuses to add events to files in datasets or protected project folders. This includes standard output and error redirected with `>>`. **With `>`, the shell may empty the file before the CLI starts, and the CLI cannot prevent that.** Never use `>` with a project or dataset file. A redirected file with extra hard links is also refused.

If standard output is closed (`>&-`), the CLI refuses to run commands that need it. Without this protection, events could be written into the wrong file. `check` and `--no-events` do not need standard output.

## Exit codes

**Exit codes describe the software, not whether there was an attack.** A run with alerts can return `0`, and a run without alerts does not mean that everything was safe.

| Code | Meaning |
|---:|---|
| `0` | The command worked. For a run, every message received was analysed, and every event was written. |
| `1` | Unexpected software problem |
| `2` | Invalid command or option |
| `3` | The frozen baseline is missing or has changed. **No messages were analysed.** |
| `4` | The input was refused or could not be opened |
| `5` | **Incomplete:** for example, analysis was suspended at the end, or input, the detector or an output failed. Also used if the self-test fails, or if writing `--messages-only` output fails. **Do not treat this as "no attack".** |
| `6` | The output was refused or could not be created. **No messages were analysed.** |
| `7` | Input ended and all events were written, but **some messages were rejected**. Check the `input_fault` events. |
| `130` | The run stopped after Ctrl+C (SIGINT) |
| `143` | The run stopped cleanly after SIGTERM |

- **If more than one code applies,** `5` is used before `130`, `143` and `7`. `130` and `143` are used before `7`, so **a stopped run may also have rejected messages**. Check the summary and events.
- **If a check stops the CLI before analysis,** it returns the code for the first problem found. Options are checked first, then standard error, standard output, the baseline, input and finally the log.
- **In a pipeline,** most shells show only the last command's exit code. In bash or zsh, use `set -o pipefail` to also detect failures in earlier commands.
- **If the operating system stops the CLI,** for example with `kill -9`, these codes do not apply. `kill -9` cannot be handled, so the log has no end record and will be reported as incomplete. The CLI cannot record other unexpected crashes either.

## Stopping a run

**Press Ctrl+C once** to stop cleanly. The CLI stops reading input, runs the detector's final checks, writes the remaining events and closes the log. If an output is working, it also records `RUN_ENDED` with the reason `stop_requested`. SIGTERM works the same way. The CLI usually checks for a stop request at least every 0.5 seconds while waiting for input. Later input is **not analysed**. In `A | B`, Ctrl+C can also stop `A`. If `B` receives its stop request before its input ends, it records `stop_requested`, not `input_ended`. If the input ends first, the log can still say `input_ended`, so **check the exit codes of both programs**.

**Press Ctrl+C a second time** if a clean stop is blocked, for example by a program that has stopped reading standard output. This stops immediately and returns `130`. **The log is then incomplete and may be missing its end record. The last line of standard output may also be incomplete.** A second SIGTERM works the same way, and also returns `130`.

During startup, before analysis begins, one Ctrl+C stops the CLI immediately and normally returns `130`. SIGTERM uses the operating system's default action. If Ctrl+C arrives before the CLI code is ready, such as while Python starts, Python may show its own error message.

## Checking all 7 development logs (optional)

**This needs the original ROAD files.** It compares the 7 approved development logs with the saved results:

```bash
python3 -I component3/check_development_logs.py
```

For every rule, it compares alert counts for each ID before and during each attack. It also compares each result and first-alert delay, the result for the attacked ID, and the message count. **Both expected misses must still be misses.** Alert counts after attacks were not saved, so they cannot be compared.

- The check uses the frozen scoring code after confirming its checksum.
- All other dataset files are blocked in this process. **Locked data and label files stay closed.**
- Saved attack times are used only **after** detection finishes, and the detector never receives them.
- It returns `0` if everything matches. Any other code means that the check failed or could not finish.

**This is a software check, not a new accuracy test.** These logs were already used during development. **Never use the results to change rules or settings.** The speedometer masquerade was detected only indirectly, through another ID.

## Checking the standalone module

This runs all the tests for Phases 1–3. It needs no datasets and does not change the project:

```bash
python3 -I component3/verify_phase3.py
```

## Other limits

- The [input policy](input_policy_v1.md) and [input and output guide](input_output_v1.md) limits still apply. This includes the 60-second timestamp limit and dropped messages in a future live queue.
- `replay --file` and `run` accept only Component 3's message format, **not general `candump` output**.
- `run` labels its input `stream`, even when `simulate` sends the messages. `replay --file` labels its input `recording`. **Neither can tell whether the messages were simulated, so keep a record of where they came from.**
- Events from this version are not grouped into incidents. One problem can create many R1 or R2 alerts.
- The locked ROAD result is still **12 of 12 original attacks and 0 of 10 masquerades detected**. The CLI does not change or improve detection.
