# CIRCUIT Component 3: Intrusion & Anomaly Detection

**Standalone release 1.0 (hackathon prototype)**

Component 3 reads CAN messages, checks them with frozen rules, and reports suspicious activity as JSON events. **It reports information only. It cannot send, forward, block or change CAN messages.**

> **Know these limits before you use or present it:**
> - **Masquerade attacks: 0 of 10 were detected** in the locked ROAD test. This is still unsolved.
> - **The model is for one ROAD vehicle only.** Do not treat its results for other vehicles as valid.
> - **This is a prototype, not a vehicle safety system.** It has not been tested on the gateway or with CAN hardware, and it is not connected to Components 1, 2 or 4.
> - **No alerts does not mean there was no attack.**

## What you need

- macOS or Linux. **It has been tested only on macOS with Python 3.9.6.**
- Python 3.9 or later. Check your version with `python3 --version`.
- Nothing needs to be installed. The main commands need no datasets or internet connection.

Run every command from the **project folder**, which contains `component3/`, `config/` and `src/`. Keep `-I` in each command: it stops Python from using unrelated code or settings. If the folder name has spaces, put its path in quotes when you use `cd`.

## Quick start

**1. Check that it works.** This should end with `CHECK PASSED`:

```bash
python3 -I component3/c3.py check
```

**2. Run the demo.** It needs no datasets and should end with `DEMO FINISHED`:

```bash
python3 -I component3/demo.py
```

The demo shows normal traffic, an unknown ID, a high message rate and **a change that the rules miss**. To present it, use the [demo guide](docs/demo_guide.md).

**3. Analyse made-up traffic yourself.** This should show **5 R1 alerts**:

```bash
python3 -I component3/c3.py simulate unknown_id
```

## Main commands

| Command | Use |
|---|---|
| `check` | Checks the frozen model and runs a short self-test |
| `simulate SCENARIO` | Analyses repeatable, made-up traffic: `normal`, `unknown_id`, `high_rate` or `payload_change` |
| `replay --file PATH` | Analyses a recording in Component 3's format |
| `replay --development ID` | Analyses one of 7 approved ROAD development logs (needs the ROAD files) |
| `run` | Analyses messages sent through a pipe |

To see every option, run:

```bash
python3 -I component3/c3.py --help
```

Save events to a new log, as well as showing them:

```bash
python3 -I component3/c3.py simulate high_rate --log-dir component3/output
```

Pipe made-up messages into `run`:

```bash
python3 -I component3/c3.py simulate high_rate --messages-only | python3 -I component3/c3.py run
```

Each message is one line of JSON:

```json
{"timestamp_us":0,"can_id":208,"dlc":8,"payload":"0011223344556677","frame_type":"standard"}
```

`timestamp_us` must be a whole number of microseconds, and `payload` uses hex digits. `can_id` is a normal number, so `208` means `0x0D0`. General `candump` files are **not** supported. See the [CLI guide](docs/cli_v1.md), [input and output guide](docs/input_output_v1.md) and [input policy](docs/input_policy_v1.md).

**To stop a run, press Ctrl+C once** and wait for it to finish. Press it again only if the run is stuck. The log may then be incomplete.

## Detection rules

| Rule | What it checks | Status |
|---|---|---|
| **R1** | A CAN ID that the model does not know | **On: raises alerts** |
| **R2** | Too many messages in 1 second from one of 67 frequently used IDs | **On: raises alerts** |
| R3 | Messages from one of 38 slower IDs arriving too close together | Information-only |
| R4 | Changes to payload bits that stayed constant in training | Information-only |
| R5 | Wrong message length (DLC) | Off: the model has no DLC data |
| R6 | One of the 67 frequently used IDs stops sending | Information-only |

**R3 and R4 caused too many false alarms on normal traffic.** R6 does not prove that messages are being suppressed. **ML is off** because both methods we tested failed our false-alarm check.

## Reading the results

**Standard output** contains only JSON, with one event per line. **Standard error** shows status messages and errors for people.

| `event_type` | Meaning |
|---|---|
| `detection` | A rule result. **It is an alert only if `detection.alert_enabled` is `true`.** |
| `input_fault` | A message that could not be analysed. **It does not mean "attack" or "safe".** |
| `health_status` | The detector's status. If it is `suspended`, rejected messages are **not being analysed**. |
| `runtime_status` | The status of the input, outputs and run. For example, `NO_INPUT` means that no input has arrived. |

Important fields in `detection` events:

| Field | Meaning |
|---|---|
| `event_id` (outer field) | The unique ID for this event. Use this one, **not** `detection.event_id`, which may repeat if an engine ID is reused. |
| `run_id` | The same for every event in one run, and different for each run |
| `emitted_time` | When Component 3 created the event, in UTC |
| `alert_sent_time` | When Component 3 created an alert. **It does not prove that another component received it.** It is `null` for information-only results. |
| `detection.event_time_us` | The time in the **input traffic**, not clock time |
| `detection.rule_id`, `detection.can_id` | The rule and CAN ID |
| `detection.severity` | `high`, `medium` or `info`. This is a fixed level, **not a probability**. |
| `detection.evidence` | What was measured and, when there is one, the limit |
| `model_profile` | Identifies the ROAD-only model |

One problem can create many alerts. For example, R2 can raise an alert every 0.1 seconds. **The number of alerts is not the number of attacks.**

The event formats are **drafts**. See the [event format](docs/event_schema_v1.md), [runtime status format](docs/input_output_v1.md#runtime-status-events), [JSON Schemas](schemas) and [examples](examples).

### Exit codes

**Exit codes show whether the software worked, not whether there was an attack.**

| Code | Meaning |
|---:|---|
| `0` | It worked. There may still be alerts. |
| `1` | Unexpected software problem |
| `2` | Invalid command or option |
| `3` | The frozen baseline is missing or has changed |
| `4` | The input was refused or could not be opened |
| `5` | **Incomplete. Do not treat this as "no attack".** |
| `6` | The output was refused or could not be created |
| `7` | Some messages were rejected |
| `130` / `143` | Stopped by Ctrl+C / SIGTERM |

`130` and `143` take priority over `7`, so **a stopped run may also have rejected messages**. The [CLI guide](docs/cli_v1.md#exit-codes) has the full rules. These codes are for `c3.py`. The demo, release, benchmark and verification tools return `0` only if they pass.

## Troubleshooting

| What you see | What to do |
|---|---|
| `can't open file` or `No such file or directory` | Go to the project folder, then try again. |
| `Component 3 needs Python 3.9 or later` | Install or choose a newer Python, then try again. |
| `REFUSED baseline` (code `3`) | **Do not skip this check.** A frozen file is missing or has changed. Get a new clean copy from someone you trust, then run `release.py check`. |
| `REFUSED input` (code `4`) | Check the path. Dataset files cannot be opened by path. `run` needs a pipe, not `<`. Development logs need the ROAD files. |
| `INCOMPLETE` (code `5`) | Read the error above it and the last events. **Do not treat this run as "no attack".** |
| `TIMESTAMP_JUMP` or `REPEATED_BACKWARDS_TIME` | Messages are outside the current timeline. They are rejected until a message fits it again. Check the time source. If the change is real, record the reason and start a new run. **A new run has no message history.** |
| `NO_INPUT` | Check the sender or pipe. Missing input does not prove an attack, and it does not prove that everything is safe. |
| `REFUSED output` (code `6`) | Check that standard output is open. In the project, save output only in `component3/output/`. |
| `EVENT_LOG_FULL` or `EVENT_LOG_FAILED` | Later events are not being saved. Keep the log, check the free disk space, and use a new folder for the next run. |
| `OUTPUT_FAILED` | The program reading standard output stopped or failed. Check any event log, but **still treat the run as incomplete**. |
| `WRONG_FIELDS`, `NOT_JSON` or other bad lines (code `7` unless another code has priority) | Compare your lines with the example above. Blank lines are also rejected. |

Do not edit files to fix a failed check. **Never use `>` with a project or dataset file:** the shell can erase the file before Component 3 starts.

## Safety rules

1. **Never change the frozen files**, including code, settings, models, results and checksums. New rules or settings need a new plan and new test data.
2. **Never open the locked test data**, or use development or locked results to tune the detector. `component3/` has no option to unlock data.
3. **Do not run the old research scripts** `scripts/validate_data.py`, `scripts/build_manifest.py` or `scripts/dataset_recon.py`. Some read locked data or replace saved evidence. They are included only because the freeze check covers them.
4. **Do not turn on ML or the information-only rules.** The ML models are included only so that their freeze can be checked. Component 3 does not use them.
5. **Keep datasets private.** SynCAN's licence does not allow redistribution, commercial use or use in a vehicle.
6. **Keep real CAN recordings and event logs private too.** They may reveal information about a vehicle or its use.

## Checking everything

**Check the release files.** This should end with `RESULT: PASS`:

```bash
python3 -I component3/release.py check
```

**Run all the tests for Phases 1–5.** They took about 1 minute on an Apple M5, need no datasets, and change nothing in the project. This should also end with `RESULT: PASS`:

```bash
python3 -I component3/verify_phase5.py
```

**You can also check the files without using Component 3 code.** On macOS, use:

```bash
shasum -a 256 -c component3/RELEASE_SHA256SUMS.txt
```

On Linux, use `sha256sum -c component3/RELEASE_SHA256SUMS.txt`. Every line should end with `OK`. These commands check only the listed files. `release.py check` also looks for added code files.

**The checksum list cannot protect itself.** `release.py check` shows the SHA-256 of the list. Compare it with a value that your team saved somewhere else, such as a team message. These checks find accidental changes. They cannot stop someone who can change both the files and every saved checksum.

## Sharing a clean copy

This checks the release and copies **only the listed files** to a new folder outside the project:

```bash
python3 -I component3/release.py copy ../component3-release
```

The folder must not already exist. The copy does not include datasets, `.venv-ml`, new event logs or later benchmark results. It also leaves out `reports/dataset_reconnaissance.md`, which has dataset sample rows. Keep the first benchmark results in `component3/output/benchmarks/`, because the checks need them.

> **Share this only with your team until the ROAD and Car-Hacking licences have been checked.** The model was trained on ROAD. Some code and tests also contain a few one-line ROAD and Car-Hacking examples. The release has no SynCAN training data or sample rows. Before making it public, check the dataset licences and the required citations.

## What the results show

| Test | Result | What it does not show |
|---|---|---|
| **Locked ROAD test** (one vehicle) | **12 of 12** original attacks and **0 of 10** masquerades detected | Results for other vehicles or for all attacks |
| **False alarms** in that test | **0 in about 17 minutes**. The true rate could still be up to **10.5 per hour** (95% limit, if alarms are independent and the rate is steady). | That the rate is zero, or at most 1 per hour |
| **7 development logs** | They match the saved software results, including 2 expected misses | New accuracy: these logs were already used during development |
| **ML methods** | Both failed the false-alarm check, so ML is **off** | That all ML methods would fail |
| **Speed** on one Apple M5 laptop using battery power | With made-up traffic, the slowest full file-to-log result was **about 15 times** its workload's message rate: **15.0** in the first full run and **14.8** in a second run | Gateway speed, a guaranteed minimum speed or a guaranteed maximum delay |

**Do not say "12 of 22 detected".** Each of the 10 masquerades is a changed version of one of the original attacks, so they are not separate attacks. A combined score would also hide that every masquerade was missed. The locked test was **not fully blind**, because some attack details were seen before planning. Every attack was recorded on a dynamometer (test stand), not on a road. The simulator and benchmarks do not measure accuracy.

More details: [locked test report](../reports/locked_test_road_report.md), [ML report](../reports/ml_report.md), [first benchmark results](docs/benchmark_results_v1.md) (the release does not include the second run's files) and [how the benchmarks work](docs/benchmarks_v1.md).

### Other limits

- It can miss payload changes, problems with slower IDs, and replayed or suppressed messages.
- It cannot check for missing input while it waits for a slow reader of its output. A slow reader also delays analysis.
- A future live adapter must count lost messages. If the live input queue is full, new messages are dropped.
- Saved events normally survive a program crash, but a power failure can lose recent events.
- Alerts are not grouped into incidents.

## Optional checks that need the ROAD files

This compares the 7 approved development logs with their saved results:

```bash
python3 -I component3/check_development_logs.py
```

It should end with `RESULT: PASS`. **This is a software check, not a new accuracy result.** A clean copy has no datasets, so this check fails there with a clear message. It has no option to open locked data.

## Optional speed test

The full benchmark took just under 4 minutes on an Apple M5. It saves a new report without replacing earlier ones:

```bash
python3 -I component3/benchmark.py
```

`RESULT: VALID` means that the benchmark's checks passed, **not that it was fast enough**. No speed target has been agreed. **Always test the actual gateway before making claims about its speed.**

## Before integration

Component 3 is **ready for integration planning, but it is not integrated**. First, the team must:
1. Agree on the draft event formats with the Component 4 owner. This includes the ROAD name in `model_profile`, repeated alerts and draft version names. Also check both JSON Schemas with a full JSON Schema 2020-12 validator.
2. Agree how messages will reach Component 3, including timestamps, frame types, lost messages and the 60-second time limit.
3. Agree how Component 4 will handle `input_fault`, `health_status`, `runtime_status`, missing input and incomplete runs. **It must never treat these as "no attack".**
4. Set targets for message rate, delay, memory, CAN buses and saving alerts. Then test them on the actual gateway.
5. Build and test the real CAN adapter. A different vehicle needs its own approved plan, data, model and tests.

## Files

| Path | Contents |
|---|---|
| `component3/c3.py` | Command line |
| `component3/demo.py`, `component3/release.py` | Demo and release tool |
| `component3/circuit_component3/` | Phase 1: safe core |
| `component3/component3_io/` | Phase 2: input, simulator, replay and logs |
| `component3/component3_cli/` | Phase 3: command line |
| `component3/component3_bench/`, `component3/benchmark.py` | Phase 4: benchmarks |
| `component3/docs/`, `component3/schemas/`, `component3/examples/` | Guides, formats and examples |
| `component3/tests*/`, `component3/verify_phase*.py` | Tests and checks |
| `src/`, `config/`, `scripts/`, `tests/` | **Frozen** detector, model, settings and research code |
| `ml/` | **Frozen** ML experiment, which Component 3 does not use |
| `reports/` | Saved research evidence (some files are frozen) |
