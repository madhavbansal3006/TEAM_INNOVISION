# CIRCUIT Component 3: Data Foundation

**Status:** the approved split is saved and locked. The ROAD and Car-Hacking parsers, labels and leakage checks have been built and tested. **This report covers the data stage only, before any rules existed.** The rules are described in [`rule_baseline_report.md`](rule_baseline_report.md). Original datasets are only ever opened for reading.

## 1. How it works

```text
config/split_manifest.json  (the fixed split, with a checksum lock)
            |
            v
SplitData: checks the lock, split rules and file SHA-256
            |
            +--> frames(entry_id) --> (ref, CanFrame)   detector gets ONLY CanFrame
            |
            +--> labels(entry_id) --> (ref, Label)      evaluation code only
```

| File | Purpose |
|---|---|
| [`split_manifest.json`](../config/split_manifest.json) | Lists each file, time range, purpose and SHA-256 |
| [`split_manifest.sha256`](../config/split_manifest.sha256) | Detects changes to the manifest |
| [`parsers.py`](../src/circuit_ids/parsers.py) | Strict parsers for ROAD raw, Car-Hacking CSV and Car-Hacking TXT |
| [`labels.py`](../src/circuit_ids/labels.py) | Label rules, kept separate from frames |
| [`manifest.py`](../src/circuit_ids/manifest.py) | Leakage checks |
| [`reader.py`](../src/circuit_ids/reader.py) | Checked, read-only access to the split |
| [`records.py`](../src/circuit_ids/records.py) | Shared frame, reference, label and error types |
| [`data_validation.json`](data_validation.json) | Full-data validation results |

`CanFrame` contains only `elapsed_us`, `can_id`, `dlc` and `payload`. It has **no field for a label, filename or dataset**. Use `elapsed_us` to calculate time differences, not as a model feature. For ROAD, `dlc` is `None` because the original DLC is unknown.

## 2. The locked split

| Track | Purpose | Entries | Frames* | Injected frames | Locked? |
|---|---|---:|---:|---:|---|
| **A: ROAD** | Train (normal) | 5 | 16,190,907 | 0 | No |
| | Validation (normal) | 4 | 4,298,418 | 0 | No |
| | Development (attack) | 7 | 818,575 | 10,812 | No |
| | Test (normal) | 4 | 1,996,964 | 0 | **Yes** |
| | Test (attack) | 22 | 2,243,680 | 51,735 (+2 ambiguous) | **Yes** |
| | Case study (accelerator) | 4 | 777,148 | No frame labels | **Yes** |
| **B: Car-Hacking** | Train (normal) | 1 | 692,214 | 0 | No |
| | Validation (normal) | 1 | 277,135 | 0 | No |
| | Development (attack) | 4 | 3,976,801 | 739,383 | No |
| | Test (normal): one shared tail | 1 | 891,068 | 0 | **Yes** |
| | Test (attack) | 4 | 9,020,850 | 1,592,134 | **Yes** |
| **C: SynCAN** | Train / validation / normal test / attack test | 3 / 1 / 1 / 5 | Not read yet | Not read yet | Tests only |

\* ROAD `FFF` placeholder rows are excluded. Original and masquerade logs share most frames, so **ROAD attack totals are not counts of independent examples**.

The manifest has 67 entries from 60 files. It also lists 47 excluded files and 14 excluded time ranges, each with a reason. **Every microsecond of each file used is either in the split or explicitly excluded.**

## 3. Decisions made while building this

These details were not fixed by the approved split:

1. **Time uses whole microseconds.** Values are read directly from text, so rounding cannot move a frame across a boundary. Ranges include the start but not the end.
2. **ROAD labels include both interval ends.** All 16 differences from the decoded CSVs are the **first or last injected frame** in a capture. The CSVs leave these frames out and never label an extra one. This confirms the earlier inference.
3. **Ambiguous fuzzing frames:** the two all-`FF` frames just after the stated intervals are `AMBIGUOUS` and must not be scored.
4. **Accelerator frames:** these are `UNLABELLED`, never normal. They are also locked so they cannot influence tuning.
5. **Car-Hacking guard gaps:** bursts 90 and 91 are only about 3 s apart. Each side keeps 1 s of surrounding traffic, leaving a **guard gap of about 1 s**. This is small, so tests from the same recording are not fully independent of development data. Reset all state between entries.
6. **`FFF` rows** are never passed to a detector. They still show that recording was active, so they count when finding recording gaps. Any bus-load feature will undercount traffic because these rows are missing.
7. **The shared tail** uses the copy in `DoS_dataset.csv`. The other three copies are excluded.

## 4. What stops the process

| Problem | What happens |
|---|---|
| Manifest edited after approval | `LeakageError` |
| Original and masquerade in different splits | `LeakageError` |
| Attack file, or an injected `T` frame, in normal data | `LeakageError` |
| ROAD decoded file used, including the 17 misplaced files | `LeakageError` |
| Identical files both used, or the shared tail used more than once | `LeakageError` |
| Overlapping ranges, small guard gap or unaccounted time | `LeakageError` |
| Held-out attack type, or run 2 or 3, used for development | `LeakageError` |
| Locked data opened without `allow_locked=True` | `LeakageError` |
| Dataset file changed | `DataQualityError` |
| Unexpected bad row, or time going backwards | `DataQualityError` |
| SynCAN opened before it has a parser | `NotImplementedError` |

**Limits:** these checks prevent mistakes, not deliberate bypassing. Someone could change both the manifest and its lock, open files directly, or pass `allow_locked=True`. They also cannot check future feature code for label shortcuts, scaling fitted on test data, or windows that cross a boundary. Review and test for those when features are built. Version control would make split changes visible, but this folder is not a Git repository yet.

## 5. Test results

- **Unit tests: 36 of 36 passed at this stage.** They cover good and bad rows, label edges, locked access and deliberately damaged manifests.
- **Full-data validation: 31 of 31 checks passed** on every row of every Track A and B file. Expected values come from the first scan, which uses separate parsing code, and from the reconnaissance report.

| Check | Result |
|---|---|
| File SHA-256 values | All 60 data files and the ROAD attack metadata match |
| Rows accounted for | All; the only rejected row is the known truncated line |
| Frames and labels | All line up one-to-one |
| ROAD injected frames | All 13 pairs match; 30,744 frames in the masquerade logs |
| ROAD decoded comparison | Every non-`FFF` row and ID matches in all 13 masquerade logs |
| ROAD fuzzing | 592, 352 and 115 injected frames; 2 ambiguous in total |
| Car-Hacking injected frames | Totals match in all 4 files, with 90 development and 210 test bursts each |
| Shared tail | All 4 copies match; 891,068 rows used once |

**The locked files were read for these integrity and label checks.** No features, thresholds or scores came from them. SynCAN files were hashed, but their rows were not parsed. These checks confirm that the publishers' labels were applied consistently, **not that those labels are correct**.

## 6. How to run it

Run these from the project folder. They use only Python's standard library (tested on Python 3.9.6).

Check the manifest (writes nothing if it is unchanged, and refuses to replace a different one):

```bash
python3 -I scripts/build_manifest.py .
```

Run the unit tests (under a second):

```bash
python3 -I scripts/run_tests.py
```

Validate the full data (about 1.5 minutes on a 10-core Mac; replaces `data_validation.json`):

```bash
python3 -I scripts/validate_data.py .
```

To read data in a script, add `src/` to Python's import path, as the project scripts do:

```python
from circuit_ids.reader import SplitData

data = SplitData(".")
for entry_id in data.entry_ids("A", "train"):
    for ref, frame in data.frames(entry_id):
        pass  # Give the detector only `frame`. Reset its state when
              # ref.entry_id or ref.segment_id changes.
```

A live gateway has no recorded segments. Component 3 must **not** treat live silence as a recording gap, because silence may mean messages are being suppressed.

## 7. Next step

**Update:** the plan was approved and the ROAD rules were built. See [`rule_baseline_report.md`](rule_baseline_report.md). The original next step was to build the **rule-based baseline**, starting with ROAD. Use training data to learn each ID's normal behaviour, validation data to set thresholds, and development attacks only to debug. Agree on the false-alarm target, window length and scoring rules first. Keep all locked data closed until the rules are final.
