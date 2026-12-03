# CIRCUIT Component 3: Dataset Reconnaissance

**Scope:** inspection only. No detector was built, no model was trained, nothing was extracted, and no original file was changed.
**Method:** every dataset file was read in full, line by line, in read-only mode. Statements marked *(inference)* are interpretations, not measurements.

## 1. Key findings

| # | Finding | Why it matters |
|---|---|---|
| 1 | **ROAD's decoded `ambient/` folder contains 17 attack-capture files.** They are byte-identical to the files in `signal_extractions/attacks/`. 13 contain 30,728 rows labelled as attacks; the other 4 are accelerator captures labelled 0. | Loading `ambient/*.csv` as normal data would train on attacks. Filtering on `Label == 0` would **not** remove the accelerator captures. |
| 2 | **All four Car-Hacking attack CSVs end with the same 891,068 rows** (481.6 s, no injected frames, same SHA-256). | A split by file puts identical rows in both training and test data. |
| 3 | **SynCAN contains decoded signals, not CAN payload bytes.** Its IDs are symbolic (`id1` to `id10`). | It cannot test a raw-frame detector. Treat it as a separate benchmark. |
| 4 | **ROAD raw logs have no label column.** Labels must be built from the metadata. | Labelling everything in the attack interval would mark many legitimate frames as attacks. |
| 5 | **64.1% of neighbouring ROAD frames are less than 40 µs apart**, too close for one classic CAN bus. | Frame-to-frame timing is unreliable. Use per-ID timing with tolerance, or time windows. |
| 6 | **Some attacks have shortcuts.** DoS, gear and RPM attacks each use one fixed payload, and DoS uses only ID `0000`. | Very high scores may only show that a model memorised one value. |
| 7 | **No dataset provides a dedicated DLC attack test.** ROAD payloads are always 8 bytes, every Car-Hacking injected frame has DLC 8, and SynCAN has no DLC. | A DLC rule needs small, clearly labelled synthetic unit tests. |

**Recommendation:** use **ROAD raw logs** as the main dataset, **Car-Hacking** for a separate rule-based test track, and **SynCAN** as an optional signal-level benchmark. Never merge their rows into one training table.

## 2. Dataset inventory

There are **no ZIP or other archives**. This was checked by file signature (ZIP, gzip, 7z and RAR), not just by extension. Everything is already unpacked, so **no extraction is needed**. There are no symbolic links.

| Dataset | Folder | Files | Size (bytes) | Size | Contents |
|---|---|---:|---:|---:|---|
| Car-Hacking | `9) Car-Hacking Dataset/` | 6 | 1,033,225,377 | 1.03 GB | 4 attack CSVs, 1 normal TXT, 1 duplicate TXT |
| SynCAN | `SynCAN-master/` | 12 | 2,063,784,819 | 2.06 GB | 4 training CSVs, 6 test CSVs, README, licence |
| ROAD | `road/` | 98 | 3,116,122,001 | 3.12 GB | See below |
| **Total** | | **116** | **6,213,132,197** | **6.21 GB (5.79 GiB)** | 116,867,563 data rows, **including duplicates** |

macOS `.DS_Store` files are excluded because they are not data.

**The 98 ROAD files:**

| Part | Contents |
|---|---|
| `ambient/` | 12 raw logs (24,149,519 frames, 10,727.3 s or about 2.98 h) + 1 JSON |
| `attacks/` | 33 raw logs (4,095,020 frames) + 1 JSON |
| `signal_extractions/ambient/` | 12 genuine ambient CSVs + **17 misplaced attack copies** + 1 JSON |
| `signal_extractions/attacks/` | 17 CSVs + 1 JSON |
| Other | 1 DBC, 1 README, 1 summary CSV |

Every file is listed in [Appendix A](#appendix-a-file-inventory) and [`dataset_inventory.csv`](dataset_inventory.csv).

## 3. Schemas at a glance

| | Car-Hacking CSV | Car-Hacking TXT | SynCAN CSV | ROAD raw log | ROAD decoded CSV |
|---|---|---|---|---|---|
| **Header** | No | No | Only `train_1` and the 6 tests | No | Yes |
| **Timestamp** | Unix seconds | Unix seconds | Milliseconds | Seconds, artificial start date | Seconds since capture start |
| **CAN ID** | 4-digit hex (`0316`) | 4-digit hex | Symbolic (`id5`) | 3-digit hex (`6E0`) | **Decimal** (`1760` = `0x6E0`) |
| **Payload** | One hex byte per column | Hex bytes separated by spaces | **None** (1–4 signals, 0–1) | 16 hex characters | **None** (up to 22 signals) |
| **DLC** | Yes: 2, 5, 6 or 8 | Yes: 2, 5 or 8 | No | Not stored; always 8 bytes | No |
| **Label** | Last field, `R` or `T` | None (normal by file) | `0` or `1` | None; use metadata | `0` or `1` |
| **Row length** | **Varies with DLC** | Varies with DLC | **Varies with ID** | Fixed | Fixed (25 columns) |

Timestamps exist in every traffic file and never go backwards.

## 4. Car-Hacking dataset

### 4.1 Columns

**Attack CSVs:** `timestamp, can_id, dlc, byte_0 … byte_(dlc-1), flag`

| Field | Meaning |
|---|---|
| `timestamp` | Unix time in seconds, with microsecond digits |
| `can_id` | Hexadecimal text |
| `dlc` | Number of payload bytes |
| `byte_n` | Payload byte in hexadecimal; exactly `dlc` of these |
| `flag` | `T` = injected frame, `R` = regular frame |

This folder has no README. The flag meaning follows the dataset's usual convention and fits the data: for example, ID `0000` appears only on `T` rows in the DoS file. Confirm it on the publisher's page and cite that source. The local files do not state the vehicle or licence either.

**Normal TXT:** `Timestamp: <t>  ID: <hex>  000  DLC: <n>  <bytes…>`. The local files do not explain the `000` field, so it should be parsed but not used as a feature.

### 4.2 Sample records

```text
# DoS_dataset.csv
1478198376.389427,0316,8,05,21,68,09,21,21,00,6f,R
1478198377.185137,0000,8,00,00,00,00,00,00,00,00,T

# Fuzzy_dataset.csv (first row has DLC 5, so its flag is in an earlier column)
1478195721.905736,02b0,5,ff,7f,00,05,49,R
1478195722.775132,00df,8,8c,ab,f2,26,7a,29,1a,0c,T

# gear_dataset.csv
1478193190.056566,0140,8,00,00,00,00,10,29,2a,24,R
1478193191.268206,043f,8,01,45,60,ff,6b,00,00,00,T

# RPM_dataset.csv
1478191030.045114,0316,8,05,22,68,09,22,20,00,75,R
1478191030.966732,0316,8,45,29,24,ff,29,24,00,ff,T

# normal_run_data.txt (the second line is the truncated end of the file)
Timestamp: 1479121434.850202        ID: 0350    000    DLC: 8    05 28 84 66 6d 00 00 a2
Timestamp: 1479121941.287013
```

### 4.3 Labels

Labels are **per frame**. Each attack file has two sections, separated by a gap:

| File | Attack section | Rows | `T` rows (share of section) | Injection bursts* | Then: shared tail |
|---|---:|---:|---:|---:|---|
| DoS | 2,328.7 s | 2,774,703 | 587,521 (21.2%) | 300 | 891,068 `R` rows |
| Fuzzy | 2,466.0 s | 2,947,792 | 491,847 (16.7%) | 300 | same rows |
| Gear | 1,949.2 s | 3,552,074 | 597,252 (16.8%) | 300 | same rows |
| RPM | 1,952.4 s | 3,730,634 | 654,897 (17.6%) | 300 | same rows |

\* A new burst starts after more than 1 s without a `T` frame.

| Attack | Injected IDs | Distinct injected payloads | Easy shortcut |
|---|---|---:|---|
| DoS | `0000` only | 1 | The ID never appears in normal traffic |
| Fuzzy | All 2,048 11-bit IDs | 491,847 (all unique) | Only 6,681 injected frames (1.36%) use an ID seen in the normal log |
| Gear | `043f` only | 1 | Fixed payload on a legitimate ID |
| RPM | `0316` only | 1 | Fixed payload on a legitimate ID |

### 4.4 Data quality issues

- **Shared tail:** the last 481.639 s is byte-identical in all four attack CSVs. No other complete frame (timestamp + ID + DLC + payload) is shared by any two of them, and none is repeated within a file.
- **False timeline:** gaps before the tail range from 22.4 s (DoS) to 7,744.9 s (RPM). Never compute timing across them.
- **Truncated normal log:** it has 988,871 valid frames (506.4 s) and one incomplete last line. Its size is an exact multiple of 4,096 bytes, which suggests an interrupted write or copy *(inference)*. The amount of missing data is unknown.
- **Duplicate normal log:** the copy in `normal_run_data/` is byte-identical.
- **Recording differences:** the normal log is from 14 Nov 2016 and the attack logs are from 3 Nov 2016 (UTC, from their timestamps). ID `02b0` is in the normal log and Fuzzy `R` rows, but missing from DoS, gear and RPM `R` rows. A "missing ID" rule could therefore detect a **recording difference** instead of an attack.
- **Unexpected `R` rows:** Fuzzy has 544 `R` rows across 11 IDs not found in the normal log. Two of these IDs, `07e8` and `07e9`, are standard OBD-II response IDs, so some rows may be ECU replies to fuzzed requests *(inference)*. Mislabelling is also possible. Keep the original labels and report these rows separately.
- **`R` does not mean unaffected:** `R` frames recorded during an attack may still show its effects. Do not train on them as clean traffic.

## 5. SynCAN dataset

### 5.1 Columns

**Actual order:** `Label, Time, ID, Signal1 … Signal4`
**README order:** `Label, ID, Time, …`, which is **wrong for these files**

| Field | Meaning |
|---|---|
| `Label` | `0` = normal, `1` = inside an attack window |
| `Time` | Milliseconds |
| `ID` | `id1` to `id10` (not real CAN IDs) |
| `SignalN` | Decoded value between 0 and 1. The meaning depends on the ID. |

Signals per ID, `id1` to `id10`: **2, 3, 2, 1, 2, 2, 2, 1, 1, 4**. Every row matches this.

### 5.2 Sample records

```text
# train_1.csv (signal columns are named Signal1, not Signal1_of_ID as in the tests)
Label,Time,ID,Signal1,Signal2,Signal3,Signal4
0,2088.41338746,id5,0.0,0.9586862512831164

# train_2.csv (no header: the first line is data)
0,15528184.1911,id8,0.17923976732971159

# test_continuous.csv
Label,Time,ID,Signal1_of_ID,Signal2_of_ID,Signal3_of_ID,Signal4_of_ID
0,63006572.0314,id1,0.3365969165117973,0.75
1,63045581.8579,id5,0.0890224293113,0.9993689406052845
```

`train_3` and `train_4` use the `train_2` layout. The other tests use the `test_continuous` layout.

### 5.3 Labels

Labels are **per time window**. During an attack, **all 10 IDs** are labelled 1, even though only one signal or ID is attacked. The files do not identify the target.

| File | Rows | Rows labelled 1 | Segments | Segment length: min / median / max |
|---|---:|---:|---:|---|
| `train_1` to `train_4` | 29,669,726 | 0 | 0 | n/a |
| `test_normal` | 2,150,052 | 0 | 0 | n/a |
| `test_continuous` | 2,150,052 | 287,316 (13.4%) | 96 | 4.2 / 6.3 / 8.3 s |
| `test_plateau` | 2,150,052 | 350,908 (16.3%) | 116 | 4.2 / 6.6 / 8.3 s |
| `test_playback` | 2,150,052 | 283,210 (13.2%) | 93 | 4.2 / 6.4 / 8.3 s |
| `test_suppress` | 2,112,647 | 343,106 (16.2%) | 122 | 4.3 / 6.7 / 8.3 s |
| `test_flooding` | 2,575,803 | 779,224 (30.3%) | 118 | 4.3 / 6.2 / 8.4 s |

### 5.4 Data quality issues

- **Missing headers:** a default CSV reader would lose the first row of `train_2` to `train_4`, and combining the files would misalign columns. Provide fixed column names and skip a header only where it exists.
- **Empty signals:** missing trailing signals mean "this ID has no such signal", not zero. Filling them with 0 creates false readings.
- **Continuous timeline:** the recording order is `train_1` to `train_4`, then continuous, plateau, playback, suppress, flooding, normal. Neighbouring files are at most 9.2 ms apart, except for a 900.1 s gap between `train_4` and the tests. Never let a window cross a file boundary.
- **Synthetic timing:** some frames are less than 40 µs apart and some share a timestamp, so this does not model real bus timing.
- **Licence:** non-commercial use only, citation required, no redistribution, and **no field use, including models based on the data**. Keep SynCAN out of public repositories and shipped CIRCUIT models. Also review the sample rows in this report before making it public.

## 6. ROAD dataset

ROAD was recorded on **one vehicle**, and its README says all attacks were physically verified. It comes in two forms: raw frames and decoded signals. **These are the same recordings, not independent datasets.**

### 6.1 Columns

**Raw log:** `(timestamp) channel ID#PAYLOAD`. The channel is always `can0`, and the payload is always 16 hex characters (8 bytes).

**Decoded CSV:** `Label, Time, ID, Signal_1_of_ID … Signal_22_of_ID`. The README lists `Label, ID, Time`, which is **wrong for these files**. Empty cells mean the ID does not have that signal.

**`attacks/capture_metadata.json`** (actual key names; the README uses different names for some):

| Key | Meaning |
|---|---|
| `injection_id` | Target ID, `"XXX"` for fuzzing, or `null` for accelerator captures |
| `injection_data_str` | Injected bytes; `X` = any hex digit |
| `injection_interval` | Start and end, in seconds since the capture started |
| `modified` | `true` for masquerade versions |
| `on_dyno` | Whether the capture was recorded on a dynamometer |

**`anonymized.dbc`:** 105 message and 664 signal definitions, with anonymised names. ROAD's signals were reverse-engineered with CAN-D, so they are not manufacturer specifications.

### 6.2 Sample records

```text
# ambient/ambient_dyno_reverse.log
(1080000000.000000) can0 00E#2052D60208097550
(1080000000.001017) can0 0D7#0000020080000000

# attacks/fuzzing_attack_1.log (normal, then injected)
(1000000000.000000) can0 20E#4E2003A0C63F8FFF
(1000000004.622975) can0 48D#FFFFFFFFFFFFFFFF

# attacks/correlated_signal_attack_1.log (normal, then injected)
(1030000000.000000) can0 354#200A000000027480
(1030000009.191851) can0 6E0#595945450000FFFF

# signal_extractions/attacks/correlated_signal_attack_1_masquerade.csv (empty trailing cells omitted)
0,0.0,852,32808,0.0,78.0,9.0
1,9.191851019859314,1760,6489,1349.0,0.0,16383.0
```

### 6.3 Attack captures

| Attack type | Original logs | Masquerade logs | Target ID | Injected data |
|---|---:|---:|---|---|
| Correlated signal | 3 | 3 | `6E0` | `595945450000FFFF` |
| Max speedometer | 3 | 3 | `0D0` | `XXXXXXXXXXFFXXXX` |
| Reverse light off | 3 | 3 | `0D0` | `XXXX04XXXXXXXXXX` |
| Reverse light on | 3 | 3 | `0D0` | `XXXX0CXXXXXXXXXX` |
| Max engine coolant temperature | 1 | 1 | `4E7` | `XXXXXXXXXXFFXXXX` |
| Fuzzing | 3 | 0 | Many | `FFFFFFFFFFFFFFFF` |
| Accelerator (drive ×2, reverse ×2) | 4 | 0 | None | None: the vehicle was already compromised |

- **Original versions** contain both legitimate and injected frames for the target ID, so its message rate roughly doubles.
- **Masquerade versions** have the conflicting legitimate frames removed. All 13 are **exact subsets** of their originals, and only target-ID frames were removed. The rate increase is therefore mostly gone, and detection must rely more on **payload content and context**.

### 6.4 How to label the raw logs

For the 26 targeted-injection logs (13 originals and 13 masquerades), label a frame as injected only when **all three** conditions are true:

> its elapsed time is inside `injection_interval` **AND** its ID matches `injection_id` **AND** its payload matches `injection_data_str`

- **Time alone is not enough.** In `max_speedometer_attack_1`, the interval contains 61,372 frames, but only 2,445 match all three conditions.
- **Time and ID are not enough for original logs.** In the same file, 4,889 frames match both. The other 2,444 are exactly the frames removed from the masquerade version.
- **ID and payload are not enough.** Legitimate frames can match the pattern outside the interval, including 788 in `reverse_light_off_attack_3`.

The rule selects **the same number of frames in all 13 original/masquerade pairs**: 30,744 in the masquerade logs. The decoded CSVs mark 30,728. The 16-frame difference comes from 10 captures, each differing by 1–2 frames. **Confirmed later:** all 16 are the first or last injected frame in a capture, and the decoded CSVs leave them out. Our labels include both interval ends (see [`data_foundation.md`](data_foundation.md)).

**Fuzzing:** use time + an all-`FF` payload, with any ID. This selects 592, 352 and 115 frames, each with a different ID.
- The README says all IDs are injected at least once. **Matching frames do not show this**, so do not assume full ID coverage.
- In runs 2 and 3, one all-`FF` frame appears about 5 ms after the stated end. Mark both frames **ambiguous** and exclude them from scoring. Do not stretch the interval to fit them.
- Using the all-`FF` payload as a detection feature would make the result circular.

**Accelerator:** these captures have no injected frames or intervals, and every decoded label is 0. They are **not normal data**. Use them only for capture-level case studies, and leave them out of frame-level metrics.

### 6.5 Data quality issues

- **Misplaced attack files:** 17 files (150,480,427 bytes; 2,248,426 rows) are in the decoded `ambient/` folder. Load files from an explicit **allow-list**, never with `*.csv`. The raw `ambient/` folder is not affected.
- **Placeholder ID `FFF`:** it exceeds the 11-bit maximum (`7FF`). It appears in every raw log: 1,784,565 frames in total, 6.3% of all frames, all with a zero payload. It is missing from the decoded CSVs. The README does not explain it, but it is probably an anonymisation placeholder *(inference)*. Exclude it from modelling **and** from invalid-ID alerts. Otherwise, that rule would fire constantly on normal traffic. Record the exclusion, because it also changes bus-load features.
- **Unrealistic frame spacing:** 64.1% of neighbouring raw frames are under 40 µs apart (61.9–66.7% per file). Even at 1 Mbit/s, a minimum-length classic CAN frame takes at least 44 µs. Likely causes are batched timestamps or merged buses *(inference)*. Do not use frame-to-frame gaps.
- **Per-ID timing is useful but noisy:** in `ambient_dyno_drive_basic_short`, the busiest real IDs have a median period of about 10 ms.

  | ID | 1st percentile | Median | 99th percentile |
  |---|---:|---:|---:|
  | `00E` | 9.0 ms | 10.0 ms | 11.0 ms |
  | `125` | 8.3 ms | 10.0 ms | 11.7 ms |
  | `6E0` | 5.5 ms | 10.0 ms | 14.5 ms |

  Learn timing limits **for each ID**. One fixed limit will not work well.
- **Recording gaps:** four ambient captures have gaps over 1 s. Reset all timing state at each gap, or a missing-message rule will raise false alarms.

  | Capture | Gaps |
  |---|---:|
  | `highway_street_driving_long` | 11 |
  | `exercise_all_bits` | 4 |
  | `drive_benign_anomaly` | 2 |
  | `idle_radio_infotainment` | 1 |

- **Artificial dates:** the 45 raw logs share only 33 start times, so dates cannot establish real order. They can still hint at a capture's identity. Use elapsed time for calculations only, not as a feature.
- **ID sets:** all 12 ambient captures have the same 106 IDs (105 real IDs + `FFF`). ID `671` is missing from `fuzzing_attack_3` and both versions of `correlated_signal_attack_3`. All three are under 17 s long, so a rare ID could simply not have appeared *(inference)*.
- **Test conditions:** every attack was recorded on a dynamometer. Only 2 of the 12 ambient captures are from real roads. Report dynamometer and road false alarms separately.

## 7. Recommended uses

| Dataset | Normal training | Rule testing | ML anomaly detection | Attack validation |
|---|---|---|---|---|
| **ROAD raw** | ✅ **Main source**: approved ambient captures | ✅ Rate, unknown ID, payload | ✅ **Main source** | ✅ **Main source**, including masquerades |
| **ROAD decoded** | ⚠️ Optional, 12 genuine files only | ⚠️ Signal rules only | ⚠️ Optional separate experiment | ⚠️ Masquerade and accelerator captures only; same recordings as raw |
| **Car-Hacking** | ⚠️ Limited: 506 s normal log | ✅ **Best fit**: DoS, unknown ID, fixed-payload spoofing | ⚠️ Secondary; shortcuts are likely | ✅ Separate results by attack type |
| **SynCAN** | ✅ Its own signal model only | ⚠️ Signal, missing-message and flooding rules | ✅ Optional separate benchmark | ✅ Window-level results only |

**Rule coverage:**

| Rule | Suitable test data | Main caution |
|---|---|---|
| Flooding or high rate | Car-Hacking DoS, SynCAN flooding, ROAD originals | Learn limits for each ID |
| Unknown ID | Car-Hacking DoS and Fuzzy, ROAD fuzzing | Learn known IDs from training data only; handle `FFF` |
| Missing message | SynCAN suppress | Reset at gaps; Car-Hacking `02b0` differs between recordings |
| Wrong DLC | Limited: Car-Hacking Fuzzy frames using a normal non-8-byte ID | Add synthetic unit tests |
| Payload or signal content | ROAD masquerades, SynCAN plateau, continuous and playback | Do not hard-code known attack payloads |

## 8. Data leakage risks

**Data leakage** means a model gets information during training that it would not have in real use. It is like seeing the exam answers first: the score looks excellent but does not show real ability.

| # | Risk | What could go wrong | Prevention |
|---|---|---|---|
| 1 | Misplaced ROAD files | Attacks are learned as normal | Allow-list; fail if a normal-data filename contains `attack` |
| 2 | Shared Car-Hacking tail | The same 891,068 rows are in training and test data | Use one copy, in one split |
| 3 | ROAD original/masquerade pairs | Nearly identical captures are split apart | Keep each pair in one split |
| 4 | ROAD raw and decoded versions | The same drive is counted as two independent tests | Assign the split by **base capture** in both forms |
| 5 | Random row or window splits | Near-identical neighbouring frames are in both sets | Split by **capture** first, then create windows |
| 6 | Windows crossing boundaries | One window mixes two files or splits | Reset state at files, gaps and splits; leave a guard gap |
| 7 | Preprocessing on all data | Scaling, ID lists or limits learn from test data | Fit everything on **training data only** |
| 8 | Tuning on test data | The final result is too optimistic | Set thresholds on validation data; run the locked test once |
| 9 | Identity clues | The model recognises the file or date | Never use filename, dataset, date or elapsed time as features |
| 10 | Attack clues | The model memorises `0000`, a fixed payload or all `FF` | Do not turn label rules into features; test on unseen attack types |
| 11 | Mixing datasets | The model learns "which car" instead of "attack or normal" | Use separate baselines, models and results |
| 12 | Using future data | Offline features use frames a live gateway would not have yet | Use current and past frames only |

**Hidden-overlap check:** sampled fingerprints of 32 consecutive frames (IDs and payloads, without time) were compared across all 45 ROAD raw logs. The only matches were the 13 known original/masquerade pairs. This is good evidence against large hidden copies, but not proof: short or edited overlaps could be missed.

## 9. Preprocessing recommendations

Keep the originals read-only. Write any processed data to a new folder, such as `data/processed/`.

**For every dataset**
1. Load files from an allow-list with their expected SHA-256 values. The values are in `dataset_recon_stats.json`.
2. Use a separate, tested parser for each format. Count and report rejected rows; never drop them silently.
3. For ROAD raw and Car-Hacking, use one **frame format**: `source, capture_id, segment_id, elapsed_s, can_id (integer), dlc, payload (bytes)`.
   - `source`, `capture_id` and `segment_id` are for tracking only, never model features.
   - **Store labels separately** so the detector cannot read them.
4. Keep SynCAN and ROAD decoded data in a separate **signal format**. Do not invent payload bytes for them.
5. Start a new `segment_id` at each file boundary and recording gap. Use 1 s as a starting point and review it on training data. During a live attack, silence can be evidence of message suppression, so **do not copy this offline gap rule into the live detector**.
6. Process files in chunks, because the full data will not fit comfortably in memory. Consider a columnar format such as Parquet later; it is not needed now.

**For each dataset**

| Dataset | Required steps |
|---|---|
| Car-Hacking | Read `dlc` first, then exactly that many bytes, then the flag. Reject the one truncated TXT line. Ignore the duplicate TXT. Split at the long gap and keep one copy of the tail. |
| SynCAN | Use fixed column names in the **actual** order. Handle the missing headers. Convert ms to s. Keep unused signals empty. |
| ROAD raw | Convert hex IDs to integers. Derive labels from the metadata. Flag and exclude `FFF`. Record DLC as **unknown**: 8 bytes are stored, but the original DLC is not. |
| ROAD decoded | Use only the 12 genuine ambient files, plus the copies in `attacks/`. Read IDs as decimal. Do not treat accelerator label 0 as normal. |

## 10. Recommended dataset strategy for CIRCUIT

### Track A: ROAD raw (main evaluation)

Proposed split, to be **fixed before any model is trained**:

| Split | Captures | Purpose |
|---|---|---|
| **Train (normal)** | `basic_long`, `extended_long`, `idle_radio_infotainment`, `exercise_all_bits`, and `highway_street_driving_long` from 813 s onward | Learn normal behaviour |
| **Validation (normal)** | `basic_short`, `extended_short`, `drive_radio_infotainment`, and `highway_street_driving_long` from 0 to 753 s | Set thresholds and the false-alarm target |
| **Locked test (normal)** | `benign_anomaly`, `winter`, `reverse`, `highway_street_driving_diagnostics` | Measure false alarms in unfamiliar conditions |
| **Development (attack)** | Run 1 of fuzzing, max speedometer, reverse light off and reverse light on, plus masquerades | Debug rules and check the pipeline |
| **Locked test (attack)** | Runs 2 and 3 of those types, plus **every** correlated-signal and coolant capture, with masquerades | Final detection results |
| **Case study only** | 4 accelerator captures | Describe behaviour; no frame-level score |

- **Why split the long road drive?** Only two normal captures are from real roads, and one is needed for the locked test. This lets the threshold use some road data. The start is used for validation because recorded gaps begin at about 3,439 s. Discard 753–813 s as a 60 s guard gap. This is weaker than using a separate capture, so report that limitation.
- **Why lock two whole attack types?** Runs 1–3 of an attack use the same vehicle and injection pattern, so they are not fully independent. Correlated-signal and coolant attacks are a better test of unseen attacks. There is only one coolant base capture, so report it separately and do not draw broad conclusions from it.
- **Keep the lock:** this inspection viewed sample rows, metadata and summary counts from the whole dataset. Do not use them to choose features or thresholds for the locked attacks.

### Track B: Car-Hacking (separate rule tests)

| Data | Use |
|---|---|
| First 70% of the normal log, by time | Learn known IDs, DLCs and timing |
| Last 30%, after a 10 s guard gap | Set thresholds |
| **One** copy of the shared tail | Test false alarms on a different recording day |
| Attack sections: first 30% of bursts | Development |
| Attack sections: the rest, after a guard gap | Locked test |

Place guard gaps between bursts and drop any window that crosses a split. **Measured later:** bursts 90 and 91 are only about 3 s apart. Keeping 1 s of context on each side leaves a guard gap of about 1 s, so the two sides are not fully independent. **Do not train on `R` frames from attack sections.** Report each attack separately, and show `02b0` alerts separately because of the recording difference. The normal log is only 8.4 minutes long, so it supports limited conclusions.

### Track C: SynCAN (optional signal benchmark)

Train on `train_1` to `train_3`, discarding the last 60 s of `train_3`. Set thresholds on `train_4`. Keep all six tests locked, including `test_normal`. Start this only after Tracks A and B work, and follow the licence limits.

### How to measure results

- **Main results:** precision, recall, false alarms per hour on normal traffic, detection delay, and the share of attack events detected.
- Show results **by attack type**, with ROAD originals and masquerades separate. Do not hide weak results in one average.
- Do not use accuracy as the main result. For example, 86.6% of `test_continuous` rows are labelled 0, so a detector that never raises an alert would score 86.6%.
- Match the scoring to the labels: frames or windows for ROAD and Car-Hacking, windows or events for SynCAN. Define when a window counts as an attack before testing. **Do not use point adjustment as the main result**: it counts a whole attack as detected after one alert, which can greatly inflate scores.
- Compare simple rules, a simple ML model, and both combined. Keep ML only if it adds clear value on held-out data.

### Component boundary

Component 3 only **reads** frames and **produces** detection events, alerts, features and risk information for Component 4. It must have no function that sends, forwards, blocks or changes CAN messages. Labels and attack metadata must never be inputs to the live detector. Dataset results alone do not show that the system is ready for use in a vehicle.

## 11. Limits of this inspection

- File structure and the measurements above cover every row. This was **not** a check that every physical signal value is plausible.
- There is no independent way to confirm the publishers' labels.
- The files were not compared with official checksums. The SHA-256 values identify these local copies but do not prove they are original or complete.
- Only SynCAN includes licence terms locally. Check the ROAD and Car-Hacking terms with their publishers before sharing data, samples or models.

## 12. How to reproduce this report

These scripts use only Python's standard library, so there is nothing to install. Run them from the project folder. `-I` runs Python in isolated mode, so it will not import code from the dataset folders.

**Step 1: measure the data.** This reads all 6.21 GB without changing it. It took about 1 minute on a 10-core Mac with 16 GB of memory.

```bash
python3 -I scripts/dataset_recon.py . reports/dataset_recon_stats.json
```

**Step 2: rebuild the CSV.** This also prints the Appendix A table.

```bash
python3 -I scripts/build_inventory.py reports/dataset_recon_stats.json reports/dataset_inventory.csv
```

This report's text and sample rows were written by hand from the measurements and source files. The DBC counts, archive check and file-size check used separate read-only commands. The scripts do not regenerate the report text.

**In the CSV:** `filename` is the path from the project folder, `file_size` is in bytes, and `n/a` means the file is not traffic data. For `label_available`, `partial` means there is no usable label on each row: the label applies to the whole file or must come from metadata. Details are in `notes`.

## 13. Recommended next step

**Update: the split was approved and steps 1–4 are complete.** See [`data_foundation.md`](data_foundation.md). The original plan was:

1. Save the approved split as a manifest listing each file, time range, purpose and SHA-256 value.
2. Build and test read-only parsers for **ROAD raw** and **Car-Hacking**.
3. Build and test the ROAD labels against the counts in Section 6.4.
4. Add automatic checks that stop the process if leakage is found.

The next step is the **rule-based baseline**, then ML. No archive needs extracting for any of these steps.

## Appendix A: File inventory

Generated by `scripts/build_inventory.py`. Rows exclude headers and the one truncated line in each copy of the Car-Hacking normal log. Span is last timestamp minus first, **including recording gaps**.

| File | Size (bytes) | Data rows | Span (s) |
|---|---:|---:|---:|
| `9) Car-Hacking Dataset/DoS_dataset.csv` | 190,058,708 | 3,665,771 | 2,832.7 |
| `9) Car-Hacking Dataset/Fuzzy_dataset.csv` | 198,520,767 | 3,838,860 | 5,487.2 |
| `9) Car-Hacking Dataset/RPM_dataset.csv` | 239,581,936 | 4,621,702 | 10,179.0 |
| `9) Car-Hacking Dataset/gear_dataset.csv` | 230,320,414 | 4,443,142 | 8,019.0 |
| `9) Car-Hacking Dataset/normal_run_data.txt` | 87,371,776 | 988,871 | 506.4 |
| `9) Car-Hacking Dataset/normal_run_data/normal_run_data.txt` | 87,371,776 | 988,871 | 506.4 |
| `SynCAN-master/License terms.txt` | 1,716 | n/a | n/a |
| `SynCAN-master/README.md` | 4,189 | n/a | n/a |
| `SynCAN-master/test_continuous.csv` | 103,312,862 | 2,150,052 | 4,500.5 |
| `SynCAN-master/test_flooding.csv` | 123,169,061 | 2,575,803 | 4,500.5 |
| `SynCAN-master/test_normal.csv` | 103,323,024 | 2,150,052 | 4,500.5 |
| `SynCAN-master/test_plateau.csv` | 103,592,320 | 2,150,052 | 4,500.5 |
| `SynCAN-master/test_playback.csv` | 103,257,299 | 2,150,052 | 4,500.5 |
| `SynCAN-master/test_suppress.csv` | 101,009,039 | 2,112,647 | 4,500.5 |
| `SynCAN-master/train_1.csv` | 356,758,055 | 7,417,430 | 15,526.1 |
| `SynCAN-master/train_2.csv` | 356,256,376 | 7,417,431 | 15,526.1 |
| `SynCAN-master/train_3.csv` | 356,487,129 | 7,417,431 | 15,526.1 |
| `SynCAN-master/train_4.csv` | 356,613,749 | 7,417,434 | 15,526.1 |
| `road/ambient/ambient_dyno_drive_basic_long.log` | 137,598,512 | 2,991,272 | 1,250.9 |
| `road/ambient/ambient_dyno_drive_basic_short.log` | 48,926,704 | 1,063,624 | 444.8 |
| `road/ambient/ambient_dyno_drive_benign_anomaly.log` | 35,489,874 | 771,519 | 456.5 |
| `road/ambient/ambient_dyno_drive_extended_long.log` | 65,513,568 | 1,424,208 | 657.9 |
| `road/ambient/ambient_dyno_drive_extended_short.log` | 36,360,332 | 790,442 | 359.8 |
| `road/ambient/ambient_dyno_drive_radio_infotainment.log` | 42,911,192 | 932,852 | 390.5 |
| `road/ambient/ambient_dyno_drive_winter.log` | 5,250,808 | 114,148 | 47.7 |
| `road/ambient/ambient_dyno_exercise_all_bits.log` | 203,293,412 | 4,419,422 | 2,172.8 |
| `road/ambient/ambient_dyno_idle_radio_infotainment.log` | 72,326,628 | 1,572,318 | 660.8 |
| `road/ambient/ambient_dyno_reverse.log` | 5,660,162 | 123,047 | 51.4 |
| `road/ambient/ambient_highway_street_driving_diagnostics.log` | 51,738,546 | 1,124,751 | 469.9 |
| `road/ambient/ambient_highway_street_driving_long.log` | 405,808,136 | 8,821,916 | 3,764.3 |
| `road/ambient/capture_metadata.json` | 2,995 | n/a | n/a |
| `road/attacks/accelerator_attack_drive_1.log` | 9,418,960 | 204,760 | 86.5 |
| `road/attacks/accelerator_attack_drive_2.log` | 7,909,056 | 171,936 | 72.9 |
| `road/attacks/accelerator_attack_reverse_1.log` | 9,312,562 | 202,447 | 86.1 |
| `road/attacks/accelerator_attack_reverse_2.log` | 11,472,998 | 249,413 | 105.4 |
| `road/attacks/capture_metadata.json` | 15,577 | n/a | n/a |
| `road/attacks/correlated_signal_attack_1.log` | 3,738,052 | 81,262 | 33.1 |
| `road/attacks/correlated_signal_attack_1_masquerade.log` | 3,642,096 | 79,176 | 33.1 |
| `road/attacks/correlated_signal_attack_2.log` | 3,204,222 | 69,657 | 28.2 |
| `road/attacks/correlated_signal_attack_2_masquerade.log` | 3,105,782 | 67,517 | 28.2 |
| `road/attacks/correlated_signal_attack_3.log` | 1,924,134 | 41,829 | 17.0 |
| `road/attacks/correlated_signal_attack_3_masquerade.log` | 1,865,990 | 40,565 | 17.0 |
| `road/attacks/fuzzing_attack_1.log` | 2,269,732 | 49,342 | 20.3 |
| `road/attacks/fuzzing_attack_2.log` | 1,488,146 | 32,351 | 13.4 |
| `road/attacks/fuzzing_attack_3.log` | 608,948 | 13,238 | 5.5 |
| `road/attacks/max_engine_coolant_temp_attack.log` | 2,848,458 | 61,923 | 25.9 |
| `road/attacks/max_engine_coolant_temp_attack_masquerade.log` | 2,846,526 | 61,881 | 25.9 |
| `road/attacks/max_speedometer_attack_1.log` | 9,816,262 | 213,397 | 88.0 |
| `road/attacks/max_speedometer_attack_1_masquerade.log` | 9,703,838 | 210,953 | 88.0 |
| `road/attacks/max_speedometer_attack_2.log` | 6,711,124 | 145,894 | 59.7 |
| `road/attacks/max_speedometer_attack_2_masquerade.log` | 6,566,684 | 142,754 | 59.7 |
| `road/attacks/max_speedometer_attack_3.log` | 9,823,346 | 213,551 | 86.8 |
| `road/attacks/max_speedometer_attack_3_masquerade.log` | 9,542,424 | 207,444 | 86.8 |
| `road/attacks/reverse_light_off_attack_1.log` | 3,123,492 | 67,902 | 28.1 |
| `road/attacks/reverse_light_off_attack_1_masquerade.log` | 3,092,580 | 67,230 | 28.1 |
| `road/attacks/reverse_light_off_attack_2.log` | 4,582,888 | 99,628 | 40.7 |
| `road/attacks/reverse_light_off_attack_2_masquerade.log` | 4,473,822 | 97,257 | 40.7 |
| `road/attacks/reverse_light_off_attack_3.log` | 6,479,330 | 140,855 | 57.9 |
| `road/attacks/reverse_light_off_attack_3_masquerade.log` | 6,367,366 | 138,421 | 57.9 |
| `road/attacks/reverse_light_on_attack_1.log` | 6,128,902 | 133,237 | 54.9 |
| `road/attacks/reverse_light_on_attack_1_masquerade.log` | 6,037,316 | 131,246 | 54.9 |
| `road/attacks/reverse_light_on_attack_2.log` | 8,093,470 | 175,945 | 72.0 |
| `road/attacks/reverse_light_on_attack_2_masquerade.log` | 7,923,776 | 172,256 | 72.0 |
| `road/attacks/reverse_light_on_attack_3.log` | 7,178,392 | 156,052 | 64.3 |
| `road/attacks/reverse_light_on_attack_3_masquerade.log` | 7,070,246 | 153,701 | 64.3 |
| `road/data_table.csv` | 723 | n/a | n/a |
| `road/readme.md` | 5,498 | n/a | n/a |
| `road/signal_extractions/DBC/anonymized.dbc` | 30,785 | n/a | n/a |
| `road/signal_extractions/ambient/accelerator_attack_drive_1.csv` | 12,877,037 | 192,019 | 86.5 |
| `road/signal_extractions/ambient/accelerator_attack_drive_2.csv` | 10,817,267 | 161,371 | 72.9 |
| `road/signal_extractions/ambient/accelerator_attack_reverse_1.csv` | 12,705,269 | 189,730 | 86.1 |
| `road/signal_extractions/ambient/accelerator_attack_reverse_2.csv` | 15,701,591 | 234,028 | 105.4 |
| `road/signal_extractions/ambient/ambient_dyno_drive_basic_long.csv` | 188,101,947 | 2,802,432 | 1,250.9 |
| `road/signal_extractions/ambient/ambient_dyno_drive_basic_short.csv` | 67,058,935 | 996,482 | 444.8 |
| `road/signal_extractions/ambient/ambient_dyno_drive_benign_anomaly.csv` | 47,781,360 | 720,929 | 456.5 |
| `road/signal_extractions/ambient/ambient_dyno_drive_extended_long.csv` | 89,366,969 | 1,335,049 | 657.9 |
| `road/signal_extractions/ambient/ambient_dyno_drive_extended_short.csv` | 49,650,718 | 741,572 | 359.8 |
| `road/signal_extractions/ambient/ambient_dyno_drive_radio_infotainment.csv` | 58,362,767 | 874,018 | 390.5 |
| `road/signal_extractions/ambient/ambient_dyno_drive_winter.csv` | 7,179,274 | 106,939 | 47.7 |
| `road/signal_extractions/ambient/ambient_dyno_exercise_all_bits.csv` | 275,877,891 | 4,136,020 | 2,172.8 |
| `road/signal_extractions/ambient/ambient_dyno_idle_radio_infotainment.csv` | 97,350,804 | 1,473,098 | 660.8 |
| `road/signal_extractions/ambient/ambient_dyno_reverse.csv` | 7,699,053 | 115,287 | 51.4 |
| `road/signal_extractions/ambient/ambient_highway_street_driving_diagnostics.csv` | 70,991,688 | 1,053,809 | 469.9 |
| `road/signal_extractions/ambient/ambient_highway_street_driving_long.csv` | 556,424,225 | 8,264,936 | 3,764.3 |
| `road/signal_extractions/ambient/correlated_signal_attack_1_masquerade.csv` | 4,974,953 | 74,152 | 33.1 |
| `road/signal_extractions/ambient/correlated_signal_attack_2_masquerade.csv` | 4,255,996 | 63,260 | 28.2 |
| `road/signal_extractions/ambient/correlated_signal_attack_3_masquerade.csv` | 2,550,755 | 38,003 | 17.0 |
| `road/signal_extractions/ambient/max_engine_coolant_temp_attack_masquerade.csv` | 3,873,588 | 57,978 | 25.9 |
| `road/signal_extractions/ambient/max_speedometer_attack_1_masquerade.csv` | 13,171,552 | 197,664 | 88.0 |
| `road/signal_extractions/ambient/max_speedometer_attack_2_masquerade.csv` | 8,971,951 | 133,740 | 59.7 |
| `road/signal_extractions/ambient/max_speedometer_attack_3_masquerade.csv` | 12,986,141 | 194,342 | 86.8 |
| `road/signal_extractions/ambient/metadata.json` | 2,995 | n/a | n/a |
| `road/signal_extractions/ambient/reverse_light_off_attack_1_masquerade.csv` | 4,211,797 | 62,982 | 28.1 |
| `road/signal_extractions/ambient/reverse_light_off_attack_2_masquerade.csv` | 6,092,391 | 91,122 | 40.7 |
| `road/signal_extractions/ambient/reverse_light_off_attack_3_masquerade.csv` | 8,658,429 | 129,684 | 57.9 |
| `road/signal_extractions/ambient/reverse_light_on_attack_1_masquerade.csv` | 8,202,799 | 122,964 | 54.9 |
| `road/signal_extractions/ambient/reverse_light_on_attack_2_masquerade.csv` | 10,788,136 | 161,383 | 72.0 |
| `road/signal_extractions/ambient/reverse_light_on_attack_3_masquerade.csv` | 9,640,775 | 144,004 | 64.3 |
| `road/signal_extractions/attacks/accelerator_attack_drive_1.csv` | 12,877,037 | 192,019 | 86.5 |
| `road/signal_extractions/attacks/accelerator_attack_drive_2.csv` | 10,817,267 | 161,371 | 72.9 |
| `road/signal_extractions/attacks/accelerator_attack_reverse_1.csv` | 12,705,269 | 189,730 | 86.1 |
| `road/signal_extractions/attacks/accelerator_attack_reverse_2.csv` | 15,701,591 | 234,028 | 105.4 |
| `road/signal_extractions/attacks/correlated_signal_attack_1_masquerade.csv` | 4,974,953 | 74,152 | 33.1 |
| `road/signal_extractions/attacks/correlated_signal_attack_2_masquerade.csv` | 4,255,996 | 63,260 | 28.2 |
| `road/signal_extractions/attacks/correlated_signal_attack_3_masquerade.csv` | 2,550,755 | 38,003 | 17.0 |
| `road/signal_extractions/attacks/max_engine_coolant_temp_attack_masquerade.csv` | 3,873,588 | 57,978 | 25.9 |
| `road/signal_extractions/attacks/max_speedometer_attack_1_masquerade.csv` | 13,171,552 | 197,664 | 88.0 |
| `road/signal_extractions/attacks/max_speedometer_attack_2_masquerade.csv` | 8,971,951 | 133,740 | 59.7 |
| `road/signal_extractions/attacks/max_speedometer_attack_3_masquerade.csv` | 12,986,141 | 194,342 | 86.8 |
| `road/signal_extractions/attacks/metadata.json` | 8,149 | n/a | n/a |
| `road/signal_extractions/attacks/reverse_light_off_attack_1_masquerade.csv` | 4,211,797 | 62,982 | 28.1 |
| `road/signal_extractions/attacks/reverse_light_off_attack_2_masquerade.csv` | 6,092,391 | 91,122 | 40.7 |
| `road/signal_extractions/attacks/reverse_light_off_attack_3_masquerade.csv` | 8,658,429 | 129,684 | 57.9 |
| `road/signal_extractions/attacks/reverse_light_on_attack_1_masquerade.csv` | 8,202,799 | 122,964 | 54.9 |
| `road/signal_extractions/attacks/reverse_light_on_attack_2_masquerade.csv` | 10,788,136 | 161,383 | 72.0 |
| `road/signal_extractions/attacks/reverse_light_on_attack_3_masquerade.csv` | 9,640,775 | 144,004 | 64.3 |
