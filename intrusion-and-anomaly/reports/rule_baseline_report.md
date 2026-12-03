# CIRCUIT Component 3: Rule Baseline Report (Before the Locked Test)

**Status:** the ROAD rules are built, tested and **frozen** (33 files). **Update: the locked test was later approved and run once.** See [`locked_test_road_report.md`](locked_test_road_report.md) for the final results. The rest of this report is the pre-test record: its validation and development results are **not final performance results**.

## 1. Summary

| Question | Result |
|---|---|
| Which rules can raise alerts? | **R1 (unknown ID)** and **R2 (high rate, `m` = 1.1)** |
| Which rules are information-only? | **R3 (early messages)**, **R4 (constant bits)** and **R6 (silence)** |
| Can R5 (wrong DLC) run on ROAD? | No. ROAD does not store the original DLC. |
| False alarms on normal validation data | **0 incidents in 0.541 h**. Settings were chosen to achieve this, so it is **not** a fair estimate. |
| Development attack results (events) | Originals: **4 of 4 detected**. Masquerades: **1 of 3 detected**, through a different ID; **0 of 3 on the attacked ID**. |
| Main weakness | **Masquerade attacks**, plus slow IDs and message suppression |

The development results come from one vehicle and four related base captures. **They do not show how well the rules will work on unseen attacks.**

## 2. How settings were chosen

Limits came from the five ROAD training entries. The four normal validation entries then chose the **most sensitive approved option with zero incidents**. No options were added or changed.

| Rule | Option | Validation incidents | Validation alerts | Decision |
|---|---:|---:|---:|---|
| R1 | None | 0 | 0 | **On** |
| R2 (`m`) | 1.0 | 4 | 23 | Rejected |
| | **1.1** | **0** | **0** | **Chosen: on** |
| | 1.25 | 0 | 0 | Less sensitive |
| | 1.5 | 0 | 0 | Less sensitive |
| R3 (`f`) | 0.7 | 179 | 3,707 | Rejected |
| | 0.6 | 179 | 3,514 | Rejected |
| | 0.5 | 178 | 3,182 | Rejected |
| | 0.4 | 155 | 2,096 | Rejected → **information-only** |
| R4 (`k`) | 1 | 87 | 6,768 | Rejected |
| | 2 | 86 | 6,746 | Rejected |
| | 3 | 86 | 6,724 | Rejected → **information-only** |
| R5 | None | n/a | n/a | Cannot run on ROAD |
| R6 | None | n/a | n/a | Information-only, as approved |

Incidents last up to 10 s, so **incident counts can hide nearly constant alerts**. For example, R3 at 0.7 would be active more than 99% of the time in two validation entries. That is why the plan also reports time in alert. R1 and R2 together were active 0% of the time on validation data.

### Why R3 and R4 were switched to information-only

- **R3:** across all settings, 10 slow IDs triggered alerts. The most frequent at 0.7 were `30A`, `025` and `67D`. One normal gap per ID does not describe these IDs well.
- **R4:** across all settings, 11 IDs triggered alerts. The most frequent at `k` = 1 were `6FC`, `4FD` and `277`. Some bits that never changed in training **do change in normal validation traffic**. More training data or vehicle context may be needed *(inference)*.

**There is no sign that bugs caused these results.** Learned ID groups, median gaps and constant-bit counts match the separately coded training profile for all 105 IDs. Excluding the noisy IDs or adding settings now would be **tuning to the validation results**. That would need a revised, approved plan, ideally with new validation data.

**Coverage impact:** no alerting rule checks the normal rate or payload of the **38 slow IDs**, and none checks **payload content on any known ID**. R1 checks for unknown IDs only.

## 3. Development attacks (coding-error checks only)

| Capture | Version | Result | Delay | Detected on attacked ID? (extra) |
|---|---|---|---:|---|
| Fuzzing 1 | Original | Detected (R1) | 0.00 s | n/a (many IDs) |
| Max speedometer 1 | Original | Detected (R2) | 0.19 s | Yes |
| | **Masquerade** | **Detected (R2), through ID `280`** | 0.79 s | **No** |
| Reverse light off 1 | Original | Detected (R2) | 0.17 s | Yes |
| | **Masquerade** | **Missed** | n/a | No |
| Reverse light on 1 | Original | Detected (R2) | 0.17 s | Yes |
| | **Masquerade** | **Missed** | n/a | No |

No events were confounded for R1 and R2 combined. Each attack type and version has only **one** development event, so its median and maximum delays are the same.

### Window scores

| Capture | Version | TP | FN | FP | TN | Precision | Recall | F1 | Post-attack windows with alerts |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Fuzzing 1 | Original | 43 | 0 | 0 | 46 | 1.000 | 1.000 | 1.000 | 0 of 114 |
| Max speedometer 1 | Original | 253 | 1 | 0 | 420 | 1.000 | 0.996 | 0.998 | 8 of 206 |
| | Masquerade | 247 | 7 | 0 | 420 | 1.000 | 0.972 | 0.986 | 4 of 206 |
| Reverse light off 1 | Original | 76 | 1 | 0 | 166 | 1.000 | 0.987 | 0.993 | 8 of 38 |
| | Masquerade | 0 | 77 | 0 | 166 | n/a | 0.000 | 0.000 | 0 of 38 |
| Reverse light on 1 | Original | 208 | 1 | 0 | 189 | 1.000 | 0.995 | 0.998 | 8 of 150 |
| | Masquerade | 0 | 209 | 0 | 189 | n/a | 0.000 | 0.000 | 0 of 150 |

No windows were ambiguous, and no interval had a window without injected frames. **Do not use this precision to predict real-world precision**: pre-injection traffic is not certified clean, and these logs contain far more attack traffic than normal driving. Post-attack windows are reported separately and do not count as false positives.

### How to interpret these results

- **The speedometer masquerade detection is indirect.** The attacked ID `0D0` stays at its normal 100 messages/s. During the attack, `280` rises from about 5 to 24 messages/s, then returns to about 5. A separate raw-log count found the same 237 in-interval alerts and 0.79 s delay. The vehicle may be reacting to the attack *(inference)*. **R2 detected that change, not the forged payload**, and it may not happen in other attacks.
- **Fuzzing is easy for R1.** Of the 592 injected frames, 556 use an ID not seen in training. This does not show that the rules can detect fuzzing limited to known IDs.
- **Payload information may be useful.** In the speedometer masquerade, information-only R4 also flags `0D0`. However, R4 was already active before the attack and is too noisy on normal traffic. **This is not a detection**, but it is a reason to study payload and context features later.

Alone, R1 detected 1 of 7 logs and R2 detected 4 of 7, with no overlap. The information-only results below are shown for transparency and **do not count as detections**:

| Rule alone | Detected | Confounded | Missed |
|---|---:|---:|---:|
| R3 | 4 | 1 | 2 |
| R4 | 0 | 7 | 0 |
| R6 | 0 | 0 | 7 |

The four R3 results come from two original/masquerade pairs. The early-message alerts in those intervals came from other IDs, not the attacked ID.

## 4. Testing and bugs

- **77 of 77 unit tests pass**: 36 for data handling and 41 for rules, learning, scoring, summaries and locked-test safeguards.
- **Bug found and fixed before any real data was used:** the first 1 s window wrongly included the frame at exactly its start. The approved window is `(t − 1 s, t]`. One test failed, and another test had the same wrong assumption. **The code was fixed, and both tests were corrected to match the plan.**
- **No future data:** removing later frames does not change earlier alerts in a randomised test.
- **Limited input:** the engine accepts only `CanFrame`. The rule and alert modules do not import labels, dataset readers or file tools.
- **Training only:** learning refuses anything other than the exact approved training entries.
- **Change after seeing development results:** an extra result showing alerts on the attacked ID was added after the indirect detection was found. It does not change rules, settings or approved scores. Learning, selection and development were run again. The limits and settings file was **byte-for-byte identical**, and the main development results did not change.
- **Reader recheck:** new evaluation methods were added to the reader. All 22 unlocked Track A and B entries were rechecked and match the earlier full validation. Locked files were not opened for this recheck.

## 5. Implementation details the plan left open

1. **R6** reports when an R2-group ID sends messages and then has none for a full 1 s window. It reports once each time this happens and learns no limit.
2. **R4** learns constant bits separately for each ID and payload length. It skips lengths not seen in training; R5 covers wrong DLCs when they are available.
3. **Unknown IDs** trigger only R1 and are not included in R2 counts.
4. **Windows inside an attack interval with no injected frames** are counted separately, not as normal or attack windows.
5. **False-alarm rates use the full entry length**, matching the plan. Recording gaps make the rate look slightly lower, so the final summary also shows recorded time **without** gaps.
6. **Percentages and rate limits use whole numbers**, so decimal rounding cannot change a limit.

## 6. Speed and memory

| Measurement | Result |
|---|---:|
| Speed, including reading the file | About 334,000 frames/s (996,482 frames in 2.98 s) |
| Average recorded rate of the same capture, without `FFF` | About 2,240 frames/s |
| Peak memory, **including learning** | About 300 MB |

This was one single-process run on a 10-core Mac. Memory for detection alone was not measured. **This does not prove that the rules will run in real time on the gateway.** Test speed, delay and memory on the target hardware.

## 7. Known limits before the final test

- **Not fully blind:** the plan was written after earlier checks had shown some attack details, including details from locked data.
- **Short normal test:** the locked normal data is only 0.285 h. Even with zero incidents, the upper limit is 10.5 per hour. This cannot prove the long-term goal of at most 1 per hour.
- **One vehicle:** all ROAD attacks were recorded on one vehicle on a dynamometer. Runs and original/masquerade pairs are related.
- **"Detected" is broad:** the approved primary score accepts an alert on any ID. Always show the extra attacked-ID result beside it. Fuzzing has no single attacked ID, so it is `n/a`.
- **Not covered:** this version cannot claim to detect message suppression. Wrong-DLC alerts cannot be tested on ROAD.

## 8. Freeze and locked test

[`freeze_rules.py`](../scripts/freeze_rules.py) saves the SHA-256 of every Python file in `src/circuit_ids`, `scripts` and `tests`, along with the learned limits, settings, split manifest and lock, approved plan, and selection and development results. The manifest separately records the dataset and attack metadata hashes.

[`run_locked_test.py`](../scripts/run_locked_test.py) checks its safeguards in this order:
1. Stop unless the approval flag is present. **The flag must be used only after the user gives separate approval.**
2. Stop if a frozen file changed, or if a Python file was added to or removed from those folders.
3. Stop if results or a previous run log exist.
4. Save the run log **before opening locked data**.
5. Run R1–R6 on 4 locked normal entries and 22 locked attack logs, then save every result. The 4 accelerator captures are not included.

A failed run also uses the single attempt. Its log must be kept. **SHA-256 of `config/rule_baseline_freeze.json`:** `e35a135602583d8e3f9dddef638b87f5f006dd73ef47045ec49e89564913f60e`

These safeguards prevent accidents, **not deliberate bypassing**. Saving the freeze file's SHA-256 somewhere else, such as a team message or Git commit, makes later changes easier to spot.

## 9. How to reproduce the pre-freeze work

After the freeze, `run_rule_baseline.py` refuses to run. Before the freeze, these commands were run from the project folder:

```bash
python3 -I scripts/run_tests.py
```

```bash
python3 -I scripts/run_rule_baseline.py select .
```

```bash
python3 -I scripts/run_rule_baseline.py dev .
```

Results: [`rule_model_road.json`](../config/rule_model_road.json), [`rule_selection_road.json`](rule_selection_road.json) and [`rule_development_road.json`](rule_development_road.json).

## 10. Next step

**Decide whether to run the locked test once with these frozen rules.** Expect masquerades to be difficult. Weak development results are not a reason to change the rules now. After the test, report every result without retuning. A later version with better payload checks or ML needs a new plan and new, independent final test data. Using this locked data again would not be a clean test.
