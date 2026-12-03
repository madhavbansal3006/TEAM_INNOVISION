# CIRCUIT Component 3: ML Report (Masquerade Attacks)

**Result: neither M1 (PCA) nor B0 (no PCA) passed, so neither was turned on.** The approved decision rules were followed without adding settings. Validation was **not opened** in this ML work. ROAD's locked data was **not used**. Result tables come directly from the saved results.

## 1. Summary

| Question | Result |
|---|---|
| Was either method chosen? | **No.** The frozen rules R1 and R2 stay as they are. |
| Check A: zero incidents on left-out training recordings | **Both failed at every setting.** Their lowest totals were **378 for M1** and **296 for B0**, at `c` = 2.0. |
| Check B: detect at least 20% of made-up changes | **Not formally reached**, because check A chose no setting. For information, the best averages were **8.7% for M1** and **5.7% for B0**. Both are below 20%. |
| Check C: zero incidents on validation | **Not run.** Validation stayed closed in this ML work. |
| Development masquerades (coding-error check only) | **0 of 3 detected** by M1 and **0 of 3** by B0 |

**Conclusion:** with five training recordings from one vehicle, these simple payload methods **do not handle different normal recordings reliably**. They raise many false alarms, but their limits are also too high to detect most made-up changes. This project has **not** shown that ML can detect masquerade attacks.

This does not show that all ML will fail. It shows that **this approved approach did not work on this data**. The frozen rule-test result is unchanged: **12 of 12 original attacks and 0 of 10 masquerades**.

## 2. Check A: false alarms on left-out training recordings

Each recording was tested using models and limits from the **other four**. Limits were set using recordings that each model had not learned from. The method needed **zero incidents across all five tests** at one `c`.

| `c` | M1 incidents | M1 alerts | B0 incidents | B0 alerts | Required incidents |
|---:|---:|---:|---:|---:|---:|
| 1.0 | 409 | 42,864 | 611 | 23,540 | **0** |
| 1.25 | 398 | 38,998 | 390 | 18,891 | **0** |
| 1.5 | 403 | 37,483 | 357 | 16,607 | **0** |
| 2.0 | 378 | 32,301 | 296 | 13,348 | **0** |

**Fewer alerts can still make more incidents.** For example, M1's incidents rise from 398 to 403 when `c` goes from 1.25 to 1.5, but its alerts fall. Most of that rise is in the road recording: its incidents rise from 301 to 306 while its time in alert falls from 76.0% to 74.4%. One long run of alerts can break into several incidents. Incident counts alone can hide nearly constant alerts, so time in alert is shown too.

Results for each recording at `c` = 2.0, the **least sensitive** setting:

| Recording left out | M1 incidents | M1 time in alert | B0 incidents | B0 time in alert |
|---|---:|---:|---:|---:|
| Basic dynamometer drive | 0 | 0.0% | 7 | 0.9% |
| Extended dynamometer drive | 1 | 0.2% | 1 | 1.5% |
| Idle and infotainment | 2 | 1.1% | 2 | 0.8% |
| Exercise all bits | 88 | 35.7% | 82 | 31.5% |
| Road drive (training part) | 287 | 64.5% | 204 | 24.1% |

- **The two most different recordings cause most of the false alarms:** "exercise all bits" and the road drive. The plan's earlier training profile also found the most new bit changes in them.
- **Some IDs alert very often.** At `c` = 2.0, `32D` has the most alerts in "exercise all bits" for both methods. In the road drive, `3C1` has the most for M1 and `2C1` has the most for B0.
- **No IDs were removed after seeing these results.** That would be tuning outside the approved plan.

## 3. Check B: made-up payload changes (for information)

All 300 examples were saved **before any model was fitted or score was calculated**. There are 100 of each type. They were added only to left-out training recordings. **They are not real attacks.** Check A failed, so these results did not affect the decision.

| Method | `c` | Freeze | Fixed byte | Replay | **Average** | Needed for B |
|---|---:|---:|---:|---:|---:|---:|
| M1 | 1.0 | 8.0% | 16.0% | 2.0% | **8.7%** | 20.0% |
| M1 | 1.25 | 6.0% | 15.0% | 1.0% | **7.3%** | 20.0% |
| M1 | 1.5 | 6.0% | 15.0% | 1.0% | **7.3%** | 20.0% |
| M1 | 2.0 | 5.0% | 14.0% | 1.0% | **6.7%** | 20.0% |
| B0 | 1.0 | 4.0% | 10.0% | 1.0% | **5.0%** | 20.0% |
| B0 | 1.25 | 5.0% | 11.0% | 1.0% | **5.7%** | 20.0% |
| B0 | 1.5 | 5.0% | 10.0% | 1.0% | **5.3%** | 20.0% |
| B0 | 2.0 | 5.0% | 8.0% | 1.0% | **4.7%** | 20.0% |

- **No setting reached the 20% average.** Replay was the hardest type (1–2% detected), as expected, because replayed payloads are normal payloads.
- **M1 scored higher than B0 at every setting, but never by 10 percentage points.** Neither would have been turned on anyway.
- **Unchanged traffic:** at `c` = 1.25, 1.5 and 2.0, one of the 300 matching unchanged examples was also counted as detected by M1. Because normal traffic can cause an apparent detection, even the low rates above may be slightly too high.
- **Examples counted as missed:** 2 for M1 and 1 for B0 were on IDs that the method did not cover in that test. Examples that were confounded by earlier alerts also do not count as detected.
- **Redraws:** 98 changes did not alter the payload, and 16 replays had no earlier source. All were replaced using the fixed random seed.

## 4. Limits and coverage

Each final limit is the highest normal score from five left-out tests, multiplied by `c`. Because check A failed, `c` = 2.0 is used for **information only**. The final models cover all 67 busy IDs.

| Final limit at `c` = 2.0 | M1 | B0 |
|---|---:|---:|
| Lowest | 0.8 | 3.6 |
| Middle (median) | 121.1 | 1,671.0 |
| Highest | 12,880.1 | 139,328.8 |

On B0's fitting data, its average score is 1 by design, so a median limit of 1,671 is very high. The two methods measure error differently, so **their limits should not be compared directly**. High limits can hide real changes.

| Recording that set the final limit | M1 IDs | B0 IDs |
|---|---:|---:|
| Basic dynamometer drive | 5 | 8 |
| Extended dynamometer drive | 8 | 5 |
| Idle and infotainment | 3 | 3 |
| Exercise all bits | 27 | 36 |
| Road drive (training part) | 24 | 15 |

These counts show which recordings set the final limits. They do not prove that a recording is faulty: a limit is high when a recording differs from the others or includes rare normal behaviour.

Coverage in the left-out tests:

| Recording left out | Method | IDs covered | Not covered | Checks not scored on covered IDs |
|---|---|---:|---|---:|
| Basic dynamometer drive | M1 | 67 of 67 | None | 0.007% |
| Basic dynamometer drive | B0 | 67 of 67 | None | 0.007% |
| Extended dynamometer drive | M1 | 64 of 67 | `28B`, `345`, `66C` | 9.125% |
| Extended dynamometer drive | B0 | 65 of 67 | `28B`, `345` | 9.151% |
| Idle and infotainment | M1 | 67 of 67 | None | 0.036% |
| Idle and infotainment | B0 | 67 of 67 | None | 0.036% |
| Exercise all bits | M1 | 64 of 67 | `28B`, `345`, `4CB` | 12.974% |
| Exercise all bits | B0 | 65 of 67 | `28B`, `345` | 13.127% |
| Road drive (training part) | M1 | 67 of 67 | None | 0.63% |
| Road drive (training part) | B0 | 67 of 67 | None | 0.63% |

"Not covered" means the process could not create a usable model or limit. "Not scored" means there were fewer than 5 messages in a window. **Neither means normal.** Coverage can differ between tests because each test uses different fitting recordings. An attacker could also stop messages to avoid being scored, which this method does not detect.

## 5. Validation decision

The validation log was created before the decision. It lists **no methods allowed to open validation**. The saved decision shows that validation was not opened and no method was chosen. The script refused both a second validation run and another training run.

## 6. Development attacks (coding-error checks only)

These runs came **after the decision**. They used the information-only models at `c` = 2.0. They **did not choose or change anything** and are **not final results**. A detection delay is shown in brackets.

| Development log | R1 + R2 | M1 (information-only) | B0 (information-only) |
|---|---|---|---|
| `fuzzing_attack_1` | Detected (0.00 s) | Detected (0.98 s) | Detected (1.98 s) |
| `max_speedometer_attack_1` | Detected (0.19 s) | Detected (0.69 s) | Detected (0.89 s) |
| `max_speedometer_attack_1_masquerade` | Detected (0.79 s), **not on attacked ID** | Missed | Missed |
| `reverse_light_off_attack_1` | Detected (0.17 s) | Missed | Detected (0.47 s) |
| `reverse_light_off_attack_1_masquerade` | Missed | Missed | Missed |
| `reverse_light_on_attack_1` | Detected (0.17 s) | Missed | Detected (0.47 s) |
| `reverse_light_on_attack_1_masquerade` | Missed | Missed | Missed |

- **Both methods missed all three masquerades.** Window recall for each was 0.000.
- **Some original attacks were detected**, but these attacks also change message patterns and are already detected by R1 or R2. In the three targeted originals, M1 detected 1 and B0 detected 3. This does not show better masquerade detection.
- **Fuzzing alerts continued after the attack:** both methods were active in all 114 post-attack windows. This may show that the vehicle was still affected *(inference)*, or that normal traffic looks unusual. These windows are reported separately, not counted as correct or incorrect.
- **There were no M1 or B0 alerts before these attacks.** That does **not** contradict check A: these are only 7 related dynamometer logs. Check A tested 2.14 hours of more varied normal traffic and found many alarms.

Window scores for M1 and B0:

| Development log | Method | TP | FN | FP | TN | Precision | Recall | F1 | Post-attack windows with alerts |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `fuzzing_attack_1` | M1 | 34 | 9 | 0 | 46 | 1.000 | 0.791 | 0.883 | 114 of 114 |
| `fuzzing_attack_1` | B0 | 24 | 19 | 0 | 46 | 1.000 | 0.558 | 0.716 | 114 of 114 |
| `max_speedometer_attack_1` | M1 | 248 | 6 | 0 | 420 | 1.000 | 0.976 | 0.988 | 4 of 206 |
| `max_speedometer_attack_1` | B0 | 246 | 8 | 0 | 420 | 1.000 | 0.969 | 0.984 | 2 of 206 |
| `max_speedometer_attack_1_masquerade` | M1 | 0 | 254 | 0 | 420 | n/a | 0.000 | 0.000 | 0 of 206 |
| `max_speedometer_attack_1_masquerade` | B0 | 0 | 254 | 0 | 420 | n/a | 0.000 | 0.000 | 0 of 206 |
| `reverse_light_off_attack_1` | M1 | 0 | 77 | 0 | 166 | n/a | 0.000 | 0.000 | 0 of 38 |
| `reverse_light_off_attack_1` | B0 | 73 | 4 | 0 | 166 | 1.000 | 0.948 | 0.973 | 7 of 38 |
| `reverse_light_off_attack_1_masquerade` | M1 | 0 | 77 | 0 | 166 | n/a | 0.000 | 0.000 | 0 of 38 |
| `reverse_light_off_attack_1_masquerade` | B0 | 0 | 77 | 0 | 166 | n/a | 0.000 | 0.000 | 0 of 38 |
| `reverse_light_on_attack_1` | M1 | 0 | 209 | 0 | 189 | n/a | 0.000 | 0.000 | 0 of 150 |
| `reverse_light_on_attack_1` | B0 | 205 | 4 | 0 | 189 | 1.000 | 0.981 | 0.990 | 6 of 150 |
| `reverse_light_on_attack_1_masquerade` | M1 | 0 | 209 | 0 | 189 | n/a | 0.000 | 0.000 | 0 of 150 |
| `reverse_light_on_attack_1_masquerade` | B0 | 0 | 209 | 0 | 189 | n/a | 0.000 | 0.000 | 0 of 150 |

There were no combined results because no method was chosen. Precision is not a real-world estimate. The original/masquerade pairs are related, so these are **not 7 independent attacks**.

## 7. Checks that the result is real

| Check | Result |
|---|---|
| Unit tests | 33 of 33 ML tests and 77 of 77 rule tests pass |
| Separate calculation | Features, SVD-based PCA and limits were rebuilt for `26E` and `2C1`. Alert counts matched for both methods, all five left-out recordings and `c` = 1.0 and 2.0. **This does not cover all 67 IDs.** |
| Live and batch results | Identical on a full training recording: 10,099 M1 alerts and 14,748 B0 alerts. Very low limits were used **only to create many alerts to compare**. |
| Data leakage | Unit tests confirm that left-out data cannot change its own model or limit, and no recording is scored by a model fitted on it. |
| Future data | Removing later frames did not change earlier alerts. |
| Locked data | Tests confirm that the ML code has no option to unlock it. |
| Frozen rules | Checked before and after each completed ML stage; all 33 files still match. |

**Matrix warnings:** NumPy 2.0.2 with Apple's maths library gave false "divide by zero", "overflow" and "invalid" warnings on this Apple M5. At first, results were compared with `einsum`, but that **may not have been independent** because the outputs were identical. A second check used Python's exact `fsum`. The differences were at normal rounding level (at most about 6 × 10⁻¹⁵ of the size of the sums). The code hides only these warnings. It still stops if any input or output is not finite, and a unit test checks results against `fsum`.

**Test mistakes found:** two early test examples had incorrect expectations. One changed only normally constant bits, which the approved method ignores. It is now a test of this known blind spot. The other compared against normal traffic that was already extreme. The scoring method was not changed to make either test pass.

## 8. Details the plan left open

1. M1 and B0 wait for a full 1 s of data before scoring, as R2 does.
2. Fitting uses every tenth 0.1 s check. This gives back-to-back 1 s windows with the same feature code.
3. An ID has no limit if any recording used to set it has no score, or if its highest score is nearly zero (at most 10⁻¹²).
4. A feature is treated as constant if its standard deviation is at most 10⁻⁹.
5. A message without 8 payload bytes clears that ID's history, making it unscored until it has enough data. Attackers might use this to avoid detection. ROAD always has 8 bytes, so this was tested only with a made-up example.
6. For replay, **every** copied message is at least 60 s older than the change's start.

## 9. Speed and memory

Measurements are from this Apple M5 Mac. They **do not prove real-time performance on the gateway**.

| Measurement | M1 | B0 |
|---|---:|---:|
| Detector CPU time, with the recording already loaded in memory | 17.4 s for 658 s of traffic (37.9× real time) | 12.8 s (51.4× real time) |
| Average time per 0.1 s check, all 67 IDs (total CPU time ÷ checks) | 2.64 ms | 1.95 ms |
| Peak memory while reading part of a recording, without training | 44.7 MB | 30.7 MB |
| Saved model size | 3.74 MB | 0.25 MB |

Full training, made-up changes and all left-out tests took **33.4 s**. The largest process used about **862 MB**. Several worker processes ran at once, so **total memory use was higher and was not measured**. These timings used information-only limits or low test limits. Worst-case time per check was not measured.

## 10. What this result means

| Supported | Not supported |
|---|---|
| This approach failed its approved false-alarm check. | ML can detect masquerade attacks. |
| Leaving out whole recordings revealed failures that random splits could hide. | The failed check was caused by a coding bug. The checks found no evidence of one. |
| M1 and B0 each missed 3 of 3 development masquerades. | These three related captures give a general detection rate. |
| The rule baseline is unchanged. | M1 or B0 improve the system's final result. |

**Suggested wording for the project:**

> We tested PCA and a simpler statistical method for detecting changes in CAN payloads. Both failed our false-alarm check, which left out whole recordings (at least 296 incidents at every setting; our requirement was 0), so we turned neither on. Both also missed all 3 development masquerades in an information-only check. Our tested system uses rules, which detected 12 of 12 original attack captures and 0 of 10 masquerades in ROAD's locked test (one vehicle). Masquerade detection remains unsolved, and ROAD's locked test was not used for ML.

## 11. Freeze and next steps

[`freeze_ml.py`](../ml/freeze_ml.py) records SHA-256 values for the ML code and tests, package file, approved plan, training profile, models, made-up changes, results, validation log and decision, split manifest and lock, and rule freeze. It also records the Python and NumPy versions. The scripts prevent accidental reruns, and the freeze check detects changed files. Neither prevents deliberate bypassing.

**SHA-256 of `ml/ml_freeze.json`:** `7b6ee0688f5b5eef61082a7fe7faaf4d36c7abc5c9338034123dfbe45ebf6dda`

1. **Keep R1 and R2 as the system's active detection rules.** Do not turn on M1 or B0, or describe them as working detectors.
2. **For the hackathon, focus on sending R1 and R2 alerts to Component 4**, with a simple replay demo. It must use only approved development data, and the pitch must include the limits. Keep this code outside the frozen folders.
3. **Do not change M1 or B0 to pass these same checks.** Results from a revised method would no longer be independent of these tests. This includes changing settings, removing noisy IDs, or adding `c` values.
4. **Do not explore these failed methods on ROAD's locked data.** It could not make them valid, and would use more of the data's value.
5. **Any later ML needs a new approved plan.** Good topics include vehicle state and relationships between IDs, with **more varied normal recordings**. It also needs new masquerade data for a clean final test. CAN-MIRGU remains an **unchecked lead**, and downloading it needs separate approval.

Component 3 still only reads traffic and reports information to Component 4. It does not send, forward, block or change CAN messages.

## 12. How to check the frozen results

```bash
.venv-ml/bin/python -I ml/run_tests.py
```

```bash
.venv-ml/bin/python -I ml/freeze_ml.py check .
```

Full results: [`ml_training_checks.json`](ml_training_checks.json), [`ml_synthetic_changes.json`](ml_synthetic_changes.json), [`ml_validation_log.json`](ml_validation_log.json), [`ml_validation_decision.json`](ml_validation_decision.json) and [`ml_development.json`](ml_development.json).
