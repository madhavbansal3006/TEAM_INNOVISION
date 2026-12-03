# CIRCUIT Component 3: Final Locked Test Report (ROAD Rules)

**Status:** the approved one-time locked test is complete. **Nothing was retuned, and no result was left out.** Result tables come directly from [`locked_test_road_results.json`](locked_test_road_results.json).

## 1. Summary

| Question | Final result |
|---|---|
| Original attacks detected | **12 of 12**. R1 detected the 2 fuzzing attacks; R2 detected the other 10, all on the attacked ID. |
| **Masquerade attacks detected** | **0 of 10. All were missed.** |
| False-alarm incidents on normal data | **0 in 0.285 h**; the 95% upper limit is **10.5 per hour** |
| Long-term goal of at most 1 false alarm per hour | **Not proven.** There is too little normal data. |

**Conclusion:** on this one vehicle, R1 and R2 detect attacks that add **unknown IDs** or **extra messages on busy IDs**. They **did not detect any masquerade attack**, where forged frames replace legitimate frames without a clear rate increase.

**Do not combine these into "12 of 22 detected".** Ten originals and ten masquerades are paired versions of the same captures. One combined score would also hide the complete masquerade failure.

## 2. How the test was run

| Check | Result |
|---|---|
| Separate user approval | Given before the run |
| Freeze file | SHA-256 matched before the run; all 33 frozen files were verified |
| Freeze file SHA-256 | `e35a135602583d8e3f9dddef638b87f5f006dd73ef47045ec49e89564913f60e` |
| Run log | Created before locked data was opened; final status: `completed` |
| Run time (UTC) | 2026-11-30 11:24:58 to 2026-11-30 11:25:03 |
| Locked data used | All 4 normal captures and all 22 attack logs; accelerator captures excluded, as planned |
| Results file SHA-256 | `fce9fcd03c3d749b0ed0a3abc3f4552a830f72a952a120964c800e916d816cdc`, matching the run log |
| Summary check | Attack summaries, per-log precision and recall, and the total false-alarm limit were recalculated from saved results with separate code. All matched. |

The summary check did **not** reopen locked data. It confirms the totals, but it is not a second run of the detector. Settings were unchanged: R1 on, R2 on at `m` = 1.1, and R3, R4 and R6 information-only. R5 cannot run on ROAD.

## 3. Attack events (primary result)

There are **12 base captures**: 12 original logs, 10 with a masquerade version. "Detected" means that R1 or R2 raised an alert on **any ID** during the attack interval and no alert was active in the previous second. The last column is the extra result for alerts on the attacked ID. Fuzzing has no single attacked ID.

| Attack type | Version | Detected | Confounded | Missed | Median delay | Max delay | Detected on attacked ID (extra) |
|---|---|---:|---:|---:|---:|---:|---:|
| **Correlated signal** (held out) | Original | 3 of 3 | 0 | 0 | 0.182 s | 0.208 s | 3 of 3 |
| **Correlated signal** (held out) | Masquerade | 0 of 3 | 0 | 3 | n/a | n/a | 0 of 3 |
| Fuzzing | Original | 2 of 2 | 0 | 0 | 0.000 s | 0.000 s | n/a |
| **Max engine coolant temperature** (held out) | Original | 1 of 1 | 0 | 0 | 0.321 s | 0.321 s | 1 of 1 |
| **Max engine coolant temperature** (held out) | Masquerade | 0 of 1 | 0 | 1 | n/a | n/a | 0 of 1 |
| Max speedometer | Original | 2 of 2 | 0 | 0 | 0.187 s | 0.191 s | 2 of 2 |
| Max speedometer | Masquerade | 0 of 2 | 0 | 2 | n/a | n/a | 0 of 2 |
| Reverse light off | Original | 2 of 2 | 0 | 0 | 0.154 s | 0.176 s | 2 of 2 |
| Reverse light off | Masquerade | 0 of 2 | 0 | 2 | n/a | n/a | 0 of 2 |
| Reverse light on | Original | 2 of 2 | 0 | 0 | 0.161 s | 0.193 s | 2 of 2 |
| Reverse light on | Masquerade | 0 of 2 | 0 | 2 | n/a | n/a | 0 of 2 |

- **Held-out attack types:** all three correlated-signal originals and the one coolant-temperature original were detected. All of their masquerades were missed. **The coolant type has only one base capture, so this result should not be generalised.**
- **Earlier indirect detection:** in development, the speedometer masquerade was detected through `280`, not the attacked ID. **This did not happen in either locked speedometer masquerade.** It cannot be relied on as masquerade detection.
- **Fuzzing is an easy case:** in runs 2 and 3, 337 of 352 and 112 of 115 injected frames used IDs not seen in training. This does not show that the rules can detect fuzzing limited to known IDs.
- **Small sample:** runs share a vehicle and injection pattern, so they are not independent. "12 of 12" **does not mean the true detection rate is 100%**.

## 4. False alarms on normal data

| Normal data | Length | Incidents | Observed rate per hour | 95% upper limit per hour | Time in alert |
|---|---:|---:|---:|---:|---:|
| **Total** | 0.285 h | 0 | 0.0 | 10.5 | 0.0% |
| Dynamometer | 0.154 h | 0 | 0.0 | 19.4 | 0.0% |
| Road | 0.131 h | 0 | 0.0 | 22.9 | 0.0% |

| Normal capture | Frames checked | Length | R1 + R2 incidents |
|---|---:|---:|---:|
| `ambient_dyno_drive_benign_anomaly` | 720,929 | 456.5 s | 0 |
| `ambient_dyno_drive_winter` | 106,939 | 47.7 s | 0 |
| `ambient_dyno_reverse` | 115,287 | 51.4 s | 0 |
| `ambient_highway_street_driving_diagnostics` | 1,053,809 | 469.9 s | 0 |

- **The limits assume independent alarms at a steady rate.** One vehicle and related driving conditions make the real uncertainty larger.
- **Recording gaps:** the planned length includes gaps. Without them, recorded time is 0.278 h, so the limit would be slightly higher, at about 10.8 per hour.
- **Zero observed alarms does not mean zero false alarms.** Showing at most 1 per hour needs about 3 hours of new, independent normal driving with zero alarms, under the same assumptions. Do not pool validation data with this test.

## 5. Window results for every attack log

Every 0.1 s, the previous 1 s is scored. Main scores use windows containing injected frames and windows before the attack. Post-attack windows are separate because the vehicle may still be affected.

| Attack log | Event result | Delay | TP | FN | FP | TN | Precision | Recall | F1 | Post-attack windows with alerts |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `correlated_signal_attack_1` | Detected | 0.208 s | 217 | 2 | 0 | 91 | 1.000 | 0.991 | 0.995 | 8 of 21 |
| `correlated_signal_attack_1_masquerade` | Missed | n/a | 0 | 219 | 0 | 91 | n/a | 0.000 | 0.000 | 0 of 21 |
| `correlated_signal_attack_2` | Detected | 0.170 s | 213 | 1 | 0 | 68 | 1.000 | 0.995 | 0.998 | 0 of 0 |
| `correlated_signal_attack_2_masquerade` | Missed | n/a | 0 | 214 | 0 | 68 | n/a | 0.000 | 0.000 | 0 of 0 |
| `correlated_signal_attack_3` | Detected | 0.182 s | 125 | 1 | 0 | 43 | 1.000 | 0.992 | 0.996 | 0 of 0 |
| `correlated_signal_attack_3_masquerade` | Missed | n/a | 0 | 126 | 0 | 43 | n/a | 0.000 | 0.000 | 0 of 0 |
| `fuzzing_attack_2` | Detected | 0.000 s | 20 | 0 | 0 | 113 | 1.000 | 1.000 | 1.000 | 0 of 0 |
| `fuzzing_attack_3` | Detected | 0.000 s | 6 | 0 | 0 | 48 | 1.000 | 1.000 | 1.000 | 0 of 0 |
| `max_engine_coolant_temp_attack` | Detected | 0.321 s | 49 | 3 | 0 | 199 | 1.000 | 0.942 | 0.970 | 6 of 7 |
| `max_engine_coolant_temp_attack_masquerade` | Missed | n/a | 0 | 52 | 0 | 199 | n/a | 0.000 | 0.000 | 0 of 7 |
| `max_speedometer_attack_2` | Detected | 0.191 s | 323 | 1 | 0 | 160 | 1.000 | 0.997 | 0.998 | 7 of 112 |
| `max_speedometer_attack_2_masquerade` | Missed | n/a | 0 | 324 | 0 | 160 | n/a | 0.000 | 0.000 | 0 of 112 |
| `max_speedometer_attack_3` | Detected | 0.184 s | 619 | 1 | 0 | 95 | 1.000 | 0.998 | 0.999 | 8 of 152 |
| `max_speedometer_attack_3_masquerade` | Missed | n/a | 0 | 620 | 0 | 95 | n/a | 0.000 | 0.000 | 0 of 152 |
| `reverse_light_off_attack_2` | Detected | 0.131 s | 246 | 1 | 0 | 131 | 1.000 | 0.996 | 0.998 | 8 of 28 |
| `reverse_light_off_attack_2_masquerade` | Missed | n/a | 0 | 247 | 0 | 131 | n/a | 0.000 | 0.000 | 0 of 28 |
| `reverse_light_off_attack_3` | Detected | 0.176 s | 252 | 1 | 0 | 165 | 1.000 | 0.996 | 0.998 | 8 of 160 |
| `reverse_light_off_attack_3_masquerade` | Missed | n/a | 0 | 253 | 0 | 165 | n/a | 0.000 | 0.000 | 0 of 160 |
| `reverse_light_on_attack_2` | Detected | 0.193 s | 377 | 1 | 0 | 204 | 1.000 | 0.997 | 0.999 | 8 of 138 |
| `reverse_light_on_attack_2_masquerade` | Missed | n/a | 0 | 378 | 0 | 204 | n/a | 0.000 | 0.000 | 0 of 138 |
| `reverse_light_on_attack_3` | Detected | 0.130 s | 244 | 1 | 0 | 230 | 1.000 | 0.996 | 0.998 | 8 of 167 |
| `reverse_light_on_attack_3_masquerade` | Missed | n/a | 0 | 245 | 0 | 230 | n/a | 0.000 | 0.000 | 0 of 167 |

- **Originals:** window recall is 0.942–1.000. Where R2 detected an attack, the few missed windows are consistent with the short delay before its first alert *(inference)*.
- **Masquerades:** recall and F1 are **0.000** in every log. With no alerts, precision is `n/a`, not 100%.
- **Precision of 1.000 does not predict real-world precision.** It reflects zero false-positive windows before these attacks. Pre-injection traffic is not certified clean, and these logs contain far more attack traffic than normal driving.
- **Ambiguous windows:** there are none. The ambiguous frame in fuzzing runs 2 and 3 appears after the last 0.1 s check, so no scored window includes it. No window inside an attack interval lacked injected frames.

## 6. Results by rule

| Rule alone | Originals: detected / confounded / missed (12) | Masquerades: detected / confounded / missed (10) | Incidents on normal data |
|---|---:|---:|---:|
| R1 (on) | 2 / 0 / 10 | 0 / 0 / 10 | 0 |
| R2 (on) | 10 / 0 / 2 | 0 / 0 / 10 | 0 |
| R3 (information-only) | 1 / 6 / 5 | 1 / 5 / 4 | 72 |
| R4 (information-only) | 0 / 12 / 0 | 0 / 10 / 0 | 102 |
| R6 (information-only) | 0 / 0 / 12 | 0 / 0 / 10 | 12 |

Information-only results **do not count as detections**. R5 is not shown because it cannot run on ROAD.

- **R1 and R2:** they detected different attacks. Neither raised any alerts on locked normal data.
- **R3:** its two detections are the original and masquerade versions of `reverse_light_on_attack_2`. It also raised incidents on normal data, so this is **not evidence of a usable detector**.
- **R4:** it was already active before all 22 attacks and raised many incidents on normal data. **Its attack alerts cannot be treated as detections.** The results support keeping it information-only.

## 7. What these results do and do not show

| Supported for this ROAD test | Not supported |
|---|---|
| All 12 original attacks were detected. | All CAN attacks, or other vehicles, will be detected. |
| R2 alerted on the attacked ID in all 10 targeted originals. | R2 can detect payload changes or low-rate attacks. |
| Both held-out attack types were detected in their original versions. | Unknown attack types in general will be detected. |
| There were 0 false-alarm incidents in 0.285 h of normal data. | The false-alarm rate is zero, or at most 1 per hour. |
| **All 10 masquerades were missed.** | The system can detect masquerade or message-suppression attacks. |

**Other limits:**
- **Not fully blind:** earlier dataset checks showed some attack details before the plan was written. Learning from normal data and fixing the options reduced this bias but did not remove it.
- **Test conditions:** every attack was recorded on a dynamometer. None was recorded on a real road.
- **Labels:** results depend on the publisher's labels, intervals and patterns.
- **Coverage:** R1 and R2 do not check known-ID payloads or the rates of 38 slower IDs. Wrong-DLC rules remain untested on real data.
- **Hardware:** gateway speed, memory and delay have not been tested. These results do not show that the system is ready for use in a vehicle.

**Suggested wording for the project:**

> On ROAD's locked test (one vehicle), our frozen rules detected all 12 original attack captures and none of the 10 masquerade versions. They raised no false-alarm incidents in 17 minutes of normal data (95% upper limit: 10.5 per hour, assuming independent alarms at a steady rate). The rules detect unknown IDs and higher message rates on busy IDs, but do not detect masquerade attacks. The test was not fully blind because some attack details were seen before the rules were planned.

## 8. What happens next

1. **Keep this result as the baseline.** Do not change its rules, settings or scores. If a bug is found, keep this result and label any corrected result **post-test**.
2. **Do not use this locked data to choose features, models or thresholds.** A later score on it may be shown only as **post-test exploration**, not as a clean final result.
3. **Focus ML on the known gap:** changes in payload and context on known IDs. Compare its masquerade detection with this baseline's **0 of 10** result, but only new data can give a clean final answer.
4. **Plan ML before training anything.** Agree on the features, a simple first model, the false-alarm limit and the data split. Train only on normal training data. Validation data has already been used to choose rules, so it is no longer fully independent either.
5. **Find new final test data first.** It needs labelled masquerade attacks, plus at least 3 hours of independent normal driving to test the false-alarm goal. If it comes from another vehicle, it also needs that vehicle's own normal training and validation data.
6. **Car-Hacking can now be used as a separate rule test**, as approved. It needs its own learned limits, and its results must stay separate. Its locked test needs separate approval. It **cannot replace** a new masquerade test.

Component 3 still only reads traffic and reports information to Component 4. It does not send, forward, block or change CAN messages.
