# CIRCUIT Component 3: Rule Baseline Plan

**Status: APPROVED on 2026-11-30, before any rules were built, thresholds set or scores calculated.** The locked test still needs separate approval.
**Scope:** Track A (ROAD raw) first. Car-Hacking follows separately (Section 8). ML and SynCAN are out of scope.
**Evidence used:** normal timing came **only from the five ROAD training entries** (2.14 hours). Validation and test entries contributed **only their durations**, from the manifest. Results are in [`training_profile.json`](training_profile.json).

## 1. Decisions to approve

| # | Decision | Recommendation | Main reason |
|---|---|---|---|
| 1 | **False-alarm target** | **0 incidents on ROAD validation** (0.54 h) when choosing settings. Long-term goal: **≤ 1 per hour**, which this data **cannot prove**. | Clear and strict, without overstating the evidence |
| 2 | **Window length** | **The last 1 second, checked every 0.1 s** | Enough messages for most IDs without a long delay |
| 3 | **Scoring** | Count **detected attack events** first, then delay, window results and false alarms. Show originals, masquerades and attack types separately. | A strong average cannot hide missed attack types |

Approving this plan also approves the rules and fixed setting choices in Section 4 and the test procedure in Section 6.

## 2. What normal training traffic shows

| Finding | Effect on the plan |
|---|---|
| All 105 real IDs appear in all five training entries. | An unknown-ID rule is reasonable. Validation will check it. |
| In 1 s windows, 67 IDs have a median of at least 5 messages. For 64 of them, the busiest window has at most 1.5 times the median. ID `280` is a clear exception: median 5, maximum 12. | Use a **separate rate limit for each ID**, not one shared multiplier. |
| The other 38 IDs send too few messages for a useful 1 s count. 27 IDs have a period of about 1 s. | Compare the time between messages instead. |
| **Every ID is silent in at least one normal 1 s window.** At least one of the 62 busy IDs (median ≥ 10 messages/s) is silent in 623 of 7,611 windows (8.2%). | A simple missing-message rule would raise many false alarms. |
| In 357 of those 623 windows, exactly 41 busy IDs are silent together. This may reflect vehicle power states *(inference)*. | Silence needs vehicle-state context, so it is **information only** for now. |
| Every ID has at least one payload bit that never changes in training. All 64 bits of ID `1E5` are constant. | A constant-bit rule is possible, but new driving conditions could change these bits. |

**Why 1 second?** This table shows how many of the 105 IDs usually have enough messages in each window:

| Window | Median ≥ 5 messages | Median ≥ 10 messages | Assessment |
|---|---:|---:|---|
| 0.5 s | 63 | 32 | Faster, but much less evidence per ID |
| **1 s** | **67** | **62** | **Best balance** |
| 2 s | 69 | 67 | Small gain; old traffic stays in the window for longer |
| 5 s | 102 | 76 | Covers slow IDs, but reacts too slowly |

The window was chosen using training traffic and response time. **Attack durations were not used.** These figures come from back-to-back windows. The real rules check overlapping windows, so their limits must be learned again from training data using the **final rule code**.

## 3. What the false-alarm target can prove

With zero alarms, the true rate could still be as high as this (one-sided 95% limit, assuming independent alarms at a steady rate):

| Normal data | Length | Limit after zero alarms |
|---|---:|---:|
| ROAD validation | 0.541 h | 5.5 per hour, **but not a valid claim after tuning** |
| **ROAD locked test** | **0.285 h (about 17 min)** | **10.5 per hour** |
| – dynamometer part | 0.154 h | 19.4 per hour |
| – road part | 0.131 h | 22.9 per hour |

- **Validation is for choosing settings, not proving performance.** Settings are chosen to give zero alarms there, so its 5.5 limit would be too optimistic.
- **The locked test gives the cleaner estimate, but it is short.** Alarms can come in groups, and all the data is from one vehicle. The real uncertainty is therefore larger.
- **Showing ≤ 1 alarm per hour needs about 3 hours of new, independent normal driving with zero alarms**, under the same assumptions. Do not pool validation with test data to reach 3 hours.

If the locked test has alarms, report the matching limit. **Do not retune the rules.**

| Incidents in the locked test | 0 | 1 | 2 | 3 |
|---|---:|---:|---:|---:|
| Observed rate per hour | 0.0 | 3.5 | 7.0 | 10.5 |
| 95% upper limit per hour | 10.5 | 16.7 | 22.1 | 27.2 |

There is no pass mark on the locked test. Report the result whatever it is.

### What counts as one false alarm?

One problem can trigger many alerts, so group them into **incidents**:
- **Grouping:** combine alerts from any enabled rule or ID when they are no more than 2 s apart.
- **Maximum length:** start a new incident after 10 s. Otherwise, one never-ending alarm would count only once.
- **Time in alert:** also report the percentage of normal time with an active alert. Each alert stays active for 1 s; overlapping alerts are counted once.

Diagnostic-only rules never count as alarms or detections. Show their output separately.

## 4. Proposed rules

Rules learn from **training data only**. Each has a small set of options **fixed in advance**. Validation chooses the **most sensitive option with zero incidents**. If no option achieves this, the rule becomes **diagnostic-only**. Rules with no options follow the same zero-incident test.

| Rule | Alert when… | Options (most to least sensitive) | Severity |
|---|---|---|---|
| **R1 Unknown ID** | An ID was not seen in training | None | High |
| **R2 High rate** (67 IDs) | The 1 s count is above `ceil(m × highest training count for that ID)` | `m` = 1.0, 1.1, 1.25, 1.5 | High |
| **R3 Early messages** (38 IDs) | The median of the last 5 gaps is below `f × median training gap for that ID` | `f` = 0.7, 0.6, 0.5, 0.4 | Medium |
| **R4 Constant-bit change** | At least `k` of an ID's last 5 messages change a bit that stayed constant in training | `k` = 1, 2, 3 | Medium |
| **R5 Wrong DLC** | The DLC was not seen for that ID in training | None | High |
| **R6 Silence** | A known ID stops sending | **Diagnostic-only**; no limit set | Info |

**Details to fix in the code:**
- **ID groups:** R2 covers IDs with a median of at least 5 messages in back-to-back 1 s training windows, including windows with zero messages. R3 covers the other known IDs, so the two never overlap.
- **Timing:** R1, R4 and R5 check each message. R2 and R3 run every 0.1 s using only current and past messages. At time `t`, the R2 window is `(t − 1 s, t]`.
- **Warm-up:** R2 needs 1 s of data. R3 needs six messages (five gaps). R4 starts with the first message, but cannot alert until it has seen `k` changed messages. Count warm-up time in all results.
- **Old evidence:** R3 and R4 check for alerts only when a new message arrives for that ID. An old message cannot keep triggering alerts. For R3, this means the next 0.1 s check after that message.
- **Offline resets:** clear message history at each new entry or recording segment, but keep the learned limits.
- **Live use:** silence must **not** reset history, because it could be part of an attack.
- **ROAD `FFF`:** these placeholder rows stay excluded.

**Coverage limits:**
- **R5 cannot run on ROAD** because its original DLC is unknown. Test it with synthetic unit tests and, later, Car-Hacking. Synthetic tests check the code, not real-world detection.
- **R6 has no suitable ROAD attack test.** SynCAN has suppression attacks, but it is a separate signal-level dataset. Do not claim that this version detects message suppression.
- **Masquerade attacks may be missed.** Their message rate can look normal, so R2 and R3 may not help. R4 may miss changes that use only normally changing bits. Report these misses as a possible reason to test ML later.
- **Accelerator captures** have no frame labels. They may be described, but never scored or used for tuning.

**No attack shortcuts:** do not use known attack IDs, payloads (including all `FF`), intervals or labels in any rule. The learned R4 rule may still react to all-`FF` payloads because some bits are normally always 0. That is valid, but fuzzing results must state it because this pattern may be easy to detect.

## 5. How attacks will be scored

Each attack log has one injection interval, so it counts as **one attack event**. Originals and masquerades are related recordings, so **show them separately and never count them as independent attacks**.

| ROAD data | Base captures | Logs | Use |
|---|---:|---:|---|
| Development | 4 | 7 | Find coding errors only |
| Locked test | 12 | 22 (12 original + 10 masquerade) | Final results |

**Primary result: attack events detected**
- Count a detection only if an enabled rule raises a **new alert inside the labelled interval**, including both ends. Alerts after the interval do not count.
- If any alert was active in the 1 s before injection starts, mark the event **confounded**, not detected. This prevents an earlier false alarm from being counted as a detection. Keep confounded events in the total.
- Show results such as "2 of 3" for each attack type, with originals and masquerades separate. Report the two held-out types, correlated signal and coolant temperature, on their own. There is only one coolant base capture, so do not generalise from it.

**Other results**

| Result | Definition |
|---|---|
| **Detection delay** | First qualifying alert minus the first frame labelled injected. Show each event, plus the median and maximum for detected events. Always show the missed and confounded counts beside them. |
| **Window precision, recall and F1** | Every 0.1 s, check the previous 1 s. It is an attack window if it contains an injected frame, and an alert if any alert is active. |
| **False incidents per hour** | Incidents in the normal validation and locked-test entries. Show the locked total, then dynamometer and road separately. |
| **Time in alert** | Percentage of normal time with an active alert |
| **Results by rule** | What each rule detects alone, plus the combined result |

**Window scoring rules:**
- Exclude any window containing an `AMBIGUOUS` frame.
- Use attack windows and fully pre-injection windows in the main scores. **Pre-injection traffic is not certified clean**, so precision is only an estimate.
- Windows after the interval that contain no injected frames are **not** negatives, because the vehicle may still be affected. Report their alerts separately.
- Include warm-up windows. If a score cannot be calculated, show `n/a`, not 0.
- Calculate scores for each log and show the underlying counts. Do not combine attack types, or originals and masquerades, into one headline score.
- Attack logs contain far more attack traffic than normal driving. **Their precision does not predict precision in real use.**

Do not use accuracy or point adjustment as results.

## 6. Keeping the test fair

1. **Build:** write the rules and unit tests using small made-up examples.
2. **Learn:** calculate each ID's limits from training data only.
3. **Choose:** run the fixed options on **normal validation data only**. Save every result, including rejected options.
4. **Debug:** run the development attacks **after** choosing the settings, and only to find coding errors. Missed attacks are results, **not a reason to change a rule or setting**. If a bug is fixed, record why, then repeat steps 2–4. Any design change needs a revised plan and approval before locked data is opened.
5. **Freeze:** save the rule code, reader and label code, scoring code, learned limits, chosen settings, manifest and this plan with SHA-256 values.
6. **Test once:** after your explicit approval, open the ROAD locked normal and attack data for the final scoring run. Log the time, frozen hashes, command and results. Report every result.
7. **No retuning:** if a bug is found after the locked run, keep the original result. Label any corrected result **post-test**, not a clean test result. Future tuning needs new, independent test data.

**Known limitation:** the earlier inspection and validation looked at attack metadata, sample rows and counts, including some from locked data. This plan was written with that knowledge, so it is **not fully blind**. Learning only from normal data, fixed options and a ban on attack-specific shortcuts reduce this risk, but cannot remove it. Attack runs also share a vehicle and injection patterns. New data from another vehicle or recording campaign would be a stronger test.

## 7. Output for Component 4

Component 3 will output **information only**. Agree the final format with the Component 4 owner.

| Field | Meaning |
|---|---|
| `event_id` | Unique alert ID |
| `event_time_us` | When the alert was raised |
| `rule_id`, `rule_version` | Which rule raised it |
| `can_id` | Related CAN ID |
| `severity` | Fixed level from Section 4: info, medium or high. **Not a probability.** |
| `evidence` | Measured value, expected limit and window length; for R4, also the changed bits |
| `alert_enabled` | `false` for diagnostic-only output |

Severity is the first version's risk information. A combined risk score would need separate approval and testing. The output has **no block, forward or recommended-action field**. Labels, dataset names and filenames must never appear in live output.

## 8. Car-Hacking follow-up

Start only after the ROAD rules are frozen. Keep the rule design, options and scoring the same, but learn new limits from Car-Hacking's own training data. **Do not combine its results with ROAD's.**

- **Development and test:** each file has 90 development bursts and 210 locked test bursts. Each burst is one event, but bursts in the same file are not independent. A burst runs from its first to its last `T` frame and ends when no `T` frame follows for more than 1 s. Pre-injection scoring is limited to time before the file's first burst. Because the locked test starts mid-recording, its window precision and F1 may be `n/a`; do not replace them by treating time between bursts as normal. Development and test are only about 1 s apart.
- **False alarms:** validation is only 142 s. Even without tuning, zero alarms would give a limit of **76 per hour**. The locked shared tail is 482 s, or **22.4 per hour** with zero alarms. Neither supports a strong claim.
- **Attack shortcuts:** DoS uses an ID that never appears in normal traffic, while gear and RPM each repeat one payload. Show each attack separately and describe these results as easy cases.
- **ID `02b0`:** show its alerts separately, because it differs between recordings even without an attack.
- **Training limits:** the training section is only 354.5 s, so learned limits may miss normal behaviour.

## 9. Build steps after approval

1. Add alert and incident types with **no control actions**.
2. Build R1–R5, plus R6 as diagnostic-only.
3. Test window edges, warm-up, resets, old evidence, low-rate IDs, constant bits, wrong DLCs and incident splitting.
4. Add checks that rules receive only `CanFrame`, use no future frames, and learn only from training entries.
5. Build and test the scoring code using small examples with known answers. Include missed, confounded, ambiguous and post-attack cases.
6. Learn limits, choose settings using validation data, then debug with development attacks.
7. Write a report **before opening locked data**. Include all options, rules made diagnostic-only, false alarms, development misses, and processing speed and memory use. Speed on this Mac will not prove that the rules run fast enough on the gateway.
8. Freeze everything and ask for **separate approval** to run the locked test.

## 10. How to reproduce the evidence

This reads only the ROAD training entries and takes about 1 minute. It sets no thresholds:

```bash
python3 -I scripts/profile_training.py . reports/training_profile.json
```
