# CIRCUIT Component 3: ML Plan for Masquerade Attacks

**Status: APPROVED on 2026-11-30, before any model was trained, threshold set, or package or dataset downloaded.** The separate approvals listed in Section 1 are still required.
**Goal:** find suspicious **payload behaviour on known CAN IDs**, where the frozen rules detected **0 of 10** masquerades.
**New evidence:** payload patterns came **only from the five ROAD training recordings** ([`ml_training_profile.json`](ml_training_profile.json)). The dataset leads in Section 8 came from web search results; no dataset files were opened.

> **This plan is not blind.** It was written after seeing the ROAD locked results. ROAD's locked data therefore **cannot provide a clean final ML result**. A clean result needs new data.

## 1. Decisions to approve

| # | Decision | Recommendation |
|---|---|---|
| 1 | **First model** | **M1:** a separate PCA model for each of the 67 busy IDs, using only payload bits |
| 2 | **Comparison method** | **B0:** the same features and process, **without PCA** |
| 3 | **Data use** | Choose settings by leaving out whole **training recordings**. Check ROAD validation once. **Never use attacks to choose anything.** |
| 4 | **When to keep a method** | It must pass the false-alarm and usefulness checks in Section 6. PCA must also clearly beat B0, unless B0 fails its own checks. Otherwise, PCA is not used. |
| 5 | **Clean final test** | Use new masquerade data and at least 3 hours of independent normal test data. **Check CAN-MIRGU first.** |

**Separate approvals are needed** to install NumPy, download a dataset, explore ROAD's locked data again, or run any final test. Approving this plan does **not** approve those steps.

## 2. What the training data shows

For each recording, the profile found bits that stayed constant in the **other four**, then checked whether they changed in the recording left out:

| Recording left out | IDs with a newly changing bit | Messages affected |
|---|---:|---:|
| Basic dynamometer drive | 6 | 2,514 of 2,802,432 (0.09%) |
| Extended dynamometer drive | 5 | 1,605 of 1,335,049 (0.12%) |
| Idle and infotainment | 3 | 1,989 of 1,473,098 (0.14%) |
| **Exercise all bits** | **36** | **83,071 of 4,136,020 (2.01%)** |
| **Road drive (training part)** | **33** | **321,607 of 6,444,308 (4.99%)** |

- **Normal payloads vary between recordings.** This happens for **63 of 105 IDs** in at least one test, including 38 of the 67 busy IDs. It helps explain why R4 raised false alarms.
- **Random row splits would be misleading.** They would put nearly identical traffic in both sets and hide these differences. **Whole recordings must be left out.**
- **The busy IDs have changing payloads to learn from.** All 67 have at least one changing bit. Payloads repeat between at least 99% of consecutive messages for 16 of these IDs, but fewer than 50% for 30 of them. A "frozen payload" may look normal for some IDs, so each ID needs its own model.

## 3. Proposed methods

**What is PCA?** It learns how a group of values normally change together. If a new example does not fit those patterns, its **reconstruction error** is high. PCA is small, learns without attack labels and is easier to explain than a neural network.

### Features

Use the same 1 s window as the rules, `(t − 1 s, t]`, checked every 0.1 s. For each ID, calculate:

| Feature | Number | Meaning |
|---|---:|---|
| Bit average | 64 | How often each payload bit is 1 |
| Bit flip rate | 64 | How often each bit changes between consecutive messages **in the same window** |

- **IDs covered:** the same 67 IDs as R2. They usually have enough messages in 1 s. This group was chosen from training traffic, **not from attacked IDs**. However, earlier results showed that these IDs include the known attacked IDs, so this choice is not blind either.
- **Minimum messages:** each ID needs at least 5 messages in the window. Otherwise, the result is **"not scored"**, never "normal". Report the percentage not scored.
- **Excluded inputs:** message count, time, CAN ID as a number, filename, recording, labels and attack metadata. Rate changes are already checked by R2. The CAN ID only selects which model to use.
- **Constant features:** drop features that do not change in the model's fitting data. Otherwise, M1 would repeat R4's false-alarm problem. This means **M1 may miss changes to normally constant bits**.

### Two methods, same process

| Method | Score for each ID and check |
|---|---|
| **M1 (PCA)** | Scale each feature using its fitting-data mean and standard deviation. Keep the fewest PCA components that explain at least **95%** of the variance. Score = mean squared reconstruction error. |
| **B0 (no PCA)** | Use the same scaled features. Score = mean squared scaled value. |

This makes B0 a fair test of **whether PCA itself helps**. The 95% value is fixed and will not be tuned. If PCA has no remaining error to score for an ID, that ID is **not covered by M1**. It must not count as normal.

**Known PCA weakness:** an extreme change can still follow a learned PCA pattern and get a low error. B0 may detect some of these changes.

**Alert score:** use the **lowest of three consecutive scores**. The checks are 0.1 s apart, so the first and third are 0.2 s apart. Each method alerts only when this score is **above** its limit, so one brief spike is not enough. An unscored check or an offline reset restarts this count.

**Why not deep learning first?** There are only five training recordings from one car, no clean test set and no measured gateway capacity. A larger model would be harder to explain and easier to overfit. Consider one only under a new plan, if simple methods fail for a clear reason.

## 4. How the data may be used

| Data | Allowed use | Not allowed |
|---|---|---|
| **5 ROAD training recordings** | Fit models, choose settings by leaving out recordings, and add made-up changes | Use a random row or window split |
| **4 ROAD validation entries** | Check the chosen settings **once** for false alarms | Fit models, choose settings or try more options after a failure |
| **7 ROAD development attack logs** | Find coding errors after all choices are final | Choose features, settings, limits or which method to keep |
| **ROAD locked data** | None in this plan. Any exploration needs separate approval (Section 7). | Make any choice or claim a clean final result |
| **4 accelerator captures** | None | Use as normal data or calculate a frame-level score |
| **Car-Hacking** | None in this plan. It stays in its own rule-test track. | Mix with ROAD or replace a masquerade test |
| **New dataset** | Only under a separately approved split (Section 8) | Look at test attacks before the method is frozen |

**ROAD validation is not fresh.** It was already used to choose rules, and its R4 results influenced this plan. A pass is only a **safety check**, not proof of performance.

## 5. Fitting models and choosing limits

**Fitting:** use complete, back-to-back 1 s windows, because overlapping windows mostly repeat the same data. **Limits:** use the same overlapping 0.1 s checks as the live detector.

Choosing limits uses two layers of left-out recordings:

1. **Outer layer:** leave out one training recording for testing. Use only the other four for every step below.
2. **Inner layer:** leave out each of those four in turn. Fit on the other three, then score the one left out. This gives normal scores from recordings the model did not learn from.
3. **Set each ID's limit:** `limit = c × highest inner alert score`. Fit the model again on all four recordings.
4. **Test the outer recording** and count false-alarm incidents.
5. Repeat for all five outer recordings, using the same `c` each time.

The only options are `c` = **1.0, 1.25, 1.5 or 2.0**, from most to least sensitive. M1 and B0 each use their **smallest `c` with zero incidents across all five outer tests**. If none works, that method becomes **information-only**. If an ID cannot be scored or given a limit, report it as **not covered**.

For the final version, fit on all five recordings. Set each limit using `c` and the scores from five models that each leave one recording out. A single unusual normal recording can raise a limit and hide attacks. **Report each ID's limit and which recording set it.**

The five outer tests cover 2.14 hours, and the same tests choose `c`. Zero incidents **would not prove** a rate of at most 1.4 per hour, even though that is the simple 95% limit for zero alarms in that time.

## 6. Deciding whether a method is useful

### Made-up payload changes

Add changes **only to the outer left-out training recording**, after choosing its model and limits. Never use them for fitting or setting limits. Keep the original message times and counts, so a rate rule gets no extra clue:

| Change | What happens |
|---|---|
| **Freeze** | Repeat the ID's last payload from before the change |
| **Fixed byte** | Set one byte that changes in the four fitting recordings to a fixed random value |
| **Replay** | Use payloads from the same ID and recording segment, at least 60 s earlier |

- **Number:** 20 examples of each type in each of the five recordings, or **300 in total**. Each lasts **5 s**, affects one covered ID and is tested alone. Use random seed `20261130`. Save every choice in a list **before scoring**, and use the same list for M1 and B0.
- **Sampling:** choose uniformly from the 67 busy IDs, then from valid start times. Leave at least 2 s of scored traffic before the change. If an ID has no valid start time or the change does not alter a payload, draw again and report the redraw count. Do not remove IDs that M1 or B0 cannot score; those examples count as missed.
- **Detection:** use the existing event scoring, but count alerts only from the changed ID. A pre-change alert makes it confounded, not detected. Compare each result with the same unchanged traffic too, so normal alerts are visible.
- **Do not use known attacks:** never copy their IDs, values, intervals or payloads.

These examples test sensitivity, but **they are not real attacks**. They cannot show how well a method detects real masquerades. Replayed payloads can look normal, so they may be missed.

### Checks for each method

| Check | Requirement |
|---|---|
| **A. Left-out training recordings** | Zero incidents across all five outer tests at one approved `c` |
| **B. Made-up changes** | Detect at least **20%** overall, averaging the three types equally |
| **C. ROAD validation** | Zero incidents, using final settings and checked once. Run only if A and B pass. |

**Choose at most one method:**
1. If only one method passes A–C, choose it.
2. If both pass, choose **M1 only if it detects at least 10 percentage points more** than B0 overall. Otherwise, choose the simpler **B0**.
3. If neither passes, **do not turn on either method**. Report the result and keep R1 and R2 as they are.

If B0 is chosen, call it a **statistical anomaly detector, not ML**. Report each change type separately as well as the overall average. The 20% and 10-point limits are project choices fixed in advance, **not proof that a method is good enough for a vehicle**.

After choosing a method, check R1, R2 and that method together on the same validation results. R1 and R2 had no validation incidents, so a passing method should also give zero combined incidents. Check this anyway. A code or scoring mismatch must be fixed and documented, and any rerun must be labelled.

## 7. Development checks, freeze and reporting

1. **Development attacks:** run M1 and B0 on the 7 development logs **only after the method is chosen**. Report originals, masquerades and each attack type separately, along with results on the attacked ID. A missed attack is a result, **not a reason to change the method**. For a coding bug, document the fix, repeat Sections 5–6 and label the repeated validation check.
2. **Freeze:** save SHA-256 values for the ML code, tests, plan, model, limits, made-up change list, results, split manifest, rule-baseline freeze file and package versions. Save the model as **JSON, not pickle**, because loading an untrusted pickle file can run code.
3. **Optional ROAD exploration:** after the ML freeze and a **separate approval**, the frozen method could be run on ROAD's locked data. Record every run, show all results and label them **"post-test exploration"**, including when comparing masquerade results with the rules' 0 of 10. It cannot be a clean final result or be used for tuning. Until then, ML code must not contain any way to unlock that data.

**Always report:** detections by type, delay, window results, false-alarm incidents, time in alert, the percentage not scored, and results by ID. Show R1 + R2, the chosen method, and the combined system separately. Do not use accuracy, point adjustment or one combined headline score.

## 8. New data for a clean final test

These are **leads only**. Their files, labels, downloads and current terms have not been checked.

| Dataset | What sources say | What to check |
|---|---|---|
| **CAN-MIRGU** (check first) | Modern vehicle in real-world driving. The [NDSS listing](https://www.ndss-symposium.org/?p=17413) describes 17 hours of normal data. The [paper](https://rgu-repository.worktribe.com/OutputFile/2577488) describes 26 physically verified injection attacks and **10 simulated masquerade and suspension attacks combined**. The [UCI page](https://archive.ics.uci.edu/dataset/1035/can-mirgu) lists a CC BY 4.0 licence. | **How many attacks are masquerades**, raw payloads and labels, how normal recordings are separated, duplicates, and why UCI lists "48 instances" when the paper describes 36 attacks |
| **can-train-and-test** | [Four vehicles](https://arxiv.org/pdf/2308.04972), normal traffic, and attacks including spoofing. A later v1.5 version is also available. | Whether it has **true masquerades**. Spoofing alone is not enough, because the legitimate messages may still be present. Also check its terms and splits. |

CAN-MIRGU is the best lead because it appears to have both masquerades and enough normal data. Its masquerades are **simulated**, so they still would not prove detection of real masquerades. It also uses another vehicle. **A ROAD-trained model cannot simply be applied to it.** CAN-MIRGU would test whether the frozen **method** works after it learns that vehicle's normal traffic.

Before using a new dataset:
1. **Approve the download** after seeing its exact source, files, size and licence.
2. Inspect only its documentation, filenames, recording details and checksums. Then approve a split by **whole recording**. Do not inspect test payloads, labels or attack details.
3. Use separate normal recordings for training, validation and testing. Reserve at least **3 hours of normal test recordings**. Zero alarms there would support at most 1 per hour, if alarms are independent and occur at a steady rate. Any alarm would mean this amount of data is not enough to support that claim.
4. Reserve masquerades for testing and keep related versions together. State the number of **independent base captures** before opening them. If there are too few, do not claim a general detection rate.
5. Build and test its parser using documentation, small made-up examples and **training files only**. Lock and checksum the test files without reading their contents.
6. Keep the features, PCA rule, options and checks the same. Learn new models and limits from the new vehicle's normal training data only. Check that the dataset has enough separate training recordings; if not, revise and approve the plan **before using its data**. If the approved process turns the method off, report that result instead of adding options.
7. **Freeze everything and ask for separate approval** before one final test.

If there is no suitable dataset in time, show ML only as an **exploratory prototype**. Use the rule results as the main tested result.

## 9. Output and live use

The chosen method uses the existing `DetectionEvent` format. The Component 4 owner should agree to these values:

| Field | Value |
|---|---|
| `rule_id` | `M1` or `B0` |
| `severity` | `medium` (fixed, **not a probability**) |
| `evidence` | Alert score, limit, message count, window length and the **three features that contributed most** |
| `alert_enabled` | `true` only if the method passes every check; otherwise `false` |

- **Input:** the detector gets only `CanFrame`, plus the learned model and limits. It uses current and past messages only. It has no access to labels, filenames or dataset names.
- **Reset:** offline tests reset history between recordings and segments. **Live silence must not reset history.** It may be part of an attack, so report when an ID cannot be scored.
- **Explanation limits:** the top features show what affected the score, **not who sent a message or why**.
- **No control:** Component 3 still cannot send, forward, block or change CAN messages.

## 10. Build steps after approval

**Keep the rule baseline separate.** Put ML code in `ml/`, with its own tests. Do not add or change Python files in `src/`, `scripts/` or `tests/`, because that would make the rule freeze check fail. If the shared code needs changing, stop and ask first. Check the rule freeze before and after each stage.

**Installation:** Python 3.9.6 is installed, but NumPy is not. PCA needs fast matrix maths, so NumPy is the **only proposed package**. Use a separate `.venv-ml/` environment and pin the exact version. NumPy 2.0 is the last release series expected to support Python 3.9; confirm this before installing. **Before downloading it, show the exact file, source, size and SHA-256, then ask for approval.** scikit-learn and deep-learning libraries are not needed.

1. After NumPy is approved, create the environment and record its version and checksum.
2. Build the feature code and use the same code for training and live checks.
3. Build M1, B0, the limits, the made-up changes and JSON saving and loading.
4. Test small cases with hand-calculated features and answers. Cover window edges, resets, dropped features, zero PCA error, unscored IDs, repeatable results and saved models.
5. Test that **later frames cannot change earlier alerts**, inputs are limited to `CanFrame`, each left-out recording stays out of fitting and limits, and ML code never unlocks locked data.
6. Save the made-up change list, then run Section 5 and checks A–B using **training data only**.
7. Run check C on validation **only** for methods that passed A and B. Choose a method, then use development attacks only to find coding errors.
8. Measure speed, time per check, and memory with and without training. **Results on this Mac do not prove that it will work on the gateway.**
9. Report every option, result and failed check. Freeze the method, then **stop and ask** before any ROAD exploration.

## 11. Main risks and limits

| Risk | Plan |
|---|---|
| **New normal driving looks suspicious** | Leave out whole recordings and turn the method off if it fails. |
| **Limits become too high to detect attacks** | Report the recording that set each limit, and require the 20% check. |
| **A forged payload looks normal** | Test replay and report misses. Detecting this may need relationships **between IDs**, which M1 does not check. |
| **Slow IDs are missed** | State that M1 and B0 do not cover the 38 slower IDs. |
| **Constant-bit attacks are missed** | Report this limit. R4 is still too noisy to raise alerts. |
| **Messages are missing** | Report unscored IDs. Do not claim to detect message suppression. |
| **The made-up changes favour one method** | Fix the list in advance, show each type separately, and never call them real attacks. |
| **Earlier attack knowledge affects the plan** | Say that the plan is not blind, never use attacks for choices, and require new data for a clean test. |
| **The model uses too much gateway capacity** | Measure it on the actual gateway before making a real-time claim. |

**A failed model is still a useful result.** It would show that this simple approach does not work reliably on this data, without hiding the problem through extra tuning. Relationships between IDs could be the next idea, but they need a new plan.

## 12. How to reproduce the training evidence

This command reads only ROAD training recordings and trains nothing. It took about 40 seconds on this Mac:

```bash
python3 -I ml/profile_payload.py . reports/ml_training_profile.json
```
