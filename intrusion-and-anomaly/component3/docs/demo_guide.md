# Component 3 Demo Guide

This demo takes about 3–5 minutes to present. It needs **no datasets**, internet connection or installation. It shows two kinds of alerts and **one change that the rules miss**.

**Always show the missed change.** It explains what Component 3 cannot do, and stops people from thinking that it detects every attack.

## Before you present

1. Open a terminal and go to the project folder.
2. Check Component 3. It should end with `CHECK PASSED`:

   ```bash
   python3 -I component3/c3.py check
   ```

3. Try the full demo. It should end with `DEMO FINISHED`:

   ```bash
   python3 -I component3/demo.py
   ```

If either command fails, **do not present the demo as working**. Follow the [troubleshooting steps](../README.md#troubleshooting). Do not edit files to make it pass.

## Presenting the demo

This command waits for you to press Enter between scenes:

```bash
python3 -I component3/demo.py --pause
```

Each scene runs the **real command line and frozen rules**. Nothing in the results is prerecorded.

| Scene | What you should see | What to say |
|---|---|---|
| **1. Normal traffic** | 4,969 messages and **0 alerts** | "This is made-up normal traffic. Component 3 raised no alerts. This does not measure its real false-alarm rate." |
| **2. Unknown CAN ID** | **5 R1 alerts**, starting at 3.000 s | "Five messages use an ID that the model does not know, and R1 raises an alert for each one." |
| **3. High message rate** | **39 R2 alerts**. The first is at 3.102 s: 141 messages, with a limit of 112. | "One ID is sending too many messages. R2 checks every 0.1 seconds, so these 39 alerts are about **one problem, not 39 attacks**." |
| **4. Known blind spot** | 300 changed messages and **0 alerts** | "The payload has changed, but the IDs and message timing have not. R1 and R2 **missed it**. This is made up, so it is **not a real masquerade attack**, but it shows a similar blind spot." |

Finish with the limits shown on screen. You can say:

> On ROAD's locked test, using one vehicle, our frozen rules detected all 12 original attack captures and none of the 10 masquerade versions. They raised no false-alarm incidents in about 17 minutes of normal data. The true rate could still be up to 10.5 per hour. That is a 95% limit, if alarms are independent and the rate is steady. The test was not fully blind, because we saw some attack details before planning. Masquerade detection is still unsolved. We also tested ML, but both methods failed our false-alarm check, so we did not turn ML on.

## Showing the JSON (optional)

To show the events that could later be sent to another component, run:

```bash
python3 -I component3/c3.py simulate unknown_id
```

In each `detection` event, point out `rule_id`, `can_id`, `severity`, `evidence` and `alert_enabled`. The event format is still a **draft**. **Component 4 is not connected**, and Component 3 cannot block messages.

## A real masquerade attack (optional)

**Use this only if you already have the approved ROAD files.** The clean copy does not include them. Do not send the dataset to anyone else.

This adds one real masquerade attack from a development log. **R1 and R2 are expected to miss it:**

```bash
python3 -I component3/demo.py --development
```

| Scene | What you should see | What to say |
|---|---|---|
| **5. Real masquerade** | 62,982 messages and **0 R1 or R2 alerts** | "This real recording includes a reverse-light masquerade attack, and R1 and R2 **missed it**. We already knew this result. It comes from a development log, so it is not a new accuracy result." |

- **This is not locked test data.** It was used to check for coding errors, never to choose the rules or settings.
- **ROAD's masquerade logs are based on real attacks.** The dataset authors removed the legitimate messages that conflicted with the forged ones.
- **This scene also shows 1,235 information-only results.** These are not alerts. In the saved results, R4 was already active before the attack, so **do not count them as detections**.
- **Do not use the speedometer masquerade to claim success.** In development, R2 alerted on a different ID, `280`, not the attacked ID, `0D0`. In the locked test, both speedometer masquerades were missed.

## Questions you may be asked

| Question | Honest answer |
|---|---|
| **Does it use ML?** | No. We tested PCA and a simpler statistical method. Both failed our false-alarm check, so ML is off. |
| **Can it detect every attack?** | No. It missed all 10 masquerades in the locked test. It can also miss replayed or suppressed messages, payload changes and attacks on slower IDs. |
| **Does "no alerts" mean safe?** | No. The rules can miss attacks. Also check for rejected, missing or incomplete data. |
| **Does it block attacks?** | No. Component 3 only reports information. |
| **Will it work on another car?** | We have not tested that. The model is for one ROAD vehicle. Another vehicle needs its own approved data, model and tests. |
| **Is it fast enough for the gateway?** | We do not know. We tested it on one Apple M5 laptop, not the gateway. No speed target has been agreed. |
| **What was its longest delay?** | In our short tests, the longest response time was 14.4 ms. They used an Apple M5 laptop on battery power and made-up traffic. This is **not a guaranteed maximum**, or a gateway result. |
| **Is it connected to Component 4?** | No. Component 3 works by itself, and its event formats are drafts. |
| **Why are there so many R2 alerts?** | R2 checks every 0.1 seconds, so one problem can create many alerts. This version does not group them into incidents. |
| **How do you know the detector has not changed?** | It checks a known freeze checksum and all 33 frozen files before loading. This finds accidental changes, but it cannot stop someone who can change every saved check. |

## Claims to avoid

Do not say that Component 3:
- detects all attacks, masquerades or message suppression
- detected "12 of 22" attacks
- uses ML to detect attacks
- has a false-alarm rate of zero, or no more than 1 per hour
- is always "at least 15 times" faster than the message rate (a second benchmark run measured 14.8)
- runs in real time on the gateway, or always responds in under 15 ms
- works on every vehicle, or is ready to use in one
- blocks attacks, or is connected to Component 4
- measures real-world accuracy with the simulator
