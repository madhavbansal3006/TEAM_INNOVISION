# Component 3: First Benchmark Results

**The benchmark was valid.** Every speed, full-system and real-time run gave the expected detections. Where the benchmark checked for lost input and failed writes, it found **none**. This is the first full run, and no run was replaced with a better one.

> **These results are for one Apple M5 Mac on battery power. They are NOT gateway results, and do not prove that Component 3 runs fast enough in a vehicle.** The M5 may be much faster than the gateway. All traffic was made up, so these results say **nothing about detection accuracy**. No speed target has been agreed, so there is no pass or fail for speed.

## Summary

| Question | Result on this Mac |
|---|---|
| Slowest full-path speed compared with its workload's message rate | **15×** (R1 flood). This is average speed, **not worst-case delay**. |
| Longest response time in the real-time tests | **14.4 ms** (normal traffic) |
| Lost input / failed writes | **0 / 0** |
| Highest peak memory of one CLI process | **22.2 MB**, including Python |
| Memory growth over 5.4 million messages | **+0.00 MB** (limit set in advance: 2.0 MB) |
| One message after the longest accepted gap (60 s) | Median **3.9 ms**; maximum **4.3 ms** in 50 tests. **This is not a guaranteed limit:** 3 tests in the earlier quick run reached 9.6 ms. |

## Speed

These are the **slowest** of 5 runs, in messages per second. The full path reads a file, runs the checks and detection, then creates and saves the JSON log.

| Workload | Workload rate | Frozen engine | SafeEngine | **Full path** | **Full path ÷ workload rate** |
|---|---:|---:|---:|---:|---:|
| Normal | 2,239 | 1,467,569 | 332,355 | **137,491** | **61×** |
| R1 flood | 4,239 | 1,577,886 | 115,336 | **63,563** | **15×** |
| R2 flood | 2,996 | 1,395,711 | 216,761 | **96,628** | **32×** |
| Mixed | 2,869 | 1,436,450 | 252,996 | **107,982** | **38×** |

- **The engine alone is much faster than the full path.** Do not use its speed as the speed of the whole system.
- **The safety wrapper has a cost.** In these workloads, SafeEngine used **4.3–11.3 times** as much CPU time per message as the engine alone. Creating events costs the most in the R1 flood.
- **The slowest SafeEngine call took 0.64 ms**, during the R2 flood. One check there creates 67 events, and this does not include saving them.

## Alert delay

**Parts 1 and 2 use traffic time and do not depend on the computer.** In one made-up scenario, R1 alerted immediately. R2's first alert came **102.2 ms** after the extra messages began. Waiting for the next message then added up to **2.3 ms**. **These are not real attack results.** If traffic stops, this wait has no fixed limit.

**Part 3 is software time on this Mac, in milliseconds.** It starts when the triggering message **should have arrived** and includes late sending and queue time. It ends when `on_event` starts, after the alert has been passed to the operating system for saving. **It does not include syncing to disk or sending the alert to Component 4.** There were 3 runs of 10 seconds for each workload. p50 is from the median run; the other values are from the worst run. Normal traffic has no alerts.

| Workload | p50 | p99 | p99.9 | **Max** |
|---|---:|---:|---:|---:|
| R1 flood | 0.26 | 0.40 | 4.32 | **8.49** |
| R2 flood | 5.13 | 12.19 | 13.92 | **14.03** |
| Mixed | 0.34 | 0.69 | 4.23 | **7.04** |

**The R2 flood usually takes longer** because one check can create 67 alerts. Later alerts must wait while earlier ones are saved.

## Response time

This covers **every message**, until its processing and logging are finished. All times are in milliseconds. p50 is from the median run. p99, p99.9 and the maximums are from the worst run, and CPU use is the highest of the 3 runs.

| Workload | p50 | p99 | p99.9 | **Max** | Latest sending* | Largest backlog (messages) | CPU (one core)* |
|---|---:|---:|---:|---:|---:|---:|---:|
| Normal | 0.16 | 0.63 | 5.51 | **14.40** | 14.20 | 28 | 16% |
| R1 flood | 0.20 | 0.40 | 4.40 | **8.50** | 6.79 | 31 | 54% |
| R2 flood | 0.16 | 5.92 | 7.43 | **14.04** | 7.91 | 44 | 25% |
| Mixed | 0.17 | 0.63 | 5.10 | **7.24** | 6.42 | 21 | 25% |

\* Late sending is **already included** in response time. CPU use includes both the sender and detector.

- **The longest response time was mostly late sending.** In normal traffic, the maximums were 14.4 ms for response time and 14.2 ms for late sending. Both came from the same run. Several late-sending maximums are close to 5.03 ms. Python's 5 ms thread switch interval is a likely cause because the sender and detector share one process *(inference)*. Some longer delays may come from other programs or power saving. They were **not removed**, because a real adapter could also have delays.
- **Runs varied.** For example, the maximum response time in normal traffic was 9.9, 14.4, 2.0 ms across the 3 runs. Three short runs **cannot give a guaranteed maximum**.

## Memory

- Peak CLI memory was **22.0–22.2 MB** in every idle, replay and long run. This includes Python.
- One CLI process analysed **5,398,320 messages** (40 minutes of traffic) in **41 seconds**. It saved a complete log in 3 files with all 24,000 R1 alerts. **This was not a 40-minute real-time test.**
- Median memory was **22.23 MB** in the second quarter and **22.23 MB** in the last quarter. The 2 MB limit was set before the run.
- **The flat result was checked.** A test process with 100 MB more memory measured **99.9 MB** higher using both methods. Another process that grew on purpose was flagged. The measured process was Python itself, not a separate launcher. Both memory tests are now permanent.

This result **does not rule out** a slower leak, or growth with other traffic, on other systems or over a longer real time.

## Test conditions

| Item | Value |
|---|---|
| Computer | Apple M5, 10 logical cores, 17.2 GB memory |
| Software | macOS 26.6 (arm64), CPython 3.9.6 |
| **Power** | **Battery at the start, battery at the end**; Low Power Mode off both times |
| Load average (1 minute) | 3.16 at the start, 2.32 at the end |
| Frozen baseline SHA-256 | `e35a135602583d8e3f9dddef638b87f5f006dd73ef47045ec49e89564913f60e` |
| Component 3 code SHA-256 | `8c4810a5444d43524a3df9785b13806ced5ea04c7686b86a92007c2431156b6b` |
| JSON results SHA-256 | `0f1a81de884a16a7d742f85ef8a02dcaeec216e7de1ad1b93fdb2647d347c4ab` |
| Full report SHA-256 | `e54f0e7ce914261a46d5cdc8c2ae42a2317c70625424f53e26bb53e8eb897b74` |
| Started / finished (UTC) | 2026-11-30 12:56:21 / 2026-11-30 13:00:03 |

**The Mac was using battery power.** Other tests had just ended, so the starting load average partly reflects them. Normal desktop programs and system tasks were still running. No other Component 3 tests were running. For results that are easier to compare, repeat the benchmark on mains power with other programs closed. **Keep these results too.** Do not replace them just because a later run looks better.

## Full data

- [Full report](../output/benchmarks/benchmark-20261130T130003Z-545b7d1b.md)
- [JSON results, including every run](../output/benchmarks/benchmark-20261130T130003Z-545b7d1b.json)
- [How the measurements work, and how to run them again](benchmarks_v1.md)

## What is still needed for the gateway

**These results cannot show whether the gateway is fast enough.** First, agree on the message rate, longest allowed delay and memory limit. Then test the actual gateway with its normal software, real CAN adapter, overload and slow storage. Include a real-time test that lasts for hours. If saved alerts must survive a power failure, agree on how often they are synced and test that too.
