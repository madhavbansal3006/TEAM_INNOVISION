# Component 3 Benchmarks v1

The benchmarks measure Component 3's speed, delay and memory use on **one computer**. They use only made-up traffic and Python's standard library, and they open no datasets.

**These are not gateway results. They do not prove that Component 3 runs fast enough in a vehicle, and they say nothing about detection accuracy.** No speed target has been agreed, so there is no speed pass mark.

## Running the benchmarks

Run these commands from the project folder. You need macOS or Linux, and Python 3.9 or later. They have been tested only on macOS with Python 3.9.6.

The first full run took just under 4 minutes on an Apple M5. Slower computers may take longer. (The program's own help text estimates 10 minutes.) See the [first results](benchmark_results_v1.md).

```bash
python3 -I component3/benchmark.py
```

The quick run takes about 15 seconds. It checks only that the benchmark software works, so **do not quote its numbers**:

```bash
python3 -I component3/benchmark.py --quick
```

Each run saves a **new** JSON file and Markdown report in `component3/output/benchmarks/`, without overwriting earlier results. Use `--output-dir` to choose a different folder. Inside the project, only `component3/output/` is allowed. Temporary recordings and logs go in the system's temporary folder and are deleted afterwards.

**For results you can compare, use mains power, turn off Low Power Mode, close other programs and avoid using the computer.** The report records the power source, Low Power Mode and load average at the start and end, but not changes in between. It also records the CPU, memory, operating system, Python version, model and Component 3 code checksum. **It does not record the computer name, username or file paths.**

| Exit code | Meaning |
|---:|---|
| `0` | The benchmark is valid. **This does not mean that it was fast.** |
| `1` | The benchmark is invalid or failed. An invalid report is still saved and marked **INVALID**. |
| `2` | Invalid option |

## Workloads

Each workload uses a repeatable 10-second block of traffic. All 105 known IDs send at close to their normal rates, about **2,240 messages/s** in total. This is close to the average rate in the ROAD recording used for the earlier speed test.

| Workload | Traffic | Purpose |
|---|---|---|
| `normal` | Normal rates only; no detections | Typical traffic |
| `r1_flood` | Normal traffic plus 2,000 unknown-ID messages/s | The most R1 alerts in these tests: one for each unknown-ID message |
| `r2_flood` | All 67 R2 IDs send above their limits | The most R2 alerts possible: up to 670 per second |
| `mixed` | Normal traffic plus unknown IDs, one fast ID (R2), changed payloads (R4) and 30 bad input lines per second | Several kinds of work together |

The long run uses normal traffic plus 10 unknown-ID messages per second. **No workload copies real attacks or uses attack data.** For comparison, a classic 500 kbit/s CAN bus can carry at most about 4,500 8-byte standard frames per second, before bit stuffing. Shorter frames or several buses can produce more messages. Higher rates than those in these workloads have not been tested, so these are **not worst-case tests for every vehicle**.

## When results are valid

**Wrong results can never count as fast results.** Before timing a workload, the benchmark runs it through the frozen engine and SafeEngine, and compares every detection. It also makes these checks:

| Runs checked | Checks |
|---|---|
| Frozen engine and SafeEngine speed runs | The total number of detections must match. |
| Full-path, CLI and long runs | Logs must be complete, with the expected number of detections for each rule. |
| Full-path and real-time runs | The run must be OK, with no lost input or failed writes, and the expected number of rejected messages. |
| Real-time runs | Every message must be analysed and have its response time measured, with the expected number of detections for each rule. |
| CLI and long runs | The exit code must be correct. |
| Long run | Every message must be sent, and there must be enough memory samples. |
| Whole benchmark | The Component 3 code checksum must be the same at the end. |

If any check fails, the whole benchmark is marked **INVALID**. The separate per-call timing runs do not check their detections again. Possible memory growth does not make the benchmark invalid, but the report clearly says that it needs to be investigated.

## What is measured

### Speed

| Layer | What is included |
|---|---|
| **Frozen engine alone** | `RuleEngine` only. It gets only valid messages that are already in memory. |
| **SafeEngine** | Input checks, the frozen engine and creating events. It also gets bad input. |
| **Full path** | Reading and parsing a file, SafeEngine, creating JSON and saving it to a log on disk. This includes the final sync and close, but **not continuous syncing**. |

These runs do not time individual messages. Each layer has one warm-up run, which is not used in the results, followed by 5 measured runs. The report shows the **median, slowest and fastest** speeds. It also compares the slowest speed with the workload's rate. **This shows average speed, not worst-case delay.**

### Time for each call

Separate runs time each `process()` call. Garbage collection stays on, as in normal use. The report shows the approximate time added by the timer, but does not subtract it.

Percentiles use the **nearest-rank method**, so each one is a real measurement. With fewer than 100 measurements, p99 is the same as the maximum. With fewer than 1,000, p99.9 is the same as the maximum. Repeated runs are shown as **median run / worst run**, and percentiles are never averaged across runs (except that the median of an even number of runs is the midpoint of the middle two).

About 0.2–0.5% of calls also run the 0.1-second checks, so **p99 can miss their full cost. Check p99.9 and the maximum too**. A very high maximum can come from Python or another program, but it is still a real delay. In real-time tests, Python's 5 ms thread switch interval may cause some delays of about 5 ms, because the sender and detector share one process. The benchmark does not remove it.

### Long gaps

After a gap, the frozen engine runs every missed 0.1-second check in one call. This test measures one message after gaps of 1, 10 and 60 seconds. Each is measured 50 times, with a new engine each time. **60 seconds is the longest gap that the input policy accepts.** All other messages must wait during this call.

### Alert delay

Alert delay has three parts. **Do not mix them up:**

| Part | Meaning | Depends on the computer? |
|---|---|---|
| **1. Rule time** | From the first unusual message to the first alert's event time | No |
| **2. Wait for the next message** | From the event time until the next message makes the engine run that check. R1 does not have to wait. | No |
| **3. Software time** | From when that message **should have arrived** to when `on_event` starts | **Yes** |

Parts 1 and 2 use traffic time from the Phase 2 simulator scenarios. **They are not real attack results.** Other traffic can have different delays. If traffic stops, part 2 has no fixed limit because the engine must wait for another message. Alerts raised during final checks, when the run ends, are not included in alert delay.

For part 3, a sender thread adds messages to the live queue at real speed. Each test lasts 10 seconds and is repeated 3 times. Timing starts at the **planned arrival time**, not when the message is picked up, so it includes late sending and queue time. **A queue cannot hide its own delay.** The sender never slows down when analysis is slow. If the queue fills up, messages are lost, and the benchmark becomes invalid.

- **Alert delay** ends when `on_event` starts. By then, the alert has been given to the operating system to save. **This does not mean that it has been synced to disk or received by another component.** One message can trigger several alerts, so later alerts include the time spent on earlier ones. Information-only results are not included.
- **Response time** covers every message until its processing and logging are finished.
- **Late sending** shows how late the sender added each message. It is already included in alert delay and response time, so **do not subtract it or add it again**.
- **Backlog** is the largest number of messages waiting when the pipeline collects one, not including that message. It can be slightly too low because the sender counts each message just after adding it.
- **CPU use** includes both the sender and the detector. 100% means one full core.

The sender and detector run in the same Python process, so each can delay the other. A real adapter could behave differently. **This test does not include CAN hardware, the operating system's CAN driver, network delay or Component 4.**

### The complete CLI and memory

The real CLI runs in a separate process, so its **peak memory** does not include the benchmark's own data. For each workload, the benchmark replays a recording and saves a log. It also measures an idle run that starts up, checks the baseline and reads empty input. Times and peak memory include Python starting up. The benchmark checks the event log, but does not read the CLI's status messages. 1 MB is 1,000,000 bytes.

### Long run

One real CLI process analyses **40 minutes of traffic, about 5.4 million messages, as fast as possible**. It saves one complete event log, using several files if needed. `ps` takes about 100 samples of its **current memory**. **This does not test 40 minutes of real time.** It cannot show problems that need more real time, or slow changes in the operating system. Other traffic could also use memory differently. Up to a pipe buffer of messages may be waiting, so a memory sample can be slightly ahead of analysis. The operating system can compress memory or move it to disk, which can lower these measurements.

**The memory-growth rule was chosen before any long run:**
1. Ignore the first quarter of the samples because the program is still starting up.
2. Compare the median of the second quarter with the median of the last quarter.
3. If the last-quarter median is more than **2.0 MB higher**, report **possible memory growth**.

The slope is included only as extra information. **A pass does not prove that there is no memory leak.** It means only that the difference in this test was within the limit.

## Before using these results for the gateway

1. Agree on the required message rate, longest allowed delay, memory limit and number of CAN buses.
2. Run the same benchmark on the **actual gateway**, with its normal software running and realistic power and temperature conditions. If the gateway does not support macOS or Linux and Python 3.9, its benchmark must be planned separately.
3. Test the **real CAN adapter** and realistic message bursts, including overload. Also test the connection to Component 4, once integration is approved.
4. Run a real-time test that lasts for hours. Include restarts, long gaps, a full disk and slow storage. If saved alerts must survive a power failure, agree on how often to sync them and test that too.
5. Compare results only when the hardware, power, software, code checksum and settings match, or clearly list every difference.
