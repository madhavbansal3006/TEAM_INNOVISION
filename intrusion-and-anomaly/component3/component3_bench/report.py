"""Save results without overwriting anything, and make a readable summary."""
import json
import os
from datetime import datetime, timezone
from uuid import uuid4

from component3_io.paths import prepare_output_folder

LAYERS = {"engine": "Frozen engine alone", "safe_engine": "SafeEngine",
          "full_path": "Full path (file, detection and saved JSON log)"}


def save(result: dict, folder) -> tuple:
    """Save JSON and Markdown as new files. Returns both paths."""
    real = prepare_output_folder(folder)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    base = os.path.join(real, f"benchmark-{stamp}-{uuid4().hex[:8]}")
    paths = (base + ".json", base + ".md")
    texts = (json.dumps(result, indent=1, allow_nan=False) + "\n", to_markdown(result))
    for path, text in zip(paths, texts):
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)  # never overwrite
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
    return paths


def _ms(us) -> str:
    return f"{us / 1000:,.3f}"


def _both(summary, key, show=lambda x: f"{x:,.1f}") -> str:
    """Typical (median) run, then the worst run, so that bad runs stay visible."""
    if summary is None:
        return "n/a"
    return f"{show(summary[key]['median_run'])} / {show(summary[key]['worst_run'])}"


def to_markdown(r: dict) -> str:
    """Every number comes directly from the saved result."""
    env, cfg, out = r["environment"], r["settings"], []
    add = out.append
    add("# Component 3 benchmark\n")
    if r["problems"]:
        add("> **INVALID: do not use these results.** At least one check failed:")
        out.extend(f"> - {p}" for p in r["problems"])
    else:
        add("**Valid:** every measured run gave the expected detections, lost no input and "
            "saved every event.")
    if cfg["quick"]:
        add("\n> **QUICK RUN: a software check only. Do not quote these numbers.**")
    add("\n**These results describe this computer during this run. They are NOT gateway "
        "results, and do not prove that Component 3 runs fast enough there. All traffic "
        "is made up, so they say nothing about detection accuracy.** There is no pass "
        "mark for speed, because no target has been agreed.\n")

    p = env["power_at_start"]
    add("## Test conditions\n\n| Item | Value |\n|---|---|")
    for name, value in (
            ("Computer", f"{env['cpu'] or 'unknown CPU'}, {env['logical_cores']} logical "
                         f"cores, {env['memory_gb']} GB memory"),
            ("System", f"{env['system']} {env['macos_version'] or env['release']} "
                       f"({env['machine']})"),
            ("Python", f"{env['python_implementation']} {env['python']}"),
            ("Power at start / end", f"{p['source']} / {r['finished']['power']['source']}"),
            ("Low Power Mode at start / end",
             f"{p['low_power_mode']} / {r['finished']['power']['low_power_mode']}"),
            ("Load average (1 min) at start / end",
             f"{env['load_average_at_start'][0]} / {r['finished']['load_average'][0]}"),
            ("Model", f"`{env['model_profile']['profile_id']}`, "
                      f"rules {env['model_profile']['rule_version']}"),
            ("Frozen baseline SHA-256", f"`{env['model_profile']['freeze_sha256']}`"),
            ("Component 3 code SHA-256", f"`{env['component3_code_sha256']}`"),
            ("Started / finished (UTC)", f"{r['started_utc']} / {r['finished']['utc']}"),
            ("Repeats", f"speed and call times {cfg['repeats']}; real time "
                        f"{cfg['real_time_repeats']}"),
            ("Extra cost of one call timer (not subtracted)",
             f"about {r['clock_cost_ns']} ns")):
        add(f"| {name} | {value} |")

    add("\n## Workloads\n\n| Workload | Messages/s | Description | Expected detections | "
        "Rejected input |\n|---|---:|---|---|---:|")
    for name, w in r["workloads"].items():
        rules = ", ".join(f"{k}: {v:,}" for k, v in sorted(w["expected_rules"].items()))
        add(f"| `{name}` | {w['messages_per_s']:,} | {w['description']} | "
            f"{rules or 'None'} | {w['rejected']:,} |")
    add(f"\nCounts are for {cfg['seconds']} seconds of traffic.")

    add("\n## Maximum speed\n\nEach result is for one process, with no timer around each "
        "message. The last column compares the **slowest** run with the rate of messages "
        "reaching that layer. It shows average speed, **not worst-case delay**. The frozen "
        "engine gets only valid messages. The other layers also get the bad input in "
        "`mixed`.\n\n"
        "| Workload | Layer | Median messages/s | Slowest | Fastest | CPU µs/message | "
        "Slowest ÷ workload rate |\n|---|---|---:|---:|---:|---:|---:|")
    for name, w in r["workloads"].items():
        for layer, title in LAYERS.items():
            t = w["throughput"][layer]
            add(f"| `{name}` | {title} | {t['messages_per_s_median']:,} | "
                f"{t['messages_per_s_slowest']:,} | {t['messages_per_s_fastest']:,} | "
                f"{t['cpu_us_per_message_median']:,.2f} | "
                f"{t['times_workload_rate_slowest']:,.1f}× |")

    add("\n## Time for each process() call (µs)\n\nEach value is **median run / worst "
        "run**. With fewer than 1,000 values, p99.9 is the same as the maximum. (With "
        "fewer than 100, so is p99.) About 0.2–0.5% of calls also run the 0.1 s checks, so p99 can miss their "
        "full cost. **Look at p99.9 and the maximum too.** The maximum can include pauses "
        "caused by Python or the operating system.\n\n"
        "| Workload | Layer | p50 | p95 | p99 | p99.9 | Max |\n"
        "|---|---|---:|---:|---:|---:|---:|")
    for name, w in r["workloads"].items():
        for layer in ("engine", "safe_engine"):
            s = w["call_times"][layer]["summary"]
            cells = " | ".join(_both(s, f"{k}_us") for k in
                               ("p50", "p95", "p99", "p99_9", "max"))
            add(f"| `{name}` | {LAYERS[layer]} | {cells} |")

    add("\n## One message after a long gap (ms)\n\nThe frozen engine catches up on every "
        "missed 0.1 s check in one call. 60 s is the longest accepted gap. **Other "
        "messages must wait during this call.**\n\n"
        "| Gap | Calls | p50 | p95 | Max |\n|---:|---:|---:|---:|---:|")
    for gap, s in r["gap_call_times"].items():
        add(f"| {gap} | {s['count']} | {_ms(s['p50_us'])} | {_ms(s['p95_us'])} | "
            f"{_ms(s['max_us'])} |")

    add("\n## Alert delay: three separate parts\n\n**1 and 2. Rule time and wait for the "
        "next message.** These use traffic time, so they are the same on every computer. "
        "They apply only to these simulated scenarios. **They are not real attack "
        "results.**\n\n| Rule | Scenario | Alerts | Rule time to first alert (ms) | Wait "
        "for next message: p50 / max (ms) |\n|---|---|---:|---:|---:|")
    for rule, d in r["rule_delays"].items():
        add(f"| {rule} | `{d['scenario']}` | {d['alerts']} | {d['detection_ms']:,.3f} | "
            f"{d['next_message_wait_ms_p50']:,.3f} / "
            f"{d['next_message_wait_ms_max']:,.3f} |")
    add("\n**3. Software time, measured in real time (ms).** It starts when the message "
        "that triggers the alert **should have arrived**, so it includes late sending and "
        "queue time. **Alert delay** ends when `on_event` starts, after the alert is "
        "passed to the operating system for saving. It does not include syncing to disk or "
        "sending the alert to another component. One message can trigger several alerts, "
        "so later alerts include the time spent on earlier ones. **Response time** covers "
        "every message, until its processing and logging are finished. Each value is "
        "**median run / worst run**. **Values per run** shows whether p99 and p99.9 are "
        "simply the maximum.\n\n"
        "| Workload | Measurement | Values per run | p50 | p95 | p99 | p99.9 | Max |\n"
        "|---|---|---:|---:|---:|---:|---:|---:|")
    for name, w in r["workloads"].items():
        for key, title in (("alert_delay", "Alert delay"), ("response", "Response time"),
                           ("sender_late", "Late sending (included above)")):
            cells = " | ".join(_both(w["real_time"][key], f"{k}_us", _ms) for k in
                               ("p50", "p95", "p99", "p99_9", "max"))
            counts = sorted({run[key]["count"] if run[key] else 0
                             for run in w["real_time"]["runs"]})
            shown = "–".join(f"{n:,}" for n in (counts[0], counts[-1])[:len(counts)])
            add(f"| `{name}` | {title} | {shown} | {cells} |")
    add("\nThe sender and detector share one Python process, so they can delay each other. "
        "A real CAN adapter may behave differently.\n\n"
        "| Workload | Largest backlog (messages) | Lost input | Failed writes | Highest CPU "
        "use, including the sender (% of one core) |\n|---|---:|---:|---:|---:|")
    for name, w in r["workloads"].items():
        t = w["real_time"]
        add(f"| `{name}` | {t['max_backlog']:,} | {t['lost_input']} | "
            f"{t['failed_writes']} | {t['cpu_percent_of_one_core_max']:.1f} |")

    add("\n## Complete CLI in its own process\n\nThis includes Python start-up, baseline "
        "checks, reading the file, detection and saving the log. Peak memory includes "
        "Python. MB means 1,000,000 bytes.\n\n"
        "| Run | Median time (s) | Median CPU (s) | Messages/s, including start-up | "
        "Highest peak memory (MB) |\n|---|---:|---:|---:|---:|")
    i = r["cli_idle"]
    add(f"| Start, check the baseline and read empty input | {i['wall_s_median']:.3f} | "
        f"{i['cpu_s_median']:.3f} | n/a | {i['peak_mb_max']:.1f} |")
    for name, w in r["workloads"].items():
        c = w["cli"]
        add(f"| `{name}` | {c['wall_s_median']:.3f} | {c['cpu_s_median']:.3f} | "
            f"{c['messages_per_s_median']:,} | {c['peak_mb_max']:.1f} |")

    n, g = r["long_run"], r["long_run"]["growth"]
    add(f"\n## Long run: does memory keep growing?\n\nOne CLI process analysed "
        f"**{n['messages']:,} messages ({n['traffic_hours']:.2f} hours of traffic) in "
        f"{n['wall_s']:,.1f} s**. This was faster than real time, so **it was not a test "
        f"lasting {n['traffic_hours']:.2f} hours**. It expected "
        f"{n['r1_alerts_expected']:,} R1 alerts. The event log used {n['log_files']} "
        f"file(s) ({n['log_bytes'] / 1e6:,.1f} MB).\n")
    if g is None:
        add("**Memory growth could not be checked: there were too few samples.**")
    else:
        add("| Memory check | Value |\n|---|---:|")
        add(f"| Samples | {len(n['samples'])} |")
        add(f"| Median, second quarter of the run | {g['second_quarter_median_mb']:.2f} MB |")
        add(f"| Median, last quarter of the run | {g['last_quarter_median_mb']:.2f} MB |")
        add(f"| Difference | {g['difference_mb']:+.2f} MB |")
        add(f"| Limit, set before the run | {g['limit_mb']:.1f} MB |")
        add(f"| Slope after start-up, per million messages | "
            f"{g['slope_mb_per_million_messages']:+.3f} MB |")
        add(f"| Peak | {n['peak_mb']:.1f} MB |")
        add("\n" + ("**Possible memory growth: the difference is above the limit and "
                    "needs to be investigated.**" if g["possible_growth"] else
                    "**The difference is within the limit set in advance.** This does not "
                    "rule out a slower leak, or growth with different traffic or over a "
                    "longer real time."))
    return "\n".join(out) + "\n"
