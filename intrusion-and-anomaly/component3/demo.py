#!/usr/bin/env python3
"""A short, honest Component 3 demo. See docs/demo_guide.md.

Usage, from the project folder:
  python3 -I component3/demo.py                 4 simulated scenes (no datasets)
  python3 -I component3/demo.py --pause         wait for Enter between scenes
  python3 -I component3/demo.py --development   also replay one approved ROAD log
                                                that R1 and R2 are known to miss

Every scene runs the real CLI and the frozen rules. The demo checks the real
results: nothing shown is a saved or made-up result. It writes nothing.

Exit codes: 0 = every scene gave its expected result (including the misses),
1 = something was different or failed, 2 = wrong option.
"""
import os
import sys

sys.dont_write_bytecode = True
HERE = os.path.dirname(os.path.realpath(__file__))
sys.path.append(HERE)

import argparse  # noqa: E402
import json  # noqa: E402
import subprocess  # noqa: E402

from circuit_component3 import load_frozen_baseline  # noqa: E402
from component3_io import simulate  # noqa: E402

TIMEOUT_S = 120
DEVELOPMENT_LOG = "road/reverse_light_off_attack_1_masquerade"
DEVELOPMENT_MESSAGES = 62_982  # the saved development result has this many messages


class Run:
    """The output of one real CLI run."""

    def __init__(self, *args):
        done = subprocess.run(
            [sys.executable, "-I", "-B", os.path.join(HERE, "c3.py"), *args],
            capture_output=True, timeout=TIMEOUT_S, stdin=subprocess.DEVNULL)
        self.code = done.returncode
        self.error = done.stderr.decode("utf-8", "replace").strip()
        self.events = [json.loads(line) for line in done.stdout.splitlines()]
        found = [e["detection"] for e in self.events if e["event_type"] == "detection"]
        self.alerts = [d for d in found if d["alert_enabled"]]
        self.information = len(found) - len(self.alerts)
        last = self.events[-1] if self.events else {}
        ended = last.get("runtime", {})
        self.finished = ended.get("code") == "RUN_ENDED"
        self.messages = ended.get("counters", {}).get("items_received", 0)

    @property
    def worked(self) -> bool:
        return self.code == 0 and self.finished

    def rules(self) -> set:
        return {d["rule_id"] for d in self.alerts}


def show_alert(alert) -> str:
    evidence = alert["evidence"]
    detail = (f"{evidence['measured']} messages in 1 second; limit {evidence['limit']}"
              if alert["rule_id"] == "R2" else str(evidence["measured"]))
    return (f"First alert: {alert['rule_id']}, CAN ID 0x{alert['can_id']:03X}, "
            f"severity {alert['severity']}, {alert['event_time_us'] / 1e6:.3f} s into the "
            f"traffic ({detail})")


def normal():
    run = Run("simulate", "normal")
    return (run, run.worked and not run.alerts and not run.information,
            [f"{run.messages:,} normal messages analysed.", "Alerts: 0"])


def unknown_id():
    run = Run("simulate", "unknown_id")
    good = run.worked and run.rules() == {"R1"} and len(run.alerts) == 5
    return (run, good, ["Five messages use a CAN ID that the model does not know.",
                        f"Alerts: {len(run.alerts)} from R1",
                        *[show_alert(a) for a in run.alerts[:1]]])


def high_rate():
    run = Run("simulate", "high_rate")
    good = run.worked and run.rules() == {"R2"}
    return (run, good, ["One known CAN ID sends too many messages for 3 seconds.",
                        f"Alerts: {len(run.alerts)} from R2. These are repeated alerts "
                        "about ONE problem, not separate attacks.",
                        *[show_alert(a) for a in run.alerts[:1]]])


def payload_change():
    baseline = load_frozen_baseline()
    changed = sum(a != b for a, b in zip(simulate(baseline, "normal"),
                                         simulate(baseline, "payload_change")))
    run = Run("simulate", "payload_change")
    good = run.worked and changed > 0 and not run.alerts and not run.information
    return (run, good, [
        f"{changed} messages from one known CAN ID have a changed payload. Their timing "
        "is the same.",
        f"Alerts: {len(run.alerts)}. R1 AND R2 MISSED THE CHANGE.",
        "They check IDs and message rates, not payload contents.",
        "This is a simulated payload change. It is NOT a real masquerade attack."])


def development():
    run = Run("replay", "--development", DEVELOPMENT_LOG)
    good = run.worked and not run.alerts and run.messages == DEVELOPMENT_MESSAGES
    return (run, good, [
        "An approved ROAD DEVELOPMENT log with a masquerade attack (reverse light off).",
        f"{run.messages:,} messages analysed. Alerts: {len(run.alerts)}. R1 AND R2 MISSED "
        "THIS ATTACK.",
        f"There were also {run.information:,} information-only results. They are not "
        "alerts: in the saved results, R4 was already active before the attack.",
        "This known result repeats an earlier test. It is NOT a new accuracy result, and "
        "must not be used for tuning."])


SCENES = (("Normal traffic (simulated)", "no alerts", normal),
          ("Unknown CAN ID (simulated)", "5 R1 alerts", unknown_id),
          ("High message rate (simulated)", "R2 alerts only", high_rate),
          ("Known blind spot (simulated)", "NO alerts: the change is missed",
           payload_change))
DEVELOPMENT_SCENE = ("Real masquerade attack (approved development log)",
                     "NO alerts: the attack is missed", development)

FACTS = """
WHAT WE CAN AND CANNOT CLAIM
- Locked ROAD test (one vehicle): 12 of 12 original attacks were detected.
- Masquerade attacks in that test: 0 of 10 were detected. This is still unsolved.
- False alarms in that test: 0 in about 17 minutes. The true rate could still be up
  to 10.5 per hour (95% limit, if alarms are independent and the rate is steady).
- That test was not fully blind. Some attack details were seen before planning.
- We also tested ML methods. They failed our false-alarm check, so ML is OFF.
- The model is for ONE ROAD vehicle only. The gateway has not been tested.
- Simulated scenes show that the software works. They do not measure accuracy.
- Component 3 reports information. It cannot block or control CAN messages."""


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        prog="demo.py", allow_abbrev=False,
        description="A short, honest Component 3 demo that includes a missed change. "
                    "Simulated scenes do not measure accuracy.")
    parser.add_argument("--pause", action="store_true",
                        help="wait for Enter between scenes")
    parser.add_argument("--development", action="store_true",
                        help="also replay one approved ROAD development log with a known "
                             "miss (needs the ROAD files)")
    args = parser.parse_args(argv)
    scenes = SCENES + ((DEVELOPMENT_SCENE,) if args.development else ())

    print("CIRCUIT Component 3: intrusion detection demo\n"
          "Each scene runs the real command line with the frozen rules.")
    failed = []
    for number, (title, expected, scene) in enumerate(scenes, 1):
        print(f"\nSCENE {number} of {len(scenes)}: {title}\nExpected: {expected}",
              flush=True)
        try:
            run, good, lines = scene()
        except Exception as err:
            print(f"  FAILED: the scene could not finish ({type(err).__name__}: {err})")
            failed.append(number)
            continue
        if good:
            for line in lines:
                print(f"  {line}")
            print("  RESULT: as expected")
        else:
            # Do not show the scene's normal text: it might not be true.
            failed.append(number)
            print(f"  FAILED: this is not the expected result. Exit code {run.code}; "
                  f"finished normally: {'yes' if run.finished else 'no'}; "
                  f"alerts: {len(run.alerts)}.")
            if run.error:
                print(f"  Last message: {run.error.splitlines()[-1]}")
        if args.pause and number < len(scenes):
            try:
                input("\nPress Enter for the next scene...")
            except EOFError:
                args.pause = False
    print(FACTS)
    if failed:
        print(f"\nDEMO FAILED: scene(s) {', '.join(map(str, failed))}. Do not present it "
              "as working.")
        return 1
    print(f"\nDEMO FINISHED: all {len(scenes)} scenes gave their expected results, "
          "including the known misses.")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print("\nDEMO STOPPED.")
        sys.exit(130)
