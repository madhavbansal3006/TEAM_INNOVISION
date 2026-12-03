"""Component 3 commands: check, simulate, replay and run.

The CLI only connects the approved Phase 1 and Phase 2 parts. It cannot unlock
data, change rules or settings, use ML, or send, forward, block or change CAN
messages.
"""
import argparse
import json
import math
import signal
import threading
from collections import Counter
from contextlib import contextmanager

from circuit_component3 import (BaselineError, SafeEngine, load_frozen_baseline)
from component3_io import (APPROVED_DEVELOPMENT_LOGS, ENDED, SCENARIOS, WAITING, EventLog,
                           EventLogError, FileSource, IterableSource, PacedSource,
                           PathRefused, Pipeline, PipeSource, ReplayRefused, Source,
                           encode_message, open_development_replay, simulate)
from component3_io.replay import MAX_SPEED, MIN_SPEED

from .streams import check_output_stream, flush_python_streams, say, write_all

# Exit codes describe the SOFTWARE, never whether an attack happened.
OK = 0
INTERNAL_ERROR = 1
USAGE_ERROR = 2          # used by argparse
BASELINE_REFUSED = 3
INPUT_REFUSED = 4
INCOMPLETE = 5
OUTPUT_REFUSED = 6
MESSAGES_REJECTED = 7
# A signal that ends a run cleanly gives 128 + its number (Ctrl+C = 130).

MB = 1_000_000
MAX_FILE_BYTES = 10 * MB


class StopAwareSource(Source):
    """Do not call the end of input normal after a stop request.

    In "A | B", Ctrl+C reaches both programs. If A exits first, B's input ends, but
    it may have been cut short. Returning WAITING makes the pipeline check for the
    stop request, so it records stop_requested instead of input_ended.
    """

    def __init__(self, source: Source, stop: threading.Event):
        self._source, self._stop = source, stop

    @property
    def dropped(self) -> int:
        return self._source.dropped

    def receive(self, timeout=None):
        item = self._source.receive(timeout)
        return WAITING if item is ENDED and self._stop.is_set() else item

    def close(self):
        self._source.close()


def _whole_number(low: int, high: int):
    def convert(text: str) -> int:
        try:
            value = int(text)
        except ValueError:
            value = None
        if value is None or not low <= value <= high:
            raise argparse.ArgumentTypeError(f"must be a whole number from {low} to {high}")
        return value
    return convert


def _speed(text: str):
    if text == "max":
        return None
    try:
        value = float(text)
    except ValueError:
        value = math.nan
    if not MIN_SPEED <= value <= MAX_SPEED:
        raise argparse.ArgumentTypeError(
            f"must be 'max' or a number from {MIN_SPEED} to {MAX_SPEED:g}")
    return value


def _seconds(text: str) -> float:
    try:
        value = float(text)
    except ValueError:
        value = math.nan
    if not 0.1 <= value <= 86_400:
        raise argparse.ArgumentTypeError("must be a number from 0.1 to 86400")
    return value


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="c3.py", allow_abbrev=False,
        description="CIRCUIT Component 3: detect suspicious CAN messages with frozen rules. "
                    "It reports information only and cannot control CAN messages. The model "
                    "is for one ROAD vehicle only.",
        epilog="JSON lines go to standard output. Status and errors go to standard error. "
               "Exit code 0 means the software worked. It does NOT mean there was no attack.")
    commands = parser.add_subparsers(dest="command", required=True, metavar="COMMAND")

    output = argparse.ArgumentParser(add_help=False)
    group = output.add_argument_group("output")
    group.add_argument("--log-dir", metavar="FOLDER",
                       help="also save events here (inside the project, only "
                            "component3/output/ is allowed)")
    group.add_argument("--no-events", action="store_true",
                       help="do not write events to standard output (needs --log-dir)")
    group.add_argument("--log-limit-mb", type=_whole_number(1, 10_000), default=None,
                       metavar="MB", help="storage limit for this run's event log "
                                          "(default: 100; needs --log-dir)")
    speed = argparse.ArgumentParser(add_help=False)
    speed.add_argument("--speed", type=_speed, default=None, metavar="SPEED",
                       help=f"'max' (default), 1 for real time, or {MIN_SPEED} to "
                            f"{MAX_SPEED:g}. This never changes detections")
    silence = argparse.ArgumentParser(add_help=False)
    silence.add_argument("--no-input-after", type=_seconds, default=5.0, metavar="SECONDS",
                         help="report missing input after this long (default: 5). This is "
                              "a health setting, not a detection threshold")

    def add(name, text, *parents):
        return commands.add_parser(name, help=text, description=text, parents=parents,
                                   allow_abbrev=False)

    add("check", "Check the frozen baseline and run a short self-test.")
    sim = add("simulate", "Analyse made-up traffic. Its results say nothing about accuracy.",
              output, speed, silence)
    sim.add_argument("scenario", choices=list(SCENARIOS),
                     help=" ".join(f"{k}: {v}" for k, v in SCENARIOS.items()))
    sim.add_argument("--seed", type=_whole_number(-2**31, 2**31 - 1), default=1,
                     help="the same seed repeats the same traffic (default: 1)")
    sim.add_argument("--seconds", type=_whole_number(8, 600), default=10,
                     help="length of the traffic, from 8 to 600 (default: 10)")
    sim.add_argument("--messages-only", action="store_true",
                     help="write the made-up messages, not events, without analysing them")
    rep = add("replay", "Analyse a saved recording or an approved development log.",
              output, speed, silence)
    which = rep.add_mutually_exclusive_group(required=True)
    which.add_argument("--file", metavar="PATH",
                       help="a Component 3 JSON Lines recording (dataset files are refused)")
    which.add_argument("--development", metavar="ID",
                       help="an approved ROAD development log: "
                            + ", ".join(APPROVED_DEVELOPMENT_LOGS))
    add("run", "Analyse JSON Lines messages from a pipe on standard input. Files cannot be "
               "redirected here. CAN hardware is not supported yet.", output, silence)
    return parser


def parse(argv):
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command == "check":
        return args
    if getattr(args, "messages_only", False):
        if args.log_dir or args.no_events or args.log_limit_mb or args.speed is not None:
            parser.error("--messages-only cannot be used with --speed or log options")
    elif args.no_events and not args.log_dir:
        parser.error("--no-events needs --log-dir, so that events are not lost")
    if args.log_limit_mb is not None and not args.log_dir:
        parser.error("--log-limit-mb needs --log-dir")
    return args


def main(argv=None, closed=frozenset()) -> int:
    """closed: streams that early.py found closed and replaced with /dev/null."""
    try:
        args = parse(argv)
    finally:
        flush_python_streams()
    try:
        return _run_command(args, closed)
    except KeyboardInterrupt:
        say("STOPPED: interrupted. Any event log for this run may be incomplete.")
        return 128 + signal.SIGINT
    except Exception as err:
        say(f"ERROR: unexpected problem ({type(err).__name__}: {err}). "
            "Do not treat this run as complete.")
        return INTERNAL_ERROR


def _run_command(args, closed) -> int:
    try:
        check_output_stream(2)
        # "check" writes nothing to standard output; --no-events does not use it.
        if args.command != "check" and not args.no_events:
            if 1 in closed:
                raise PathRefused("Standard output is closed.")
            check_output_stream(1)
    except PathRefused as err:
        say(f"REFUSED output: {err}")
        return OUTPUT_REFUSED

    try:
        baseline = load_frozen_baseline()
    except BaselineError as err:
        say(f"REFUSED baseline: {err}")
        return BASELINE_REFUSED
    say(f"Model: {baseline.profile['profile_id']}. {baseline.profile['scope_note']}")

    if args.command == "check":
        return _check(baseline)
    if getattr(args, "messages_only", False):
        return _write_messages(baseline, args)
    try:
        source, kind = _open_source(args, baseline, closed)
    except (PathRefused, ReplayRefused) as err:
        say(f"REFUSED input: {err}")
        return INPUT_REFUSED
    except (OSError, ValueError) as err:
        say(f"REFUSED input: it could not be opened ({type(err).__name__}).")
        return INPUT_REFUSED
    if getattr(args, "speed", None) is not None:
        source = PacedSource(source, args.speed)
    return _analyse(args, baseline, source, kind)


def _check(baseline) -> int:
    """Test that R1 and R2 work and that the known blind spot is still there."""
    expected = {"normal": "no detections", "unknown_id": "exactly 5 R1 alerts",
                "high_rate": "R2 alerts only", "payload_change":
                "no detections (R1 and R2 cannot see this; not a real masquerade)"}
    passed = True
    for scenario, description in expected.items():
        engine, found, accepted = SafeEngine(baseline), Counter(), True
        for message in simulate(baseline, scenario):
            result = engine.process(message)
            accepted = accepted and result.accepted
            found.update(e["detection"]["rule_id"] for e in result.detections)
        found.update(e["detection"]["rule_id"] for e in engine.finish().detections)
        good = accepted and {
            "normal": not found, "unknown_id": found == {"R1": 5},
            "high_rate": set(found) == {"R2"}, "payload_change": not found}[scenario]
        passed = passed and good
        say(f"{'PASS' if good else 'FAIL'}: simulated {scenario}: {description}")
    say("CHECK PASSED: the baseline is unchanged and the self-test works. This does not "
        "measure accuracy." if passed else "CHECK FAILED: do not use this module.")
    return OK if passed else INCOMPLETE


def _write_messages(baseline, args) -> int:
    say("SIMULATED messages. These are not real traffic, and nothing is analysed.")
    for message in simulate(baseline, args.scenario, args.seed, args.seconds):
        try:
            write_all(1, encode_message(message))
        except OSError as err:
            say(f"INCOMPLETE: standard output failed ({type(err).__name__}).")
            return INCOMPLETE
    return OK


def _open_source(args, baseline, closed):
    """Return (source, input_kind). Input names never reach the events."""
    if args.command == "simulate":
        say("SIMULATED traffic. Results say nothing about accuracy.")
        return (IterableSource(simulate(baseline, args.scenario, args.seed, args.seconds)),
                "simulated")
    if args.command == "replay" and args.development is not None:
        source = open_development_replay(args.development)
        say("DEVELOPMENT data. These are not new accuracy results. Never use them for "
            "tuning.")
        return source, "development_replay"
    if args.command == "replay":
        return FileSource(args.file), "recording"
    if 0 in closed:
        raise PathRefused("Standard input is closed.")
    source = PipeSource(0)
    say("Reading messages from standard input. Press Ctrl+C to stop.")
    return source, "stream"


def _analyse(args, baseline, source, kind) -> int:
    engine, log = SafeEngine(baseline), None
    if args.log_dir is not None:
        total = (args.log_limit_mb or 100) * MB
        try:
            log = EventLog(args.log_dir, engine.run_id, max_total_bytes=total,
                           max_file_bytes=min(total, MAX_FILE_BYTES))
        except (PathRefused, EventLogError, OSError) as err:
            source.close()
            detail = str(err) if isinstance(err, (PathRefused, EventLogError)) else \
                f"the folder could not be used ({type(err).__name__})."
            say(f"REFUSED output: {detail}")
            return OUTPUT_REFUSED
        say(f"Event log: {log.files[0]}")
    say(f"Run ID: {engine.run_id}")

    stop = threading.Event()
    # With --no-events there must be no callback. If the log then fails, the run must
    # stop, instead of counting status messages as a working output.
    receiver = None if args.no_events else _write_event
    pipeline = Pipeline(engine, StopAwareSource(source, stop), kind, log=log,
                        on_event=receiver, no_input_after_s=args.no_input_after,
                        stop_event=stop)
    with _stop_signals(stop) as received:
        summary = pipeline.run()
    return _report(summary, engine, received)


def _write_event(event: dict) -> None:
    """Write the event, then show important status changes to the user."""
    write_all(1, json.dumps(event, allow_nan=False, separators=(",", ":")).encode("ascii")
              + b"\n")
    if event["event_type"] == "runtime_status":
        code = event["runtime"]["code"]
        if code not in ("RUN_STARTED", "RUN_ENDED", "RUN_FAILED"):
            say(f"STATUS {code}: {event['runtime']['message']}")
    elif event["event_type"] == "health_status":
        code = event["health"]["reason_code"]
        if code not in ("NORMAL", "RUN_FINISHED"):
            say(f"STATUS {code}: {event['health']['message']}")


@contextmanager
def _stop_signals(stop: threading.Event):
    """First Ctrl+C or SIGTERM: stop cleanly. Second: stop immediately."""
    received = []

    def handler(number, _frame):
        received.append(number)
        if len(received) > 1:
            raise KeyboardInterrupt
        stop.set()

    previous = {n: signal.signal(n, handler) for n in (signal.SIGINT, signal.SIGTERM)}
    try:
        yield received
    finally:
        for number, old in previous.items():
            signal.signal(number, old)


def _report(summary, engine, received) -> int:
    counts = engine.health()["health"]["counters"]
    say(f"Messages: {summary.counters['items_received']} received, "
        f"{counts['messages_accepted']} analysed, {summary.messages_rejected} rejected.")
    say(f"Detections: {counts['alert_events']} alerts (R1 and R2), "
        f"{counts['detection_events'] - counts['alert_events']} information-only.")
    if summary.malformed_reasons:
        say("Bad input lines: " + ", ".join(
            f"{k} {v}" for k, v in sorted(summary.malformed_reasons.items())))
    if not summary.ok:
        problems = []
        if summary.end_reason not in ("input_ended", "stop_requested"):
            problems.append(f"the run ended early ({summary.end_reason})")
        if summary.suspended_at_end:
            problems.append("analysis was suspended when input ended")
        if summary.counters["input_dropped"]:
            problems.append(f"{summary.counters['input_dropped']} messages were lost")
        if summary.log_complete is False:
            problems.append("the event log is incomplete")
        if summary.delivery_complete is False:
            problems.append("standard output is incomplete")
        say(f"INCOMPLETE: {'; '.join(problems)}. Do not treat this as 'no attack'.")
        return INCOMPLETE
    if received:
        say("STOPPED as requested. Every event up to this point was written. Later input "
            "was not analysed.")
        return 128 + received[0]
    if summary.messages_rejected:
        say("FINISHED, but some messages were rejected and not analysed. "
            "Check the input_fault events.")
        return MESSAGES_REJECTED
    say("FINISHED. Every message was analysed. This does not mean there was no attack.")
    return OK

