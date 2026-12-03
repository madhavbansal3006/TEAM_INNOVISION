"""Input checks, time policy, failure handling and exact frozen behaviour."""
import random
import unittest
from decimal import Decimal

from circuit_component3 import CanInput, DetectorFailedError, RunClosedError, SafeEngine
from circuit_component3.safe_engine import BACKWARDS_LIMIT
from circuit_component3.schema_check import errors
from circuit_component3.validation import (FAULT_MESSAGES, MAX_FORWARD_JUMP_US,
                                           MAX_OBSERVED_CHARS, MAX_TIMESTAMP_US, describe)
from helpers import BASELINE, IDS, S, SCHEMA, msg, new_safe, normal_payload, original_engine


class Spy:
    """Records every call that reaches the frozen engine."""

    def __init__(self, engine, fail=None):
        self.engine, self.frames, self.finishes, self.resets = engine, [], 0, 0
        self.fail = fail

    def process(self, frame):
        self.frames.append(frame)
        if self.fail:
            raise self.fail
        return self.engine.process(frame)

    def finish(self):
        self.finishes += 1
        if self.fail:
            raise self.fail
        return self.engine.finish()

    def reset(self):
        self.resets += 1


def spied(fail=None):
    safe = new_safe("spy")
    safe._engine = Spy(safe._engine, fail)
    return safe, safe._engine


class ValidMessageTests(unittest.TestCase):
    def test_normal_messages_give_no_alerts(self):
        safe = new_safe()
        for k in range(300):  # 100 messages/s, which is normal for 0D0
            result = safe.process(msg(k * 10_000))
            self.assertEqual((result.accepted, result.events), (True, ()))
        final = safe.finish()
        self.assertEqual((final.detections, final.input_faults), ((), ()))

    def test_r1_unknown_id(self):
        result = new_safe().process(msg(5, 0x7AB))
        self.assertTrue(result.accepted)
        self.assertEqual(len(result.events), 1)
        found = result.detections[0]["detection"]
        self.assertEqual((found["rule_id"], found["can_id"], found["event_time_us"],
                          found["severity"], found["alert_enabled"]),
                         ("R1", 0x7AB, 5, "high", True))

    def test_r2_high_rate(self):
        safe, found = new_safe(), []
        for k in range(300):  # 200 messages/s; the frozen limit is 112
            found += safe.process(msg(k * 5000)).detections
        first = found[0]["detection"]
        self.assertEqual((first["rule_id"], first["event_time_us"], first["can_id"]),
                         ("R2", S, 0x0D0))
        self.assertEqual(first["evidence"],
                         {"measured": 200, "limit": 112, "window_us": S})
        self.assertIsNotNone(found[0]["alert_sent_time"])

    def test_valid_limits(self):
        safe, spy = spied()
        for message in (msg(0, 0, 0, b""), msg(0, 0x7FF, 8, bytes(8)), msg(0, dlc=None),
                        msg(1, dlc=None, payload=b"\x01")):
            self.assertTrue(safe.process(message).accepted)
        self.assertEqual([tuple(f) for f in spy.frames],
                         [(0, 0, 0, b""), (0, 0x7FF, 8, bytes(8)),
                          (0, 0x0D0, None, normal_payload(0x0D0)), (1, 0x0D0, None, b"\x01")])
        self.assertTrue(new_safe().process(msg(MAX_TIMESTAMP_US)).accepted)


class HostileMeta(type):
    @property
    def __name__(cls):
        raise AssertionError("untrusted code ran")


class Hostile(metaclass=HostileMeta):
    def _fail(self, *_):
        raise AssertionError("untrusted code ran")
    __repr__ = __str__ = __len__ = __iter__ = __eq__ = __lt__ = __int__ = __float__ = _fail
    __hash__ = None


class IntSubclass(int):
    pass


class InputSubclass(CanInput):
    pass


INVALID = [
    ("INVALID_MESSAGE_STRUCTURE", None),
    ("INVALID_MESSAGE_STRUCTURE", {"can_id": 1}),
    ("INVALID_MESSAGE_STRUCTURE", (0, 1, 0, b"", "standard")),
    ("INVALID_MESSAGE_STRUCTURE", tuple.__new__(CanInput, (0, 1))),
    ("INVALID_MESSAGE_STRUCTURE", InputSubclass(0, 1, 0, b"", "standard")),
    ("INVALID_MESSAGE_STRUCTURE", BASELINE.CanFrame(0, 1, 0, b"")),
    ("INVALID_MESSAGE_STRUCTURE", Hostile()),
    ("UNSUPPORTED_DATA_TYPE", msg(frame_type=None)),
    ("UNSUPPORTED_DATA_TYPE", msg(frame_type=Hostile())),
    ("UNSUPPORTED_EXTENDED_FRAME", msg(can_id=0x18DAF110, frame_type="extended")),
    ("UNSUPPORTED_EXTENDED_FRAME", msg(can_id=0x0D0, frame_type="extended")),
    ("UNSUPPORTED_FRAME_TYPE", msg(frame_type="remote")),
    ("UNSUPPORTED_FRAME_TYPE", msg(frame_type="error")),
    ("UNSUPPORTED_FRAME_TYPE", msg(frame_type="fd")),
    ("UNSUPPORTED_FRAME_TYPE", msg(frame_type="Standard")),
    ("NEGATIVE_CAN_ID", msg(can_id=-1)),
    ("CAN_ID_OUT_OF_RANGE", msg(can_id=0x800)),
    ("CAN_ID_OUT_OF_RANGE", msg(can_id=0xFFF)),  # the ROAD placeholder
    ("CAN_ID_OUT_OF_RANGE", msg(can_id=1 << 100_000)),
    ("INVALID_DLC", msg(dlc=-1)),
    ("INVALID_DLC", msg(dlc=9)),
    ("PAYLOAD_DLC_MISMATCH", msg(dlc=7)),
    ("PAYLOAD_DLC_MISMATCH", msg(dlc=8, payload=b"")),
    ("PAYLOAD_TOO_LARGE", msg(dlc=8, payload=bytes(9))),
    ("PAYLOAD_TOO_LARGE", msg(dlc=None, payload=bytes(64))),
    ("NON_FINITE_TIMESTAMP", msg(float("nan"))),
    ("NON_FINITE_TIMESTAMP", msg(float("inf"))),
    ("NON_FINITE_TIMESTAMP", msg(float("-inf"))),
    ("TIMESTAMP_OUT_OF_RANGE", msg(-1)),
    ("TIMESTAMP_OUT_OF_RANGE", msg(MAX_TIMESTAMP_US + 1)),
    ("TIMESTAMP_OUT_OF_RANGE", msg(1 << 100_000)),
]
for _bad in (None, "1", 1.0, True, Decimal("NaN"), IntSubclass(1), b"1", [1], Hostile()):
    INVALID.append(("INVALID_TIMESTAMP_TYPE", msg(_bad)))
for _bad in (None, "0D0", 208.0, True, IntSubclass(208), Hostile()):
    INVALID.append(("UNSUPPORTED_DATA_TYPE", CanInput(0, _bad, 8, bytes(8), "standard")))
for _bad in ("8", 8.0, True, IntSubclass(8), Hostile()):
    INVALID.append(("UNSUPPORTED_DATA_TYPE", msg(dlc=_bad)))
for _bad in (bytearray(8), memoryview(bytes(8)), "00" * 8, [0] * 8, 8, Hostile()):
    INVALID.append(("UNSUPPORTED_DATA_TYPE", msg(payload=_bad)))


class InvalidInputTests(unittest.TestCase):
    def test_every_invalid_input_is_separate_counted_and_never_analysed(self):
        safe, spy = spied()
        safe.process(msg(0))
        for n, (code, message) in enumerate(INVALID, 1):
            with self.subTest(n=n, code=code):
                result = safe.process(message)
                self.assertFalse(result.accepted)
                self.assertEqual((len(result.input_faults), result.detections), (1, ()))
                event = result.input_faults[0]
                self.assertEqual(errors(event, SCHEMA), [])
                self.assertEqual(event["fault"]["code"], code)
                self.assertEqual(event["fault"]["message_number"], n + 1)
                self.assertEqual(event["fault"]["security_assessment"], "not_assessed")
                self.assertLessEqual(len(event["fault"]["observed"]), MAX_OBSERVED_CHARS)
                self.assertEqual(len(spy.frames), 1)
        counters = safe.health()["health"]["counters"]
        self.assertEqual(counters["messages_received"], len(INVALID) + 1)
        self.assertEqual(counters["messages_accepted"], 1)
        self.assertEqual(counters["messages_rejected"], len(INVALID))
        for code in FAULT_MESSAGES:
            self.assertEqual(counters["input_faults"][code],
                             sum(c == code for c, _ in INVALID), code)
        self.assertEqual((counters["alert_events"], counters["detection_events"]), (0, 0))
        # The run is still usable.
        self.assertTrue(safe.process(msg(1)).accepted)
        self.assertEqual((len(spy.frames), spy.resets), (2, 0))

    def test_every_fault_code_is_tested(self):
        tested = {code for code, _ in INVALID} | {"TIMESTAMP_BACKWARDS", "TIMESTAMP_JUMP"}
        self.assertEqual(tested, set(FAULT_MESSAGES))

    def test_first_problem_is_reported(self):
        bad = CanInput(float("nan"), -1, 99, b"x" * 99, "extended")
        self.assertEqual(new_safe().process(bad).input_faults[0]["fault"]["code"],
                         "UNSUPPORTED_EXTENDED_FRAME")

    def test_payload_contents_are_not_copied_into_faults(self):
        event = new_safe().process(msg(dlc=3, payload=b"SECRET!!")).input_faults[0]
        self.assertNotIn("SECRET", str(event))
        self.assertEqual(event["fault"]["observed"], "bytes with length 8")

    def test_descriptions_are_short_ascii_and_do_not_run_untrusted_code(self):
        for value in (Hostile(), Hostile, "\n‮" * 500, 1 << 1_000_000, "x" * 10**6,
                      type("N" * 5000, (), {})(), float("nan"), None, True):
            text = describe(value)
            self.assertLessEqual(len(text), MAX_OBSERVED_CHARS)
            self.assertTrue(text.isascii() and text.isprintable())


class TimestampPolicyTests(unittest.TestCase):
    def test_equal_time_and_exact_60_second_gap_are_accepted(self):
        safe, spy = spied()
        for t in (5, 5, 5 + MAX_FORWARD_JUMP_US):
            self.assertTrue(safe.process(msg(t)).accepted)
        self.assertEqual(MAX_FORWARD_JUMP_US, 60 * S)
        self.assertEqual(len(spy.frames), 3)

    def test_jump_is_stopped_before_the_detector_and_recovers_without_reset(self):
        safe, spy = spied()
        safe.process(msg(10))
        result = safe.process(msg(10 + MAX_FORWARD_JUMP_US + 1))
        self.assertEqual([e["event_type"] for e in result.events],
                         ["input_fault", "health_status"])
        self.assertEqual(result.input_faults[0]["fault"]["code"], "TIMESTAMP_JUMP")
        health = result.health_events[0]["health"]
        self.assertEqual((health["status"], health["reason_code"],
                          health["recommended_action"], health["last_accepted_time_us"]),
                         ("suspended", "TIMESTAMP_JUMP", "check_time_source", 10))
        # A huge jump would take the frozen engine hours. It is stopped too.
        again = safe.process(msg(1_800_000_000 * S))
        self.assertEqual(len(again.events), 1)  # no repeated health event
        self.assertEqual(len(spy.frames), 1)
        # The bad times never became the reference, so normal time continues.
        resumed = safe.process(msg(11, 0x7AB))
        self.assertTrue(resumed.accepted)
        self.assertEqual([e["event_type"] for e in resumed.events],
                         ["health_status", "detection"])
        self.assertEqual(resumed.health_events[0]["health"]["reason_code"],
                         "TIMELINE_RESUMED")
        self.assertEqual((safe.status, safe.health()["health"]["reason_code"]),
                         ("active", "NORMAL"))
        self.assertEqual((len(spy.frames), spy.resets, spy.finishes), (2, 0, 0))
        for event in (*result.events, *resumed.events):
            self.assertEqual(errors(event, SCHEMA), [])

    def test_real_clock_change_stays_suspended_until_a_new_run(self):
        safe, spy = spied()
        safe.process(msg(0))
        for k in range(50):
            self.assertFalse(safe.process(msg(3600 * S + k)).accepted)
        self.assertEqual((safe.status, len(spy.frames), spy.resets), ("suspended", 1, 0))
        fresh = new_safe()
        self.assertNotEqual(fresh.run_id, safe.run_id)
        self.assertTrue(fresh.process(msg(3600 * S)).accepted)

    def test_one_backwards_message_is_rejected_without_suspension(self):
        safe, spy = spied()
        safe.process(msg(100))
        result = safe.process(msg(99))
        self.assertEqual(len(result.events), 1)
        fault = result.input_faults[0]["fault"]
        self.assertEqual((fault["code"], fault["message_time_us"],
                          fault["last_accepted_time_us"]), ("TIMESTAMP_BACKWARDS", 99, 100))
        self.assertTrue(safe.process(msg(100)).accepted)
        self.assertEqual([f.elapsed_us for f in spy.frames], [100, 100])

    def test_repeated_backwards_messages_suspend_once_and_then_recover(self):
        safe, _ = spied()
        safe.process(msg(1000))
        for k in range(BACKWARDS_LIMIT - 1):
            self.assertEqual(len(safe.process(msg(k)).events), 1)
        safe.process(msg(0, -1))  # another fault neither counts nor resets the count
        self.assertEqual(safe.status, "active")
        result = safe.process(msg(50))
        self.assertEqual(result.health_events[0]["health"]["reason_code"],
                         "REPEATED_BACKWARDS_TIME")
        self.assertEqual(errors(result.health_events[0], SCHEMA), [])
        self.assertEqual(safe.process(msg(51)).health_events, ())
        self.assertEqual(safe.process(msg(1001)).health_events[0]["health"]["reason_code"],
                         "TIMELINE_RESUMED")
        # An accepted message resets the count.
        for k in range(BACKWARDS_LIMIT - 1):
            safe.process(msg(k))
        self.assertEqual(safe.status, "active")

    def test_a_bad_first_timestamp_becomes_visible(self):
        late, _ = spied()
        late.process(msg(MAX_TIMESTAMP_US))
        for k in range(BACKWARDS_LIMIT):
            late.process(msg(k))
        early, _ = spied()
        early.process(msg(0))
        early.process(msg(1_700_000_000 * S))
        self.assertEqual((late.status, early.status), ("suspended", "suspended"))

    def test_rejected_message_time_never_becomes_the_reference(self):
        safe, _ = spied()
        safe.process(msg(0))
        safe.process(msg(50 * S, -1))  # valid time, invalid ID
        self.assertEqual(safe.process(msg(61 * S)).input_faults[0]["fault"]["code"],
                         "TIMESTAMP_JUMP")


class RunStateTests(unittest.TestCase):
    def test_health_is_separate_and_does_not_run_the_detector(self):
        safe, spy = spied()
        event = safe.health()
        self.assertEqual(event["event_type"], "health_status")
        self.assertEqual(errors(event, SCHEMA), [])
        self.assertEqual((spy.frames, spy.finishes, spy.resets), ([], 0, 0))
        health = event["health"]
        self.assertEqual((health["active_rules"], health["informational_rules"],
                          health["disabled_rules"], health["ml_enabled"]),
                         (["R1", "R2"], ["R3", "R4", "R6"], ["R5"], False))
        self.assertIsNone(health["last_accepted_time_us"])

    def test_detector_failure_is_not_an_input_fault_or_detection(self):
        for call in ("process", "finish"):
            with self.subTest(call):
                safe, spy = spied(RuntimeError("test failure"))
                result = safe.process(msg()) if call == "process" else safe.finish()
                self.assertEqual((result.accepted, len(result.events)), (False, 1))
                event = result.health_events[0]
                self.assertEqual(errors(event, SCHEMA), [])
                self.assertEqual((event["health"]["status"], event["health"]["reason_code"],
                                  event["health"]["counters"]["detector_errors"]),
                                 ("failed", "DETECTOR_ERROR", 1))
                self.assertNotIn("test failure", str(event))
                calls = len(spy.frames) + spy.finishes
                for action in (lambda: safe.process(msg(1)), safe.finish):
                    with self.assertRaises(DetectorFailedError):
                        action()
                self.assertEqual(len(spy.frames) + spy.finishes, calls)
                self.assertEqual(safe.health()["health"]["status"], "failed")

    def test_unusable_detector_result_is_a_clear_failure(self):
        safe, spy = spied()
        spy.engine = type("Bad", (), {"process": lambda self, frame: [object()]})()
        self.assertEqual(safe.process(msg()).health_events[0]["health"]["reason_code"],
                         "DETECTOR_ERROR")

    def test_interruption_closes_the_run_and_is_passed_on(self):
        safe, _ = spied(KeyboardInterrupt())
        with self.assertRaises(KeyboardInterrupt):
            safe.process(msg())
        self.assertEqual(safe.health()["health"]["status"], "failed")
        with self.assertRaises(DetectorFailedError):
            safe.process(msg())

    def test_finish_runs_once_and_closes_the_run(self):
        safe, spy = spied()
        safe.process(msg())
        result = safe.finish()
        self.assertEqual(result.health_events[0]["health"]["status"], "stopped")
        self.assertEqual(errors(result.health_events[0], SCHEMA), [])
        for action in (lambda: safe.process(msg(1)), safe.finish):
            with self.assertRaises(RunClosedError):
                action()
        self.assertEqual((len(spy.frames), spy.finishes), (1, 1))
        self.assertEqual(safe.health()["health"]["status"], "stopped")

    def test_engine_id_is_checked(self):
        for bad in ("", "a b", "x" * 65, "a\n", 5):
            with self.subTest(bad), self.assertRaises(ValueError):
                SafeEngine(BASELINE, bad)


class ExactBehaviourTests(unittest.TestCase):
    """Compare every call with the original engine imported separately from src/."""

    def traffic(self, seed):
        """Made-up valid messages that trigger R1, R2, R3, R4 and R6."""
        rng = random.Random(seed)
        fast = [int(i, 16) for i, v in IDS.items() if v["group"] == "R2"]
        slow = [int(i, 16) for i, v in IDS.items() if v["group"] == "R3"]
        t, out = rng.choice([0, 1_700_000_000 * S]), []

        def add(can_id, length=8, change=False):
            if f"{can_id:03X}" in IDS and length == 8:
                payload = normal_payload(can_id)
                if change:
                    payload = bytes(b ^ 0xFF for b in payload)
            else:
                payload = bytes(rng.randrange(256) for _ in range(length))
            out.append(msg(t, can_id, rng.choice([None, length]), payload))

        for _ in range(6):
            burst = rng.choice(fast)
            for _ in range(700):  # about 1.4 s of one ID at a high rate
                t += 2000
                add(burst)
            quick = rng.choice(slow)
            for _ in range(8):
                t += 3000
                add(quick)
            for _ in range(150):
                t += rng.choice([0, 1, 99_999, 100_000, 100_001, rng.randrange(20_000)])
                add(rng.choice([rng.choice(fast), rng.choice(slow), rng.randrange(0x800)]),
                    rng.choice([8, 8, 8, rng.randrange(9)]), rng.random() < 0.2)
            t += rng.choice([1_500_000, 5 * S, MAX_FORWARD_JUMP_US])
            add(rng.choice(fast))
        return out

    def compare(self, seed, add_invalid):
        rng = random.Random(seed + 1000)
        engine_id = f"compare-{seed}"
        safe = new_safe(engine_id)
        original, frame_type = original_engine(engine_id)
        rules, count = set(), 0
        for message in self.traffic(seed):
            if add_invalid and rng.random() < 0.3:
                last = safe.health()["health"]["last_accepted_time_us"]
                bad = [m for _, m in INVALID]
                if last is not None:
                    bad += [msg(last + MAX_FORWARD_JUMP_US + 1), msg(1_800_000_000_000 * S)]
                    bad += [msg(last - 1)] if last else []
                self.assertFalse(safe.process(rng.choice(bad)).accepted)
            expected = original.process(frame_type(*message[:4]))
            result = safe.process(message)
            self.assertTrue(result.accepted)
            self.assertEqual([e["detection"] for e in result.detections],
                             [e._asdict() for e in expected])
            rules |= {e.rule_id for e in expected}
            count += len(expected)
        expected = original.finish()
        result = safe.finish()
        self.assertEqual([e["detection"] for e in result.detections],
                         [e._asdict() for e in expected])
        counters = safe.health()["health"]["counters"]
        self.assertEqual(counters["detection_events"], count + len(expected))
        self.assertEqual(counters["messages_accepted"] + counters["messages_rejected"],
                         counters["messages_received"])
        if add_invalid:
            self.assertGreater(counters["messages_rejected"], 1000)
        return rules

    def test_valid_messages_match_the_original_engine_exactly(self):
        for seed in range(5):
            with self.subTest(seed=seed):
                self.assertEqual(self.compare(seed, False), {"R1", "R2", "R3", "R4", "R6"})

    def test_invalid_messages_between_valid_ones_change_nothing(self):
        for seed in range(5):
            with self.subTest(seed=seed):
                self.assertEqual(self.compare(seed, True), {"R1", "R2", "R3", "R4", "R6"})

    def test_returned_events_cannot_change_the_detector(self):
        """Editing a returned event must not change later results."""
        safe = new_safe("same")
        original, frame_type = original_engine("same")
        for k in range(400):
            message = msg(k * 5000)
            expected = [e._asdict() for e in original.process(frame_type(*message[:4]))]
            found = safe.process(message).detections
            self.assertEqual([e["detection"] for e in found], expected)
            for event in found:
                event["detection"]["evidence"].clear()
                event["model_profile"].clear()
        self.assertEqual(safe.health()["model_profile"], dict(BASELINE.profile))


if __name__ == "__main__":
    unittest.main()
