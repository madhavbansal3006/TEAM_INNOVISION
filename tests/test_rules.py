"""Rule tests using small made-up traffic. No dataset files are read."""
import ast
import os
import random
import unittest

from circuit_ids import alerts as alerts_module
from circuit_ids import rules as rules_module
from circuit_ids.alerts import DetectionEvent, active_time_us, group_incidents
from circuit_ids.learn import learn
from circuit_ids.records import CanFrame, FrameRef, LeakageError
from circuit_ids.rules import OPTIONS, RuleEngine, SecondWindow, r2_limit

S = 1_000_000
MS = 1_000


def settings(m=100, f=50, k=1, **enabled):
    out = {"R1": {"enabled": True}, "R2": {"enabled": True, "option": m},
           "R3": {"enabled": True, "option": f}, "R4": {"enabled": True, "option": k},
           "R5": {"enabled": True}, "R6": {"enabled": False}}
    for rule, value in enabled.items():
        out[rule]["enabled"] = value
    return out


def info(group="R2", peak=10, gap=S, mask="0", value="0", dlcs=()):
    return {"group": group, "max_count_1s": peak, "median_gap_us": gap, "dlcs": list(dlcs),
            "constant_bits": {"1": {"mask": mask, "value": value}}}


def frame(t, can_id=0x100, payload=b"\x00", dlc=None):
    return CanFrame(t, can_id, dlc, payload)


def run(model_ids, frames, conf=None):
    engine = RuleEngine({"ids": model_ids}, conf or settings(), "test")
    out = []
    for f in frames:
        out += engine.process(f)
    return out + engine.finish()


def only(events, rule):
    return [e for e in events if e.rule_id == rule]


class WindowTests(unittest.TestCase):
    def test_window_excludes_old_edge_and_includes_new_edge(self):
        w = SecondWindow(0)
        seen = {}
        for t in (0, 100 * MS, 1000 * MS, 1100 * MS):
            for tick in w.advance(t):
                seen[tick] = (w.totals[1], w.ready)
            w.add(1)
        for tick in w.advance(1100 * MS + 1):
            seen[tick] = (w.totals[1], w.ready)
        self.assertEqual(seen[900 * MS], (2, False))
        # (0, 1.0]: excludes the frame at exactly 0; includes 0.1 s and 1.0 s.
        self.assertEqual(seen[1000 * MS], (2, True))
        self.assertEqual(min(seen), 100 * MS)
        # (0.1, 1.1]: excludes 0.1 s; includes 1.0 s and 1.1 s.
        self.assertEqual(seen[1100 * MS], (2, True))

    def test_whole_number_limit(self):
        self.assertEqual(r2_limit(10, 110), 11)  # decimals can wrongly give 12
        self.assertEqual([r2_limit(11, p) for p in OPTIONS["R2"]], [11, 13, 14, 17])


class RuleTests(unittest.TestCase):
    def test_r1_unknown_id_every_message(self):
        events = run({"100": info()}, [frame(0), frame(5, 0x200), frame(6, 0x200)])
        self.assertEqual([(e.rule_id, e.can_id, e.event_time_us) for e in events],
                         [("R1", 0x200, 5), ("R1", 0x200, 6)])

    def test_r2_needs_more_than_the_limit_and_one_second(self):
        # One message at 0 (outside the first window) plus 20 inside it.
        burst = [frame(0)] + [frame(i * 10 * MS) for i in range(1, 21)]
        end = [frame(1500 * MS)]
        self.assertEqual(only(run({"100": info(peak=20)}, burst + end), "R2"), [])
        hits = only(run({"100": info(peak=19)}, burst + end), "R2")
        self.assertEqual([e.event_time_us for e in hits], [1000 * MS])  # after warm-up
        self.assertEqual(hits[0].evidence, {"measured": 20, "limit": 19, "window_us": S})

    def test_r2_not_used_for_r3_ids(self):
        frames = [frame(i * 10 * MS) for i in range(200)]
        events = run({"100": info("R3", peak=1, gap=S)}, frames)
        self.assertEqual(only(events, "R2"), [])
        self.assertTrue(only(events, "R3"))

    def test_r3_needs_six_messages_and_a_strict_limit(self):
        model = {"100": info("R3", gap=S)}

        def times(gap, n):
            return [frame(i * gap) for i in range(n)] + [frame((n - 1) * gap + 300 * MS, 0x200)]
        self.assertEqual(only(run(model, times(400 * MS, 5)), "R3"), [])
        hits = only(run(model, times(400 * MS, 6)), "R3")
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0].evidence["measured"], 400 * MS)
        self.assertEqual(only(run(model, times(500 * MS, 8)), "R3"), [])  # equal: no alert

    def test_r3_old_evidence_does_not_repeat(self):
        frames = [frame(i * 100 * MS) for i in range(6)]
        frames += [frame(t * 100 * MS, 0x200) for t in range(6, 60)]
        hits = only(run({"100": info("R3", gap=S)}, frames), "R3")
        self.assertEqual([e.event_time_us for e in hits], [500 * MS])

    def test_r4_constant_bits_and_k_of_last_five(self):
        model = {"100": info(mask="F0", value="A0")}
        good, bad = b"\xA5", b"\xB5"

        def hits(pattern, k):
            frames = [frame(i, payload=bad if c == "x" else good)
                      for i, c in enumerate(pattern)]
            return [e.event_time_us for e in only(run(model, frames, settings(k=k)), "R4")]
        self.assertEqual(hits(".....", 1), [])
        self.assertEqual(hits("..x.......", 1), [2, 3, 4, 5, 6])  # stays in last 5 messages
        self.assertEqual(hits("x....x", 2), [])                   # too far apart
        self.assertEqual(hits("x...x", 2), [4])
        self.assertEqual(hits("xxx", 3), [2])
        event = only(run(model, [frame(0, payload=bad)]), "R4")[0]
        self.assertEqual(event.evidence["changed_bits"], "10")

    def test_r4_ignores_changing_bits_and_untrained_lengths(self):
        model = {"100": info(mask="F0", value="A0")}
        self.assertEqual(run(model, [frame(0, payload=b"\xA0"), frame(1, payload=b"\xAF"),
                                     frame(2, payload=b"\x00\x00")]), [])

    def test_r5_dlc(self):
        model = {"100": info(dlcs=[1])}
        events = run(model, [frame(0, dlc=1), frame(1, dlc=2), frame(2, dlc=None)])
        self.assertEqual([(e.rule_id, e.event_time_us) for e in events], [("R5", 1)])
        self.assertEqual(run({"100": info()}, [frame(0, dlc=8)]), [])  # ROAD: no DLC learned

    def test_r6_is_diagnostic_and_fires_once_per_stop(self):
        frames = [frame(0), frame(500 * MS)] + [frame(i * 500 * MS, 0x101) for i in range(2, 8)]
        hits = only(run({"100": info(), "101": info()}, frames), "R6")
        self.assertEqual([(e.can_id, e.event_time_us, e.alert_enabled) for e in hits],
                         [(0x100, 1500 * MS, False)])
        with self.assertRaises(ValueError):
            RuleEngine({"ids": {}}, settings(R6=True))

    def test_reset_clears_history_but_keeps_limits(self):
        engine = RuleEngine({"ids": {"100": info("R3", mask="F0", value="A0")}},
                            settings(k=2), "test")
        for i in range(5):
            engine.process(frame(i * 100 * MS, payload=b"\xA0"))
        self.assertEqual(engine.process(frame(450 * MS, payload=b"\x00")), [])
        engine.finish()
        engine.reset()
        out = engine.process(frame(0, payload=b"\x00"))  # an earlier time is allowed now
        out += engine.process(frame(1, payload=b"\xA0")) + engine.finish()
        self.assertEqual(out, [])
        self.assertEqual([e.rule_id for e in engine.process(frame(2, payload=b"\x00"))], ["R4"])

    def test_disabled_rule_still_reports_as_diagnostic(self):
        event = run({}, [frame(0)], settings(R1=False))[0]
        self.assertEqual((event.rule_id, event.alert_enabled), ("R1", False))

    def test_event_ids_stay_unique_after_reset(self):
        engine = RuleEngine({"ids": {}}, settings())
        a = engine.process(frame(0))
        engine.reset()
        b = engine.process(frame(0))
        self.assertNotEqual(a[0].event_id, b[0].event_id)


class SafetyTests(unittest.TestCase):
    def test_only_canframe_in_time_order(self):
        engine = RuleEngine({"ids": {}}, settings())
        ref = FrameRef("s", "c", "e", 0, 1)
        for wrong in ((0, 1, None, b""), (ref, frame(0)), ref):
            with self.subTest(wrong), self.assertRaises(TypeError):
                engine.process(wrong)
        engine.process(frame(5))
        with self.assertRaises(ValueError):
            engine.process(frame(4))

    def test_unapproved_option_is_refused(self):
        with self.assertRaises(ValueError):
            RuleEngine({"ids": {}}, settings(m=105))

    def test_no_future_frames(self):
        """Alerts up to time t must not change when later frames are removed."""
        rng = random.Random(7)
        model = {"100": info(peak=8, mask="F0", value="A0"), "101": info("R3", gap=200 * MS)}
        t, frames = 0, []
        for _ in range(600):
            t += rng.randrange(1, 60 * MS)
            frames.append(frame(t, rng.choice([0x100, 0x100, 0x101, 0x102]),
                                rng.choice([b"\xA1", b"\xB1"])))
        whole = run(model, frames)
        self.assertEqual({e.rule_id for e in whole}, {"R1", "R2", "R3", "R4"})
        for cut in (1, 50, 333, 599):
            last = frames[cut - 1].elapsed_us
            self.assertEqual(run(model, frames[:cut]),
                             [e for e in whole if e.event_time_us <= last])

    def test_event_has_no_control_or_identity_fields(self):
        self.assertEqual(DetectionEvent._fields,
                         ("event_id", "event_time_us", "rule_id", "rule_version", "can_id",
                          "severity", "evidence", "alert_enabled"))

    def test_detector_imports_no_labels_readers_or_io(self):
        allowed = {"collections", "typing", "uuid", "alerts", "records"}
        for module in (rules_module, alerts_module):
            with open(os.path.abspath(module.__file__)) as fh:
                tree = ast.parse(fh.read())
            names = set()
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    names |= {a.name for a in node.names}
                elif isinstance(node, ast.ImportFrom):
                    names.add(node.module)
                    self.assertFalse({a.name for a in node.names} & {"Label", "FrameRef"})
            self.assertLessEqual(names, allowed)


class IncidentTests(unittest.TestCase):
    def test_two_second_merge_and_ten_second_split(self):
        self.assertEqual(group_incidents([]), [])
        self.assertEqual(group_incidents([0, 2 * S, 4 * S + 1]),
                         [(0, 2 * S, 2), (4 * S + 1, 4 * S + 1, 1)])
        nonstop = [i * S for i in range(25)]
        self.assertEqual([i[:2] for i in group_incidents(nonstop)],
                         [(0, 9 * S), (10 * S, 19 * S), (20 * S, 24 * S)])
        with self.assertRaises(ValueError):
            group_incidents([5, 4])

    def test_active_time_counts_overlap_once_and_stops_at_end(self):
        self.assertEqual(active_time_us([], 10 * S), 0)
        self.assertEqual(active_time_us([0, S // 2, 5 * S], 10 * S), 2 * S + S // 2)
        self.assertEqual(active_time_us([0, 0, S], 10 * S), 2 * S)
        self.assertEqual(active_time_us([9 * S + S // 2], 10 * S), S // 2)


class FakeData:
    """Two training segments; the second has a faster burst."""

    def entry_ids(self, track, purpose):
        return ["a"] if (track, purpose) == ("A", "train") else ["other"]

    def frames(self, entry_id):
        for segment, offset, gap in ((0, 0, 100 * MS), (1, 10 * S, 50 * MS)):
            for i in range(61):
                payload = bytes([0xA0 | (i % 2)])
                yield (FrameRef("s", "c", entry_id, segment, i),
                       CanFrame(offset + i * gap, 0x100, 1, payload))
            yield FrameRef("s", "c", entry_id, segment, 99), \
                CanFrame(offset + 61 * gap, 0x200, None, b"\x01\x02")


class LearnTests(unittest.TestCase):
    def test_only_exact_training_entries(self):
        for wrong in ([], ["other"], ["a", "other"]):
            with self.subTest(wrong), self.assertRaises(LeakageError):
                learn(FakeData(), "A", wrong)

    def test_learned_values_and_no_gap_across_segments(self):
        ids = learn(FakeData(), "A", ["a"])["ids"]
        a = ids["100"]
        self.assertEqual((a["group"], a["max_count_1s"], a["dlcs"]), ("R2", 20, [1]))
        self.assertEqual(a["median_gap_us"], 50 * MS)  # 60 gaps each; lower median
        self.assertEqual(a["constant_bits"], {"1": {"mask": "FE", "value": "A1"}})
        b = ids["200"]
        self.assertEqual((b["group"], b["median_gap_us"], b["dlcs"]), ("R3", None, []))
        self.assertEqual(b["constant_bits"], {"2": {"mask": "FFFF", "value": "102"}})

    def test_training_data_cannot_trigger_learned_r1_r2_r4_r5(self):
        data = FakeData()
        model = learn(data, "A", ["a"])
        engine, segment, events = RuleEngine(model, settings()), None, []
        for ref, f in data.frames("a"):
            if ref.segment_id != segment:
                events += engine.finish()
                engine.reset()
                segment = ref.segment_id
            events += engine.process(f)
        events += engine.finish()
        self.assertFalse({e.rule_id for e in events} & {"R1", "R2", "R4", "R5"})


if __name__ == "__main__":
    unittest.main()
