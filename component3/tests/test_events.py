"""Event format, JSON Schema, example and ID tests."""
import ast
import copy
import json
import subprocess
import sys
import unittest
import uuid

from circuit_component3 import schema_check
from circuit_component3.safe_engine import (ACTIVE_RULES, DISABLED_RULES, INFORMATIONAL_RULES,
                                            REASONS, STATUSES)
from circuit_component3.schema_check import UnsupportedSchema, check_keywords, errors
from circuit_component3.validation import FAULT_MESSAGES
from helpers import BASELINE, COMPONENT, IDS, S, SCHEMA, msg, new_safe, normal_payload


def all_rule_detections():
    """Real wrapper events from every rule that can run."""
    safe, found = new_safe(), []
    slow = next(int(i, 16) for i, info in IDS.items() if info["group"] == "R3")
    found += safe.process(msg(0, 0x7AB)).detections                        # R1
    for k in range(400):                                                   # R2
        found += safe.process(msg(k * 5000)).detections
    for k in range(8):                                                     # R3
        found += safe.process(msg(2 * S + k * 10_000, slow)).detections
    changed = bytes(b ^ 0xFF for b in normal_payload(0x0D0))
    for k in range(3):                                                     # R4
        found += safe.process(msg(3 * S + k, payload=changed)).detections
    found += safe.process(msg(10 * S, slow)).detections                    # R6
    return found


class SchemaTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.detections = all_rule_detections()
        safe = new_safe()
        cls.fault = safe.process(msg(0, -1)).input_faults[0]
        cls.health = safe.health()

    def rejected(self, event, change):
        event = copy.deepcopy(event)
        change(event)
        self.assertTrue(errors(event, SCHEMA), "schema accepted an invalid event")

    def test_schema_is_a_draft_with_only_supported_keywords(self):
        check_keywords(SCHEMA)
        self.assertEqual(SCHEMA["$schema"], "https://json-schema.org/draft/2020-12/schema")
        self.assertIn("DRAFT", SCHEMA["title"])
        self.assertIn("NOT the final contract", SCHEMA["description"])

    def test_real_events_from_every_rule_are_valid(self):
        by_rule = {e["detection"]["rule_id"]: e for e in self.detections}
        self.assertEqual(set(by_rule), {"R1", "R2", "R3", "R4", "R6"})
        for event in self.detections:
            self.assertEqual(errors(event, SCHEMA), [])
            self.assertEqual(set(event["detection"]), set(BASELINE.DetectionEvent._fields))
            alert = event["detection"]["rule_id"] in ("R1", "R2")
            self.assertIs(event["detection"]["alert_enabled"], alert)
            self.assertEqual(event["alert_sent_time"],
                             event["emitted_time"] if alert else None)

    def test_json_round_trip_keeps_every_value(self):
        for event in [*self.detections, self.fault, self.health]:
            copied = json.loads(json.dumps(event, allow_nan=False))
            self.assertEqual(copied, event)
            self.assertEqual(errors(copied, SCHEMA), [])

    def test_examples_are_valid_and_have_the_same_fields_as_real_events(self):
        def shape(value):
            return {k: shape(v) for k, v in value.items()} if isinstance(value, dict) else None
        r2 = next(e for e in self.detections if e["detection"]["rule_id"] == "R2")
        for name, live in (("detection", r2), ("input_fault", self.fault),
                           ("health_status", self.health)):
            path = COMPONENT / "examples" / f"{name}_event.json"
            example = json.loads(path.read_text())
            self.assertEqual(errors(example, SCHEMA), [])
            self.assertEqual(example["event_type"], name)
            self.assertEqual(shape(example), shape(live))

    def test_detection_fault_and_health_events_cannot_be_mixed(self):
        detection = self.detections[0]
        for event, wrong in ((detection, "input_fault"), (self.fault, "detection"),
                             (self.health, "input_fault"), (self.fault, "health_status")):
            self.rejected(event, lambda e: e.update(event_type=wrong))
        self.rejected(self.fault, lambda e: e.update(detection=detection["detection"]))
        self.rejected(self.health, lambda e: e.update(fault=self.fault["fault"]))
        self.assertNotIn("alert_sent_time", self.fault)
        self.assertNotIn("alert_sent_time", self.health)

    def test_wrong_outer_fields_are_rejected(self):
        event = self.detections[0]
        for key in list(event):
            self.rejected(event, lambda e: e.pop(key))
        for key, bad in (("schema_version", "2"), ("event_id", "run-1"), ("sequence", 0),
                         ("sequence", True), ("emitted_time", "2026-11-30 10:00"),
                         ("emitted_time", event["emitted_time"] + "\n"),
                         ("event_id", event["event_id"] + "\n"),
                         ("event_id", str(uuid.uuid1())), ("unexpected", 1)):
            with self.subTest(key=key, bad=bad):
                self.rejected(event, lambda e: e.update({key: bad}))
        self.rejected(event, lambda e: e["model_profile"].update(vehicle_specific=False))

    def test_rule_rules_are_enforced(self):
        by_rule = {e["detection"]["rule_id"]: e for e in self.detections}

        def change(rule, **values):
            self.rejected(by_rule[rule], lambda e: e["detection"].update(values))
        change("R1", alert_enabled=False)
        change("R2", severity="medium")
        change("R4", alert_enabled=True)
        change("R6", rule_id="R5")
        change("R1", can_id=0x800)
        change("R2", evidence={"measured": 1})
        self.rejected(by_rule["R1"], lambda e: e.update(alert_sent_time=None))
        self.rejected(by_rule["R4"], lambda e: e.update(alert_sent_time=e["emitted_time"]))
        self.rejected(by_rule["R2"], lambda e: e["detection"].update(action="block"))

    def test_faults_cannot_claim_a_security_result(self):
        for key, bad in (("security_assessment", "attack"), ("security_assessment", "safe"),
                         ("passed_to_detector", True), ("code", "ATTACK")):
            self.rejected(self.fault, lambda e: e["fault"].update({key: bad}))

    def test_health_status_and_reason_must_agree(self):
        self.rejected(self.health, lambda e: e["health"].update(status="failed"))
        self.rejected(self.health, lambda e: e["health"].update(ml_enabled=True))
        self.rejected(self.health, lambda e: e["health"].update(active_rules=["R1", "R4"]))

    def test_schema_and_code_use_the_same_values(self):
        defs = SCHEMA["$defs"]
        fault = defs["input_fault_event"]["properties"]["fault"]["properties"]
        health = defs["health_status_event"]["properties"]["health"]["properties"]
        self.assertEqual(set(fault["code"]["enum"]), set(FAULT_MESSAGES))
        self.assertEqual(set(health["reason_code"]["enum"]), set(REASONS))
        self.assertEqual(set(health["status"]["enum"]), set(STATUSES))
        self.assertEqual(set(health["counters"]["properties"]["input_faults"]["required"]),
                         set(FAULT_MESSAGES))
        self.assertEqual(sorted(ACTIVE_RULES + INFORMATIONAL_RULES + DISABLED_RULES),
                         ["R1", "R2", "R3", "R4", "R5", "R6"])
        profile = defs["model_profile"]["properties"]
        for key in ("profile_id", "freeze_sha256", "rule_version"):
            self.assertEqual(profile[key]["const"], BASELINE.profile[key])


class SchemaCheckerTests(unittest.TestCase):
    def test_json_types_are_strict(self):
        self.assertTrue(errors(True, {"type": "integer"}))
        self.assertTrue(errors(1, {"const": True}))
        self.assertTrue(errors([True], {"const": [1]}))
        self.assertEqual(errors(1.0, {"type": "integer"}), [])  # JSON Schema 2020-12
        for bad in (float("nan"), float("inf")):
            self.assertTrue(errors(bad, {"type": "number"}))

    def test_one_of_needs_exactly_one_match(self):
        schema = {"oneOf": [{"type": "integer"}, {"type": "number", "minimum": 5}]}
        self.assertEqual([bool(errors(v, schema)) for v in (1, 5.5, 6, "x")],
                         [False, False, True, True])

    def test_unsupported_features_are_never_ignored(self):
        for schema in ({"format": "uuid"}, {"type": "date"}, {"$ref": "http://example.com"}):
            with self.subTest(schema), self.assertRaises(UnsupportedSchema):
                errors("x", schema)
        with self.assertRaises(UnsupportedSchema):
            errors("x", {"pattern": "x"})
        with self.assertRaises(UnsupportedSchema):
            check_keywords({"properties": {"unused": {"minItems": 1}}})


class IdTests(unittest.TestCase):
    def test_event_ids_are_unique_random_uuid4s_within_and_between_runs(self):
        event_ids, run_ids = set(), set()
        for _ in range(20):
            safe = new_safe("same-engine-id")  # reused on purpose
            run_ids.add(safe.run_id)
            events = []
            for k in range(50):
                events += safe.process(msg(k, 0x7AB)).events
                events += safe.process(msg(k, -1)).events
            events += safe.finish().events
            self.assertEqual([e["sequence"] for e in events], list(range(1, len(events) + 1)))
            self.assertEqual({e["run_id"] for e in events}, {safe.run_id})
            event_ids |= {e["event_id"] for e in events}
        self.assertEqual((len(event_ids), len(run_ids)), (20 * 101, 20))
        self.assertFalse(event_ids & run_ids)
        for value in event_ids | run_ids:
            self.assertEqual((str(uuid.UUID(value)), uuid.UUID(value).version), (value, 4))

    def test_ids_stay_unique_after_real_process_restarts(self):
        """Reusing engine_id repeats the frozen ID, but never our outer IDs."""
        code = ("import sys, json; sys.path.append(sys.argv[1]);"
                "from circuit_component3 import *;"
                "e = SafeEngine(load_frozen_baseline(), 'restart');"
                "x = e.process(CanInput(0, 0x7AB, 0, b'', 'standard')).events[0];"
                "print(json.dumps([x['event_id'], x['run_id'], x['detection']['event_id']]))")
        runs = [json.loads(subprocess.run(
            [sys.executable, "-I", "-B", "-c", code, str(COMPONENT)], check=True,
            capture_output=True, text=True, timeout=60).stdout) for _ in range(4)]
        self.assertEqual(len({r[0] for r in runs}), 4)
        self.assertEqual(len({r[1] for r in runs}), 4)
        self.assertEqual({r[2] for r in runs}, {"restart-1"})


class ScopeTests(unittest.TestCase):
    def test_package_imports_only_the_standard_library(self):
        """No third-party, ML, dataset, network or direct frozen-package imports."""
        allowed = {"collections", "copy", "datetime", "hashlib", "importlib", "json", "math",
                   "pathlib", "re", "sys", "threading", "types", "typing", "uuid"}
        paths = list((COMPONENT / "circuit_component3").glob("*.py"))
        self.assertEqual(len(paths), 6)
        for path in paths:
            for node in ast.walk(ast.parse(path.read_text())):
                if isinstance(node, ast.Import):
                    names = {a.name.split(".")[0] for a in node.names}
                elif isinstance(node, ast.ImportFrom) and not node.level:
                    names = {node.module.split(".")[0]}
                else:
                    continue
                self.assertLessEqual(names, allowed, path.name)

    def test_detector_is_not_copied(self):
        for path in (COMPONENT / "circuit_component3").glob("*.py"):
            text = path.read_text()
            for word in ("class RuleEngine", "class SecondWindow", "class DetectionEvent",
                         "def r2_limit", "allow_locked", "SplitData"):
                self.assertNotIn(word, text, path.name)

    def test_schema_checker_is_not_used_for_live_events(self):
        self.assertTrue(schema_check.__doc__)
        for name in ("safe_engine.py", "events.py", "validation.py", "loader.py"):
            text = (COMPONENT / "circuit_component3" / name).read_text()
            self.assertNotIn("schema_check", text)


if __name__ == "__main__":
    unittest.main()
