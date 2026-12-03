"""Loader tests. Changed-file tests use temporary copies without datasets."""
import hashlib
import inspect
import json
import py_compile
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import circuit_component3.loader as loader
from circuit_component3 import (BaselineError, BaselineIntegrityError, BaselineMissingError,
                                SafeEngine, load_frozen_baseline)
from helpers import IDS, ROOT, SAVED


class RealBaselineTests(unittest.TestCase):
    def test_successful_load_and_road_profile(self):
        baseline = load_frozen_baseline()
        profile = baseline.profile
        self.assertEqual(profile["profile_id"], "road-single-vehicle-rules-v1")
        self.assertIs(profile["vehicle_specific"], True)
        self.assertIn("ROAD", profile["scope_note"])
        self.assertIn("Not valid for other vehicles", profile["scope_note"])
        self.assertEqual(profile["freeze_sha256"],
                         "e35a135602583d8e3f9dddef638b87f5f006dd73ef47045ec49e89564913f60e")
        model = (ROOT / "config" / "rule_model_road.json").read_bytes()
        self.assertEqual(profile["model_sha256"], hashlib.sha256(model).hexdigest())
        with self.assertRaises(TypeError):
            profile["vehicle_specific"] = False

    def test_approved_rule_states_are_unchanged(self):
        on = {rule for rule, s in SAVED["settings"].items() if s["enabled"]}
        self.assertEqual(on, {"R1", "R2"})
        self.assertEqual(SAVED["settings"]["R2"]["option"], 110)
        self.assertFalse(any(info["dlcs"] for info in IDS.values()))  # so R5 cannot run
        self.assertEqual(len(IDS), 105)

    def test_callers_cannot_choose_a_model_path(self):
        self.assertEqual(len(inspect.signature(load_frozen_baseline).parameters), 0)
        with self.assertRaises(TypeError):
            load_frozen_baseline("/tmp/other_model.json")
        source = Path(loader.__file__).read_text()
        for word in ("os.environ", "getenv", "sys.argv"):
            self.assertNotIn(word, source)

    def test_engines_do_not_share_model_data(self):
        baseline = load_frozen_baseline()
        first, second = baseline.new_engine("a"), baseline.new_engine("b")
        first._known.clear()
        self.assertEqual(len(second._known), 105)
        self.assertEqual(len(baseline.new_engine("c")._known), 105)

    def test_safe_engine_accepts_only_a_checked_baseline(self):
        for wrong in (None, {}, object(), "config/rule_model_road.json"):
            with self.subTest(wrong), self.assertRaises(TypeError):
                SafeEngine(wrong)


class ChangedCopyTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        record = json.loads((ROOT / loader.FREEZE_PATH).read_text())
        for relative in [loader.FREEZE_PATH, *record["files"]]:
            target = self.root / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(ROOT / relative, target)
        self.marker = self.root / "unchecked_code_ran"
        self.attack = f"open({str(self.marker)!r}, 'w').close()\n"
        self.modules_before = {m for m in sys.modules if m.startswith("_component3_frozen_")}
        self.importers_before = list(sys.meta_path)

    def refused(self, error, text):
        with self.assertRaisesRegex(error, text):
            loader._load_from(self.root)
        self.assertFalse(self.marker.exists(), "unchecked code ran")
        self.assertEqual(sys.meta_path, self.importers_before)

    def test_unchanged_copy_loads(self):
        baseline = loader._load_from(self.root)
        event = baseline.new_engine("x").process(baseline.CanFrame(0, 0x7AB, None, b""))[0]
        self.assertEqual((event.rule_id, event.event_id), ("R1", "x-1"))
        self.assertEqual(sys.meta_path, self.importers_before)

    def test_missing_freeze_record(self):
        (self.root / loader.FREEZE_PATH).unlink()
        self.refused(BaselineMissingError, "missing: config/rule_baseline_freeze.json")

    def test_missing_model(self):
        (self.root / loader.MODEL_PATH).unlink()
        self.refused(BaselineMissingError, "missing: config/rule_model_road.json")

    def test_missing_detector(self):
        (self.root / "src/circuit_ids/rules.py").unlink()
        self.refused(BaselineMissingError, "missing: src/circuit_ids/rules.py")

    def test_unreadable_file_gives_a_clear_error(self):
        path = self.root / loader.MODEL_PATH
        path.unlink()
        path.mkdir()
        self.refused(BaselineMissingError, "cannot be read: config/rule_model_road.json")

    def test_changed_freeze_record(self):
        with open(self.root / loader.FREEZE_PATH, "a") as fh:
            fh.write(" ")
        self.refused(BaselineIntegrityError, "does not match the approved freeze checksum")

    def test_changed_model(self):
        with open(self.root / loader.MODEL_PATH, "a") as fh:
            fh.write(" ")
        self.refused(BaselineIntegrityError, "changed: config/rule_model_road.json")

    def test_changed_frozen_code_is_never_run(self):
        for name in ("__init__", "rules", "alerts", "records", "freeze", "manifest"):
            with self.subTest(name):
                path = self.root / f"src/circuit_ids/{name}.py"
                original = path.read_text()
                path.write_text(self.attack + original)
                self.refused(BaselineIntegrityError, f"changed: src/circuit_ids/{name}.py")
                path.write_text(original)

    def test_edited_code_with_a_matching_freeze_record_is_refused(self):
        """The original verify_freeze() alone would accept this edit."""
        rules = self.root / "src/circuit_ids/rules.py"
        rules.write_text(self.attack + rules.read_text())
        path = self.root / loader.FREEZE_PATH
        record = json.loads(path.read_text())
        record["files"]["src/circuit_ids/rules.py"] = \
            hashlib.sha256(rules.read_bytes()).hexdigest()
        path.write_text(json.dumps(record))
        self.refused(BaselineIntegrityError, "does not match the approved freeze checksum")

    def test_original_freeze_check_also_runs_and_finds_added_code(self):
        (self.root / "src/circuit_ids/extra.py").write_text(self.attack)
        self.refused(BaselineIntegrityError, "original freeze check failed.*extra.py")

    def test_fake_standard_library_module_in_src_is_never_run(self):
        for name in ("json", "uuid", "collections", "hashlib"):
            (self.root / f"src/{name}.py").write_text(self.attack)
        loader._load_from(self.root)
        self.assertFalse(self.marker.exists())

    def test_fake_bytecode_cache_is_never_run(self):
        fake = self.root / "fake.py"
        fake.write_text(self.attack)
        cache = self.root / f"src/circuit_ids/__pycache__/rules.{sys.implementation.cache_tag}.pyc"
        py_compile.compile(str(fake), cfile=str(cache), doraise=True,
                           invalidation_mode=py_compile.PycInvalidationMode.UNCHECKED_HASH)
        loader._load_from(self.root)
        self.assertFalse(self.marker.exists())
        # Control: a normal import DOES run the fake cache, so this is a real test.
        subprocess.run([sys.executable, "-I", "-B", "-c",
                        "import sys; sys.path.append(sys.argv[1]); import circuit_ids.rules",
                        str(self.root / "src")], check=True, timeout=30)
        self.assertTrue(self.marker.exists())

    def test_failed_start_removes_partial_modules(self):
        contents = loader._checked_files(self.root)
        contents["src/circuit_ids/rules.py"] = b"raise RuntimeError('test failure')"
        with self.assertRaisesRegex(RuntimeError, "test failure"):
            loader._import_checked(contents, ("records", "rules"))
        self.assertEqual({m for m in sys.modules if m.startswith("_component3_frozen_")},
                         self.modules_before)
        self.assertEqual(sys.meta_path, self.importers_before)

    def test_all_loader_errors_share_one_type(self):
        self.assertTrue(issubclass(BaselineMissingError, BaselineError))
        self.assertTrue(issubclass(BaselineIntegrityError, BaselineError))


if __name__ == "__main__":
    unittest.main()
