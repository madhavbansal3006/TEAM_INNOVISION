"""Demo, release and guide tests. Guides are followed in a real clean copy."""
import contextlib
import hashlib
import io
import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import demo
import release
from component3_bench import stats
from component3_cli import main as cli
from component3_io import APPROVED_DEVELOPMENT_LOGS, PathRefused

ROOT = Path(__file__).resolve().parents[2]
COMPONENT = ROOT / "component3"
GUIDES = {"README": COMPONENT / "README.md", "demo": COMPONENT / "docs/demo_guide.md"}
TIMEOUT = 120

# Every command in the guides must be in one of these two groups. A new command
# that is in neither group makes a test fail.
TESTED = {  # command: (expected exit code, text that its output must contain)
    "python3 -I component3/c3.py check": (0, "CHECK PASSED"),
    "python3 -I component3/demo.py": (0, "DEMO FINISHED"),
    "python3 -I component3/demo.py --pause": (0, "DEMO FINISHED"),
    "python3 -I component3/c3.py simulate unknown_id": (0, "5 alerts (R1 and R2)"),
    "python3 -I component3/c3.py --help": (0, "It does NOT mean there was no attack"),
    "python3 -I component3/c3.py simulate high_rate --log-dir component3/output":
        (0, "Event log:"),
    "python3 -I component3/c3.py simulate high_rate --messages-only | "
    "python3 -I component3/c3.py run": (0, "39 alerts (R1 and R2)"),
    "python3 -I component3/release.py check": (0, "RESULT: PASS"),
    "shasum -a 256 -c component3/RELEASE_SHA256SUMS.txt": (0, "README.md: OK"),
    "python3 -I component3/release.py copy ../component3-release": (0, "RESULT: PASS"),
    # These need ROAD files. A clean copy must fail clearly.
    "python3 -I component3/demo.py --development": (1, "DEMO FAILED: scene(s) 5"),
    "python3 -I component3/check_development_logs.py": (1, "could not finish"),
}
MANUAL = {  # too slow, or would start this test again: checked by hand instead
    "python3 -I component3/verify_phase5.py", "python3 -I component3/benchmark.py"}


def guide_commands(path) -> list:
    blocks = re.findall(r"^ *```bash\n(.*?)^ *```$", path.read_text(), re.S | re.M)
    return [line.strip() for block in blocks for line in block.splitlines()]


def quiet(call, *args):
    """Return (result, printed text)."""
    out = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
        result = call(*args)
    return result, out.getvalue()


class CleanCopy:
    """Make one clean copy, using a new list for the current files."""

    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        cls.base = Path(tmp.name).resolve()
        cls.copy = cls.base / "clean copy with spaces"
        for name in release.release_paths(ROOT):
            target = cls.copy / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(release.read_file(ROOT, name))
        (cls.copy / release.LIST).write_text(release.make_text(cls.copy))


class GuideTests(CleanCopy, unittest.TestCase):
    def test_every_guide_command_is_tested_or_checked_by_hand(self):
        found = {c for path in GUIDES.values() for c in guide_commands(path)}
        self.assertEqual(found, set(TESTED) | MANUAL)

    def test_a_teammate_can_follow_the_guides_in_a_clean_copy(self):
        self.assertFalse(any((self.copy / d).exists() for d in
                             ("road", "SynCAN-master", "9) Car-Hacking Dataset",
                              ".venv-ml", "reports/dataset_reconnaissance.md")))
        # Use this Python, even if another python3 comes first on the computer.
        tools = self.base / "bin"
        tools.mkdir()
        (tools / "python3").write_text(f'#!/bin/sh\nexec "{sys.executable}" "$@"\n')
        (tools / "python3").chmod(0o755)
        env = {"PATH": f"{tools}:/usr/bin:/bin", "HOME": str(self.base)}
        for command, (code, text) in TESTED.items():
            with self.subTest(command):
                done = subprocess.run(["/bin/sh", "-c", command], cwd=self.copy, env=env,
                                      capture_output=True, text=True, timeout=TIMEOUT,
                                      stdin=subprocess.DEVNULL)
                output = done.stdout + done.stderr
                self.assertEqual(done.returncode, code, output[-600:])
                self.assertIn(text, output)
                self.assertNotIn("Traceback", output)
        # Following the guide, including saving a log, must not break the release.
        self.assertEqual(len(list((self.copy / "component3/output").glob("*.jsonl"))), 1)
        self.assertEqual(release.list_problems(self.copy), [])
        shared = self.base / "component3-release"
        self.assertEqual(release.list_problems(shared), [])
        self.assertEqual(list((shared / "component3/output").glob("*.jsonl")), [])
        self.assertEqual(list(shared.rglob("__pycache__")), [])

    def test_every_local_link_works_in_the_clean_copy(self):
        def anchors(path):
            return {re.sub(r"[^\w\- ]", "", h.lower()).replace(" ", "-") for h in
                    re.findall(r"^#+ (.+)$", path.read_text(), re.M)}
        checked = 0
        for path in (self.copy / "component3").rglob("*.md"):
            for link in re.findall(r"\]\(([^)\s]+)\)", path.read_text()):
                if link.startswith(("http:", "https:")):
                    continue
                target, _, anchor = link.partition("#")
                found = (path.parent / target).resolve() if target else path
                with self.subTest(file=path.name, link=link):
                    self.assertTrue(found.exists())
                    self.assertTrue(found.is_relative_to(self.copy))
                    if anchor:
                        self.assertIn(anchor, anchors(found))
                checked += 1
        self.assertGreater(checked, 25)

    def test_demo_guide_has_the_real_demo_numbers(self):
        guide = GUIDES["demo"].read_text()
        code, output = quiet(demo.main, [])
        self.assertEqual(code, 0)
        for shown, text in (("4,969", "4,969"), ("5 R1 alerts", "Alerts: 5 from R1"),
                            ("3.000 s", "3.000 s"), ("39 R2 alerts", "Alerts: 39 from R2"),
                            ("3.102 s", "3.102 s"), ("141 messages", "141 messages"),
                            ("limit of 112", "limit 112"), ("300 changed", "300 messages")):
            with self.subTest(shown):
                self.assertIn(shown, guide)
                self.assertIn(text, output)
        self.assertIn(f"{demo.DEVELOPMENT_MESSAGES:,}", guide)

    def test_readme_exit_codes_and_rules_match_the_software(self):
        readme = GUIDES["README"].read_text()
        for code in (cli.OK, cli.INTERNAL_ERROR, cli.USAGE_ERROR, cli.BASELINE_REFUSED,
                     cli.INPUT_REFUSED, cli.INCOMPLETE, cli.OUTPUT_REFUSED,
                     cli.MESSAGES_REJECTED):
            self.assertIn(f"| `{code}` |", readme)
        settings = json.loads((ROOT / "config/rule_model_road.json").read_text())
        on = {r for r, s in settings["settings"].items() if s["enabled"]}
        self.assertEqual({r for r in settings["settings"] if f"| **{r}** |" in readme}, on)
        groups = [v["group"] for v in settings["model"]["ids"].values()]
        self.assertEqual((groups.count("R2"), groups.count("R3")), (67, 38))

    def test_results_in_both_guides_match_the_saved_evidence(self):
        saved = json.loads((ROOT / "reports/locked_test_road_results.json").read_text())
        attacks = saved["attack_entries"]
        for masquerade, want in ((False, "12 of 12"), (True, "0 of 10")):
            group = [r["combined"]["event"]["status"] == "detected"
                     for name, r in attacks.items()
                     if name.endswith("_masquerade") == masquerade]
            self.assertEqual(f"{sum(group)} of {len(group)}", want)
            self.assertIn(want, GUIDES["README"].read_text())
            self.assertIn(want, demo.FACTS)
        normal = saved["normal_summary"]["all"]
        self.assertEqual((normal["incidents"], normal["upper_95_per_hour"],
                          round(normal["hours"] * 60)), (0, 10.5, 17))
        decision = json.loads((ROOT / "reports/ml_validation_decision.json").read_text())
        self.assertIsNone(decision["chosen_method"])
        path = next((COMPONENT / "output/benchmarks").glob("benchmark-20261130T130003Z-*"
                                                           ".json"))
        bench = json.loads(path.read_text())
        slowest = min(w["throughput"]["full_path"]["times_workload_rate_slowest"]
                      for w in bench["workloads"].values())
        longest = max(w["real_time"]["response"]["max_us"]["worst_run"]
                      for w in bench["workloads"].values())
        self.assertTrue(15 <= slowest < 16)
        self.assertEqual(f"{longest / 1000:.1f}", "14.4")
        self.assertEqual(stats.GROWTH_MB, 2.0)

    def test_speed_claim_includes_the_slower_second_run(self):
        """The second full run was slower (14.8), so "at least 15" is not true."""
        readme = GUIDES["README"].read_text()
        self.assertNotIn("at least 15", readme.replace("*", ""))
        self.assertIn("**15.0** in the first full run and **14.8** in a second run", readme)
        self.assertIn("a guaranteed minimum speed", readme)
        self.assertIn("a second benchmark run measured 14.8", GUIDES["demo"].read_text())

    def test_important_limits_are_never_left_out(self):
        for path in GUIDES.values():
            text = " ".join(path.read_text().replace("*", "").split())
            for wanted in ("10.5 per hour", "not fully blind", "one ROAD vehicle",
                           "draft", "masquerade"):
                self.assertIn(wanted, text, path.name)
        readme = " ".join(GUIDES["README"].read_text().replace("*", "").split())
        for wanted in ("No alerts does not mean there was no attack",
                       "not a vehicle safety system", "Share this only with your team",
                       "ML is off", "Never open the locked test data",
                       "The checksum list cannot protect itself",
                       "it is not integrated", "Do not say \"12 of 22 detected\""):
            self.assertIn(wanted, readme)


class FakeRun:
    """A successful demo run. Tests can change one part at a time."""
    code, finished, error, information, messages = 0, True, "", 0, 100

    def __init__(self, *args, alerts=()):
        self.alerts = list(alerts)
        self.args = args

    worked = demo.Run.worked
    rules = demo.Run.rules


def alert(rule):
    evidence = {"measured": 5, "limit": 4} if rule == "R2" else {"measured": "unknown ID"}
    return {"rule_id": rule, "can_id": 1, "severity": "high", "event_time_us": 0,
            "evidence": evidence, "alert_enabled": True}


class DemoTests(unittest.TestCase):
    def scene(self, scene, alerts=(), **changes):
        run = FakeRun(alerts=alerts)
        for name, value in changes.items():
            setattr(run, name, value)
        with mock.patch.object(demo, "Run", lambda *args: run):
            return scene()[1]

    def test_every_scene_rejects_wrong_results(self):
        r1, r2 = [alert("R1")], [alert("R2")]
        good = {demo.normal: [], demo.unknown_id: r1 * 5, demo.high_rate: r2 * 3,
                demo.payload_change: []}
        self.assertEqual(set(good), {scene for _, _, scene in demo.SCENES})
        for scene, alerts in good.items():
            with self.subTest(scene.__name__):
                self.assertTrue(self.scene(scene, alerts))
                self.assertFalse(self.scene(scene, alerts, code=5))
                self.assertFalse(self.scene(scene, alerts, finished=False))
                self.assertFalse(self.scene(scene, alerts + [alert("R4")]))
        self.assertFalse(self.scene(demo.unknown_id, r1 * 4))
        self.assertFalse(self.scene(demo.high_rate, []))
        self.assertFalse(self.scene(demo.normal, information=1))
        self.assertTrue(self.scene(demo.development, messages=62_982, information=9))
        self.assertFalse(self.scene(demo.development, messages=62_981))
        self.assertFalse(self.scene(demo.development, r2, messages=62_982))

    def test_blind_spot_scene_needs_a_real_change(self):
        with mock.patch.object(demo, "simulate", lambda *args: [1, 2, 3]):
            self.assertFalse(self.scene(demo.payload_change))

    def test_a_failed_scene_hides_its_normal_text_and_fails_the_demo(self):
        run = FakeRun(alerts=[alert("R1")])
        run.error = "first\nthe last message"
        with mock.patch.object(demo, "Run", lambda *args: run):
            code, output = quiet(demo.main, [])
        self.assertEqual(code, 1)
        self.assertIn("DEMO FAILED: scene(s) 1, 2, 3, 4", output)
        self.assertIn("Last message: the last message", output)
        for text in ("MISSED THE CHANGE", "RESULT: as expected", "DEMO FINISHED"):
            self.assertNotIn(text, output)

    def test_a_crash_in_one_scene_fails_the_demo_but_shows_the_rest(self):
        with mock.patch.object(demo, "Run", side_effect=OSError("missing")):
            code, output = quiet(demo.main, [])
        self.assertEqual(code, 1)
        self.assertEqual(output.count("could not finish (OSError: missing)"), 4)
        self.assertIn("0 of 10", output)  # the limits are always shown

    def test_the_miss_is_always_shown_and_never_called_a_real_masquerade(self):
        self.assertIs(demo.SCENES[-1][2], demo.payload_change)
        _, output = quiet(demo.main, [])
        self.assertIn("R1 AND R2 MISSED THE CHANGE", output)
        self.assertIn("It is NOT a real masquerade attack", output)
        for title, _, _ in demo.SCENES:
            self.assertIn("(simulated)", title)
            self.assertNotIn("masquerade", title.lower())

    def test_real_data_is_used_only_when_asked(self):
        used = []

        class Record(FakeRun):
            def __init__(self, *args):
                super().__init__(*args)
                used.append(args)
        with mock.patch.object(demo, "Run", Record):
            quiet(demo.main, [])
            self.assertTrue(all(args[0] == "simulate" for args in used))
            used.clear()
            quiet(demo.main, ["--development"])
        self.assertEqual([a for a in used if a[0] == "replay"],
                         [("replay", "--development", demo.DEVELOPMENT_LOG)])
        self.assertIn(demo.DEVELOPMENT_LOG, APPROVED_DEVELOPMENT_LOGS)
        saved = json.loads((ROOT / "reports/rule_development_road.json").read_text())
        entry = saved["entries"][demo.DEVELOPMENT_LOG]
        self.assertEqual((entry["frames"], entry["combined"]["event"]["status"]),
                         (demo.DEVELOPMENT_MESSAGES, "missed"))
        # The text says that R4 was already active before this attack.
        self.assertTrue(entry["alerts_by_id_before"]["R4"])

    def test_pause_waits_between_scenes_and_end_of_input_is_safe(self):
        with mock.patch("builtins.input", return_value="") as wait:
            self.assertEqual(quiet(demo.main, ["--pause"])[0], 0)
        self.assertEqual(wait.call_count, len(demo.SCENES) - 1)
        with mock.patch("builtins.input", side_effect=EOFError) as wait:
            self.assertEqual(quiet(demo.main, ["--pause"])[0], 0)
        self.assertEqual(wait.call_count, 1)


class ReleaseTests(CleanCopy, unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name).resolve()

    @contextlib.contextmanager
    def changed(self, name, data=None, suffix=None):
        """Change, remove (both None) or add one file in the copy. Then restore it."""
        path = self.copy / name
        before = path.read_bytes() if path.exists() else None
        if suffix is not None:
            path.write_bytes(before + suffix)
        elif data is not None:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
        else:
            path.unlink()
        try:
            yield
        finally:
            if before is None:
                path.unlink()
            else:
                path.write_bytes(before)

    def problem(self, text):
        found = release.list_problems(self.copy)
        self.assertTrue(any(text in p for p in found), found)

    def test_release_contains_what_is_needed_and_nothing_private(self):
        names = release.release_paths(ROOT)
        for record in release.FREEZES:
            frozen = json.loads((ROOT / record).read_text())["files"]
            self.assertLessEqual({record, *frozen}, set(names))
        for wanted in ("component3/README.md", "component3/docs/demo_guide.md",
                       "component3/c3.py", "component3/verify_phase5.py",
                       "reports/locked_test_road_results.json", *release.EXTRA):
            self.assertIn(wanted, names)
        for name in names:
            release.check_name(name)
            self.assertFalse(name.endswith((".DS_Store", ".pyc", ".log", ".csv")), name)
        self.assertEqual(len([n for n in names if "/output/" in n]), 2)
        self.assertNotIn(release.LIST, names)

    def test_release_has_no_syncan_rows(self):
        row = re.compile(rb"(?m)^[01],[0-9]{4,8}\.[0-9]+,id[0-9]+,")
        for name in release.release_paths(ROOT):
            self.assertIsNone(row.search((ROOT / name).read_bytes()), name)

    def test_private_files_never_enter_the_release(self):
        """New logs, caches and Finder files do not change the release."""
        before = release.release_paths(self.copy)
        for name in ("component3/output/private.jsonl",
                     "component3/output/benchmarks/benchmark-new.json",
                     "component3/.DS_Store", "component3/docs/__pycache__/x.txt"):
            with self.changed(name, b"private"):
                self.assertEqual(release.release_paths(self.copy), before, name)
                self.assertEqual(release.list_problems(self.copy), [], name)

    def test_changed_missing_and_added_files_are_found(self):
        self.assertEqual(release.list_problems(self.copy), [])
        for name in ("component3/README.md", "src/circuit_ids/rules.py",
                     "config/rule_model_road.json", "component3/c3.py",
                     "component3/output/benchmarks/"
                     "benchmark-20261130T130003Z-545b7d1b.json"):
            with self.subTest(name):
                with self.changed(name, suffix=b" "):
                    self.problem(f"changed: {name}")
                with self.changed(name):
                    self.problem(f"missing: {name}")
        with self.changed("component3/docs/new.md", b"new"):
            self.problem("not in the list: component3/docs/new.md")
        for name in ("src/json.py", "src/circuit_ids/deep/x.py", "ml/new/x.py",
                     "component3/output/x.py"):
            with self.subTest(name), self.changed(name, b""):
                self.problem(f"added code file: {name}")
        self.assertEqual(release.list_problems(self.copy), [])

    def test_bad_lists_are_refused(self):
        good = (self.copy / release.LIST).read_text()
        first, zero = good.splitlines(True)[0], "0" * 64
        cases = {
            "": "incomplete", good[:-1]: "incomplete", good + "\n": "not valid",
            good + first: "listed twice", good + "hello\n": "not valid",
            good + f"{zero} one_space\n": "not valid",
            good + f"{zero.upper().replace('0', 'A')}  x\n": "not valid",
            good + f"{zero}  bad\x1b[31m\n": "not valid",
            good + f"{zero}  ../outside\n": "unsafe path",
            good + f"{zero}  /etc/hosts\n": "unsafe path",
            good + f"{zero}  config//x\n": "unsafe path",
            good + f"{zero}  road/attacks/x.log\n": "must never be",
            good + f"{zero}  ROAD/attacks/x.log\n": "must never be",
            good + f"{zero}  SynCAN-master/x\n": "must never be",
            good + f"{zero}  9) Car-Hacking Dataset/x\n": "must never be",
            good + f"{zero}  .venv-ml/x\n": "must never be",
            good + f"{zero}  reports/dataset_reconnaissance.md\n": "must never be",
            good.replace(first, ""): "not in the list",
            good + f"{zero}  reports/data_foundation.md\n": "missing",
        }
        for text, wanted in cases.items():
            with self.subTest(wanted=wanted, end=text[-60:]), \
                    self.changed(release.LIST, text.encode()):
                self.problem(wanted)
        with self.changed(release.LIST, b"\xff\n"):
            self.problem("not valid text")
        with self.changed(release.LIST):
            self.problem("missing")

    def test_extra_listed_file_is_refused_even_if_its_checksum_matches(self):
        data = b"extra"
        line = f"{hashlib.sha256(data).hexdigest()}  reports/extra.md\n"
        with self.changed("reports/extra.md", data), \
                self.changed(release.LIST, suffix=line.encode()):
            self.problem("should not be in the list: reports/extra.md")

    def test_links_are_refused(self):
        outside = self.tmp / "outside"
        path = self.copy / "component3/README.md"
        data = path.read_bytes()
        outside.write_bytes(data)
        path.unlink()
        try:
            path.symlink_to(outside)  # it has the same contents, so its hash matches
            self.problem("links are not allowed: component3/README.md")
        finally:
            path.unlink()
            path.write_bytes(data)
        folder, moved = self.copy / "component3/schemas", self.tmp / "schemas"
        folder.rename(moved)
        try:
            folder.symlink_to(moved)
            self.problem("links are not allowed: component3/schemas/")
        finally:
            folder.unlink()
            moved.rename(folder)

    def test_copy_has_exactly_the_listed_files(self):
        made = release.copy(self.copy, str(self.tmp / "new"))
        files = {p.relative_to(made).as_posix() for p in made.rglob("*") if p.is_file()}
        self.assertEqual(files, {*release.read_list(self.copy), release.LIST})
        self.assertEqual(release.list_problems(made), [])

    def test_copy_never_overwrites_or_writes_in_the_project_or_datasets(self):
        existing = self.tmp / "existing"
        existing.mkdir()
        (existing / "keep").write_text("keep")
        (self.tmp / "link").symlink_to(self.copy)
        for target, error in ((existing, "already exists"),
                              (self.tmp / "a/b", "does not exist"),
                              (self.copy / "inside", "outside the project"),
                              (self.tmp / "link/inside", "outside the project")):
            with self.subTest(str(target)), \
                    self.assertRaisesRegex(release.ReleaseProblem, error):
                release.copy(self.copy, str(target))
        self.assertEqual((existing / "keep").read_text(), "keep")
        self.assertFalse((self.copy / "inside").exists())
        for name in ("road/new", "ROAD/new"):
            with self.assertRaises(PathRefused):
                release.copy(ROOT, str(ROOT / name))

    def test_file_changed_during_copy_is_found(self):
        real, reads = release.read_file, []

        def read(root, name):
            data = real(root, name)
            reads.append(name)
            return data + b"x" if name == "config/rule_model_road.json" else data

        def attempt():
            with mock.patch.object(release, "read_file", read), \
                    self.assertRaisesRegex(release.ReleaseProblem,
                                           "changed while copying"):
                release.copy(self.copy, str(self.tmp / "new"))
        _, output = quiet(attempt)
        self.assertIn("INCOMPLETE. Delete it", output)
        self.assertIn("config/rule_model_road.json", reads)

    def test_main_never_copies_or_passes_a_bad_release(self):
        with mock.patch.object(release, "check", return_value=["changed: x"]), \
                mock.patch.object(release, "copy") as copy:
            for args in (["check"], ["copy", str(self.tmp / "new")]):
                code, output = quiet(release.main, args)
                self.assertEqual(code, 1)
                self.assertIn("do not use or share", output)
                self.assertNotIn("RESULT: PASS", output)
        copy.assert_not_called()
        with mock.patch.object(release, "check", side_effect=OSError("broken")):
            code, output = quiet(release.main, ["check"])
        self.assertEqual((code, "RESULT: FAIL (OSError: broken)" in output), (1, True))

    def test_check_includes_frozen_evidence_and_the_loader(self):
        with mock.patch.object(release, "list_problems", return_value=[]), \
                mock.patch.object(release, "check_preserved", return_value=["a file"]), \
                mock.patch.object(release, "load_frozen_baseline",
                                  side_effect=RuntimeError("bad")):
            found = release.check()
        self.assertEqual(len(found), 2)
        self.assertIn("frozen evidence: a file", found)
        self.assertIn("did not load", found[1])
        self.assertEqual(sorted(release.PINNED.values())[0][:8], "7b6ee068")
        self.assertEqual(len(release.PINNED), 3)

    def test_make_never_replaces_a_list(self):
        (self.tmp / "component3").mkdir()
        (self.tmp / release.LIST).write_text("keep")
        with mock.patch.object(release, "ROOT", self.tmp), \
                mock.patch.object(release, "make_text", return_value="new\n"):
            code, output = quiet(release.main, ["make"])
        self.assertEqual((code, (self.tmp / release.LIST).read_text()), (1, "keep"))
        self.assertIn("will not be replaced", output)

    def test_new_list_is_repeatable_and_sorted(self):
        text = release.make_text(self.copy)
        self.assertEqual(text, release.make_text(self.copy))
        names = [line[66:] for line in text.splitlines()]
        self.assertEqual(names, sorted(names))


class ScopeTests(unittest.TestCase):
    def test_new_tools_cannot_unlock_data_or_use_a_network(self):
        for name in ("demo.py", "release.py"):
            text = (COMPONENT / name).read_text()
            for word in ("allow_" + "locked", "import socket", "urllib", "http.client",
                         "zipfile", "tarfile", "shell=True", "rmtree", "os.remove",
                         ".unlink("):
                self.assertNotIn(word, text, name)


if __name__ == "__main__":
    unittest.main()
