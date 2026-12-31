"""Cycles 8 and 9: the installed plugin turns a confirmed target into groups of attacks to check."""
import json
import os
import sys
from pathlib import Path

from tests.support import (
    FAKE_AWS_KEY,
    TempCase,
    expected_groups,
    fact,
    files_below,
    load_script,
    make_target,
    needs_unix,
    part,
    run_changed,
    run_sa,
    run_scan,
    run_script,
    run_together,
)

validator = load_script("validate-catalog")


@needs_unix
class InstalledChecklistTest(TempCase):
    def setUp(self):
        super().setUp()
        result = run_script("dev-install", env={**os.environ, "TMPDIR": str(self.temp)})
        self.assertEqual(0, result.returncode, result.stderr)
        self.skill = Path(result.stdout.splitlines()[-1]) / "skills/strideagent"
        self.script = self.skill / "scripts/sa.py"
        self.attacks = json.loads((self.skill / "assets/catalog/attacks.json").read_text(
            encoding="utf-8"))["attacks"]
        self.out = self.temp / "out"
        self.out.mkdir()

    def checklist(self, target=None):
        if target is not None:
            (self.out / "target.json").write_text(
                target if isinstance(target, str) else json.dumps(target))
        return run_sa("checklist", "--out", self.out, script=self.script, cwd=self.temp)

    def temporary(self, target):
        """Count the attacks of a checklist that have a temporary level, once for each group."""
        marked = {attack["id"] for attack in self.attacks if "level" in attack["severity"]}
        return sum(name in marked for *_, ids in expected_groups(target, self.attacks)
                   for name in ids)

    def check_groups(self, target):
        """Compare the written files with a separate count, and with their schema."""
        expected, schema = expected_groups(target, self.attacks), validator.load_schema("group")
        names = [f"{number:02}.json" for number in range(1, len(expected) + 1)]
        self.assertEqual(set(names), set(os.listdir(self.out / "groups")))
        records = {attack["id"]: attack for attack in self.attacks}
        for name, (parts, domain, ids) in zip(names, expected):
            group = json.loads((self.out / "groups" / name).read_text(encoding="ascii"))
            self.assertEqual([], list(validator.schema_problems(group, schema)))
            self.assertEqual((parts, len(expected)), (group["parts"], group["groups"]))
            self.assertTrue(group["domain"].startswith(f"{domain}. " if domain else "Between"))
            self.assertEqual([records[name] for name in ids], group["attacks"])
        return sum(len(ids) for *_, ids in expected), len(expected)

    def test_level_2_target_after_a_scan(self):
        (self.temp / "code").mkdir()
        (self.temp / "code/app.py").write_text("import db\n")
        self.assertEqual(0, run_scan("--code", self.temp / "code", "--out", self.out,
                                     script=self.script).returncode)
        target = make_target(part("orders", ["web-api"], ["Linux"], services=3))
        before = files_below(self.temp)
        result = self.checklist(target)
        self.assertEqual((0, ""), (result.returncode, result.stderr))
        self.assertEqual((142, 24), self.check_groups(target))
        for text in ("24 group(s)", "orders: 142 attacks in 24", "No attack was checked yet",
                     "142 of these 142 attacks and the archetypes web-api have no expert review",
                     "Severity ratings are drafts: 142 are not reviewed, and "
                     f"{self.temporary(target)} of them have a temporary level."):
            self.assertIn(text, result.stdout)
        written = files_below(self.temp) - before - {"out/target.json"}
        self.assertEqual({f"out/groups/{number:02}.json" for number in range(1, 25)}, written)
        again = self.checklist()
        self.assertEqual((0, ""), (again.returncode, again.stderr))
        self.assertIn("0 of them new", again.stdout)

    def test_level_3_target_with_connected_parts(self):
        target = make_target(
            part("shop", ["web-api"], ["Linux"], services=5),
            part("events", ["event-data", "cicd"], ["Kubernetes and containers"], services=4),
            part("helper", ["ai-agentic"], services=2), level=3,
            connections=[("helper", "shop"), ("shop", "events")])
        result = self.checklist(target)
        self.assertEqual((0, ""), (result.returncode, result.stderr))
        self.check_groups(target)
        self.assertIn("shop with events: ", result.stdout)
        self.assertIn("shop with helper: ", result.stdout)
        before = {name: (self.out / name).read_bytes() for name in files_below(self.out)}
        changed = self.checklist({**target, "connections": target["connections"][:1]})
        self.assertEqual((1, ""), (changed.returncode, changed.stdout))
        self.assertIn("Nothing was replaced", changed.stderr)
        before["target.json"] = (self.out / "target.json").read_bytes()
        self.assertEqual(before, {name: (self.out / name).read_bytes()
                                  for name in files_below(self.out)})

    def test_unconfirmed_and_damaged_targets_write_nothing(self):
        good = make_target()
        text = json.dumps(good)
        for target, message in (
                (make_target(confirmed_by_user=False), "is not confirmed"),
                (text[:-20], "is not usable"), ("{}", "'parts' is missing"),
                (text.replace('"level": 2', '"level": 2, "level": 3'), "same key twice: top level"),
                (text.replace('"id": "orders"', '"id": "orders", "id": "orders"'),
                 "same key twice: parts[0] (orders)"),
                (text.replace('"start": 1, "end": 2, ', ""), "level_reason.evidence.0: evidence"),
                (text.replace('"start": 1', '"start": 3'), "parts.0.evidence.0: evidence"),
                (text.replace("import db", ""), "quote: minLength"),
                (text.replace("import db", r"\u00a0 \u2003"),
                 "quote: not blank"),
                (make_target(part("../../x")), "parts[0].id: pattern"),
                (make_target(name=f"a {FAKE_AWS_KEY}"), "top level.name: no secrets"),
                (make_target(part("a"), part("b"), level=3, connections=[("a", "c")]),
                 "connections.0: two known parts"),
                (make_target(part("a", services=6)), "6 services, but level 2 has 1 to 5")):
            result = self.checklist(target)
            self.assertEqual((1, ""), (result.returncode, result.stdout), message)
            self.assertIn(message, result.stderr)
            self.assertNotIn("Traceback", result.stderr)
            self.assertNotIn(FAKE_AWS_KEY, result.stderr)
            self.assertEqual(["target.json"], os.listdir(self.out))
        (self.out / "target.json").unlink()
        self.assertEqual(1, self.checklist().returncode)
        self.assertEqual([], os.listdir(self.out))
        self.assertEqual(2, run_sa("checklist", "--out", self.temp / "none",
                                   script=self.script).returncode)

    def test_killed_run_is_finished_by_the_next_one(self):
        target = make_target()
        (self.out / "target.json").write_text(json.dumps(target))
        change = ("calls = []\ndef fsync(handle, real=os.fsync):\n    calls.append(handle)\n"
                  "    real(handle)\n    if len(calls) == 4: os.kill(os.getpid(), signal.SIGKILL)\n"
                  "os.fsync = fsync")
        result = run_changed(change, "checklist", "--out", self.out, script=self.script)
        self.assertEqual((-9, ""), (result.returncode, result.stdout))
        names = {name for name in os.listdir(self.out / "groups") if name[0] != "."}
        self.assertEqual({"01.json", "02.json", "03.json"}, names)
        result = self.checklist()
        self.assertEqual((0, ""), (result.returncode, result.stderr))
        self.assertIn("19 of them new", result.stdout)
        (left,) = (self.out / "groups").glob(".04.json.*.tmp")
        (left / left.name).unlink()
        left.rmdir()
        self.assertEqual((129, 22), self.check_groups(target))

    def test_every_shipped_attack_has_a_draft_severity(self):
        for attack in self.attacks:
            severity = attack["severity"]
            self.assertEqual(["vector", "reason", "review", "unsure",
                              *(["level"] if severity["unsure"] else [])], list(severity),
                             attack["id"])
            self.assertEqual(("Draft", "To review"), (severity["review"], attack["review"]))
        levels = [attack["severity"].get("level") for attack in self.attacks]
        self.assertEqual((29, 12), (levels.count("Low"), levels.count("Informational")))
        health = run_script("validate-catalog", "--catalog", self.skill / "assets/catalog")
        self.assertEqual(0, health.returncode, health.stderr)

    def test_stray_files_in_groups_name_the_way_out(self):
        self.assertEqual(0, self.checklist(make_target()).returncode)
        (self.out / "findings").mkdir()
        (self.out / "findings/01.json").write_text("{}")
        (self.out / "groups/notes.txt").write_text("mine")
        for command in ("checklist", "questions"):
            result = run_sa(command, "--out", self.out, script=self.script)
            self.assertEqual((1, ""), (result.returncode, result.stdout), command)
            self.assertIn("groups/notes.txt in the --out folder does not belong", result.stderr)
            self.assertIn("Removing or moving that one file is enough", result.stderr)
            self.assertNotIn("findings", result.stderr)
        (self.out / "groups/notes.txt").unlink()
        for command in ("checklist", "questions"):
            self.assertEqual(0, run_sa(command, "--out", self.out, script=self.script).returncode)
        self.assertEqual("{}", (self.out / "findings/01.json").read_text())

    def test_runs_at_the_same_time_agree(self):
        target = make_target()
        (self.out / "target.json").write_text(json.dumps(target))
        for status, _, error in run_together([sys.executable, self.script, "checklist", "--out",
                                              self.out]):
            self.assertEqual((0, ""), (status, error))
        self.check_groups(target)

    def test_level_4_targets_with_and_without_a_breakdown(self):
        """91 parts need more than 2,000 groups, which an earlier version refused."""
        target = make_target(*(part(f"p{number}", services=1) for number in range(91)), level=4)
        result = self.checklist(target)
        self.assertEqual((0, ""), (result.returncode, result.stderr))
        self.assertEqual((91 * 129, 2002), self.check_groups(target))
        self.assertNotIn("high-level", result.stdout)
        self.out = self.temp / "whole"
        self.out.mkdir()
        whole = part("shop", ["web-api"], services=20)
        self.assertEqual(1, self.checklist(make_target(whole, level=4)).returncode)
        reason = {"text": "All of it is one process", **fact(), "confirmed_by_user": False}
        result = self.checklist(make_target(whole, level=4, cannot_break_down=reason))
        self.assertEqual((1, ""), (result.returncode, result.stdout))
        self.assertIn("Show the user why the target cannot be broken down", result.stderr)
        self.assertEqual(["target.json"], os.listdir(self.out))
        target = make_target(whole, level=4,
                             cannot_break_down={**reason, "confirmed_by_user": True})
        result = self.checklist(target)
        self.assertEqual((0, ""), (result.returncode, result.stderr))
        self.assertIn("must be labeled high-level", result.stdout)
        self.assertEqual((129, 22), self.check_groups(target))
        self.assertIs(True, json.loads((self.out / "groups/01.json").read_text())["high_level"])

    def test_changes_during_a_run_are_reported(self):
        """Another program acts just before group 03 is written."""
        text = json.dumps(make_target())
        change = ("import checklist, pathlib, shutil\n"
                  f"out = pathlib.Path({str(self.out)!r})\n"
                  "def save(folder, name, content, real=checklist.save):\n"
                  "    if name == '03.json':\n        {}\n    real(folder, name, content)\n"
                  "checklist.save = save")
        for action, message in (
                ("(out / 'groups/01.json').unlink()", "not complete: 21 of 22 groups are there"),
                ("(out / 'target.json').write_text('{}')", "target.json has changed during this"),
                ("raise checklist.Stop('No space')", "not complete: 2 of 22 groups are there"),
                # The results folder moves away, with and without another one in its place.
                ("out.rename(out.with_suffix('.1'))", "No such file or directory"),
                ("out.rename(out.with_suffix('.2')); out.mkdir()", "no longer leads to the folder"),
                ("out.rename(out.with_suffix('.3')); shutil.copytree(out.with_suffix('.3'), out)",
                 "no longer leads to the folder")):
            self.out.mkdir(exist_ok=True)
            (self.out / "target.json").write_text(text)
            result = run_changed(change.format(action), "checklist", "--out", self.out,
                                 script=self.script)
            self.assertEqual((1, ""), (result.returncode, result.stdout))
            self.assertIn(message, result.stderr)
            self.out.mkdir(exist_ok=True)
            (self.out / "target.json").write_text(text)
            self.assertEqual(0, self.checklist().returncode)
            self.assertEqual((129, 22), self.check_groups(make_target()))
            for path in (self.out / "groups").iterdir():
                path.unlink()

    def test_run_that_another_run_finishes(self):
        """The second run is started by the first one, and writes all other groups."""
        (self.out / "target.json").write_text(json.dumps(make_target()))
        command = [sys.executable, str(self.script), "checklist", "--out", str(self.out)]
        change = ("import checklist, subprocess\n"
                  "def save(folder, name, content, real=checklist.save):\n"
                  "    if name == '02.json':\n"
                  f"        second = subprocess.run({command!r}, stdout=subprocess.PIPE)\n"
                  "        assert b'22 group(s) in groups, 21 of them new' in second.stdout\n"
                  "    real(folder, name, content)\n"
                  "checklist.save = save")
        result = run_changed(change, "checklist", "--out", self.out, script=self.script)
        self.assertEqual((0, ""), (result.returncode, result.stderr))
        self.assertIn("22 group(s) in groups, 1 of them new", result.stdout)

    def test_findings_without_their_group(self):
        self.assertEqual(0, self.checklist(make_target()).returncode)
        (self.out / "groups/01.json").unlink()
        (self.out / "findings").mkdir()
        (self.out / "findings/01.json").write_text("{}")
        result = self.checklist()
        self.assertEqual((1, ""), (result.returncode, result.stdout))
        self.assertIn("findings, but no groups that they belong to", result.stderr)
        self.assertFalse((self.out / "groups/01.json").exists())

    def test_finding_that_arrives_during_a_run_is_not_forgotten(self):
        """Neither this run nor the next one may accept a group that is newer than its finding."""
        add = ("(out / 'findings').mkdir(exist_ok=True); "
               "(out / 'findings/{}').write_text('{{}}')")
        for number, (finding, call, group, left) in enumerate((
                ("12.json", "save", "04.json", 11), ("04.json", "save", "04.json", 3),
                ("99.json", "save", "04.json", 22), ("memo", "save", "04.json", 22),
                ("04.json", "link", "04.json", 3))):
            self.out = self.temp / f"late-{number}"
            self.out.mkdir()
            (self.out / "target.json").write_text(json.dumps(make_target()))
            where = "checklist" if call == "save" else "os"
            change = (f"import checklist, pathlib\nout = pathlib.Path({str(self.out)!r})\n"
                      f"def changed(*args, real={where}.{call}, **options):\n"
                      f"    if args[1] == {group!r}: {add.format(finding)}\n"
                      f"    return real(*args, **options)\n{where}.{call} = changed")
            result = run_changed(change, "checklist", "--out", self.out, script=self.script)
            with self.subTest(finding, call=call):
                for _ in range(3):
                    self.assertEqual((1, ""), (result.returncode, result.stdout))
                    self.assertEqual(1, result.stderr.count("findings, but no groups that they"))
                    self.assertEqual(left, len(os.listdir(self.out / "groups")))
                    self.assertTrue((self.out / "findings" / finding).exists())
                    result = self.checklist()

    def test_folder_that_cannot_be_listed(self):
        change = ("import safefiles\nseen = []\n"
                  "def names(folder, real=safefiles.Folder.names):\n"
                  "    if folder.path.endswith({folder!r}):\n        seen.append(1)\n"
                  "        if len(seen) == {time}: raise OSError(5, 'Input/output error')\n"
                  "    yield from real(folder)\nsafefiles.Folder.names = names\n")
        full = "def full(_): raise OSError(28, 'No space left')\nos.fsync = full\n"
        for number, (folder, time, more, left) in enumerate((
                ("groups", 1, "", 0), ("findings", 1, "", 0), ("groups", 2, "", 22),
                ("findings", 2, "", 22), ("groups", 2, full, 0), ("findings", 2, full, 0))):
            self.out = self.temp / f"listed-{number}"
            for name in ("groups", "findings"):
                (self.out / name).mkdir(parents=True)
            (self.out / "target.json").write_text(json.dumps(make_target()))
            result = run_changed(change.format(folder=folder, time=time) + more, "checklist",
                                 "--out", self.out, script=self.script)
            with self.subTest(folder, time=time, more=more):
                self.assertEqual((1, ""), (result.returncode, result.stdout))
                self.assertRegex(result.stderr, f"{folder} in the --out .*: Input/output error")
                self.assertEqual(bool(more), "01.json could not be written to the --out folder: No "
                                             "space left" in result.stderr)
                self.assertEqual(left, len(os.listdir(self.out / "groups")))
            self.assertEqual(0, self.checklist().returncode)
            self.check_groups(make_target())

    def test_group_that_cannot_be_read(self):
        self.assertEqual(0, self.checklist(make_target()).returncode)
        change = ("def fail(name, *args, real=os.open, **options):\n"
                  "    if name == '01.json': raise OSError(5, 'Input/output error')\n"
                  "    return real(name, *args, **options)\nos.open = fail")
        result = run_changed(change, "checklist", "--out", self.out, script=self.script)
        self.assertEqual((1, ""), (result.returncode, result.stdout))
        self.assertIn("groups/01.json cannot be read: Input/output error", result.stderr)
        self.assertNotIn("other content", result.stderr)
        self.assertEqual(0, self.checklist().returncode)

    def test_repeated_and_lost_catalog_records_stop_the_run(self):
        path = self.skill / "assets/catalog/attacks.json"
        text = path.read_text(encoding="utf-8")
        for change in (lambda rows: rows.append(rows[0]), lambda rows: rows.pop(0)):
            data = json.loads(text)
            change(data["attacks"])
            path.write_text(json.dumps(data), encoding="utf-8")
            result = self.checklist(make_target())
            self.assertEqual((1, ""), (result.returncode, result.stdout))
            self.assertIn("attacks.json", result.stderr)
            self.assertEqual(["target.json"], os.listdir(self.out))

    def test_damaged_catalog_stops_the_run(self):
        for name in ("catalog/attacks.json", "schemas/attacks.schema.json",
                     "schemas/target.schema.json"):
            path = self.skill / "assets" / name
            text = path.read_text(encoding="utf-8")
            path.write_text("{}")
            result = self.checklist(make_target())
            self.assertEqual((1, ""), (result.returncode, result.stdout))
            self.assertIn("Install the skill again", result.stderr)
            self.assertEqual(["target.json"], os.listdir(self.out))
            path.write_text(text, encoding="utf-8")
