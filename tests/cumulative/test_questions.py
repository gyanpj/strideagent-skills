"""Cycle 11: the installed plugin lists the questions for a confirmed target."""
import json
import os
import sys
from pathlib import Path

from tests.support import (
    TempCase,
    expected_questions,
    files_below,
    load_script,
    make_target,
    needs_unix,
    part,
    run_sa,
    run_scan,
    run_script,
    run_together,
)

validator = load_script("validate-catalog")


@needs_unix
class InstalledQuestionsTest(TempCase):
    def setUp(self):
        super().setUp()
        result = run_script("dev-install", env={**os.environ, "TMPDIR": str(self.temp)})
        self.assertEqual(0, result.returncode, result.stderr)
        self.skill = Path(result.stdout.splitlines()[-1]) / "skills/strideagent"
        self.script = self.skill / "scripts/sa.py"
        self.out = self.temp / "out"
        self.out.mkdir()

    def questions(self, target=None):
        if target is not None:
            (self.out / "target.json").write_text(json.dumps(target))
        return run_sa("questions", "--out", self.out, script=self.script, cwd=self.temp)

    def check_list(self, target):
        """Compare the written file with a separate ranking, and with its schema."""
        bank, attacks, archetypes = (
            json.loads((self.skill / path).read_text(encoding="utf-8"))
            for path in ("assets/catalog/questions.json", "assets/catalog/attacks.json",
                         "references/archetypes.json"))
        data = json.loads((self.out / "questions.json").read_text(encoding="ascii"))
        self.assertEqual([], list(validator.schema_problems(
            data, validator.load_schema("question-list"))))
        expected = expected_questions(target, bank["questions"], attacks["attacks"],
                                      archetypes["archetypes"])
        self.assertEqual(expected, [(item["id"], item["checklist_attacks"])
                                    for item in data["questions"]])
        return len(expected)

    def test_scan_questions_and_checklist_in_one_folder(self):
        (self.temp / "code").mkdir()
        (self.temp / "code/app.py").write_text("import db\n")
        self.assertEqual(0, run_scan("--code", self.temp / "code", "--out", self.out,
                                     script=self.script).returncode)
        target, before = make_target(), files_below(self.temp)
        result = self.questions(target)
        self.assertEqual((0, ""), (result.returncode, result.stderr))
        self.assertEqual(131, self.check_list(target))
        self.assertIn("131 question(s) are in questions.json", result.stdout)
        self.assertEqual({"out/target.json", "out/questions.json"}, files_below(self.temp) - before)
        content = (self.out / "questions.json").read_bytes()
        again = self.questions()
        self.assertEqual((0, ""), (again.returncode, again.stderr))
        self.assertIn("which was there already", again.stdout)
        self.assertEqual(0, run_sa("checklist", "--out", self.out, script=self.script).returncode)
        self.assertEqual(0, self.questions().returncode)
        self.assertEqual(content, (self.out / "questions.json").read_bytes())
        group = json.loads((self.out / "groups/01.json").read_text())
        for key in ("target_sha256", "catalog", "draft_archetypes"):
            self.assertEqual(group[key], json.loads(content)[key])

    def test_two_archetypes_and_a_vehicle(self):
        target = make_target(part("shop", ["web-api"]), part("car", ["vehicle-os", "ai-agentic"]),
                             level=3, connections=[("shop", "car")])
        target["parts"][0]["services"] += ["one more", "and another"]
        result = self.questions(target)
        self.assertEqual((0, ""), (result.returncode, result.stderr))
        self.assertEqual(171, self.check_list(target))
        self.assertIn("No question set exists for vehicle-os.", result.stdout)

    def test_target_changed_between_the_commands(self):
        other = make_target(part("car", ["vehicle-os"]))
        for first, second, stale in (("checklist", "questions", "groups/01.json"),
                                     ("questions", "checklist", "questions.json")):
            self.out = self.temp / first
            self.out.mkdir()

            def run(command, target):
                (self.out / "target.json").write_text(json.dumps(target))
                return run_sa(command, "--out", self.out, script=self.script)

            self.assertEqual(0, run(first, make_target()).returncode)
            before = files_below(self.out)
            for _ in range(2):
                result = run(second, other)
                self.assertEqual((1, ""), (result.returncode, result.stdout))
                self.assertIn(f"{stale} in the --out folder is for another", result.stderr)
                self.assertIn("Nothing was written. Use a new --out folder, or move",
                              result.stderr)
                self.assertEqual(before, files_below(self.out))
            path = self.out / stale
            content = path.read_bytes()
            path.write_bytes(content[:100])
            result = run(second, make_target())
            self.assertEqual((1, ""), (result.returncode, result.stdout))
            self.assertIn(f"{stale} in the --out folder is not usable", result.stderr)
            self.assertNotIn("Traceback", result.stderr)
            path.write_bytes(content)
            for command in (second, first, second):
                result = run(command, make_target())
                self.assertEqual((0, ""), (result.returncode, result.stderr))
            self.check_list(make_target())

    def test_one_changed_record_in_the_output_of_the_other_command(self):
        """Cycle 13: any group counts, and also a change that leaves a valid file."""
        for first, second, name, records in (
                ("checklist", "questions", "groups/17.json", "attacks"),
                ("questions", "checklist", "questions.json", "questions")):
            self.out = self.temp / first
            self.out.mkdir()
            (self.out / "target.json").write_text(json.dumps(make_target()))
            self.assertEqual(0, run_sa(first, "--out", self.out, script=self.script).returncode)
            path, before = self.out / name, files_below(self.out)
            content = path.read_bytes()
            data = json.loads(content)
            del data[records][0]
            path.write_text(json.dumps(data, indent=1) + "\n")
            result = run_sa(second, "--out", self.out, script=self.script)
            self.assertEqual((1, ""), (result.returncode, result.stdout))
            self.assertIn(f"{name} in the --out folder is not usable: it was changed or damaged",
                          result.stderr)
            self.assertEqual(before, files_below(self.out))
            path.write_bytes(content)
            result = run_sa(second, "--out", self.out, script=self.script)
            self.assertEqual((0, ""), (result.returncode, result.stderr))

    def test_unconfirmed_and_changed_targets(self):
        result = self.questions(make_target(confirmed_by_user=False))
        self.assertEqual((1, ""), (result.returncode, result.stdout))
        self.assertIn("is not confirmed", result.stderr)
        self.assertEqual(["target.json"], os.listdir(self.out))
        self.assertEqual(0, self.questions(make_target()).returncode)
        (self.out / "answers.json").write_text("{}")
        content = (self.out / "questions.json").read_bytes()
        changed = make_target(part("orders", ["cicd"]))
        result = self.questions(changed)
        self.assertEqual((1, ""), (result.returncode, result.stdout))
        self.assertIn("questions.json in the --out folder has other content", result.stderr)
        self.assertEqual(content, (self.out / "questions.json").read_bytes())
        (self.out / "questions.json").unlink()
        result = self.questions()  # the answers are still those for the earlier target
        self.assertEqual((1, ""), (result.returncode, result.stdout))
        self.assertIn("answers.json is in the --out folder without", result.stderr)
        (self.out / "answers.json").unlink()
        self.assertEqual(0, self.questions().returncode)
        self.check_list(changed)

    def test_damaged_package_writes_nothing(self):
        path = self.skill / "assets/catalog/questions.json"
        path.write_bytes(path.read_bytes().replace(b"CORE-01", b"CORE-00", 1))
        result = self.questions(make_target())
        self.assertEqual((1, ""), (result.returncode, result.stdout))
        self.assertIn("assets/catalog/questions.json is missing or not usable", result.stderr)
        self.assertEqual(["target.json"], os.listdir(self.out))

    def test_runs_at_the_same_time_agree(self):
        target = make_target()
        (self.out / "target.json").write_text(json.dumps(target))
        for status, _, error in run_together([sys.executable, self.script, "questions", "--out",
                                              self.out]):
            self.assertEqual((0, ""), (status, error))
        self.check_list(target)
        self.assertEqual({"questions.json", "target.json"}, set(os.listdir(self.out)))
