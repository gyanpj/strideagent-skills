"""The next command: which group to work on, what is wrong with it, and going on later (SK9)."""
import json
import shutil
from types import SimpleNamespace

from tests.support import FAKE_AWS_KEY, flow, make_target, part, run_sa
from tests.unit.test_check import cite
from tests.unit.test_report import ReportCase

import checklist  # isort: skip
import nextgroup  # isort: skip
import questions  # isort: skip
import safefiles  # isort: skip


class NextCase(ReportCase):
    def next(self):
        """Run next, and assert that it wrote nothing."""
        before = self.all_files()
        try:
            return nextgroup.run(SimpleNamespace(
                code=[str(self.code)], docs=[str(self.docs)], out=str(self.out)))
        finally:
            self.assertEqual(before, self.all_files())

    def all_files(self):
        return {path.relative_to(self.out).as_posix(): path.is_file() and path.read_bytes()
                for path in self.out.rglob("*")}

    def stops(self, *texts):
        with self.assertRaises(safefiles.Stop) as caught:
            self.next()
        for text in texts:
            self.assertIn(text, str(caught.exception))
        return str(caught.exception)


class NextGroupTest(NextCase):
    def test_first_group_with_all_that_is_needed(self):
        group, text = self.group(), self.next()
        total = group["groups"]
        for wanted in (f"Group 1 of {total}. {total} group(s) not done", group["domain"],
                       "Part, for every result: orders", "groups/01.json", "findings/01.json",
                       '"group": 1', f"these {len(group['attacks'])} attack(s)"):
            self.assertIn(wanted, text)
        for attack in group["attacks"]:
            self.assertIn(f"{attack['id']}: {attack['attack']}", text)
        self.assertNotIn("does not pass", text)

    def test_goes_on_after_each_group_that_passes(self):
        total = self.group()["groups"]
        self.write(self.findings(1))
        self.write(self.findings(3), 3)
        self.assertIn(f"Group 2 of {total}. {total - 2} group(s) not done", self.next())

    def test_a_group_that_fails_comes_up_again_with_its_problems(self):
        data = self.findings()
        missing = data["results"].pop()["attack_id"]
        self.write(data)
        text = self.next()
        for wanted in ("Group 1 of", "does not pass. 1 problem(s)", f"no result for {missing}",
                       "check --group 1"):
            self.assertIn(wanted, text)
        self.write(b"{")
        self.assertIn("CK1: not usable", self.next())

    def test_problems_repeat_no_secret_and_no_quote(self):
        self.write(self.threatened(
            {"evidence": [cite(quote="a quote that is not there")]},
            title=f"Key {FAKE_AWS_KEY}"))
        text = self.next()
        self.assertIn("CK5", text)
        self.assertIn("CK12", text)
        self.assertNotIn(FAKE_AWS_KEY, text)
        self.assertNotIn("a quote that is not there", text)

    def test_wrong_model_or_answers_come_first(self):
        self.model(flows=[flow(one="gone")])
        self.assertIn("First fix these", self.next())
        self.model()
        (self.out / "answers.json").unlink()
        text = self.next()
        self.assertIn("answers.json: CORE-01: CK3", text)
        self.assertNotIn("Group 1 of", text)

    def test_gaps_that_no_threat_lists_yet(self):
        self.model(flows=[flow(transport="clear")])
        self.assertIn("no threat lists yet: flow 1: transport. List one", self.next())
        data = self.threatened(gaps=[{"flow": 1, "gap": "transport"}])
        self.write(data)
        self.assertNotIn("no threat lists yet", self.next())

    def test_all_done_says_to_run_report(self):
        self.complete()
        self.assertIn("First run review --answers until no answer is left: 1", self.next())
        self.look_again()
        self.assertIn("Run the report command", self.next())

    def test_all_done_but_a_gap_of_the_model_is_in_no_threat(self):
        self.model(flows=[flow(transport="clear")])
        self.complete()
        text = self.next()
        self.assertIn("CK10", text)
        self.assertNotIn("Run the report", text)

    def test_two_parts(self):
        target = make_target(part("orders"), part("billing"), level=3,
                             connections=[("orders", "billing")])
        target["parts"][0]["services"] += [f"more {number}" for number in range(2)]
        (self.out / "target.json").write_text(json.dumps(target))
        shutil.rmtree(self.out / "groups")
        checklist.run(SimpleNamespace(out=str(self.out)))
        total = self.group()["groups"]
        for number in range(1, total):
            self.write(self.findings(number), number)
        self.assertIn("Part, for every result: orders+billing. Check only the flows between",
                      self.next())


class NotReadyTest(NextCase):
    def test_no_model(self):
        (self.out / "model.json").unlink()
        self.stops("write a usable model.json first", "it is not there")
        (self.out / "model.json").write_text("{}")
        self.stops("write a usable model.json first", "CK1")

    def test_no_checklist_or_a_group_is_gone(self):
        (self.out / "groups/02.json").unlink()
        self.stops("groups/02.json is not there. Run the checklist command")
        shutil.rmtree(self.out / "groups")
        self.stops("there is no checklist yet. Run the checklist command")

    def test_changed_target_says_what_to_redo_and_that_works(self):
        answers = (self.out / "answers.json").read_bytes()
        (self.out / "answers.json").unlink()
        questions.run(SimpleNamespace(out=str(self.out)))
        (self.out / "answers.json").write_bytes(answers)
        self.write(self.findings(1))
        target = make_target()
        target["name"] = "Order system, renamed"
        (self.out / "target.json").write_text(json.dumps(target))
        self.stops("is for another target.json", "Move questions.json, answers.json, groups, and "
                   "findings", "Keep results.json", "Run checklist, then next")
        old = self.out / "old-1"
        old.mkdir()
        for name in ("questions.json", "answers.json", "groups", "findings"):
            (self.out / name).rename(old / name)
        questions.run(SimpleNamespace(out=str(self.out)))
        checklist.run(SimpleNamespace(out=str(self.out)))
        (self.out / "findings").mkdir()
        shutil.copy(old / "answers.json", self.out / "answers.json")
        self.assertIn("Group 1 of", self.next())
        shutil.copy(old / "findings/01.json", self.out / "findings/01.json")
        self.assertIn("Group 2 of", self.next())

    def test_commands_exit_codes(self):
        args = ("next", "--code", self.code, "--docs", self.docs, "--out", self.out)
        result = run_sa(*args)
        self.assertEqual((0, ""), (result.returncode, result.stderr))
        self.assertIn("Group 1 of", result.stdout)
        (self.out / "groups/01.json").write_text(f"[{FAKE_AWS_KEY}")
        result = run_sa(*args)
        self.assertEqual((1, ""), (result.returncode, result.stdout))
        self.assertNotIn("Traceback", result.stderr)
        self.assertNotIn(FAKE_AWS_KEY, result.stderr)
        self.assertEqual(2, run_sa("next", "--out", self.out).returncode)
