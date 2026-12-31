"""audit.json and review.json: the review command, CK17 and CK18, and what the report does."""
import json
from types import SimpleNamespace

from tests.support import FAKE_AWS_KEY, make_answers
from tests.unit.test_check import cite
from tests.unit.test_report import BASE, LOWER, ReportCase

import check  # isort: skip
import review  # isort: skip


class SecondLookCase(ReportCase):
    def setUp(self):
        super().setUp()
        self.complete()

    def command(self, answers=False):
        return review.run(SimpleNamespace(**vars(self.options()), answers=answers,
                                          threats=not answers))

    def change(self, name, field, at=0, **changes):
        """Change one record of audit.json or review.json."""
        path = self.out / f"{name}.json"
        data = json.loads(path.read_text())
        data[field][at].update(changes)
        if changes.get("verdict") == "drop":
            with check.opened_run(self.options()) as run:
                data[field][at]["code"] = review.drop_code(run, data[field][at]["code"])
        path.write_text(json.dumps(data))

    def judged(self, at=0, **changes):
        """Report with this verdict for a threat."""
        self.look_again()
        self.change("review", "threats", at, **changes)
        return self.report(again=False)


class AuditTest(SecondLookCase):
    def answer(self, *answers):
        (self.out / "answers.json").write_text(json.dumps(make_answers(*answers)))

    def test_small_batches(self):
        with check.opened_run(self.options()) as run:
            names = [item["id"] for item in run.questions if item["id"] != "CORE-01"][:20]
        self.answer(*({"question": name, "answer": "Yes", "basis": "confirmed"} for name in names))
        text = self.command(answers=True)
        self.assertIn("21 answer(s) need an audit. These are the next 15", text)
        self.assertEqual(15, text.count(", code "))
        self.look_again()
        self.assertIn("Every answer has an audit", self.command(answers=True))

    def test_what_the_script_saw_is_told(self):
        self.answer({"question": "CORE-02", "answer": "Yes", "basis": "documented",
                     "evidence": [cite(quote="no such text")]})
        self.assertIn("The script says: evidence[0]", self.command(answers=True))

    def test_a_changed_answer_needs_a_new_look(self):
        self.look_again()
        self.assertEqual(["Complete"], self.report(again=False)["labels"])
        self.answer({"question": "CORE-02", "answer": "Yes", "basis": "confirmed"})
        data = self.report(again=False)
        self.assertEqual(["Partial"], data["labels"])
        self.assertIn("1 answer without an audit", data["reasons"][0]["reason"])

    def test_a_contradicted_answer_is_shown(self):
        self.look_again()
        self.change("audit", "answers", verdict="contradicted", note="The code sells cars")
        data = self.report(again=False)
        self.assertIn("The code sells cars", " ".join(
            data["assumptions"][:data["main_assumptions"]]))
        (record,) = [item for item in data["questions"] if item["id"] == "CORE-01"]
        self.assertEqual("contradicted", record["audit"])

    def test_wrong_records(self):
        self.look_again()
        for changes, rule in (({"question": "CORE-80"}, "CK17"), ({"note": "\u00a0"}, "CK17"),
                              ({"note": FAKE_AWS_KEY}, "CK12"), ({"verdict": "fine"}, "CK1")):
            with self.subTest(rule):
                self.look_again()
                self.change("audit", "answers", **changes)
                message = self.all_fails()
                self.assertRegex(message, f"audit.json: [^\n]*{rule}: ")
                self.assertNotIn(FAKE_AWS_KEY, message)


class DisproveTest(SecondLookCase):
    def test_open_threats_come_by_severity_in_small_batches(self):
        for number in range(12):
            self.add("DATA-02", key=f"k{number}", title=f"Title {number}",
                     base_vector=BASE if number else BASE.replace("PR:L", "PR:N"))
        text = self.command()
        self.assertIn("12 threat(s) need a second look. These are the next 10", text)
        self.assertLess(text.index("key k0"), text.index("key k1"))
        self.look_again()
        self.assertIn("Every Critical or High threat has a second look", self.command())

    def test_medium_and_temporary_low_are_outside_the_second_look(self):
        self.look_again()  # audit answers before adding the two findings
        self.add("DATA-02", base_vector=LOWER)
        self.add("DATA-01", key="draft")
        data = self.report(again=False)
        self.assertEqual({"Medium", "Low"}, {item["level"] for item in data["threats"]})
        self.assertEqual(["Complete"], data["labels"])
        self.assertNotIn("key draft,", self.command())
        self.assertNotIn("key login,", self.command())

    def test_hardening_from_the_first_look(self):
        reason = "A separate compromise of the package source must happen first."
        self.look_again()
        self.add("DATA-02", hardening=reason, base_vector="")
        data = self.report(again=False)
        (item,) = data["threats"]
        self.assertEqual(("hardening gap", "Informational", "Informational", reason),
                         (item["kind"], item["level"], item["rating"], item["review_note"]))
        self.assertEqual(1, data["counts"]["hardening_gaps"])
        self.assertEqual(0, data["counts"]["High"])
        self.assertEqual(["Complete"], data["labels"])
        page = next(self.out.glob("Detailed*.html")).read_text()
        self.assertIn(reason, page)
        self.assertIn("Medium and Low were not rechecked", page)

    def test_lower_needs_a_corrected_vector(self):
        self.add("DATA-02")
        data = self.judged(verdict="lower", base_vector=LOWER, reason="The control limits impact")
        self.assertEqual("Medium", data["threats"][0]["level"])
        self.assertEqual(["Complete"], data["labels"])
        self.change("review", "threats", base_vector=BASE)
        self.assertIn("lower needs a valid base_vector", self.all_fails())

    def test_without_a_second_look_the_report_is_partial(self):
        self.add("DATA-02")
        data = self.report(again=False)
        self.assertIn("Partial", data["labels"])
        self.assertEqual(1, data["counts"]["High"])  # it counts until something disproves it

    def test_drop(self):
        self.add("DATA-02")
        proof = {"verdict": "drop", "reason": "A gateway checks it"}
        self.look_again()
        self.change("review", "threats", **proof, evidence=[cite()])
        data = self.report(again=False)
        self.assertEqual(([], ["Shared login"], 1), (
            data["threats"], [item["title"] for item in data["dropped"]],
            data["counts"]["dropped"]))
        for evidence, text in (([], "CK18"), ([cite(quote="no such text")], "CK5"),
                               ([cite("notes.md", 1, 1, "The order is checked")], "CK18")):
            with self.subTest(text):
                self.look_again()
                self.change("review", "threats", **proof, evidence=evidence)
                self.assertRegex(self.all_fails(), f"review.json: [^\n]*{text}: ")

    def test_a_dropped_threat_covers_no_gap(self):
        self.model(flows=[{**self.flow(), "transport": "clear"}])
        self.add("DATA-02", gaps=[{"flow": 1, "gap": "transport"}])
        self.look_again()
        self.assertIn("Passed", self.check(None))
        self.change("review", "threats", verdict="drop", reason="No", evidence=[cite()])
        self.assertIn("CK10", self.all_fails())

    def flow(self):
        return json.loads((self.out / "model.json").read_text())["flows"][0]

    def test_question_and_hardening_do_not_count_as_threats(self):
        self.add("DATA-02")
        for verdict, kind, count in (("question", "to confirm", "to_confirm"),
                                     ("hardening", "hardening gap", "hardening_gaps")):
            with self.subTest(verdict):
                data = self.judged(verdict=verdict, reason="Ask who owns the gateway")
                self.assertEqual((kind, 1, 0), (data["threats"][0]["kind"],
                                                data["counts"][count], data["counts"]["High"]))
        self.assertEqual("threat", self.report()["threats"][0]["kind"])

    def test_the_same_fix_is_one_threat(self):
        for attack, key, title in (("DATA-02", "one", "Main"), ("DATA-03", "two", "Again")):
            self.add(attack, key=key, title=title, mitigation="Compare the owner in the route")
        self.assertIn("may need the same fix as group 1, key", self.command())
        self.assertEqual(2, len(self.report()["threats"]))  # nobody said that they are one
        data = self.judged(1, same_fix_as={"group": 1, "key": "one"})
        self.assertEqual(["Main"], [item["title"] for item in data["threats"]])
        self.assertEqual(["Again"], [item["title"] for item in data["threats"][0]["also_found"]])

    def test_wrong_repeats(self):
        self.add("DATA-02", key="one")
        self.add("DATA-03", key="two")
        for main in ("two", "gone"):
            with self.subTest(main):
                self.look_again()
                self.change("review", "threats", 1, same_fix_as={"group": 1, "key": main})
                self.assertIn("names no other threat", self.all_fails())
        self.look_again()
        self.change("review", "threats", 0, same_fix_as={"group": 1, "key": "two"})
        self.change("review", "threats", 1, same_fix_as={"group": 1, "key": "one"})
        self.assertIn("names a repeat", self.all_fails())

    def test_a_changed_threat_needs_a_new_look(self):
        self.add("DATA-02")
        self.look_again()
        path = self.out / "findings/01.json"
        path.write_text(path.read_text().replace("Shared login", "Another title"))
        self.assertIn("1 threat(s) need a second look", self.command())
        self.assertIn("Passed", self.check(None))
