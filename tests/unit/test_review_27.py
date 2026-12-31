"""The Critical and High findings of the review of cycle 27, each as the reviewer reproduced it."""
import csv
import io
import json
from unittest import mock

from tests.support import ROOT
from tests.unit.test_check import cite
from tests.unit.test_papers import DesignOnlyTest as DesignCase
from tests.unit.test_report import LOWER
from tests.unit.test_second_look import SecondLookCase

import check  # isort: skip
import render  # isort: skip
import report  # isort: skip
import review  # isort: skip

PROOF = {"verdict": "drop", "reason": "A gateway checks it", "evidence": [cite()]}
TEXT = "The service must compare the owner."


class RepeatTest(SecondLookCase):
    def two(self, **changes):
        self.add("DATA-02", key="one", title="Main", **changes)
        self.add("DATA-03", key="two", title="Repeat",
                 same_weakness_as={"group": 1, "key": "one"})

    def codes(self):
        with check.opened_run(self.options()) as run:
            return {key: code for (_, key), (_, code, _) in review.all_threats(run).items()}

    def test_a_dropped_main_threat_leaves_its_repeat(self):  # R27-1
        for link in ("same_weakness_as", "same_fix_as"):
            with self.subTest(link):
                self.write(self.findings())
                self.two()
                if link == "same_fix_as":
                    data = json.loads((self.out / "findings/01.json").read_text())
                    del data["threats"][1]["same_weakness_as"]
                    self.write(data)
                self.look_again()
                if link == "same_fix_as":
                    self.change("review", "threats", 1, same_fix_as={"group": 1, "key": "one"})
                self.change("review", "threats", 0, **PROOF)
                data = self.report(again=False)
                self.assertEqual((["Repeat"], ["Main"], 0, 1), (
                    [item["title"] for item in data["threats"]],
                    [item["title"] for item in data["dropped"]], data["counts"]["repeats"],
                    data["counts"]["threats"]))

    def test_several_repeats_of_a_dropped_threat_stay_together(self):
        self.two()
        self.add("DATA-05", key="three", same_weakness_as={"group": 1, "key": "one"})
        self.look_again()
        self.change("review", "threats", 0, **PROOF)
        (threat,) = self.report(again=False)["threats"]
        self.assertEqual(1, len(threat["also_found"]))

    def test_a_kept_repeat_counts_more_than_a_question(self):  # R27-2
        self.two()
        for verdict in ("question", "hardening"):
            data = self.judged(verdict=verdict, reason="Ask the team")
            (threat,) = data["threats"]
            self.assertEqual(("threat", "Repeat", 1), (
                threat["kind"], threat["title"], data["counts"]["threats"]))
        self.assertIn("Ask the team", self.judged(verdict="question", reason="Ask the team")[
            "threats"][0]["notes"])

    def test_each_repeat_is_looked_at(self):  # R27-26
        # Both places must still qualify once the main one is dropped.
        self.add("DATA-02", key="one", title="Main")
        self.add("DATA-02", key="two", title="Repeat",
                 same_weakness_as={"group": 1, "key": "one"})
        self.look_again()
        path, codes = self.out / "review.json", self.codes()
        data = json.loads(path.read_text())
        both = data["threats"]
        path.write_text(json.dumps({**data, "threats": both[:1]}))
        self.assertIn("Partial", self.report(again=False)["labels"])
        text = self.command()
        self.assertIn("It has a record already: only add to its covers", text)
        self.assertIn(f"group 1, key two, code {codes['two']}, component api", text)
        covers = [{"group": 1, "key": "two", "code": codes["two"]}]
        path.write_text(json.dumps({**data, "threats": [{**both[0], "covers": covers}]}))
        self.assertIn("Every Critical or High threat has a second look", self.command())
        self.assertEqual(["Complete"], self.report(again=False)["labels"])
        # Dropping the main threat says nothing about the repeat.
        self.change("review", "threats", 0, **PROOF)
        self.assertRegex(self.command(), "1 threat[^\n]*need[^\0]*key two, code ")

    def test_a_repeat_that_says_more_needs_its_own_record(self):
        self.two(base_vector=LOWER)
        self.look_again()
        path, codes = self.out / "review.json", self.codes()
        data = json.loads(path.read_text())
        covers = [{"group": 1, "key": "two", "code": codes["two"]}]
        path.write_text(json.dumps({**data, "threats": [{**data["threats"][0],
                                                         "covers": covers}]}))
        self.assertIn("1 threat(s) need a second look", self.command())


class CountTest(SecondLookCase):
    def domain(self, data):
        return next(item for item in data["domains"] if item["domain"].startswith("1. "))

    def test_all_outputs_agree_after_the_second_look(self):  # R27-3
        self.add("DATA-02")
        for changes, result, printed in (
                (PROOF, "mitigated", "0 threats"),
                ({"verdict": "question"}, "open items", "0 threats"),
                ({"verdict": "hardening"}, "open items", "0 threats"),
                ({"verdict": "keep"}, "finding", "1 threat: ")):
            with self.subTest(changes["verdict"]):
                data = self.judged(**changes)
                found = self.domain(data)
                self.assertEqual((result, int(result == "finding")),
                                 (found["result"], found["attacks"]["threat"]))
                self.assertIn(printed, self.text)
                self.assertEqual(data["counts"]["threats"], sum(
                    data["counts"][level] for level in render.LEVELS))
                rows = list(csv.DictReader(io.StringIO(
                    (self.out / "threats.csv").read_text(encoding="utf-8-sig"))))
                if changes["verdict"] == "question":
                    self.assertEqual("needs confirmation", rows[0]["Status"])


class StaleTest(SecondLookCase):
    def test_a_change_of_the_code_asks_for_a_new_look(self):  # R27-10
        self.add("DATA-02")
        self.look_again()
        self.change("review", "threats", **PROOF)
        self.assertEqual([], self.report(again=False)["threats"])
        # The cited lines stay the same, and another file is new.
        (self.code / "settings.py").write_text("FEATURE_ENABLED = True\n")
        self.rescan()
        data = self.report(again=False)
        self.assertEqual((1, 0), (len(data["threats"]), data["counts"]["dropped"]))
        self.assertIn("Partial", data["labels"])

    def test_a_kept_threat_depends_on_the_files_that_it_cites(self):
        self.add("DATA-02")
        self.look_again()
        (self.code / "settings.py").write_text("FEATURE_ENABLED = True\n")
        self.rescan()
        self.assertIn("Every Critical or High threat has a second look", self.command())
        with (self.code / "app.py").open("a") as stream:
            stream.write("FEATURE_ENABLED = False\n")
        self.rescan()
        self.assertIn("1 threat(s) need a second look", self.command())

    def test_an_old_record_can_stay_beside_the_new_one(self):
        self.add("DATA-02")
        self.look_again()
        old = json.loads((self.out / "review.json").read_text())["threats"]
        self.write(self.findings())
        self.add("DATA-02", title="Another title")
        self.look_again()
        path = self.out / "review.json"
        data = json.loads(path.read_text())
        path.write_text(json.dumps({**data, "threats": old + data["threats"]}))
        self.assertIn("Every Critical or High threat has a second look", self.command())
        self.assertIn("Passed", self.check(None))

    def test_the_wrong_one_of_the_two_codes_is_named(self):
        self.add("DATA-02")
        self.look_again()
        path = self.out / "review.json"
        data = json.loads(path.read_text())
        data["threats"][0].update(PROOF)
        path.write_text(json.dumps(data))
        self.assertIn("needs the code that review prints for a drop", self.all_fails())


class IdentityTest(SecondLookCase):
    def test_another_problem_at_the_same_place_gets_a_new_id(self):  # R27-5
        self.add("DATA-02", key="first", title="Orders can be read by every customer",
                 mitigation="Compare the owner of the order")
        self.assertEqual("ORD-1", self.report()["threats"][0]["id"])
        self.write(self.findings())
        self.add("DATA-02", key="second", title="Backups are stored without encryption",
                 mitigation="Encrypt the bucket with a managed key")
        data = self.report()
        self.assertEqual(("ORD-2", ["ORD-1"]), (data["threats"][0]["id"],
                                                [item["id"] for item in data["retired"]]))

    def test_an_earlier_attack_does_not_change_the_id(self):
        self.add("DATA-03", key="same")
        self.report()
        self.write(self.findings())
        self.add("DATA-02", "DATA-03", key="same")
        data = self.report()
        self.assertEqual(("ORD-1", []), (data["threats"][0]["id"], data["retired"]))


class KeepFilesTest(SecondLookCase):
    def test_a_note_in_results_json_is_kept(self):  # R27-31
        self.add("DATA-02")
        self.report()
        self.assertFalse(list(self.out.glob("results-changed-*")))
        self.report()
        self.assertFalse(list(self.out.glob("results-changed-*")))
        data = self.results()
        data["threats"][0]["notes"] = "Ticket 12 is open"
        (self.out / "results.json").write_text(json.dumps(data))
        self.report()
        (kept,) = self.out.glob("results-changed-*")
        self.assertIn("Ticket 12 is open", kept.read_text())
        self.assertIn(kept.name, self.text)
        self.report()
        self.assertEqual([kept], list(self.out.glob("results-changed-*")))

    def test_a_pdf_that_changed_at_the_last_moment_is_kept(self):  # R27-23
        made = [b"%PDF-1.4 /Type /Page %%EOF"]
        options = self.options()
        options.no_pdf = False
        self.look_again()
        with self.subTest("make"), self.patched(lambda page: made[0]):
            report.run(options)
        (name,) = self.out.glob("Detailed*.pdf")
        real = render.replace_all

        def replace(*values):
            real(*values)
            name.write_bytes(b"my own file")

        render.replace_all = replace
        self.addCleanup(setattr, render, "replace_all", real)
        with self.patched(lambda page: None):
            report.run(options)
        self.assertEqual(b"my own file", name.read_bytes())
        self.assertFalse(list(self.out.glob("Executive*.pdf")))  # ours, and out of date

    def patched(self, make):
        return mock.patch.object(report.pdf, "make", make)

    def test_a_file_that_changes_before_the_swap_is_kept(self):
        self.report()
        table, real = self.out / "threats.csv", render.save

        def save(results, name, content):
            table.write_text("mine")
            real(results, name, content)

        render.save = save
        self.addCleanup(setattr, render, "save", real)
        self.add("DATA-02")
        with self.assertRaisesRegex(report.Stop, "threats.csv was changed.*nothing was replaced"):
            self.look_again()
            report.run(self.options())
        self.assertEqual("mine", table.read_text())


class DesignTest(DesignCase):
    def test_a_design_level_threat_cites_the_design(self):  # R27-7
        data = self.design()
        del data["results"][0]["evidence"]
        data["results"][0]["searched"] = ["design.md"]
        self.write(data)
        self.assertRegex(self.fails(code=[]), "CK19: cite the part of the design")
        data["threats"][0]["status"] = "needs confirmation"
        self.write(data)
        self.assertTrue(self.check(code=[]).startswith("Passed"))


class RequirementTest(SecondLookCase):
    def test_a_requirement_stays_with_its_threat(self):  # R27-4
        self.add("DATA-02", requirement=TEXT)
        self.report()
        self.write(self.findings())
        self.add("DATA-02")
        self.assertEqual([{"text": TEXT, "threats": ["ORD-1"], "state": "not met"}],
                         self.report()["requirements"])

    def test_only_code_decides_that_it_is_met_or_not(self):
        self.add("DATA-02", "DATA-03", status="design-level", requirement=TEXT)
        self.assertEqual("not checked", self.report()["requirements"][0]["state"])
        data = self.findings()
        for result in data["results"]:
            if result["attack_id"] in ("DATA-02", "DATA-03"):
                done = result["attack_id"] == "DATA-02"
                result.update(result="mitigated" if done else "not assessed", evidence=[cite()])
                del result["searched"]
        self.write(data)
        self.assertEqual("not checked", self.report()["requirements"][0]["state"])

    def test_the_requirement_of_a_repeat_is_shown(self):
        self.add("DATA-02", key="one")
        self.add("DATA-03", key="two", requirement=TEXT,
                 same_weakness_as={"group": 1, "key": "one"})
        self.assertEqual(["ORD-1"], self.report()["requirements"][0]["threats"])


class ScoringAnswerTest(SecondLookCase):
    def test_a_late_answer_is_audited_before_the_report(self):  # R27-16
        text = (ROOT / "plugin/skills/strideagent/SKILL.md").read_text(encoding="utf-8")
        self.assertLess(text.index("`SCORE-01`"), text.index("SA review --answers"))
        self.assertIn("Go on only if it says to run the report", text)


class NormalUseTest(SecondLookCase):
    def test_an_artifact_must_be_in_the_scan(self):  # R27-8
        for source, path, good in (("docs2", "design.md", False), ("docs1", "/etc", False),
                                   ("docs1", "design.md", True), ("code1", "", True)):
            with self.subTest((source, path)):
                self.model(artifacts=[{"source": source, "path": path, "name": "Design",
                                       "summary": "What it does"}])
                if good:
                    self.assertIn("Design", json.dumps(self.report()["artifacts"]))
                else:
                    self.assertIn("artifacts[0]: CK4", self.all_fails())

    def test_a_library_has_no_way_in(self):  # R27-25
        path = self.out / "entries.json"
        path.write_text(json.dumps({"format_version": 1, "entries": []}))
        self.assertIn("none_because", self.all_fails())
        path.write_text(json.dumps({"format_version": 1, "entries": [],
                                    "none_because": "It is a library"}))
        self.assertEqual(["Complete"], self.report()["labels"])
