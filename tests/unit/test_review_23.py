"""R23-1 to R23-6 and R23-10: looked, secrets, changed files, gaps, and the draft of the model."""
import json
import shutil
import unittest
from types import SimpleNamespace

from tests.support import ROOT, component, entry, flow, make_entries, make_model
from tests.unit.test_check import cite, threat
from tests.unit.test_report import ReportCase

import checklist  # isort: skip
import nextgroup  # isort: skip
import questions  # isort: skip
import report  # isort: skip


class NotApplicableTest(ReportCase):
    def test_needs_searched(self):
        for extra in ({}, {"searched": []}, {"searched": [" "]}):
            data = self.findings()
            del data["results"][0]["searched"]
            data["results"][0].update(extra)
            with self.subTest(extra):
                self.assertIn("results[0] (DATA-01): CK7: a result that is not applicable must "
                              "list in searched", self.fails(data))
        self.passes(self.findings())


class UnfoundSecretTest(ReportCase):
    def write_sources(self):
        super().write_sources()
        (self.code / "key.py").write_text('if header != "letmein-2024":\n    refuse()\n')

    def test_the_part_before_it_can_be_quoted_and_the_message_says_so(self):
        place = {"path": "key.py", "start": 1, "end": 1}
        data = self.one(result="mitigated", reason="Checked",
                        evidence=[cite(quote='header != "[SECRET:aws-key]"', **place)])
        message = self.fails(data)
        self.assertIn("quote only the part of the line before it, and never the secret", message)
        data["results"][0]["evidence"] = [cite(quote="if header !=", **place)]
        self.passes(data)


class ChangedFilesTest(ReportCase):
    def texts(self):
        options = SimpleNamespace(code=[str(self.code)], docs=[str(self.docs)], out=str(self.out))
        return nextgroup.run(options), self.check(None)

    def test_new_missing_and_changed_files_are_named_and_make_it_preliminary(self):
        (self.out / "entries.json").write_text(json.dumps(make_entries(entry(
            evidence=[cite("app.py", 1, 1, "import db")]))))
        self.complete()
        for text in self.texts():
            self.assertNotIn("Since the scan", text)
        self.assertNotIn("since the scan", json.dumps(self.report()["reasons"]))
        (self.code / "admin.py").write_text("open = True\n")
        (self.docs / "design.md").write_text("Another design\n")
        (self.code / "notes.md").unlink()
        (self.code / ".DS_Store").write_bytes(b"\0")  # cannot matter
        for text in self.texts():
            for wanted in ("Since the scan, 3 file(s)", "new: code1/admin.py",
                           "changed: docs1/design.md", "missing: code1/notes.md"):
                self.assertIn(wanted, text)
        data = self.report()
        self.assertIn({"label": "Preliminary", "reason": "3 files new, missing, or changed since "
                       "the scan, and not looked at"}, data["reasons"])

    def test_only_twenty_are_named(self):
        for number in range(30):
            (self.code / f"new{number:02}.py").write_text("x = 1\n")
        self.complete()
        text = self.texts()[1]
        self.assertIn("Since the scan, 30 file(s)", text)
        self.assertEqual(20, text.count("new: code1/"))


class CopyToNewFolderTest(ReportCase):
    def test_the_instruction_for_changed_code_works(self):
        """R23-3: copy everything except the scan and the report files."""
        answers = (self.out / "answers.json").read_bytes()
        (self.out / "answers.json").unlink()
        questions.run(SimpleNamespace(out=str(self.out)))
        (self.out / "answers.json").write_bytes(answers)
        self.complete()
        self.add("DATA-02", key="one")
        first = self.report()["threats"][0]["id"]
        old, self.out = self.out, self.temp / "second"
        (self.code / "admin.py").write_text("open = True\n")
        self.out.mkdir()
        self.rescan_new()
        skipped = {"files.json", "additional-details.html", "threats.csv", "model.html"}
        for path in old.iterdir():
            if path.name not in skipped:
                copy = shutil.copytree if path.is_dir() else shutil.copy
                copy(path, self.out / path.name)
        # Another file can change what an answer without evidence, or a threat, relied on.
        self.assertIn("First run review --answers", nextgroup.run(self.options()))
        self.look_again()
        self.assertIn("Run the report command", nextgroup.run(self.options()))
        self.assertEqual(first, self.report()["threats"][0]["id"])

    def rescan_new(self):
        (self.out / "files.json").write_text("{}")
        self.rescan()


class GapsOfAThreatTest(ReportCase):
    def setUp(self):
        super().setUp()
        self.model(components=[*make_model()["components"],
                               component("worker", siem="no"), component("mail", siem="no")],
                   flows=[flow(transport="clear")])

    def found(self, gaps, **changes):
        data = self.one(result="threat", threat_keys=["k"], evidence=[cite()])
        data["threats"] = [threat(key="k", attack_ids=["DATA-01"], gaps=gaps, **changes)]
        return data

    def test_a_flow_gap_needs_the_flow(self):
        gap = [{"flow": 1, "gap": "transport"}]
        self.assertIn("CK8: gaps[0] is a gap of flow 1, which is not in flows",
                      self.fails(self.found(gap, flows=[])))
        self.passes(self.found(gap, flows=[1]))

    def test_a_component_gap_needs_the_component_or_several_of_its_kind(self):
        one = [{"component": "worker", "gap": "siem"}]
        self.assertIn("CK8: gaps[0] is about another component", self.fails(self.found(one)))
        self.passes(self.found(one, component="worker"))
        self.passes(self.found([*one, {"component": "mail", "gap": "siem"}]))


class DraftTest(ReportCase):
    def draw(self):
        options = self.options()
        options.diagrams = True
        return report.run(options)

    def test_draft_is_written_replaced_and_removed_by_the_report(self):
        self.model(flows=[flow(transport="clear")])
        self.assertIn("model.html is written", self.draw())
        page = (self.out / "model.html").read_text(encoding="utf-8")
        data = json.loads(page.split('id="results">')[1].split("</script>")[0])
        self.assertEqual((True, "transport", []), (
            data["draft_model"], data["gaps"][0]["gap"], data["gaps"][0]["threats"]))
        self.assertNotIn("threats", data)
        self.assertNotIn("evidence", data["model"]["flows"][0])
        self.assertFalse((self.out / "results.json").exists())
        self.model()
        self.draw()
        self.assertNotIn('"gap":"transport"', (self.out / "model.html").read_text("utf-8"))
        self.complete()
        self.report()
        self.assertFalse((self.out / "model.html").exists())

    def test_wrong_model_and_foreign_file(self):
        for changes in ({"flows": [flow(one="gone")]}, {"flows": [flow(evidence=[cite(
                quote="not there")])]}):
            self.model(**changes)
            self.refused_draft("model.html was not written", "model.json: ")
        (self.out / "model.json").unlink()
        self.refused_draft("it is not there")
        self.model()
        (self.out / "answers.json").unlink()  # the questions do not stop the draft
        self.draw()
        (self.out / "model.html").write_text("mine")
        self.refused_draft("was not written by this program")
        self.complete()
        (self.out / "answers.json").write_text(json.dumps(
            {"format_version": 1, "answers": [{"question": "CORE-01", "answer": "Orders",
                                               "basis": "confirmed"}]}))
        self.report()
        self.assertEqual("mine", (self.out / "model.html").read_text())

    def refused_draft(self, *texts):
        before = self.snapshot()
        with self.assertRaises(Exception) as caught:
            self.draw()
        self.assertEqual(before, self.snapshot())
        for text in texts:
            self.assertIn(text, str(caught.exception))


class InstructionsTest(unittest.TestCase):
    def test_what_only_the_text_can_fix(self):
        def read(name):
            return " ".join((ROOT / name).read_text(encoding="utf-8").split())

        skill = read("plugin/skills/strideagent/SKILL.md")
        for name, wanted in (
                ("R23-3", "copy everything except `files.json`, `threats.csv`, and the `.html` "
                          "and `.pdf`"),
                ("R23-5", "set `confirmed_by_user` to `false`, show the user what changed"),
                ("R23-7", "`SCORE-02`, whether another control limits how far a finding spreads"),
                ("R23-12", "Never let a script decide a result")):
            with self.subTest(name):
                self.assertIn(wanted, skill)
        for name, file, wanted in (
                ("R23-8", "severity.md", "a specific, deliberate step"),
                ("R23-9", "scope.md", "put it in the answer to the question that fits"),
                ("R23-11", "questions.md", "Answer all that the files answer")):
            with self.subTest(name):
                self.assertIn(wanted, read(f"method/{file}"))


class NextTest(ReportCase):
    def next(self):
        return nextgroup.run(self.options())

    def test_says_how_many_attacks_are_not_assessed(self):
        self.complete()
        self.assertNotIn("not assessed", self.next())
        data = self.findings()
        data["results"][0].update(result="not assessed", reason="Nobody looked")
        self.write(data)
        self.look_again()
        self.assertIn("1 attack(s) are not assessed, so the report will be Partial", self.next())

    def test_shows_the_threats_written_so_far_and_all_gaps(self):
        flows = [flow(number, transport="clear") for number in range(1, 31)]
        boundary = {**make_model()["boundaries"][0], "flows": list(range(1, 31))}
        self.model(flows=flows, boundaries=[boundary], public_key_use=[])
        self.write(self.findings())
        self.add("DATA-02", key="open-door", title="The door is open")
        text = self.next()
        self.assertIn("group 1, key open-door: The door is open", text)
        self.assertIn("same_weakness_as", text)
        for number in range(1, 31):
            self.assertIn(f"flow {number}: transport", text)

    def test_changed_target_asks_for_a_new_confirmation(self):
        target = json.loads((self.out / "target.json").read_text())
        target["name"] = "Renamed"
        (self.out / "target.json").write_text(json.dumps(target))
        with self.assertRaisesRegex(Exception, "Set confirmed_by_user to false, show the user"):
            self.next()
        shutil.rmtree(self.out / "groups")
        checklist.run(SimpleNamespace(out=str(self.out)))
