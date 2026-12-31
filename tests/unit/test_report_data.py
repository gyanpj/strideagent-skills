"""What results.json holds for the report step: labels, domains, merged findings, and more."""
import json
import os
import re
from types import SimpleNamespace
from unittest import mock

from tests.support import (
    CORE_ANSWER,
    FAKE_AWS_KEY,
    ROOT,
    component,
    entry,
    flow,
    make_answers,
    make_entries,
    make_target,
    part,
)
from tests.unit.test_check import BASE, cite
from tests.unit.test_report import LOWER, ReportCase

import checklist  # isort: skip
import report  # isort: skip
import safefiles  # isort: skip


class FitTest(ReportCase):
    def fits(self, data):
        schema = safefiles.load_schema("results")
        self.assertEqual([], list(safefiles.schema_problems(data, schema)))

    def test_full_output_fits_the_schema(self):
        self.model(ai_model="An invented model", missing_artifacts=["design document"],
                   components=[component("customer", "user", "net"),
                               component("api", evidence=[cite()])],
                   flows=[flow(transport="clear", evidence=[cite()])])
        self.complete()
        data = self.findings(1)
        data["results"][1].update(result="informational", owner="The provider",
                                  assumption="They rotate keys", conditions=["hosted"])
        data["results"][2].update(result="mitigated", evidence=[cite()], searched=["app.py"])
        data["results"][3].update(result="not assessed", reason="No file says so")
        self.write(data, 1)
        gap = [{"flow": 1, "gap": "transport"}]
        self.add("DATA-01", key="one", gaps=gap)
        self.add("DATA-01", key="two", base_vector=LOWER,
                 same_weakness_as={"group": 1, "key": "one"})
        (self.out / "answers.json").write_text(json.dumps({"format_version": 1, "answers": [
            {"question": "CORE-01", "answer": "Orders", "basis": "confirmed", "evidence": [cite()]},
            {"question": "CORE-02", "answer": "All", "basis": "assumed"},
            {"question": "CORE-80", "dropped": "There is none"}]}))
        data = self.report()
        self.fits(data)
        self.assertEqual(2, len(self.report()["threats"][0]["also_found"]) + 1)  # read again
        (found,) = data["threats"]
        self.assertEqual(gap, found["gaps"])
        self.assertEqual([{**gap[0], "problem": "transport is clear", "threats": ["ORD-1"]}],
                         data["gaps"])
        (item,) = data["informational"]
        self.assertEqual(("The provider", "They rotate keys", ["hosted"]), tuple(
            item[name] for name in ("owner", "assumption", "conditions")))
        others = {record["result"]: record for record in data["other_results"]}
        self.assertEqual({"mitigated", "not applicable", "not assessed"}, set(others))
        self.assertEqual("app.py", others["mitigated"]["evidence"][0]["path"])
        self.assertEqual("No file says so", others["not assessed"]["reason"])
        states = {question["id"]: question["state"] for question in data["questions"]}
        self.assertEqual(("answered", "dropped", "unanswered"),
                         (states["CORE-01"], states["CORE-80"], states["CORE-03"]))
        main = data["assumptions"][:data["main_assumptions"]]
        answered = r"CORE-02: .+\? Assumed answer: All"
        self.assertTrue(any(re.fullmatch(answered, text) for text in main))
        self.assertTrue(any(text.startswith("CORE-03: ") for text in data["assumptions"]))
        self.assertEqual("An invented model", data["model"]["ai_model"])
        self.assertNotIn("evidence", data["model"]["flows"][0])  # they are in model_evidence
        answered = next(item for item in data["questions"] if item["id"] == "CORE-01")
        self.assertEqual([("app.py", True)],
                         [(item["path"], item["compared"]) for item in answered["evidence"]])
        self.assertEqual([("api", None), (None, 1)], [(item.get("component"), item.get("flow"))
                                                      for item in data["model_evidence"]])
        self.assertEqual(("Order system", "ORD", [{"id": "code1", "kind": "code"},
                                                  {"id": "docs1", "kind": "docs"}]),
                         (data["scope"]["name"], data["scope"]["code"], data["scope"]["sources"]))
        self.assertEqual(1, data["counts"]["informational_items"])
        self.assertIn("DATA-01", data["draft"]["temporary_levels"])
        self.assertIn("web-api", data["draft"]["archetypes"])

    def test_answers_are_checked(self):
        self.complete()
        cases = {"CK8": [{"question": "CORE-999", "dropped": "x"}],
                 "CK3": [{"question": "CORE-02", "answer": "Orders"}],
                 "CK12": [{"question": "CORE-02", "dropped": f"see {FAKE_AWS_KEY}"}],
                 "CK1": [{"answer": "no question"}]}
        for rule, answers in cases.items():
            with self.subTest(rule):
                content = make_answers(*answers) if rule != "CK1" else {
                    "format_version": 1, "answers": answers}
                (self.out / "answers.json").write_text(json.dumps(content))
                self.assertRegex(self.all_fails(), f"answers.json: [^\n]*: {rule}: ")


class ScoringAnswerTest(ReportCase):
    def test_a_scoring_question_can_be_answered(self):
        self.complete()
        content = {"format_version": 1, "answers": [
            {"question": "SCORE-01", "answer": "All", "basis": "confirmed"}]}
        content["answers"].append(CORE_ANSWER)
        (self.out / "answers.json").write_text(json.dumps(content))
        self.assertEqual(["answered"], [item["state"] for item in self.report()["questions"]
                                        if item["id"].startswith("SCORE")])


class LabelTest(ReportCase):
    def labels(self):
        data = self.report()
        return data["labels"], [item["reason"] for item in data["reasons"]]

    def test_complete(self):
        self.complete()
        self.assertEqual((["Complete"], []), self.labels())

    def test_not_assessed_is_partial(self):
        self.complete()
        data = self.findings()
        data["results"][0].update(result="not assessed", reason="No file says so")
        self.write(data)
        self.assertEqual((["Partial"], ["Not checked: 1 attack"]), self.labels())

    def test_a_group_without_findings_is_partial(self):
        self.model(flows=[flow(transport="clear")])
        self.write(self.findings())
        labels, reasons = self.labels()
        self.assertEqual(["Partial"], labels)
        self.assertTrue(reasons[1].startswith(
            "No results yet for: Exposure for part orders; Authentication for part orders; "))
        self.assertRegex(reasons[1], r"; and \d+ more$")
        self.assertEqual(10, reasons[1].count(" for part "))
        data = self.results()
        self.assertEqual([[]], [gap["threats"] for gap in data["gaps"]])
        missed = sum(len(item["attack_ids"]) for item in data["other_results"]
                     if item["result"] == "not assessed")
        self.assertEqual(f"Not checked: {missed} attacks", reasons[0])

    def test_no_documents_and_missing_artifacts_are_preliminary(self):
        self.model(missing_artifacts=["design document"])
        (self.out / "entries.json").write_text(json.dumps(make_entries(entry(
            evidence=[cite("app.py", 1, 1, "import db")]))))
        (self.docs / "design.md").unlink()
        (self.docs / "diagram.png").unlink()
        self.rescan()
        self.complete()
        self.assertEqual((["Preliminary"], ["there are no documents",
                                            "missing: design document"]), self.labels())
        (self.code / "app.py").unlink()
        (self.code / "notes.md").unlink()
        (self.out / "entries.json").unlink()
        self.rescan()
        self.assertIn("There is no code yet", " ".join(self.labels()[1]))
        self.assertIn("Design-based", self.labels()[0])

    def test_both(self):
        self.model(missing_artifacts=["design document"])
        self.write(self.findings())
        self.assertEqual(["Partial", "Preliminary"], self.labels()[0])
        self.assertIn("Preliminary: missing required artifacts: 1.", self.text)
        self.assertNotIn("design document", self.text)
        unanswered = sum(item["state"] == "unanswered" for item in self.results()["questions"])
        self.assertIn(f"Open questions: {unanswered}.", self.text)


class DomainTest(ReportCase):
    def test_all_16_domains(self):
        self.complete()
        data = self.findings(1)
        for result in data["results"]:
            result.update(result="informational", owner="The provider", assumption="It does")
        self.write(data, 1)
        data = self.findings(3)
        data["results"][0].update(result="mitigated", evidence=[cite()])
        self.write(data, 3)
        self.add("EXPO-01", number=2)
        domains = self.report()["domains"]
        self.assertEqual(16, len(domains))
        found = [(item["result"], item["reason"]) for item in domains]
        self.assertEqual(("not assessed", "Nobody has verified the control of the other party"),
                         found[0])
        self.assertEqual(("finding", ["ORD-1"]), (found[1][0], domains[1]["threats"]))
        self.assertEqual("mitigated", found[2][0])
        self.assertEqual(("not applicable", "There is no such feature"), found[3])
        self.assertEqual("not applicable", found[15][0])
        self.assertIn("No attack of the catalog fits", found[15][1])

    def test_missing_group_is_not_assessed(self):
        self.write(self.findings())
        self.assertEqual("not assessed", self.report()["domains"][4]["result"])


class AnswerRulesTest(ReportCase):
    """R18-1, the question that must be answered, and the evidence of answers and model."""

    def answer(self, *answers, core=True):
        content = make_answers(*answers) if core else {"format_version": 1,
                                                       "answers": list(answers)}
        (self.out / "answers.json").write_text(json.dumps(content))

    def test_a_question_cannot_be_avoided(self):
        self.complete()
        cases = {"cannot be blank": [{"question": "CORE-02", "answer": " ", "basis": "confirmed"}],
                 "reason to drop a question, cannot be blank": [
                     {"question": "CORE-80", "dropped": "\u00a0"}],
                 }
        for message, answers in cases.items():
            with self.subTest(message):
                self.answer(*answers)
                self.assertIn(message, self.all_fails())
                self.refused("results.json was not written", "CK3", message)
        self.answer({"question": "CORE-80", "dropped": "There is none"},
                    {"question": "CORE-02", "answer": "Yes", "basis": "inferred",
                     "evidence": [cite()]},
                    {"question": "CORE-85", "answer": "Yes", "basis": "confirmed"})
        self.report()

    def test_every_real_answer_is_accepted(self):
        """AC1: how it is known, and whether it can be, is for the audit."""
        self.complete()
        self.answer({"question": "CORE-02", "dropped": "Not relevant"},
                    {"question": "CORE-85", "answer": "See https://wiki.example/x",
                     "basis": "inferred"},
                    {"question": "CORE-80", "answer": "Yes", "basis": "documented"})
        states = {item["id"]: item for item in self.report()["questions"]}
        self.assertEqual(["dropped", "answered", "answered"], [
            states[name]["state"] for name in ("CORE-02", "CORE-85", "CORE-80")])
        self.assertEqual("supported", states["CORE-85"]["audit"])

    def test_a_question_that_must_be_answered_stops_the_report(self):
        self.complete()
        for name, content in (("no file", None), ("no entry", []), ("dropped", [
                {"question": "CORE-01", "dropped": "Not needed"}]), ("blank", [
                    {"question": "CORE-01", "answer": " ", "basis": "confirmed"}])):
            with self.subTest(name):
                (self.out / "answers.json").unlink(missing_ok=True)
                if content is not None:
                    self.answer(*content, core=False)
                message = self.refused("answers.json: CORE-01: CK3", "Ask the user this question: ")
                self.assertIn("answers.json: CORE-01: CK3", self.all_fails())
                self.assertIn("Ask the user", self.fails(number=1))
                self.assertFalse((self.out / "additional-details.html").exists(), message)

    def test_scoring_questions_are_assumptions_once_there_is_a_threat(self):
        self.complete()
        self.assertEqual([], [item for item in self.report()["assumptions"] if "SCORE" in item])
        self.add("DATA-02")
        for answers in ((), ({"question": "SCORE-01", "dropped": "No threat"},)):
            self.answer(*answers)
            data = self.report()
            states = {item["id"]: item["state"] for item in data["questions"]}
            self.assertEqual(("unanswered", "unanswered"), (states["SCORE-01"], states["SCORE-02"]))
            self.assertEqual(2, sum(text.startswith("SCORE") for text in data["assumptions"]))

    def test_evidence_of_model_and_answers_is_checked(self):
        self.complete()
        wrong = {"CK4": cite("gone.py"), "CK5": cite(quote="no such text")}
        for rule, item in wrong.items():
            with self.subTest(rule):
                self.answer({"question": "CORE-02", "answer": "A", "basis": "documented",
                             "evidence": [cite(), item]})
                (found,) = [one for one in self.report()["questions"] if one["id"] == "CORE-02"]
                self.assertEqual((1, 1), (found["quotes_not_found"], len(found["evidence"])))
                (self.out / "results.json").unlink()
                self.answer()
                self.model(flows=[flow(evidence=[item])])
                self.refused(f"model.json: flows[0]: {rule}: evidence[0]")
                self.model(components=[component("customer", "user", "net"),
                                       component("api", evidence=[item])])
                self.refused(f"model.json: components[1]: {rule}: evidence[0]")
                self.model()

    def test_uncompared_quote_of_the_model(self):
        self.complete()
        quote = {"source": "docs1", "path": "diagram.png", "section": "page 1", "quote": "invented"}
        self.model(flows=[flow(evidence=[quote])])
        data = self.report()
        self.assertEqual(([False], 1), ([item["compared"] for item in data["model_evidence"]],
                                        data["counts"]["quotes_not_compared"]))
        self.assertIn("model.json: flows[0]: evidence[0]", self.check(None))


class NoRealAnswerTest(ReportCase):
    """R19-1, R19-2, and R19-5."""

    def answers(self, *entries):
        (self.out / "answers.json").write_text(json.dumps(
            {"format_version": 1, "answers": list(entries)}))

    def test_a_non_answer_or_an_assumed_one_does_not_answer(self):
        self.complete()
        entry = {"question": "CORE-01", "basis": "confirmed"}
        for text in ("unknown", "None.", " Nobody knows! ", "no one knows", "N/A", "?", "- ",
                     "I don\u2019t know", "Not known", "TBD", "I do not know.", "We do not know",
                     "We don't know", "We dont know"):
            with self.subTest(text):
                self.answers({**entry, "answer": text})
                self.refused("answers.json: CORE-01: CK3: it must have a real answer")
        self.answers({**entry, "answer": "A shop", "basis": "assumed"})
        self.report()
        for text in ("A shop", "An unknown number of shops use it"):
            self.answers({**entry, "answer": text})
            self.report()

    def test_nobody_knows_is_no_answer_to_any_question(self):
        """R20-1: the worse case stays assumed. "none" can be a real answer to other questions."""
        self.complete()
        core = make_answers()["answers"][0]
        for text in ("unknown", "Nobody knows.", "I don\u2019t know", "?", "I do not know",
                     "We do not know", "We don\u2019t know"):
            with self.subTest(text):
                self.answers(core, {"question": "CORE-17", "answer": text, "basis": "confirmed"})
                data = self.report()
                (record,) = [item for item in data["questions"] if item["id"] == "CORE-17"]
                self.assertEqual(("unanswered", False), (record["state"], "basis" in record))
                self.assertNotEqual(text, record["text"])
                self.assertIn(record["text"], "\n".join(data["assumptions"]))
        for text in ("none", "N/A", "Not applicable", "Nobody knows the old system, we all do"):
            with self.subTest(text):
                self.answers(core, {"question": "CORE-17", "answer": text, "basis": "confirmed"})
                (record,) = [item for item in self.report()["questions"] if item["id"] == "CORE-17"]
                self.assertEqual(("answered", text), (record["state"], record["text"]))

    def test_answers_without_evidence_are_accepted(self):
        self.complete()
        core = make_answers()["answers"][0]
        entry = {"question": "CORE-02", "answer": "All customers"}
        for basis in ("documented", "inferred"):
            for more in ({}, {"evidence": []}):
                with self.subTest(basis, more=more):
                    self.answers(core, {**entry, "basis": basis, **more})
                    self.report()
            self.answers(core, {**entry, "basis": basis, "evidence": [cite()]})
            self.report()
        for basis in ("confirmed", "assumed"):
            self.answers(core, {**entry, "basis": basis})
            self.report()

    def test_messages_say_what_to_do(self):
        self.complete()
        core = make_answers()["answers"][0]
        self.answers(core)
        self.model(flows=[flow(evidence=[cite(".env", quote="A=1\n")])])
        message = self.refused("(secret-file), so it cannot be cited. Cite another file")
        self.model()
        self.assertNotIn("searched", message)
        (self.out / "answers.json").write_text("{")
        message = self.refused("answers.json: file: CK1")
        self.assertNotIn("must have a real answer", message)


class AssumptionTest(ReportCase):
    """What matters most comes first, each with its question."""

    target = make_target(data_types=[{"id": "odd", "name": "Odd data", "kind": "unknown",
                                      "basis": "assumed", "evidence": []}])

    def test_order(self):
        self.model(flows=[flow(data_types=["odd"])])
        self.complete()
        self.add("DATA-02", data_types=[])
        data = self.report()
        main = data["assumptions"][:data["main_assumptions"]]
        rest = data["assumptions"][data["main_assumptions"]:]
        self.assertEqual("data type odd is assumed", main[0])
        self.assertIn("kind of data type odd is unknown", main[1])
        asked = {item["id"]: item for item in data["questions"]}
        early = {item["id"] for item in safefiles.load_shared("questions")[0]["questions"]
                 if item["needed_before_start"]}
        for name, item in asked.items():
            if item["state"] == "unanswered":
                texts = main if name in early else rest
                self.assertIn(f"{name}: {item['question']} If nobody knows: {item['text']}", texts)
        self.assertIn("scored as if keeping it secret", rest[0])
        self.assertIn("1 threat: ", self.text)
        self.assertNotIn(" None", self.text.split("1 threat: ")[1].split("\n")[0])


class SkippedOrderTest(ReportCase):
    """R19-4 and R19-7."""

    def write_sources(self):
        super().write_sources()
        (self.code / "data").mkdir()
        (self.code / "data/a.bin").write_bytes(b"\0\1")
        (self.code / "node_modules").mkdir()
        os.mkfifo(self.code / "z_pipe")

    def test_a_changed_name_says_so(self):
        (self.code / f"{FAKE_AWS_KEY}.bin").write_bytes(b"\0\1")
        self.rescan()
        self.complete()
        listed = self.report()["skipped"]["listed"]
        changed = [item["path_changed"] for item in listed if "path_changed" in item]
        self.assertEqual([True], changed)

    def test_names_and_binaries_come_last(self):
        self.complete()
        skipped = self.report()["skipped"]
        self.assertEqual([".env", "z_pipe", "data/a.bin", "node_modules"],
                         [item["path"] for item in skipped["listed"]])
        self.assertTrue(skipped["listed"][-1]["folder"])
        self.assertEqual({"binary": 1, "secret-file": 1, "skipped-folder": 1, "special-file": 1},
                         {item["reason"]: item["count"] for item in skipped["reasons"]})


class ForgedEarlierTest(ReportCase):
    """R19-3."""

    def test_text_in_an_attack_id_is_refused(self):
        self.complete()
        self.add("DATA-02")
        data = self.report()
        threat = data["threats"][0]
        record = {"id": "ORD-1", "part": "orders", "attack_id": "<script>", "component": "api"}
        for forged in ({**data, "threats": [], "retired": [record]},
                       {**data, "threats": [{**threat, "attack_ids": ["x y"]}]}):
            (self.out / "results.json").write_text(json.dumps(forged))
            message = self.refused("the earlier results.json is not usable")
            self.assertNotIn("<script>", message)


class ResultsFieldsTest(ReportCase):
    def test_reason_of_a_threat_and_action_of_others(self):
        """R18-2 and TR5."""
        self.complete()
        self.add("DATA-02", key="one", other_party_action="The provider rotates keys")
        data = self.findings()
        data = json.loads((self.out / "findings/01.json").read_text())
        for result in data["results"]:
            if result["result"] == "threat":
                result["reason"] = "One shared account"
        self.write(data)
        self.add("DATA-02", key="two", base_vector=LOWER,
                 same_weakness_as={"group": 1, "key": "one"})
        (found,) = self.report()["threats"]
        self.assertEqual(["One shared account"], found["reasons"])
        self.assertEqual(["One shared account"], found["also_found"][0]["reasons"])
        self.assertEqual("The provider rotates keys", found["other_party_action"])
        self.assertNotIn("other_party_action", found["also_found"][0])
        self.assertEqual([], list(safefiles.schema_problems(
            self.results(), safefiles.load_schema("results"))))
        data = json.loads((self.out / "findings/01.json").read_text())
        data["threats"][0]["other_party_action"] = " "
        self.write(data)
        self.refused("CK11: other_party_action is blank")

    def test_facts_versions_titles_and_skipped_files(self):
        self.complete()
        data = self.report()
        manifest = json.loads((ROOT / "plugin/plugin.json").read_text())
        self.assertEqual(manifest["version"], data["program_version"])
        self.assertEqual({"text": "Counted in the deployment files", "basis": "inferred"},
                         data["scope"]["level_reason"])
        self.assertEqual([], data["scope"]["connections"])
        self.assertEqual("documented", data["scope"]["parts"][0]["basis"])
        titles = {item["id"]: item["title"] for item in data["attacks"]}
        self.assertEqual(self.group()["attacks"][0]["attack"], titles["DATA-01"])
        counts = [{"reason": "secret-file", "count": 1}]
        listed = [{"source": "code1", "path": ".env", "reason": "secret-file"}]
        self.assertEqual({"total": 1, "reasons": counts, "listed": listed}, data["skipped"])
        for number in range(3):
            os.mkfifo(self.code / f"pipe{number}")
        self.rescan()
        with mock.patch.object(report, "MAX_SKIPPED", 2):
            skipped = self.report()["skipped"]
        self.assertEqual((4, 2), (skipped["total"], len(skipped["listed"])))

    def test_retired_ids_come_back(self):
        self.complete()
        self.add("DATA-04", key="four")
        self.add("AUTHN-01", number=3, key="login")
        first = {item["attack_ids"][0]: item["id"] for item in self.report()["threats"]}
        saved = (self.out / "findings/03.json").read_bytes()
        self.write(self.findings(3), 3)
        data = self.report()
        self.assertEqual([("ORD-2", "AUTHN-01", "api")], [
            (item["id"], item["attack_id"], item["component"]) for item in data["retired"]])
        self.report()  # the retired ID is kept by later runs too
        self.add("DATA-02", key="new")
        self.assertIn("ORD-3", [item["id"] for item in self.report()["threats"]])
        kept = (self.out / "findings/01.json").read_bytes()
        (self.out / "findings/03.json").write_bytes(saved)
        (self.out / "findings/01.json").write_bytes(kept)
        data = self.report()
        self.assertEqual(first["AUTHN-01"], next(item["id"] for item in data["threats"]
                                                 if item["attack_ids"] == ["AUTHN-01"]))
        self.assertEqual(([], 3), (data["retired"], data["last_threat_number"]))
        twice = {**data, "retired": [{"id": "ORD-1", "part": "orders", "attack_id": "X-01",
                                      "component": "api"}]}
        (self.out / "results.json").write_text(json.dumps(twice))
        self.refused("the earlier results.json is not usable")

    def test_not_applicable_reasons_that_differ(self):
        """R18-6."""
        self.complete()
        self.assertEqual("There is no such feature", self.report()["domains"][3]["reason"])
        data = self.findings()
        data["results"][0]["reason"] = "Only this attack"
        self.write(data)
        domain = self.report()["domains"][0]
        self.assertRegex(domain["reason"], r"^None of its \d+ attacks applies\.")
        self.assertNotIn("Only this attack", domain["reason"])

    def test_printed_text_names_temporary_levels_that_can_harm(self):
        self.complete()
        self.add("DATA-02", needs_safety_review=True)  # its level is calculated
        self.report()
        self.assertNotIn("Check these first", self.text)
        self.add("TLS-03", number=10, key="tls", needs_safety_review=True)
        self.report()
        self.assertIn("level is only temporary: ORD-2.", self.text)


class ManyUrgentTest(ReportCase):
    """R19-4."""

    def test_more_than_20_urgent_threats(self):
        names = [f"c{number}" for number in range(22)]
        self.model(components=[component("customer", "user", "net"), component("api"),
                               *map(component, names)])
        self.complete()
        for index, name in enumerate(names):  # one result takes at most 16 threats
            self.add("TLS-03" if index < 16 else "TLS-07", number=10, key=name, component=name,
                     needs_safety_review=True)
        self.report()
        self.assertIn("ORD-20 and 2 more.", self.text)


class HighLevelTest(ReportCase):
    """R18-7."""

    target = make_target(part("orders", services=30), level=4, cannot_break_down={
        "text": "One binary", "basis": "assumed", "evidence": [], "confirmed_by_user": True})

    def test_a_high_level_model_says_so(self):
        self.complete()
        data = self.report()
        self.assertEqual({"text": "One binary", "basis": "assumed"},
                         data["scope"]["cannot_break_down"])
        self.assertIn("that the target cannot be broken down is assumed", data["assumptions"])
        self.assertIn("High-level only", self.text)


class CodeTest(ReportCase):
    """R18-3."""

    def test_a_readme_or_a_pdf_is_not_code(self):
        (self.code / "app.py").unlink()
        (self.code / "LICENSE").write_text("Free to use\n")
        (self.code / "plan.pdf").write_bytes(b"%PDF\0")
        self.rescan()
        self.complete()
        reasons = [item["reason"] for item in self.report()["reasons"]]
        self.assertEqual([True], ["There is no code yet" in reason for reason in reasons])
        (self.code / "main.py").write_text("import db\n")
        self.rescan()
        self.assertEqual(["Complete"], self.report()["labels"])


class ConnectionTest(ReportCase):
    target = make_target(part("orders", services=3), part("billing", services=3), level=3,
                         connections=[("orders", "billing")])

    def test_basis_of_a_connection(self):
        self.complete()
        self.assertEqual([{"from": "orders", "to": "billing", "basis": "documented"}],
                         self.report()["scope"]["connections"])
        for number in range(1, self.group()["groups"] + 1):
            if len(self.group(number)["parts"]) == 2:
                (self.out / f"findings/{number:02}.json").unlink()
                break
        reasons = [item["reason"] for item in self.report()["reasons"]]
        self.assertIn("for part orders and billing", reasons[-1])


class RecountTest(ReportCase):
    """R18-4: what a later mistake could break without another test."""

    target = make_target(part("orders", services=3), part("car", ["vehicle-os"], services=3),
                         level=3, data_types=[{"id": "odd", "name": "Odd data", "kind": "unknown",
                                               "basis": "assumed", "evidence": []}])

    def setUp(self):
        super().setUp()
        self.model(flows=[flow(data_types=["odd"])])

    def test_harm_domains_counts_drafts_and_assumptions(self):
        self.complete()
        groups = [self.group(number) for number in range(1, self.group()["groups"] + 1)]

        def number_of(attack, name="orders"):
            return next(item["group"] for item in groups if item["parts"] == [name]
                        and attack in [one["id"] for one in item["attacks"]])

        self.add("DATA-02", number=number_of("DATA-02"), data_types=[])
        self.add("TLS-03", number=number_of("TLS-03"), key="tls", data_types=["odd"])
        self.add("EXPO-07", number=number_of("EXPO-07"), key="car", needs_safety_review=True,
                 data_types=["odd"])
        data = self.report()
        threats = {item["attack_ids"][0]: item for item in data["threats"]}
        self.assertTrue(threats["EXPO-07"]["people_can_be_harmed"])  # one part is a vehicle
        self.assertEqual(1, data["counts"]["temporary_levels"])
        self.assertEqual(1, data["counts"]["Informational"])  # the level, not the rating
        self.assertEqual(1, data["counts"]["skipped_files"])
        self.assertIn("DATA-01", data["draft"]["attacks"])
        self.assertIn("DATA-01", data["draft"]["severity_ratings"])
        for text in ("data type odd is assumed", "the kind of data type odd is unknown",
                     f"{threats['DATA-02']['id']}: not all data affected is known"):
            self.assertTrue(any(text in item for item in data["assumptions"]), text)
        first = next(item for item in data["questions"] if item["id"] == "CORE-01")
        self.assertTrue(first["must_be_answered"])
        # A domain with a mitigated and a not assessed attack is not assessed.
        number = number_of("AUTHN-01")
        found = json.loads((self.out / f"findings/{number:02}.json").read_text())
        found["results"][0].update(result="mitigated", evidence=[cite()])
        found["results"][1].update(result="not assessed", reason="No file says so")
        self.write(found, number)
        domain = self.report()["domains"][int(groups[number - 1]["domain"].split(".")[0]) - 1]
        self.assertEqual("not assessed", domain["result"])

    def test_equal_results_of_two_parts_stay_two(self):
        self.complete()
        self.assertEqual({"orders", "car"},
                         {item["part"] for item in self.report()["other_results"]})


class AnswerEntryTest(ReportCase):
    """R18-4."""

    def test_answered_twice_and_dropped_too(self):
        self.complete()
        twice = {"question": "CORE-02", "answer": "A", "basis": "confirmed"}
        both = {**twice, "dropped": "x"}
        for message, answers in (("answered before", [twice, twice]),
                                 ("cannot be dropped too", [both])):
            (self.out / "answers.json").write_text(json.dumps(make_answers(*answers)))
            self.assertIn(message, self.all_fails())


class MergeRulesTest(ReportCase):
    def one(self):
        (found,) = self.report()["threats"]
        return found

    def test_no_data_in_one_finding_keeps_cr_high(self):
        """R17-7: merging with a finding about public data must not lower a score."""
        self.kind("public")
        self.complete()
        self.add("DATA-02", key="none", data_types=[])
        alone = self.one()
        self.add("DATA-02", key="public", base_vector=LOWER,
                 same_weakness_as={"group": 1, "key": "none"})
        found = self.one()
        self.assertEqual((alone["score"], True, f"{BASE}/CR:H"),
                         (found["score"], found["cr_assumed"], found["vector"]))

    def test_the_data_of_all_findings_counts(self):
        data = make_target()
        data["data_types"].append({**data["data_types"][0], "id": "card", "kind": "cardholder"})
        (self.out / "groups").rename(self.temp / "old")
        (self.out / "target.json").write_text(json.dumps(data))
        checklist.run(SimpleNamespace(out=str(self.out)))
        self.complete()
        self.add("DATA-02", key="one")
        self.add("DATA-02", key="two", base_vector=LOWER, data_types=["card"],
                 same_weakness_as={"group": 1, "key": "one"})
        self.assertEqual(f"{BASE}/CR:H", self.one()["vector"])

    def test_status_comes_from_the_shown_finding(self):
        """R17-6. With the same score, the stronger status is shown."""
        self.complete()
        self.add("DATA-02", key="guess", title="Guess", status="needs confirmation",
                 confidence="low")
        self.add("DATA-02", key="proof", title="Proven", status="confirmed", confidence="medium",
                 same_weakness_as={"group": 1, "key": "guess"})
        found = self.one()
        self.assertEqual(("Proven", "confirmed", "medium"), tuple(
            found[name] for name in ("title", "status", "confidence")))
        self.assertEqual(["Guess"], [item["title"] for item in found["also_found"]])

    def test_one_safety_mark_counts(self):
        self.complete()
        self.add("DATA-02", key="one")
        self.add("DATA-02", key="two", needs_safety_review=True, base_vector=LOWER,
                 same_weakness_as={"group": 1, "key": "one"})
        self.assertTrue(self.one()["needs_safety_review"])

    def test_pdf_quote_is_marked(self):
        (self.code / "plan.pdf").write_bytes(b"%PDF\0")
        self.rescan()
        self.complete()
        self.add("DATA-02")
        data = self.findings(1)
        data["results"][4].update(result="mitigated", evidence=[cite(), {
            "source": "code1", "path": "plan.pdf", "section": "page 1", "quote": "invented"}])
        self.write(data, 1)
        data = self.report()
        mitigated = next(item for item in data["other_results"] if item["result"] == "mitigated")
        self.assertEqual([True, False], [item["compared"] for item in mitigated["evidence"]])
        self.assertEqual(1, data["counts"]["quotes_not_compared"])

    def test_findings_are_bounded_while_they_are_collected(self):
        self.complete()
        self.add("DATA-02", description="d" * 2000)
        with mock.patch.object(report, "MAX_RESULTS", 3000), \
                mock.patch.object(report, "build") as build:
            self.refused("would be larger than")
        build.assert_not_called()

    def test_hash_follows_the_findings(self):
        self.complete()
        first = self.report()["findings_sha256"]
        self.assertEqual(first, self.report()["findings_sha256"])
        data = self.findings()
        data["results"][0]["reason"] = "Another reason"
        self.write(data)
        self.assertNotEqual(first, self.report()["findings_sha256"])

    def test_components_without_siem_are_one_threat(self):
        """R17-4."""
        names = [f"c{number}" for number in range(13)]
        parts = [component("customer", "user", "net"), component("api")]
        self.model(components=[*parts, *(component(name, siem="no") for name in names)])
        self.complete()
        self.add("DATA-02", gaps=[{"component": name, "gap": "siem"} for name in names])
        self.assertEqual(13, len(self.one()["gaps"]))
        self.assertEqual([["ORD-1"]] * 13, [gap["threats"] for gap in self.results()["gaps"]])
