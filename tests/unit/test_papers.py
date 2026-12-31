"""The executive and the detailed report, their diagrams, and the PDF files."""
import datetime
import json
import os
import re
import xml.etree.ElementTree
from types import SimpleNamespace
from unittest import mock

from tests.support import component, flow, make_model
from tests.unit.test_report import LOWER, ReportCase

import drawing  # isort: skip
import papers  # isort: skip
import pdf  # isort: skip
import report  # isort: skip
import safefiles  # isort: skip
import scan  # isort: skip

DAY = datetime.date(2026, 12, 30)
HOSTILE = '</p><script>alert(1)</script><img src=x onerror=a> "\' &'
FAKE_PDF = b"%PDF-1.4 /Type /Page %%EOF"


def threat(number, level="High", score=8.0, **changes):
    return {"id": f"ORD-{number}", "level": level, "score": score, "kind": "threat",
            "title": f"Title {number}", "description": "Text", "impact": "Harm",
            "mitigation": "Compare the owner. Then log it.", "attacker": "A customer",
            "stride": "Tampering", "status": "confirmed", "component": "api", "flows": [1],
            "attack_ids": ["DATA-02"], "vector": "CVSS:4.0/AV:N", "entries": [], **changes}


class PapersCase(ReportCase):
    def data(self, *threats, **changes):
        """Return the data of a real report, with these threats."""
        self.complete()
        data = {**self.report(), "threats": list(threats), **changes}
        for level in papers.LEVELS:
            data["counts"][level] = sum(item["level"] == level and item["kind"] == "threat"
                                        for item in threats)
        return data

    def executive(self, data, limit=30):
        return papers.executive(data, limit, DAY).decode()

    def detailed(self, data):
        return papers.detailed(data, DAY).decode()


class NameTest(PapersCase):
    def test_names(self):
        data = {"scope": {"name": "Order system"}, "product": {"version": "2.4"}}
        self.assertEqual(("Executive_Summary_Threat_Model_Report_Order-system_2.4_12-30-2026",
                          "Detailed_Threat_Model_Report_Order-system_2.4_12-30-2026"),
                         papers.names(data, DAY))
        data["product"] = {}
        self.assertTrue(papers.names(data, DAY)[0].endswith("_Report_Order-system_12-30-2026"))
        data["scope"]["name"] = "../..\u202e"
        self.assertNotRegex(papers.names(data, DAY)[0], r"[/\\\u202e]|\.\.")


class ExecutiveTest(PapersCase):
    def test_what_it_shows(self):
        page = self.executive(self.data(threat(1), product={
            "description": "Lets customers order", "version": "2.4",
            "use_cases": [f"Use case {number}" for number in range(9)]}))
        for wanted in ("Lets customers order", "Version 2.4", "December 30, 2026", "Use case 5",
                       "Artifacts reviewed", "design.md", "Title 1", "Compare the owner."):
            self.assertIn(wanted, page)
        self.assertNotIn("Use case 6", page)
        self.assertNotIn("DATA-02", page)  # no attack code
        self.assertNotIn(str(self.temp.parent), page)

    def test_no_critical_threat_is_left_out(self):
        many = [threat(number, "Critical", 9.5) for number in range(1, 9)]
        page = self.executive(self.data(threat(20, "Low", 2.0), *many), limit=2)
        for number in range(1, 9):
            self.assertIn(f"Title {number}<", page)
        self.assertNotIn("Title 20", page)
        self.assertIn("1 more threats, none of them Critical", page)

    def test_order_and_what_is_not_proven(self):
        page = self.executive(self.data(
            threat(1), threat(2, "Critical", 9.9, kind="to confirm", status="needs confirmation"),
            threat(3, "Critical", 9.1), threat(4, "Critical", 9.9, kind="hardening gap")))
        self.assertLess(page.index("Title 3"), page.index("Title 2"))
        self.assertLess(page.index("Title 2"), page.index("Title 1"))
        self.assertIn("Critical, if confirmed", page)
        self.assertNotIn("Title 4", page)

    def test_it_is_cut_until_it_has_three_pages(self):
        data = self.data(*(threat(number) for number in range(1, 41)))
        lengths = []

        def make(page):
            lengths.append(page.count(b"Title "))
            # As if ten threats fit on a page. The detailed report can be longer.
            return b"%PDF- " + b"/Type /Page " * (1 + lengths[-1] // 10) + b"%%EOF"

        with mock.patch.object(pdf, "make", make), \
                mock.patch.object(papers, "first_guess", return_value=40):
            files, printed = report.make_papers(data, True)
        self.assertTrue(printed)
        short = next(name for name in files if name.startswith("Exec") and name.endswith("pdf"))
        self.assertLessEqual(pdf.pages(files[short]), 3)
        self.assertGreater(lengths[0], lengths[-2])


class DetailedTest(PapersCase):
    def test_every_finding_is_there(self):
        levels = [("Critical", 9.5), ("High", 8.0), ("Medium", 5.0), ("Low", 2.0),
                  ("Informational", 1.0)]
        found = [threat(number, *levels[number % 5], kind=kind) for number, kind in enumerate(
            ["threat"] * 10 + ["to confirm"] * 5 + ["hardening gap"] * 5, 1)]
        page = self.detailed(self.data(*found))
        for number in range(1, 21):
            self.assertIn(f"Title {number}<", page)
        self.assertNotIn("DATA-02", page)

    def test_sections_in_order(self):
        page = self.detailed(self.data(threat(1)))
        places = [page.index(f"<h2>{name}") for name in (
            "Scope", "Summary of threats", "Architecture", "Data flow", "Threats", "How risk",
            "Limits")]
        self.assertEqual(sorted(places), places)
        for name, _ in papers.AREAS:
            self.assertIn(f"<td>{name}</td>", page)
        self.assertEqual(2, page.count("<svg"))

    def test_a_threat_says_which_others_are_on_the_same_entry(self):
        same = {"entries": ["E1"]}
        page = self.detailed(self.data(threat(1, score=8.9, **same), threat(2, score=8.5),
                                       threat(3, score=8.1, **same)))
        self.assertIn("See also ORD-3, on the same entry point.", page)

    def test_what_is_unknown_is_a_question_and_no_threat(self):
        self.model(flows=[flow(transport="unknown")])
        data = self.data()
        self.assertEqual(0, data["counts"]["High"])
        self.assertIn("Not known: whether these connections are encrypted: The customer to The api",
                      self.detailed(data))

    def test_hostile_text(self):
        fields = ("title", "description", "impact", "mitigation", "attacker", "notes",
                  "requirement")
        self.model(components=[{**component("customer", "user", "net"), "name": HOSTILE},
                               {**component("api"), "name": HOSTILE}],
                   flows=[flow(use_case=HOSTILE, protocol=HOSTILE)])
        data = self.data(threat(1, **dict.fromkeys(fields, HOSTILE)))
        data["product"] = {"description": HOSTILE, "version": "1", "use_cases": [HOSTILE]}
        data["scope"]["name"] = HOSTILE
        for page in (self.executive(data), self.detailed(data)):
            self.assertNotRegex(page, "<script|<img|\u202e| on[a-z]+=[^&]*>")
            self.assertIn("default-src 'none'", page)
            self.assertNotRegex(page, r"<[^>]*(?:src|href)=")


class DrawingTest(PapersCase):
    def pictures(self, users=1, services=1, stores=0, zones=2):
        """Return the pictures of an invented system of this size, and its data."""
        kinds = ("internet", "application", "data", "edge", "support", "third-party")
        model = make_model()
        model["zones"] = [{"id": f"z{at}", "name": f"Zone {at}", "type": kinds[at % 6]}
                          for at in range(zones)]
        model["components"] = [
            *(component(f"u{at}", "user", "z0") for at in range(users)),
            *(component(f"s{at}", "service", f"z{1 + at % (zones - 1)}")
              for at in range(services)),
            *(component(f"d{at}", "store", "z1") for at in range(stores))]
        names = [item["id"] for item in model["components"]]
        model["flows"] = [flow(at + 1, names[at % len(names)], names[(at * 7 + 1) % len(names)])
                          for at in range(3 * len(names))]
        model["flows"] = [item for item in model["flows"] if item["from"] != item["to"]]
        model["boundaries"] = [{"id": "TB1", "name": "Entry", "zones": ["z0", "z1"], "flows": [1],
                                "controls": []}]
        return drawing.pictures({"model": model, "scope": {"parts": [
            {"id": "orders", "name": "Orders"}]}, "threats": [
                threat(1, "Critical", 9.5, component="s0")]})

    def test_small_whatever_the_size_and_well_formed(self):
        for size in ((1, 1, 0, 2), (3, 9, 2, 3), (12, 40, 9, 6), (100, 400, 60, 12)):
            with self.subTest(size):
                drawn = self.pictures(*size)
                for name in ("architecture", "flows"):
                    root = xml.etree.ElementTree.fromstring(drawn[name])
                    boxes = [item for item in root if item.tag.endswith("rect")
                             and item.get("rx") == "4"]
                    self.assertLessEqual(len(boxes), drawing.MAX_BOXES)
                    self.assertLessEqual(float(root.get("width")), 2200)
                    self.assert_apart(boxes)
                    self.assertIn("1 Critical", drawn[name])
                self.assertLessEqual(len(drawn["arrows"]), drawing.MAX_ARROWS)

    def assert_apart(self, boxes):
        places = [tuple(float(box.get(name)) for name in ("x", "y", "width", "height"))
                  for box in boxes]
        for at, (x, y, width, height) in enumerate(places):
            for left, top, wide, high in places[at + 1:]:
                self.assertTrue(x + width <= left or left + wide <= x or y + height <= top
                                or top + high <= y)

    def test_the_same_model_gives_the_same_picture(self):
        self.assertEqual(self.pictures(5, 20, 5, 4), self.pictures(5, 20, 5, 4))

    def test_the_draft_for_the_user_has_the_pictures(self):
        options = self.options()
        options.diagrams = True
        report.run(options)
        self.assertEqual(2, (self.out / "model.html").read_bytes().count(b"<svg xmlns"))


class PdfTest(PapersCase):
    def run_report(self, printed):
        self.complete()
        self.look_again()
        options = SimpleNamespace(**{**vars(self.options()), "no_pdf": False, "details": False})
        with mock.patch.object(pdf, "make", return_value=printed):
            return report.run(options)

    def names(self, ending):
        return sorted(name for name in os.listdir(self.out) if name.endswith(ending))

    def test_with_and_without_a_browser(self):
        self.assertNotIn("No PDF was made", self.run_report(FAKE_PDF))
        self.assertEqual(2, len(self.names(".pdf")))
        self.assertIn("No PDF was made", self.run_report(None))
        self.assertEqual([], self.names(".pdf"))  # those of the earlier run would be out of date
        self.assertEqual(2, len(self.names(".html")))

    def test_a_pdf_of_the_user_is_kept(self):
        self.run_report(FAKE_PDF)
        name = self.names(".pdf")[0]
        (self.out / name).write_bytes(b"%PDF mine")
        for printed in (FAKE_PDF, None):
            with self.assertRaisesRegex(safefiles.Stop, "was not written by this program"):
                self.run_report(printed)
        self.assertEqual(b"%PDF mine", (self.out / name).read_bytes())

    def test_details_only_on_request(self):
        self.complete()
        self.report()
        self.assertTrue((self.out / "additional-details.html").exists())
        self.run_report(None)  # without --details, and the earlier one would be out of date
        self.assertFalse((self.out / "additional-details.html").exists())

    def test_the_browser_gets_no_network_and_nothing_stays(self):
        seen = []

        def start(command, **options):
            seen.append(command)
            target = next(word for word in command if word.startswith("--print-to-pdf="))
            with open(target.split("=", 1)[1], "wb") as stream:
                stream.write(FAKE_PDF)

        with mock.patch.object(pdf.subprocess, "run", start), \
                mock.patch.object(pdf, "browser", return_value="/bin/browser"):
            self.assertEqual(FAKE_PDF, pdf.make(b"<p>"))
        (command,) = seen
        self.assertIn("--host-resolver-rules=MAP * ~NOTFOUND", command)
        folder = re.search(r"--user-data-dir=(.*)/profile", " ".join(command))[1]
        self.assertFalse(os.path.exists(folder))

    def test_a_browser_that_fails_gives_no_pdf(self):
        for problem in (OSError(), pdf.subprocess.TimeoutExpired("x", 1)):
            with mock.patch.object(pdf.subprocess, "run", side_effect=problem), \
                    mock.patch.object(pdf, "browser", return_value="/bin/browser"):
                self.assertIsNone(pdf.make(b"<p>"))
        with mock.patch.object(pdf, "browser", return_value=None):
            self.assertIsNone(pdf.make(b"<p>"))


class DesignOnlyTest(ReportCase):
    """DO1 to DO6: a threat model of requirements and a design, before there is code."""

    def write_sources(self):
        (self.docs / "design.md").write_text(
            "# Orders\nA customer reads an order by its number.\nEvery change is logged.\n")

    def setUp(self):
        super().setUp()
        (self.out / "files.json").unlink()
        scan.run(SimpleNamespace(code=[], docs=[str(self.docs)], out=str(self.out)))
        item = {"source": "docs1", "path": "design.md", "start": 2, "end": 2,
                "quote": "reads an order by its number"}
        self.quoted = item
        (self.out / "answers.json").write_text(json.dumps({"format_version": 1, "answers": [
            {"question": "CORE-01", "answer": "Orders", "basis": "documented",
             "evidence": [item]}]}))
        entries = json.loads((self.out / "entries.json").read_text())
        entries["entries"][0]["evidence"] = [item]
        (self.out / "entries.json").write_text(json.dumps(entries))

    def options(self):
        return SimpleNamespace(**{**vars(super().options()), "code": []})

    def design(self, **changes):
        """Return findings with one threat that cites the design."""
        return self.threatened({"evidence": [self.quoted]}, **{
            "status": "design-level", "requirement": "The service must compare the owner.",
            **changes})

    def test_threats_become_requirements(self):
        self.complete()
        self.write(self.design())
        self.assertIn("Passed", self.check(None, code=[]))
        data = self.report()
        self.assertEqual((["Design-based"], True), (data["labels"], data["design_only"]))
        self.assertEqual([{"text": "The service must compare the owner.", "threats": ["ORD-1"],
                           "state": "new"}], data["requirements"])
        for start in ("Executive", "Detailed"):
            (page,) = self.out.glob(f"{start}*.html")
            text = page.read_text(encoding="utf-8")
            self.assertIn("The service must compare the owner.", text)
            self.assertIn("based on requirements and design only", text)

    def test_what_a_design_cannot_show(self):
        for changes, text in (({"status": "confirmed"}, "CK6"), ({"requirement": "\u00a0"}, "CK")):
            with self.subTest(text):
                self.write(self.design(**changes))
                self.assertIn(text, self.fails(code=[]))
        data = self.design()
        del data["threats"][0]["requirement"]
        self.write(data)
        self.assertIn("CK19", self.fails(code=[]))

    def test_a_control_that_the_design_states_can_mitigate(self):
        data = self.one(result="mitigated", reason="Logged", evidence=[
            {**self.quoted, "start": 3, "end": 3, "quote": "Every change is logged"}])
        self.write(data)
        self.assertTrue(self.check(code=[]).startswith("Passed"))


class RequirementTest(ReportCase):
    def test_a_requirement_is_met_once_the_attack_is_mitigated(self):
        self.complete()
        text = "The service must compare the owner."
        self.add("DATA-02", requirement=text)
        self.assertEqual("not met", self.report()["requirements"][0]["state"])
        data = self.findings()
        self.write(data)
        self.assertEqual("not checked", self.report()["requirements"][0]["state"])
        result = next(item for item in data["results"] if item["attack_id"] == "DATA-02")
        del result["searched"]
        result.update(result="mitigated", evidence=[{
            "source": "code1", "path": "app.py", "start": 6, "end": 6,
            "quote": "return db.get(order)"}])
        self.write(data)
        (found,) = self.report()["requirements"]
        self.assertEqual((text, "met"), (found["text"], found["state"]))


class OrderTest(ReportCase):
    def test_new_ids_follow_the_severity(self):
        self.complete()
        self.add("DATA-02", key="low", title="Low", base_vector=LOWER)
        self.add("DATA-04", key="open", title="Open", status="needs confirmation")
        self.add("DATA-03", key="high", title="High")
        self.report()
        found = {item["title"]: item["id"] for item in self.results()["threats"]}
        self.assertEqual("ORD-3", found["Open"])  # what is proven has the first numbers
        self.assertEqual(1, self.results()["counts"]["to_confirm"])
