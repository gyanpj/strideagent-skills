"""additional-details.html and threats.csv: data stays data, and no other file is lost."""
import base64
import csv
import hashlib
import io
import json
import os
import re
import signal
from unittest import mock

from tests.support import ROOT, needs_unix
from tests.unit.test_report import ReportCase

import model  # isort: skip
import check  # isort: skip
import render  # isort: skip
import safefiles  # isort: skip

TEMPLATE = (ROOT / "report/template.html").read_text(encoding="utf-8")
HOSTILE = '</script><img src=x onerror=alert(1)> "\' <!-- javascript:alert(1) \u202e'


# Names that a browser already has. A function or constant at the top of a script with such a name
# can stop the whole script, as "top" did.
WINDOW = set("""alert atob blur btoa caches chrome clientInformation close closed confirm console
crypto customElements document event external fetch find focus frameElement frames history
indexedDB innerHeight innerWidth length localStorage location locationbar menubar moveBy moveTo
name navigation navigator open opener origin outerHeight outerWidth parent performance personalbar
print prompt queueMicrotask resizeBy resizeTo screen screenX screenY scroll scrollBy scrollTo
scrollX scrollY scrollbars self sessionStorage setInterval setTimeout speechSynthesis status
statusbar stop structuredClone styleMedia toolbar top visualViewport window""".split())


def block(page):
    """Return the text of the data block."""
    return page.split(b'id="results">')[1].split(b"</script>")[0]


class TemplateTest(ReportCase):
    def test_only_its_own_script_and_style_can_run(self):
        (policy,) = re.findall(r'http-equiv="Content-Security-Policy" content="([^"]*)"', TEMPLATE)
        rules = dict(rule.split(" ", 1) for rule in policy.split("; "))
        for tag in ("script", "style"):
            (body,) = re.findall(f"<{tag}>(.*?)</{tag}>", TEMPLATE, re.S)
            value = base64.b64encode(hashlib.sha256(body.encode()).digest()).decode()
            self.assertEqual(f"'sha256-{value}'", rules.pop(f"{tag}-src"))
        self.assertEqual({"default-src": "'none'", "base-uri": "'none'", "form-action": "'none'"},
                         rules)
        self.assertNotIn("\r", TEMPLATE)  # a browser hashes the text with other line ends

    def test_nothing_is_read_as_html_or_loaded(self):
        for word in ("innerHTML", "outerHTML", "insertAdjacent", "document.write", "eval(",
                     "Function(", "DOMParser", "createContextualFragment", "srcdoc", "://",
                     "@import", "url(", "<link", "<img", "<iframe", "style=", " onclick",
                     ".href", '"href"'):
            self.assertNotIn(word, TEMPLATE)
        for target in re.findall(r'href="([^"]*)"', TEMPLATE):
            self.assertRegex(target, r"^#[a-z]+$")
            self.assertIn(f'id="{target[1:]}"', TEMPLATE)

    def test_sections_are_in_the_order_of_tr8(self):
        self.assertEqual(["summary", "diagrams", "threats", "informational", "assumptions",
                          "domains", "details"], re.findall(r'<section id="([a-z]+)"', TEMPLATE))
        self.assertLess(TEMPLATE.index('<header id="top">'), TEMPLATE.index('<section id='))
        self.assertIn("<noscript>", TEMPLATE)
        self.assertEqual(1, TEMPLATE.count("__RESULTS__"))


class StyleTest(ReportCase):
    """No shipped test draws the page, so these look for rules that were added for a reason."""

    def test_marks_stay_in_their_cell_and_tables_are_whole_in_print(self):
        (style,) = re.findall("<style>(.*?)</style>", TEMPLATE, re.S)
        screen, print_rules = style.split("@media print {")
        self.assertIn("vertical-align: top; overflow: hidden; }", screen)  # R20-5
        self.assertIn(".wide { overflow: visible; padding-right: 1px; }", print_rules)
        self.assertIn(".drawing svg { max-width: 100%; max-height: 22cm; width: auto; "
                      "height: auto; }", print_rules)
        self.assertIn(".lead { break-after: avoid; }", print_rules)
        self.assertIn("#blank { display: none; }", screen)
        self.assertIn("#drawings .wide { width: calc(100vw - 3rem);", screen)  # R22-5
        self.assertRegex(screen, r"\.boundary \{[^}]*stroke-dasharray")  # B12


class ScriptTest(ReportCase):
    """A shipped test cannot run the script, so these look for what would stop it."""

    script = re.findall("<script>(.*?)</script>", TEMPLATE, re.S)[0]

    def test_every_id_that_the_script_looks_up_is_there(self):
        looked_up = re.findall(r'''(?:getElementById|put)\("([a-z]+)"''', self.script)
        self.assertGreater(len(looked_up), 8)
        self.assertLessEqual(set(looked_up), set(re.findall(r'id="([a-z]+)"', TEMPLATE)))

    def test_no_name_is_one_of_the_window(self):
        names = re.findall(r"^(?:async )?(?:function|const|let|var|class) (\w+)", self.script, re.M)
        self.assertIn("heading", names)
        self.assertEqual(set(), WINDOW.intersection(names))

    def test_no_inline_handler_and_no_eval(self):
        self.assertNotRegex(TEMPLATE, r"<[^>]*\son\w+\s*=")
        self.assertNotRegex(self.script, r"\beval\b|\bFunction\(|innerHTML|set(Timeout|Interval)\(")

    def test_every_gap_has_plain_words(self):
        found = {"flows": [], "stores": [], "components": []}
        for number, value in enumerate(("clear", "unknown", "none")):
            found["flows"].append({"number": number, "transport": value if number < 2 else "tls",
                                   "authentication_check": "none" if number else "unknown",
                                   "authorization_check": "none" if number else "unknown"})
        for encryption, key in (("none", "none"), ("unknown", "unknown"), ("disk", "none"),
                                ("disk", "elsewhere")):
            found["stores"].append({"component": "a", "data_types": ["pii"],
                                    "encryption": encryption, "key_location": key})
        found["components"] = [{"id": "a", "kind": "service", "siem": siem}
                               for siem in ("no", "unknown")]
        target = {"data_types": [{"id": "pii", "kind": "pii"}]}
        problems = {problem for *_, problem in model.gaps(found, target)}
        self.assertEqual(13, len(problems))
        for problem in problems:
            self.assertIn(f'"{problem}": "', self.script)

    def test_what_a_reader_asked_for_is_in_the_script(self):
        """Only a browser can show that it works. These notice if it is taken out."""
        for line in ("const main = data.assumptions.slice(0, data.main_assumptions)",
                     "[threat, ...threat.also_found].map(view => view.other_party_action)",
                     'level !== "None" || counts.None'):
            self.assertIn(line, self.script)

    def test_a_closed_part_is_opened_for_printing(self):
        self.assertIn('addEventListener("beforeprint"', self.script)
        self.assertIn("part.open = true", self.script)


class PageTest(ReportCase):
    def test_no_text_can_end_the_data_block(self):
        data = {"a": HOSTILE, "b": ["<script>", {HOSTILE: "<"}]}
        page = render.page(data, b"table")
        self.assertNotIn(b"<", block(page))
        self.assertTrue(block(page).isascii())
        self.assertEqual(data, json.loads(block(page)))
        self.assertEqual(2, page.count(b"</script>"))

    def test_signature(self):
        page = render.page({}, b"table")
        self.assertEqual(hashlib.sha256(b"table").hexdigest().encode(), render.signature(page))
        for changed in (page + b"\n", page.replace(b"StrideAgent threat", b"My threat"),
                        page[:-1], b"<p>"):
            self.assertIsNone(render.signature(changed))


class SheetTest(ReportCase):
    def rows(self, *threats, labels=("Complete",), drafts=()):
        content = render.sheet({"threats": list(threats), "labels": list(labels),
                                "draft": {"attacks": list(drafts)}})
        self.assertTrue(content.startswith(b"\xef\xbb\xbf"))
        return list(csv.reader(io.StringIO(content.decode("utf-8-sig"), newline="")))

    def threat(self, number, level="High", score=8.0, **changes):
        return {"id": f"ORD-{number}", "level": level, "score": score, **changes}

    def test_no_cell_is_a_formula(self):
        for text in ("=1+1", "+1", "-1", "@x", "\t=1", "\r=1", "\nx", "  =1", "\u00a0@x",
                     "\uff1d1", "\u200b=1"):
            with self.subTest(text=text):
                row = self.rows(self.threat(1, title=text))[1]
                self.assertIn("'" + text, row)
        row = self.rows(self.threat(1, title="a = b", description='say "x", then\r\nstop;y'))[1]
        self.assertIn("a = b", row)
        self.assertIn('say "x", then\r\nstop;y', row)

    def test_no_formula_after_a_semicolon(self):
        """Some spreadsheets split at semicolons."""
        for text, shown in (
                ('x";=1+1;"y', 'x";\'=1+1;"y'), ("a; @x", "a; '@x"), ("a;;-1", "a;;'-1"),
                ('a;" "+1', 'a;" "\'+1'), ("a;\uff1d1", "a;'\uff1d1"), ("=a;=b", "'=a;'=b"),
                ("a; b = c-1", "a; b = c-1")):
            with self.subTest(text=text):
                self.assertEqual(shown, render.cell(text))
        self.assertEqual("a;" + " " * 100000 + "b", render.cell("a;" + " " * 100000 + "b"))

    def test_one_row_each_by_level_then_score_then_id(self):
        rows = self.rows(self.threat(10, "Low", 9.0), self.threat(3, "High", 7.0),
                         self.threat(12, "High", 8.0), self.threat(2, "High", 8.0),
                         self.threat(1, "Informational", 9.9, flows=[1, 2],
                                     people_can_be_harmed=True, notes="see 1, 2"))
        self.assertEqual(["ID", "ORD-2", "ORD-12", "ORD-3", "ORD-10", "ORD-1"],
                         [row[0] for row in rows])
        self.assertIn("see 1, 2", rows[-1])
        self.assertIn("yes", rows[-1])
        self.assertEqual({len(render.COLUMNS)}, set(map(len, rows)))


class LabelColumnTest(ReportCase):
    rows, threat = SheetTest.rows, SheetTest.threat

    def test_every_row_says_how_far_the_report_can_be_trusted(self):
        for labels, drafts, shown in ((["Complete"], [], "Complete"),
                                      (["Partial", "Preliminary"], [], "Partial and Preliminary"),
                                      (["Complete"], ["DATA-01"], "Complete (draft)")):
            with self.subTest(shown):
                head, row = self.rows(self.threat(1), labels=labels, drafts=drafts)
                self.assertEqual(shown, row[head.index("Report label")])

    def test_half_a_character_in_an_edited_result_is_no_error(self):
        self.assertIn("a?", self.rows(self.threat(1, title="a\ud800"))[1])


class MergedActionTest(ReportCase):
    rows, threat = SheetTest.rows, SheetTest.threat

    def test_action_of_a_merged_finding_is_in_the_row(self):
        row = self.rows(self.threat(1, also_found=[{"other_party_action": "Rotate keys"}, {}]))[1]
        self.assertIn("Rotate keys", row)


class OutputTest(ReportCase):
    names = ("additional-details.html", "threats.csv", "results.json")

    def setUp(self):
        super().setUp()
        self.complete()
        self.add("DATA-02")

    def files(self):
        return {name: (self.out / name).read_bytes() for name in self.names}

    def change(self):
        self.add("DATA-04", key="four")

    def test_written_together_and_the_same_again(self):
        data = self.report()
        first = self.files()
        self.assertEqual(data, json.loads(block(first["additional-details.html"])))
        self.assertIn("ORD-1", first["threats.csv"].decode("utf-8-sig"))
        self.report()
        self.assertEqual(first, self.files())
        self.change()
        self.report()
        self.assertIn(b"ORD-2", self.files()["threats.csv"])
        self.assertEqual([], [name for name in os.listdir(self.out) if name.endswith(".tmp")])

    def test_files_of_others_are_kept(self):
        for name in self.names[:2]:
            with self.subTest(name, when="never written"):
                (self.out / name).write_bytes(b"my notes")
                self.refused(f"{name} in the --out folder was not written by this program")
                (self.out / name).unlink()
        self.report()
        for name in self.names[:2]:
            with self.subTest(name, when="changed"):
                right = (self.out / name).read_bytes()
                (self.out / name).write_bytes(right + b"my notes\n")
                self.refused(f"{name} in the --out folder was not written by this program")
                (self.out / name).write_bytes(right)
        self.report()

    def test_own_files_without_results_or_of_another_version(self):
        self.report()
        (self.out / "results.json").unlink()
        self.change()
        self.report()  # the page signs itself, and names the spreadsheet
        (self.out / "additional-details.html").unlink()
        self.add("DATA-02", key="more", title="Another")
        self.report()  # the earlier results.json gives the spreadsheet

    def test_a_run_that_stops_between_files_can_be_run_again(self):
        self.report()
        real = os.replace
        for done, attack in ((1, "DATA-03"), (2, "DATA-04")):
            with self.subTest(done=done):
                count = []

                def stop(*args, count=count, done=done, **options):
                    if len(count) == done:
                        raise OSError(28, "No space left")
                    count.append(real(*args, **options))

                self.add(attack, key=f"k{done}")  # a new threat changes all three
                old = self.files()
                written = "results.json" + (" and threats.csv" if done == 2 else "")
                with mock.patch.object(os, "replace", stop), \
                        self.assertRaisesRegex(safefiles.Stop, f"only {written} were replaced"):
                    self.report()
                new = self.files()
                self.assertEqual(done, sum(old[name] != new[name] for name in self.names))
                self.add("DATA-02", key=f"again{done}", title=f"More {done}")  # other inputs
                self.report()

    def test_no_id_is_used_twice_after_a_stop(self):
        """R20-3: results.json, which remembers the IDs, is put in place first."""
        self.report()
        real = os.replace
        for done in (1, 2):
            with self.subTest(done=done):
                count = []

                def stop(*args, count=count, done=done, **options):
                    if len(count) == done:
                        raise OSError(28, "No space left")
                    count.append(real(*args, **options))

                self.add("DATA-04", key=f"x{done}", component="api")
                with mock.patch.object(os, "replace", stop), self.assertRaises(safefiles.Stop):
                    self.report()
                text = b"".join(self.files().values()).decode("latin-1")
                shown = set(re.findall(r"ORD-\d+", text))
                self.assertLessEqual(shown, {item["id"] for item in self.results()["threats"]}
                                     | {item["id"] for item in self.results()["retired"]})

    def test_ctrl_c_is_ignored_while_the_files_are_put_in_place(self):
        self.report()
        self.change()
        real, handlers = os.replace, []

        def watch(*args, **options):
            handlers.append(signal.getsignal(signal.SIGINT))
            real(*args, **options)

        with mock.patch.object(os, "replace", watch):
            self.report()
        self.assertEqual([signal.SIG_IGN] * 5, handlers)  # with the two reports

    def test_an_earlier_file_is_read_only_up_to_the_limit(self):
        self.report()
        with check.opened_run(self.options()) as opened:
            self.assertEqual(4, len(render.read_old(opened.results, "additional-details.html", 3)))

    def test_a_file_that_appears_is_not_replaced(self):
        real = render.refuse_others

        def appears(*args):
            real(*args)
            (self.out / "threats.csv").write_bytes(b"theirs")

        with mock.patch.object(render, "refuse_others", appears), \
                self.assertRaisesRegex(safefiles.Stop, "threats.csv could not be written"):
            self.report()
        self.assertEqual(b"theirs", (self.out / "threats.csv").read_bytes())
        self.assertFalse((self.out / "additional-details.html").exists())  # it is put in place last

    @needs_unix
    def test_an_output_that_is_no_file(self):
        outside = self.temp / "outside"
        outside.write_bytes(b"keep")
        for name in self.names[:2]:
            for make in (lambda path: path.symlink_to(outside), os.mkfifo, os.mkdir):
                with self.subTest(name):
                    make(self.out / name)
                    self.refused(f"the earlier {name} cannot be read")
                    path = self.out / name
                    path.rmdir() if path.is_dir() and not path.is_symlink() else path.unlink()
        self.assertEqual(b"keep", outside.read_bytes())
