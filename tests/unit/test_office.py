"""Text of Office files: what is read, what is refused, and that quotes are compared (BN4, FS5)."""
import contextlib
import io
import json
import os
import time
import tracemalloc
import unittest
import zipfile
from types import SimpleNamespace

from tests.support import FAKE_AWS_KEY, TempCase
from tests.unit.test_model_checks import ModelCase

import office  # isort: skip
import safefiles  # isort: skip
import scan  # isort: skip


def archive(parts, **options):
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, "w", zipfile.ZIP_DEFLATED) as out:
        for name, text in parts.items():
            out.writestr(name, text, **options)
    return stream.getvalue()


def runs(*texts, tag="w"):
    return "".join(f"<{tag}:r><{tag}:t>{text}</{tag}:t></{tag}:r>" for text in texts)


def docx(*paragraphs, extra=None):
    body = "".join(f"<w:p>{item}</w:p>" for item in paragraphs)
    return archive({"word/document.xml": f'<w:document xmlns:w="w"><w:body>{body}</w:body>'
                    "</w:document>", **(extra or {})})


def listed(folder, main, tag, items):
    """Return the two parts that give the order: items are (name, extra attributes, target)."""
    entries = "".join(f'<{tag} {extra} r:id="r{number}"/>'
                      for number, (extra, _) in enumerate(items, 1))
    links = "".join(f'<Relationship Id="r{number}" Target="{target}"/>'
                    for number, (_, target) in enumerate(items, 1))
    return {f"{folder}/{main}": f'<m xmlns:r="r">{entries}</m>',
            f"{folder}/_rels/{main}.rels": f"<Relationships>{links}</Relationships>"}


def pptx(*slides, order=None, hidden=()):
    order = order or range(1, len(slides) + 1)
    parts = {}
    for number, texts in enumerate(slides, 1):
        show = ' show="0"' if number in hidden else ""
        parts[f"ppt/slides/slide{number}.xml"] = (
            f'<p:sld xmlns:p="p" xmlns:a="a"{show}><a:p>{runs(*texts, tag="a")}</a:p></p:sld>')
    return archive({**parts, **listed("ppt", "presentation.xml", "sldId",
                                      [("", f"slides/slide{number}.xml") for number in order])})


def xlsx(rows, strings=(), sheets=(("Data", "worksheets/sheet1.xml", ""),)):
    shared = "".join(f"<si><t>{text}</t></si>" for text in strings)
    parts = {f"xl/worksheets/sheet{number}.xml":
             f"<worksheet><sheetData>{rows}</sheetData></worksheet>" for number in range(1, 3)}
    return archive({"xl/sharedStrings.xml": f"<sst>{shared}</sst>", **parts, **listed(
        "xl", "workbook.xml", "sheet",
        [(f'name="{name}" {state}', target) for name, target, state in sheets])})


class ExtractTest(unittest.TestCase):
    def sections(self, content, ending=".docx"):
        return office.extract(content, ending)[0]

    def refused(self, content, reason, ending=".docx"):
        with self.assertRaises(office.Unreadable) as caught:
            office.extract(content, ending)
        self.assertEqual(reason, str(caught.exception))
        reasons = safefiles.load_schema("files")["properties"]["files"]["items"]["properties"]
        self.assertIn(reason, reasons["text_problem"]["enum"])

    def test_document(self):
        heading = '<w:pPr><w:pStyle w:val="Heading1"/></w:pPr>' + runs("Secur", "ity")
        content = docx(heading, "", runs("All traffic", " uses TLS.") + "<w:r><w:tab/></w:r>"
                       + runs("Yes") + "<w:r><w:instrText>HIDDEN</w:instrText></w:r>")
        self.assertEqual([("paragraph 1", "# Security"),
                          ("paragraph 3", "All traffic uses TLS. Yes")], self.sections(content))

    def test_slides_in_the_order_that_people_see_with_hidden_ones_marked(self):
        content = pptx(["First file"], ["Second file"], order=[2, 1], hidden=[1])
        self.assertEqual([("slide 1", "Second file"), ("slide 2", "(hidden) First file")],
                         self.sections(content, ".pptx"))

    def test_sheets_in_the_order_that_people_see_with_their_names(self):
        content = xlsx('<row r="1"><c><v>7</v></c></row>', sheets=(
            ("Shown", "/xl/worksheets/sheet2.xml", ""),
            ("Old", "worksheets/sheet1.xml", 'state="hidden"')))
        self.assertEqual([("sheet 1", "(sheet name: Shown)"), ("sheet 1 row 1", "A: 7"),
                          ("sheet 2", "(hidden) (sheet name: Old)"),
                          ("sheet 2 row 1", "(hidden) A: 7")], self.sections(content, ".xlsx"))
        outside = xlsx("", sheets=(("Out", "http://evil.example/sheet.xml", ""),))
        self.refused(outside, "damaged or wrong format", ".xlsx")

    def test_a_text_box_in_two_forms_comes_once(self):
        box = "<w:txbxContent><w:p>" + runs("In a box") + "</w:p></w:txbxContent>"
        content = docx('<mc:AlternateContent xmlns:mc="m"><mc:Choice>' + box + "</mc:Choice>"
                       "<mc:Fallback>" + box + "</mc:Fallback></mc:AlternateContent>")
        self.assertEqual(["In a box"], [text for _, text in self.sections(content)])

    def test_millions_of_empty_rows_end_soon(self):
        start = time.monotonic()
        self.refused(xlsx("<row/>" * 3_000_000), "too many elements", ".xlsx")
        self.assertLess(time.monotonic() - start, 30)

    def test_sheet_rows(self):
        rows = ('<row r="1"><c t="s"><v>0</v></c><c t="s"><v>1</v></c></row>'
                '<row r="5"><c t="inlineStr"><is><t>Queue</t></is></c><c><f>1+1</f><v>2</v></c>'
                '<c t="s"/></row>')
        self.assertEqual([("sheet 1", "(sheet name: Data)"),
                          ("sheet 1 row 1", "A: Component | B: Login"),
                          ("sheet 1 row 5", "A: Queue | B: 2")],
                         self.sections(xlsx(rows, ["Component", "Login"]), ".xlsx"))

    def test_hostile_files_are_refused(self):
        good = docx(runs("text"))
        many = archive({**{f"word/{number}.xml": "x" for number in range(office.MAX_ENTRIES)},
                        "word/document.xml": "<a/>"})
        laughs = ('<!DOCTYPE d [<!ENTITY a "aaaaaaaaaa"><!ENTITY b "&a;&a;&a;&a;&a;&a;&a;&a;">]>'
                  '<w:document xmlns:w="w"><w:p><w:r><w:t>&b;</w:t></w:r></w:p></w:document>')
        outside = '<!DOCTYPE d SYSTEM "file:///etc/hosts"><w:document xmlns:w="w"/>'
        locked = bytearray(good)
        for mark, at in ((b"PK\x03\x04", 6), (b"PK\x01\x02", 8)):
            locked[locked.index(mark) + at] |= 1
        bomb = archive({"word/document.xml": "<a/>", "word/media/zeros": "0" * (
            office.MAX_UNPACKED + 1)})
        cases = [
            (bomb, "too large unpacked"), (many, "too many entries"),
            (archive({"word/document.xml": laughs}), "has a document type definition"),
            (archive({"word/document.xml": outside}), "has a document type definition"),
            (office.LOCKED + b"\x00" * 100, "locked or old format"),
            (bytes(locked), "locked or old format"),
            (good[:len(good) // 2], "damaged or wrong format"),
            (b"%PDF-1.7 not a zip", "damaged or wrong format"), (b"", "damaged or wrong format"),
            (xlsx(""), "damaged or wrong format"),  # a sheet with the name of a document
            (archive({"word/document.xml": "<a"}), "damaged or wrong format"),
            (archive({"word/document.xml": "<a/>"}, compress_type=zipfile.ZIP_BZIP2),
             "damaged or wrong format"),
            (docx(runs("x" * (office.MAX_TEXT + 1))), "too much text")]
        for content, reason in cases:
            with self.subTest(reason, size=len(content)):
                self.refused(content, reason)

    def test_huge_sheets_end_in_bounded_time_and_memory(self):
        cell = '<row><c t="s"><v>0</v></c></row>'
        for rows, strings in ((cell * 300000, ["a long text " * 10]),
                              ("", ["y" * 100] * 100000)):
            content = xlsx(rows, strings)
            tracemalloc.start()
            start = time.monotonic()
            try:
                self.sections(content, ".xlsx")
            except office.Unreadable as problem:
                self.assertIn(str(problem), ("too much text", "too many elements"))
            used = tracemalloc.get_traced_memory()[1]
            tracemalloc.stop()
            self.assertLess(used, 100 * 1024 * 1024)
            self.assertLess(time.monotonic() - start, 60)

    def test_paths_links_nested_archives_and_macros_are_not_used(self):
        relation = ('<Relationships><Relationship TargetMode="External" '
                    'Target="http://evil.example/template.dotm"/></Relationships>')
        content = docx(runs("Only this"), extra={
            "../outside.txt": "no", "/etc/absolute.txt": "no", "word/vbaProject.bin": "\x00macro",
            "word/_rels/settings.xml.rels": relation, "word/embeddings/nested.docx": b"PK junk"})
        self.assertEqual([("paragraph 1", "Only this")], self.sections(content))

    def test_split_secret_is_found_and_replaced(self):
        content = docx(runs("Key: ", FAKE_AWS_KEY[:7], FAKE_AWS_KEY[7:]))
        sections, found, plain, _, _ = office.read(content, "a.docx")
        self.assertEqual([("paragraph 1", "Key: [SECRET:aws-key]")], sections)
        self.assertEqual("aws-key", found[0][2])


class ScanTest(TempCase):
    def scan(self, **files):
        docs, self.out = self.temp / "docs", self.temp / "out"
        docs.mkdir(exist_ok=True)
        for name, content in files.items():
            (docs / name.replace("_", ".")).write_bytes(content)
        with contextlib.redirect_stderr(io.StringIO()):
            self.text = scan.run(SimpleNamespace(code=[], docs=[str(docs)], out=str(self.out)))
        data = json.loads((self.out / "files.json").read_bytes())
        self.assertEqual([], list(safefiles.schema_problems(data, safefiles.load_schema("files"))))
        return {item["path"]: item for item in data["files"]}

    def test_texts_reasons_and_secrets(self):
        files = self.scan(design_docx=docx(runs("Login"), runs("key " + FAKE_AWS_KEY)),
                          old_doc=office.LOCKED + b"old", broken_xlsx=b"PK", empty_pptx=b"",
                          locked_docx=office.LOCKED + b"x", plan_pdf=b"%PDF", pic_png=b"\x89PNG")
        design = files["design.docx"]
        self.assertTrue(design["text_extracted"])
        self.assertEqual("[paragraph 1] Login\n[paragraph 2] key [SECRET:aws-key]\n",
                         (self.out / design["text"]).read_text())
        self.assertEqual([{"label": "aws-key", "line": 2}], design["secrets"])
        self.assertEqual({"old.doc": "old format", "broken.xlsx": "damaged or wrong format",
                          "empty.pptx": "damaged or wrong format",
                          "locked.docx": "locked or old format"},
                         {name: item["text_problem"] for name, item in files.items()
                          if "text_problem" in item})
        self.assertNotIn("text_problem", files["plan.pdf"])
        self.assertIn("text of 1 Office file(s) is in text/", self.text)
        everything = b"".join(path.read_bytes() for path in self.out.rglob("*") if path.is_file())
        self.assertNotIn(FAKE_AWS_KEY.encode(), everything)

    def test_text_of_a_stopped_run_is_kept_only_if_equal(self):
        content = docx(runs("Login"))
        files = self.scan(a_docx=content)
        (self.out / "files.json").unlink()
        self.assertEqual(files, self.scan(a_docx=content))
        (self.out / "files.json").unlink()
        (self.out / files["a.docx"]["text"]).write_text("other")
        with self.assertRaisesRegex(safefiles.Stop, "has other content"):
            self.scan()

    @unittest.skipUnless(hasattr(os, "symlink"), "needs links")
    def test_text_folder_that_is_a_link(self):
        (self.temp / "out").mkdir()
        (self.temp / "elsewhere").mkdir()
        (self.temp / "out/text").symlink_to(self.temp / "elsewhere")
        with self.assertRaisesRegex(safefiles.Stop, "cannot be written"):
            self.scan(a_docx=docx(runs("Login")))
        self.assertEqual([], os.listdir(self.temp / "elsewhere"))


class QuoteTest(ModelCase):
    def write_sources(self):
        super().write_sources()
        (self.docs / "plan.docx").write_bytes(docx(runs("Security"), runs(
            "All traffic uses mutual TLS.")))
        (self.docs / "old.doc").write_bytes(office.LOCKED)

    def found(self, **item):
        quote = {"source": "docs1", "path": "plan.docx", "section": "paragraph 2",
                 "quote": "uses mutual TLS", **item}
        return self.one(result="not assessed", reason="Only a document", evidence=[quote])

    def test_quote_is_compared_with_the_file(self):
        self.passes(self.found())
        self.passes(self.found(section="[paragraph 2]"))
        self.assertNotIn("not compared", self.check())
        self.assertIn("CK5: evidence[0]: the quote is not in that section",
                      self.fails(self.found(quote="uses no TLS at all")))
        self.assertIn("CK5", self.fails(self.found(section="paragraph 1")))
        self.assertIn("CK4: evidence[0]: docs1/plan.docx has no section of this name",
                      self.fails(self.found(section="Security")))
        # The text that scan wrote is for reading. What it says now counts for nothing.
        next((self.out / "text").iterdir()).write_text("[paragraph 2] uses no TLS at all\n")
        self.passes(self.found())
        self.assertIn("CK5", self.fails(self.found(quote="uses no TLS at all")))

    def test_changed_file(self):
        (self.docs / "plan.docx").write_bytes(docx(runs("Other")))
        self.assertIn("has changed since the scan", self.fails(self.found()))

    def test_a_document_is_no_code(self):
        data = self.found()
        data["results"][0].update(result="mitigated", reason="The design says so")
        self.assertIn("CK6", self.fails(data))
