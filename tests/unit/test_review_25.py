"""R25-1 to R25-6: Office files and secrets, rows, memory, sections, pictures, and long tags."""
import contextlib
import io
import json
import time
import tracemalloc
import unittest
import zipfile
from types import SimpleNamespace
from unittest import mock
from xml.sax.saxutils import escape

from tests.support import FAKE_PASSWORD, TempCase, flow, make_model
from tests.unit import test_shared_data
from tests.unit.test_model_checks import ModelCase
from tests.unit.test_office import archive, docx, pptx, runs, xlsx
from tests.unit.test_report import ReportCase

import model  # isort: skip
import office  # isort: skip
import redact  # isort: skip
import report  # isort: skip
import safefiles  # isort: skip
import scan  # isort: skip

SAMPLES = [sample for samples in test_shared_data.SecretRulesTest.SAMPLES.values()
           for sample in samples]
ASSIGNED = "DB_PASSWORD=" + FAKE_PASSWORD


def inline(*texts):
    """Return a sheet row with one inline cell, written as these text runs."""
    return '<row r="1"><c r="A1" t="inlineStr"><is>' + "".join(
        f"<r><t>{escape(text)}</t></r>" for text in texts) + "</is></c></row>"


def office_files(*pieces):
    """Return (name, content) of each kind of Office file with these text runs in one place."""
    safe = [escape(piece) for piece in pieces]
    return (("a.docx", docx(runs(*safe))), ("a.pptx", pptx(safe)),
            ("a.xlsx", xlsx(inline(*pieces))))


def plain(content, name):
    return " ".join(text for _, text in office.read(content, name)[0])


class SecretTest(TempCase):
    """R25-1."""

    def test_every_sample_is_replaced_in_office_files_as_in_markdown(self):
        for sample in SAMPLES:
            expected = " ".join(redact.redact(sample, "a.md").split())
            if "[SECRET:" not in expected:
                continue  # not found in a .md file either
            for pieces in ((sample,), (sample[:len(sample) // 2], sample[len(sample) // 2:]),
                           tuple(sample)):
                for name, content in office_files(*pieces):
                    with self.subTest(sample=sample[:30], name=name, pieces=len(pieces)):
                        self.assertIn(expected, plain(content, name))

    def test_a_name_and_its_value_in_two_cells(self):
        def row(name, value):
            return plain(xlsx('<row r="1"><c r="A1" t="s"><v>0</v></c>'
                              '<c r="B1" t="s"><v>1</v></c></row>', [name, value]), "a.xlsx")

        for name in ("DB_PASSWORD", "api.token", "CLIENT_SECRET"):
            text = row(name, FAKE_PASSWORD)
            self.assertNotIn(FAKE_PASSWORD, text)
            self.assertIn("B: [SECRET:assigned-secret-inline]", text)
        for name, value in (("Password", "Rotation"), ("DB_PASSWORD", "rotated monthly"),
                            ("DB_PASSWORD", "required"), ("password_policy", "strict-one"),
                            ("DB_PASSWORD", "${DB_PASSWORD}")):
            self.assertNotIn("[SECRET:", row(name, value), (name, value))

    def test_scan_counts_and_text_has_no_value(self):
        docs, out = self.temp / "docs", self.temp / "out"
        docs.mkdir()
        for name, content in office_files("Run with " + ASSIGNED + " on the server"):
            (docs / name).write_bytes(content)
        with contextlib.redirect_stderr(io.StringIO()):
            text = scan.run(SimpleNamespace(code=[], docs=[str(docs)], out=str(out)))
        self.assertIn("Found 3 secret(s)", text)
        everything = b"".join(path.read_bytes() for path in out.rglob("*") if path.is_file())
        self.assertNotIn(FAKE_PASSWORD.encode(), everything)


class SecretQuoteTest(ModelCase):
    def write_sources(self):
        super().write_sources()
        (self.docs / "plan.docx").write_bytes(docx(runs("Run with " + ASSIGNED)))

    def test_a_quote_with_the_value_is_refused(self):
        quote = {"source": "docs1", "path": "plan.docx", "section": "paragraph 1",
                 "quote": "with " + ASSIGNED}
        message = self.fails(self.one(result="not assessed", reason="A document",
                                      evidence=[quote]))
        self.assertIn("CK12", message)
        self.assertIn("CK5", message)
        self.assertNotIn(FAKE_PASSWORD, message)


def row(number, *cells):
    """Return a row. A cell is (column, text) or (column, None) for one without a value."""
    return f'<row r="{number}">' + "".join(
        f'<c r="{column}{number}"/>' if text is None else
        f'<c r="{column}{number}" t="inlineStr"><is><t>{text}</t></is></c>'
        for column, text in cells) + "</row>"


def sheet(rows, after=""):
    parts = unpack(xlsx(""))
    parts["xl/worksheets/sheet1.xml"] = (
        f"<worksheet><sheetData>{rows}</sheetData>{after}</worksheet>")
    return archive(parts)


def unpack(content):
    with zipfile.ZipFile(io.BytesIO(content)) as opened:
        return {name: opened.read(name) for name in opened.namelist()}


def rows_of(content):
    return dict(office.extract(content, ".xlsx")[0])


class ColumnTest(unittest.TestCase):
    """R25-2."""

    def test_each_value_has_its_column_and_empty_ones_show(self):
        content = sheet(row(1, ("A", "Component"), ("B", "Login"), ("C", "Owner"), ("D", "Logs"))
                        + row(2, ("A", "Web"), ("B", "yes"), ("D", "none"))
                        + row(3, ("A", "Queue"), ("B", None), ("AB", "far"))
                        + row(4, ("C", "only")))
        found = rows_of(content)
        self.assertEqual("A: Component | B: Login | C: Owner | D: Logs", found["sheet 1 row 1"])
        self.assertEqual("A: Web | B: yes | C: (empty) | D: none", found["sheet 1 row 2"])
        self.assertEqual("A: Queue | B-AA: (empty) | AB: far", found["sheet 1 row 3"])
        self.assertEqual("A-B: (empty) | C: only", found["sheet 1 row 4"])

    def test_cells_without_a_reference_are_counted(self):
        found = rows_of(sheet('<row><c><v>1</v></c><c><v>2</v></c></row>'))
        self.assertEqual("A: 1 | B: 2", found["sheet 1 row 1"])

    def test_far_columns_and_wide_merges_end_soon(self):
        start = time.monotonic()
        rows = '<row><c r="XFD1"><v>1</v></c></row>' * 20000
        self.assertIn("A-XFC: (empty) | XFD: 1", rows_of(sheet(rows))["sheet 1 row 1"])
        merges = "<mergeCells>" + '<mergeCell ref="A1:XFD1"/>' * 1000 + "</mergeCells>"
        with self.assertRaisesRegex(office.Unreadable, "too many elements"):
            rows_of(sheet(row(1, ("A", "x")), merges))
        self.assertLess(time.monotonic() - start, 30)

    def test_merged_cells_do_not_look_empty(self):
        content = sheet(
            row(1, ("A", "Part"), ("B", "Name"), ("C", "Check"))
            + row(2, ("A", "Web"), ("B", "api"), ("C", "yes"))
            + row(3, ("B", "admin"), ("C", "no")) + row(4, ("A", "All"), ("C", "end")),
            '<mergeCells><mergeCell ref="A2:A3"/><mergeCell ref="A4:B4"/></mergeCells>')
        found = rows_of(content)
        self.assertEqual("A: (merged with A2) | B: admin | C: no", found["sheet 1 row 3"])
        self.assertEqual("A: All | B: (merged with A4) | C: end", found["sheet 1 row 4"])


class MemoryTest(unittest.TestCase):
    """R25-3."""

    def test_one_long_string_used_by_many_cells(self):
        cells = '<c t="s"><v>0</v></c>' * 300
        content = xlsx(f"<row>{cells}</row>", ["x" * 1024 * 1024])
        tracemalloc.start()
        try:
            with self.assertRaisesRegex(office.Unreadable, "too much text"):
                office.extract(content, ".xlsx")
        finally:
            used = tracemalloc.get_traced_memory()[1]
            tracemalloc.stop()
        self.assertLess(used, 40 * 1024 * 1024)


class SectionsTest(unittest.TestCase):
    """R25-4: PowerPoint lists the slides of a section once more, without links to parts."""

    def test_a_file_with_sections(self):
        parts = unpack(pptx(["One"], ["Two"]))
        parts["ppt/presentation.xml"] = parts["ppt/presentation.xml"].replace(
            b"</m>", b'<extLst><ext><p14:sectionLst xmlns:p14="p14"><p14:section name="A">'
            b'<p14:sldIdLst><p14:sldId id="256"/><p14:sldId id="257"/></p14:sldIdLst>'
            b"</p14:section></p14:sectionLst></ext></extLst></m>")
        self.assertEqual([("slide 1", "One"), ("slide 2", "Two")],
                         office.extract(archive(parts), ".pptx")[0])


def drawing(kind, alt=""):
    inner = {"picture": "<pic:pic><pic:blipFill/></pic:pic>", "chart": '<c:chart r:id="r9"/>',
             "diagram": '<dgm:relIds r:dm="r9"/>'}[kind]
    return (f'<w:r><w:drawing><wp:inline><wp:docPr id="1" name="x" descr="{alt}"/>'
            f"<a:graphic><a:graphicData>{inner}</a:graphicData></a:graphic></wp:inline>"
            "</w:drawing></w:r>")


OLE = ('<w:r><w:object><v:shape alt="Old sheet"><v:imagedata r:id="r1"/></v:shape>'
       '<o:OLEObject ProgID="x"/></w:object></w:r>')


class PictureTest(unittest.TestCase):
    """R25-5."""

    def test_word(self):
        content = docx(runs("The design:"), drawing("picture", "Network plan"), drawing("chart"),
                       drawing("diagram"), OLE)
        found, _, _, _, pictures = office.read(content, "a.docx")
        self.assertEqual(["The design:", "[picture, not read: Network plan]",
                          "[chart, not read]", "[diagram, not read]",
                          "[embedded object, not read: Old sheet]"],
                         [text for _, text in found])
        self.assertEqual(4, pictures)

    def test_a_text_box_is_no_picture(self):
        box = ("<w:r><w:drawing><wps:txbx><w:txbxContent><w:p>" + runs("In a box")
               + "</w:p></w:txbxContent></wps:txbx></w:drawing></w:r>")
        self.assertEqual(0, office.read(docx(box), "a.docx")[4])

    def test_slides_and_sheets(self):
        slide = unpack(pptx(["Title"]))
        slide["ppt/slides/slide1.xml"] = slide["ppt/slides/slide1.xml"].replace(
            b"</p:sld>", b'<p:pic><p:nvPicPr><p:cNvPr id="2" descr="Data flow"/></p:nvPicPr>'
            b"</p:pic><p:graphicFrame><a:graphic><a:graphicData><a:tbl/></a:graphicData>"
            b"</a:graphic></p:graphicFrame></p:sld>")
        found = office.read(archive(slide), "a.pptx")
        self.assertEqual(("Title [picture, not read: Data flow]", 1), (found[0][0][1], found[4]))
        parts = unpack(sheet(row(1, ("A", "x"))))
        parts["xl/worksheets/_rels/sheet1.xml.rels"] = (
            '<Relationships><Relationship Id="r1" Type="t/drawing" '
            'Target="../drawings/drawing1.xml"/></Relationships>')
        parts["xl/drawings/drawing1.xml"] = (
            '<xdr:wsDr xmlns:xdr="x"><xdr:twoCellAnchor><xdr:pic><xdr:nvPicPr>'
            '<xdr:cNvPr id="1" descr="Zones"/></xdr:nvPicPr></xdr:pic></xdr:twoCellAnchor>'
            "</xdr:wsDr>")
        found = office.read(archive(parts), "a.xlsx")
        self.assertEqual(("(sheet name: Data) [picture, not read: Zones]", 1),
                         (found[0][0][1], found[4]))


class PictureReportTest(ReportCase):
    def write_sources(self):
        super().write_sources()
        (self.docs / "plan.docx").write_bytes(docx(runs("Plan"), drawing("picture")))

    def test_unread_pictures_keep_the_report_preliminary(self):
        files = json.loads((self.out / "files.json").read_bytes())["files"]
        self.assertEqual([1], [item["pictures"] for item in files if "pictures" in item])
        self.complete()
        reason = {"label": "Preliminary",
                  "reason": "1 picture(s) in 1 document(s) were not read, or not recorded as "
                  "looked at"}
        self.assertIn(reason, self.report()["reasons"])
        self.model(pictures_checked=["docs1/plan.docx"])
        data = self.report()
        self.assertNotIn(reason, data["reasons"])


class LongTagTest(unittest.TestCase):
    """R25-6."""

    def test_a_very_long_attribute_is_refused_soon(self):
        content = archive({"word/document.xml": f'<w:document a="{"x" * 8_000_000}"/>'})
        start = time.monotonic()
        with self.assertRaisesRegex(office.Unreadable, "has a very long tag"):
            office.extract(content, ".docx")
        self.assertLess(time.monotonic() - start, 5)
        many = docx(*[runs("y" * 1000)] * 900, "<w:pPr/>" + " " * 3_000_000)
        self.assertEqual(900, len(office.extract(many, ".docx")[0]))


class SmallLossesTest(unittest.TestCase):
    """R25-9."""

    def test_line_breaks_hyphens_and_moved_text(self):
        content = pptx(["Login uses"])
        parts = unpack(content)
        parts["ppt/slides/slide1.xml"] = parts["ppt/slides/slide1.xml"].replace(
            b"</a:p>", b"<a:br/><a:r><a:t>passwords</a:t></a:r></a:p>")
        self.assertEqual("Login uses passwords", plain(archive(parts), "a.pptx"))
        content = docx("<w:r><w:t>end</w:t><w:noBreakHyphen/><w:t>to</w:t><w:br/>"
                       "<w:t>end</w:t></w:r><w:moveFrom>" + runs("Moved.") + "</w:moveFrom>"
                       "<w:moveTo>" + runs("Moved.") + "</w:moveTo>")
        self.assertEqual("end-to endMoved.", plain(content, "a.docx"))

    def test_dates_times_and_yes_or_no(self):
        styles = ('<styleSheet><numFmts><numFmt numFmtId="164" formatCode="yyyy\\-mm\\-dd"/>'
                  '<numFmt numFmtId="165" formatCode="[Red]0.00"/></numFmts><cellStyleXfs>'
                  '<xf numFmtId="14"/></cellStyleXfs><cellXfs><xf numFmtId="0"/>'
                  '<xf numFmtId="14"/><xf numFmtId="164"/><xf numFmtId="165"/><xf numFmtId="20"/>'
                  '<xf numFmtId="22"/></cellXfs></styleSheet>')
        cells = "".join(f'<c s="{style}"{kind}><v>{value}</v></c>' for style, value, kind in (
            (0, "45291", ""), (1, "45291", ""), (2, "45292", ""), (3, "45291", ""),
            (4, "0.5", ""), (5, "45291.25", ""), (0, "1", ' t="b"'), (0, "0", ' t="b"')))
        parts = {**unpack(sheet(f"<row>{cells}</row>")), "xl/styles.xml": styles}
        self.assertEqual("A: 45291 | B: 2023-12-31 | C: 2024-01-01 | D: 45291 | E: 12:00 | "
                         "F: 2023-12-31 06:00 | G: TRUE | H: FALSE",
                         rows_of(archive(parts))["sheet 1 row 1"])
        parts["xl/workbook.xml"] = parts["xl/workbook.xml"].replace(
            b"</m>", b'<workbookPr date1904="1"/></m>')
        self.assertIn("B: 2028-01-01", rows_of(archive(parts))["sheet 1 row 1"])

    def test_missing_strings_are_damage_and_lock_files_are_skipped(self):
        parts = unpack(sheet('<row><c t="s"><v>0</v></c></row>'))
        with self.assertRaisesRegex(office.Unreadable, "damaged"):
            office.extract(archive(parts), ".xlsx")
        self.assertTrue(safefiles.name_pattern(safefiles.load_rules("skip")["files"]).fullmatch(
            "~$design.docx"))


class LinkAndOldFileTest(ModelCase):
    """R25-7 and R25-10."""

    def test_the_advice_for_a_link_in_a_quote_can_work(self):
        quote = {"source": "docs1", "path": "design.md", "section": "x",
                 "quote": "see https://example.invalid"}
        message = self.fails(self.one(result="not assessed", reason="A document",
                                      evidence=[quote]))
        self.assertIn("Quote a part without the link", message)
        self.model(flows=[flow(use_case="see https://example.invalid")],
                   components=make_model()["components"])
        self.assertIn("Write HTTP or HTTPS without ://", self.fails(self.findings()))


class OldNumberTest(unittest.TestCase):
    def test_an_old_record_is_matched_by_its_first_attack_first(self):
        def old(number, *attacks):
            return {"id": f"X-{number}", "part": "p", "component": "c", "key": "k",
                    "attacks": list(attacks), "active": True}

        known = [old(1, "A-01", "B-01"), old(2, "B-01")]
        found = [("p", "B-01", "c", "k"), ("p", "A-01", "c", "k")]
        names, last = report.number_threats(found, known, 2, "X")
        self.assertEqual((["X-2", "X-1"], 2), ([names[match] for match in found], last))


class GapsInTheTestsTest(ReportCase):
    """R25-11."""

    def test_limit_for_stored_strings_and_japanese_reading_aid(self):
        with self.assertRaisesRegex(office.Unreadable, "too much text"):
            office.extract(xlsx("", ["x" * (office.MAX_TEXT + 1)] * 2), ".xlsx")
        content = sheet('<row><c t="inlineStr"><is><t>Tokyo</t><rPh><t>toukyou</t></rPh></is></c>'
                        "</row>")
        self.assertEqual("A: Tokyo", rows_of(content)["sheet 1 row 1"])

    def test_evidence_is_not_part_of_an_approval(self):
        data = make_model()
        data["flows"][0]["evidence"] = [{"source": "code1", "path": "a.py", "quote": "other"}]
        data["components"][0]["evidence"] = data["flows"][0]["evidence"]
        self.assertEqual(make_model()["diagrams_approved"], model.approval(data))

    def test_a_changed_office_file_of_the_same_size(self):
        parts = {"word/document.xml": '<w:document xmlns:w="w"><w:p><w:t>before</w:t></w:p>'
                 "</w:document>"}
        path = self.docs / "plan.docx"
        path.write_bytes(stored(parts))
        self.rescan()
        parts["word/document.xml"] = parts["word/document.xml"].replace("before", "behind")
        size = path.stat().st_size
        path.write_bytes(stored(parts))
        self.assertEqual(size, path.stat().st_size)
        quote = {"source": "docs1", "path": "plan.docx", "section": "paragraph 1",
                 "quote": "behind"}
        self.assertIn("has changed since the scan", self.fails(self.one(
            result="not assessed", reason="A document", evidence=[quote])))

    def test_the_total_of_unpacked_bytes(self):
        (self.docs / "plan.docx").write_bytes(docx(runs("x" * 2000)))
        (self.out / "files.json").unlink()
        with mock.patch.dict(scan.LIMITS, {"bytes unpacked from Office files": 1000}), \
                self.assertRaisesRegex(safefiles.Stop, "bytes unpacked from Office files"):
            scan.run(SimpleNamespace(code=[str(self.code)], docs=[str(self.docs)],
                                     out=str(self.out)))


def stored(parts):
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, "w") as out:  # without compression, so the size stays
        for name, text in parts.items():
            out.writestr(name, text)
    return stream.getvalue()
