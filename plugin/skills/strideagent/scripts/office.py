"""Plain text of .docx, .pptx, and .xlsx files, with the standard library only (BN4, FS5, FS7).

Nothing is unpacked to disk, and a path or link inside a file is only compared with the names of its
parts. The text comes in sections that evidence cites: a paragraph, a slide, or a row of a sheet.
"""
import datetime
import io
import posixpath
import re
import string
import zipfile
from xml.parsers import expat

from redact import find_secrets, joined, render

ENDINGS = (".docx", ".pptx", ".xlsx")
OTHER_ENDINGS = (".doc", ".docm", ".odt", ".ppt", ".pptm", ".odp", ".xls", ".xlsm", ".ods", ".vsdx")
MAX_UNPACKED, MAX_ENTRIES = 100 * 1024 * 1024, 2000
MAX_TEXT = 1024 * 1024  # characters of the text of one file, so that an AI can read it
MAX_ELEMENTS = 2_000_000  # XML elements of one file, such as rows, so that reading ends soon
MAX_TAG, PIECE = 1024 * 1024, 64 * 1024  # bytes of one tag or comment, and of each piece read
LOCKED = b"\xd0\xcf\x11\xe0"  # how an old format starts, and also a file with a password
DAMAGED = "damaged or wrong format"


# Elements that hold one drawing, and those that tell what it is. The first kind listed names it.
HOLDERS = ("drawing", "object", "pict", "pic", "graphicFrame", "oleObj")
KINDS = {"OLEObject": "embedded object", "oleObj": "embedded object", "chart": "chart",
         "relIds": "diagram", "pic": "picture", "imagedata": "picture"}
# A cell that holds only the name of a secret, and the next cell of the row.
NAMED = re.compile(r": ([A-Za-z0-9]+(?:[_.][A-Za-z0-9]+)+) \| [A-Z]+: ([^ |\n]+)(?=$| \|)", re.M)


class Unreadable(Exception):
    """Why a file is not read, as in files.schema.json."""


class Sections:
    """The sections of one file, within its limits."""

    def __init__(self):
        self.found, self.parts, self.size, self.elements = [], [], 0, 0
        self.pictures, self.held, self.kinds, self.alt = 0, 0, set(), ""

    def add(self, text):
        self.size += len(text)
        if self.size > MAX_TEXT:
            raise Unreadable("too much text")
        self.parts.append(text)

    def open(self, tag, found):
        """Note a drawing that starts, or what tells what it is."""
        self.held += tag in HOLDERS
        if self.held and tag in KINDS:
            self.kinds.add(tag)
        if self.held:
            self.alt = self.alt or found.get("descr") or found.get("alt") or ""

    def close(self, tag):
        """Leave a mark for a drawing that ends, if it is not text."""
        if tag not in HOLDERS:
            return
        self.held -= 1
        if not self.held:
            kind = next((name for element, name in KINDS.items() if element in self.kinds), None)
            if kind:
                self.pictures += 1
                self.add(f" [{kind}, not read{': ' if self.alt else ''}{self.alt}] ")
            self.kinds, self.alt = set(), ""

    def end(self, label, mark=""):
        text, self.parts = " ".join("".join(self.parts).split()), []
        if text:
            self.size += len(label) + len(mark)
            self.found.append((label, mark + text))


def parse(archive, sections, name, start, end=None, characters=None):
    """Read one part. characters gets the text of t and v. Fallback repeats a box, so is skipped."""
    skipped, inside = 0, False

    def refuse(*_):  # no entities, so nothing can grow or point elsewhere
        raise Unreadable("has a document type definition")

    def opened(tag, found):
        nonlocal skipped, inside
        sections.elements += 1
        if sections.elements > MAX_ELEMENTS:
            raise Unreadable("too many elements")
        tag = tag.rpartition(":")[2]
        inside = tag in ("t", "v")
        if skipped or tag in ("Fallback", "moveFrom"):
            skipped += 1
        else:
            sections.open(tag, found)
            start(tag, found)

    def closed(tag):
        nonlocal skipped, inside
        inside = False
        if skipped:
            skipped -= 1
            return
        tag = tag.rpartition(":")[2]
        sections.close(tag)
        if end:
            end(tag)

    parser = expat.ParserCreate()
    parser.buffer_text = True
    parser.StartDoctypeDeclHandler = parser.EntityDeclHandler = refuse
    parser.StartElementHandler, parser.EndElementHandler = opened, closed
    if characters:
        parser.CharacterDataHandler = lambda text: inside and not skipped and characters(text)
    fed = 0
    with archive.open(name) as stream:
        while piece := stream.read(PIECE):
            parser.Parse(piece, False)
            fed += len(piece)
            # expat reads an unfinished tag again with each piece, so a long one takes hours
            if fed - parser.CurrentByteIndex > MAX_TAG:
                raise Unreadable("has a very long tag")
        parser.Parse(b"", True)


def ordered(archive, sections, folder, main, wanted, also=None):
    """Yield (number, part, attributes) of each slide or sheet, in the order that people see."""
    listed, targets = [], {}

    def start(tag, found):
        if also:
            also(tag, found)
        if tag == wanted and any(key.endswith(":id") for key in found):
            listed.append(found)
        elif tag == "Relationship":
            targets[found.get("Id")] = found.get("Target", "")

    parse(archive, sections, f"{folder}/{main}", start)
    parse(archive, sections, f"{folder}/_rels/{main}.rels", start)
    names = set(archive.namelist())
    for number, found in enumerate(listed, 1):
        target = targets.get(next((value for key, value in found.items()
                                   if key.endswith(":id")), None), "")
        name = target[1:] if target.startswith("/") else f"{folder}/{target}"
        if name not in names:
            raise Unreadable(DAMAGED)
        yield number, name, found
    if not listed:
        raise Unreadable(DAMAGED)


def read_document(archive, sections):
    number, mark = 0, ""

    def start(tag, found):
        nonlocal number, mark
        if tag == "p":
            sections.end(f"paragraph {number}", mark)  # text before a box inside a paragraph
            number, mark = number + 1, ""
        elif tag == "pStyle" and any(value.startswith("Heading") for value in found.values()):
            mark = "# "
        elif tag in ("tab", "br", "cr", "noBreakHyphen"):
            sections.add("-" if tag == "noBreakHyphen" else " ")

    def end(tag):
        if tag == "p":
            sections.end(f"paragraph {number}", mark)

    parse(archive, sections, "word/document.xml", start, end, sections.add)


def read_slides(archive, sections):
    mark = ""

    def start(tag, found):
        nonlocal mark
        if tag == "sld" and found.get("show") in ("0", "false"):
            mark = "(hidden) "
        elif tag == "br":
            sections.add(" ")

    def end(tag):
        if tag == "p":
            sections.add(" ")

    for number, name, _ in ordered(archive, sections, "ppt", "presentation.xml", "sldId"):
        mark = ""
        parse(archive, sections, name, start, end, sections.add)
        sections.end(f"slide {number}", mark)


def column(reference):
    """Return the number of the column of a cell reference such as AB7, or 0."""
    letters = re.match("[A-Z]{1,3}", reference)
    number = 0
    for letter in letters[0] if letters else "":
        number = number * 26 + ord(letter) - 64
    return number


def letters(number):
    return (letters((number - 1) // 26) if number > 26 else "") + chr(65 + (number - 1) % 26)


def related(archive, sections, part):
    """Return {ID: (part name, type)} of the relationships of a part, if it has any."""
    folder, name = posixpath.split(part)
    found = {}

    def start(tag, item):
        if tag == "Relationship":
            target = item.get("Target", "")
            target = target[1:] if target.startswith("/") else posixpath.join(folder, target)
            found[item.get("Id")] = posixpath.normpath(target), item.get("Type", "")

    if f"{folder}/_rels/{name}.rels" in archive.namelist():
        parse(archive, sections, f"{folder}/_rels/{name}.rels", start)
    return found


def date_styles(archive, sections):
    """Return the numbers of the cell styles that show a number as a date or a time."""
    codes, styles, within = {}, [], False

    def start(tag, found):
        nonlocal within
        within = within or tag == "cellXfs"
        if tag == "numFmt":
            codes[found.get("numFmtId")] = found.get("formatCode", "")
        elif tag == "xf" and within:
            styles.append(found.get("numFmtId", "0"))

    def end(tag):
        nonlocal within
        within = within and tag != "cellXfs"

    if "xl/styles.xml" in archive.namelist():
        parse(archive, sections, "xl/styles.xml", start, end)
    built_in = {str(number) for number in (*range(14, 23), 45, 46, 47)}
    literal = r'"[^"]*"|\[[^\]]*\]|\\.'  # quoted words, colors, and escaped characters
    dated = built_in | {key for key, code in codes.items()
                        if re.search("[ydhs]|mm", re.sub(literal, "", code).lower())}
    return {str(number) for number, style in enumerate(styles) if style in dated}


def as_date(text, early):
    """Return a date or time that a number stands for, or the number. early: counted from 1904."""
    try:
        first = datetime.datetime(1904, 1, 1) if early else datetime.datetime(1899, 12, 30)
        moment = first + datetime.timedelta(minutes=round(float(text) * 1440))
    except (ValueError, OverflowError):
        return text
    if 0 <= float(text) < 1:
        return f"{moment:%H:%M}"
    return f"{moment:%Y-%m-%d %H:%M}" if moment.hour or moment.minute else f"{moment:%Y-%m-%d}"


def merged_cells(archive, sections, name):
    """Return {row: [(first column, last column, first cell)]} of the merged cells of a sheet."""
    found, count = {}, 0

    def start(tag, item):
        nonlocal count
        first, _, last = item.get("ref", "").partition(":")
        if tag != "mergeCell" or not (column(first) and column(last)):
            return
        for row in range(int(first.lstrip(string.ascii_uppercase)),
                         int(last.lstrip(string.ascii_uppercase)) + 1):
            count += column(last) - column(first) + 1
            if count > 100_000:
                raise Unreadable("too many elements")
            found.setdefault(row, []).append((column(first), column(last), first))

    parse(archive, Sections(), name, start)  # apart, so that the elements count only once
    return found


def read_sheets(archive, sections):
    """Each row is a section, with the column of each value. Formulas are not read."""
    strings, value, cells, merged = [], [], {}, {}
    stored, pending, sheet, row, place, kind, style, mark = 0, 0, 0, 0, 0, "", "", ""
    early, dated = False, date_styles(archive, sections)

    def start(tag, found):
        nonlocal row, kind, style, place, early
        if tag == "row":
            given, place = found.get("r", ""), 0
            row = int(given) if re.fullmatch("[0-9]{1,7}", given) else row + 1
        elif tag == "c":
            place = column(found.get("r", "")) or place + 1
            kind, style, value[:] = found.get("t", ""), found.get("s", "0"), []
        elif tag == "rPh":  # how to say a word, not the word
            kind = "spoken"
        elif tag == "workbookPr":
            early = found.get("date1904") in ("1", "true")

    def characters(text):
        nonlocal stored
        if kind != "spoken":
            stored += len(text)
            if stored > 2 * MAX_TEXT:
                raise Unreadable("too much text")
            value.append(text)

    def row_text():
        """Return the cells of the row from the first column of the sheet, empty ones too."""
        here, last = str(row), max(cells)
        covered = {at: first for low, high, first in merged.get(row, ())
                   for at in range(low, min(high, last) + 1) if first != letters(at) + here}
        sections.elements += len(covered)  # a row number can repeat, so this work has a limit
        if sections.elements > MAX_ELEMENTS:
            raise Unreadable("too many elements")
        items, before = [], 0
        for at in sorted({*cells, *covered}):
            if at > before + 1:
                ends = [letters(before + 1), letters(at - 1)][:1 + (at > before + 2)]
                items.append(f"{'-'.join(ends)}: (empty)")
            before = at
            items.append(f"{letters(at)}: {cells.get(at) or f'(merged with {covered[at]})'}")
        return " | ".join(items)

    def end(tag):
        nonlocal stored, kind, pending
        if tag == "rPh":
            kind = ""
        elif tag == "si":
            stored += 1
            strings.append("".join(value))
            value.clear()
        elif tag == "c":
            text = "".join(value)
            if kind == "s" and text:
                found = re.fullmatch("[0-9]{1,7}", text)
                if not found or int(text) >= len(strings):
                    raise Unreadable(DAMAGED)  # else text cells would vanish without a word
                text = strings[int(text)]
            elif kind == "b":
                text = "TRUE" if text == "1" else "FALSE"
            elif kind in ("", "n") and style in dated and text:
                text = as_date(text, early)
            if text.strip():
                pending += len(text)  # many cells can use one long string, so count before joining
                if sections.size + pending > MAX_TEXT or place > 16384:
                    raise Unreadable("too much text")
                cells[place] = text
        elif tag == "row" and cells:
            sections.add(row_text())
            sections.end(f"sheet {sheet} row {row}", mark)
            cells.clear()
            pending = 0

    def draw(tag, found):
        pass  # a drawing part has no text to read here, only the drawings that parse() notes

    if "xl/sharedStrings.xml" in archive.namelist():
        parse(archive, sections, "xl/sharedStrings.xml", start, end, characters)
    for sheet, name, found in ordered(archive, sections, "xl", "workbook.xml", "sheet", start):
        value, row = [], 0
        mark = "(hidden) " if found.get("state") in ("hidden", "veryHidden") else ""
        sections.add(f"(sheet name: {found.get('name', '')})")
        for target, type_name in related(archive, sections, name).values():
            if type_name.endswith("/drawing") and target in archive.namelist():
                parse(archive, sections, target, draw)
        sections.end(f"sheet {sheet}", mark)
        merged.clear()
        merged.update(merged_cells(archive, sections, name))
        parse(archive, sections, name, start, end, characters)


READERS = dict(zip(ENDINGS, (read_document, read_slides, read_sheets)))


def extract(content, ending, count=False):
    """Return the sections of a file as (label, text), its unpacked size, and if asked pictures."""
    if content.startswith(LOCKED):
        raise Unreadable("locked or old format")
    # Counted before zipfile makes an object for each entry.
    if content.count(b"PK\x01\x02") > MAX_ENTRIES:
        raise Unreadable("too many entries")
    sections = Sections()
    try:
        with zipfile.ZipFile(io.BytesIO(content)) as archive:
            entries = archive.infolist()
            if any(entry.flag_bits & 1 for entry in entries):
                raise Unreadable("locked or old format")
            if any(entry.compress_type not in (0, 8) for entry in entries):  # stored, deflated
                raise Unreadable(DAMAGED)
            size = sum(entry.file_size for entry in entries)  # zipfile reads no more than these
            if size > MAX_UNPACKED:
                raise Unreadable("too large unpacked")
            READERS[ending](archive, sections)
    except Unreadable:
        raise
    except Exception:  # zipfile, zlib, and expat have many errors, and their texts quote the file
        raise Unreadable(DAMAGED) from None
    return (sections.found, size, sections.pictures)[:3 if count else 2]


def read(content, name):
    """Return (sections with labels, secrets, text with secrets, unpacked size, pictures)."""
    found, size, pictures = extract(content, name[name.rfind("."):].lower(), True)
    plain = "\n".join(text for _, text in found)
    secrets = find_secrets(plain, name)
    for pair in NAMED.finditer(plain):  # a name in one cell, its value in the next
        for *_, rule in find_secrets(f"{pair[1]}={pair[2]}", name)[:1]:
            secrets = joined([(start, end, 0, label) for start, end, label in secrets]
                             + [(*pair.span(2), 1, rule)])
    safe = render(plain, secrets)[0].split("\n")
    return ([(label, text) for (label, _), text in zip(found, safe)], secrets, plain, size,
            pictures)
