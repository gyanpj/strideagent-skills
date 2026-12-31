"""The check command: each check with a passing and a failing case, and hostile input."""
import contextlib
import io
import json
import os
import signal
import time
from types import SimpleNamespace
from unittest import mock

from tests.support import (
    FAKE_AWS_KEY,
    FAKE_PASSWORD,
    ROOT,
    TempCase,
    make_answers,
    make_entries,
    make_model,
    make_target,
    needs_unix,
    part,
    run_sa,
)

import check  # isort: skip
import checklist  # isort: skip
import comments  # isort: skip
import safefiles  # isort: skip
import scan  # isort: skip
import target  # isort: skip

APP = f"""import db

# authorization is checked upstream
/* not a comment in Python */
def read(order):
    return db.get(order)
PASSWORD = "{FAKE_PASSWORD}"
"""
QUOTE = "return db.get(order)"
BASE = "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N"


def cite(path="app.py", start=6, end=6, quote=QUOTE, source="code1"):
    return {"source": source, "path": path, "start": start, "end": end, "quote": quote}


def code_lines(lines, name):
    """Return 1 for each line that has a character outside comments, else 0."""
    return "".join(str(int(bool(line.replace(comments.BLANK, "").split())))
                   for line in comments.mask(lines, name))


def threat(**changes):
    return {"component": "api", "gaps": [], "key": "shared-login", "title": "Shared login",
            "attacker": "A customer",
            "description": "One account", "impact": "Orders are read", "mitigation": "Use two",
            "stride": "Elevation of privilege", "status": "confirmed", "confidence": "high",
            "attack_ids": [], "flows": [1], "boundaries": ["TB1"], "data_types": ["pii"],
            "affected": "All customers", "fix_owner": "The orders team", "base_vector": BASE,
            **changes}


class CheckCase(TempCase):
    """A scanned code and docs folder, a checklist, and helpers to write findings of group 1."""

    target = None

    def setUp(self):
        super().setUp()
        self.addCleanup(signal.signal, signal.SIGINT, signal.getsignal(signal.SIGINT))
        self.code, self.docs, self.out = (self.temp / name for name in ("code", "docs", "out"))
        self.code.mkdir()
        self.docs.mkdir()
        self.write_sources()
        with contextlib.redirect_stderr(io.StringIO()):
            scan.run(SimpleNamespace(code=[str(self.code)], docs=[str(self.docs)],
                                     out=str(self.out)))
        target = self.target or make_target()
        (self.out / "target.json").write_text(json.dumps(target))
        (self.out / "model.json").write_text(json.dumps(make_model(target["parts"][0]["id"])))
        (self.out / "entries.json").write_text(json.dumps(make_entries()))
        checklist.run(SimpleNamespace(out=str(self.out)))
        (self.out / "findings").mkdir()
        (self.out / "answers.json").write_text(json.dumps(make_answers()))

    def write_sources(self):
        (self.code / "app.py").write_text(APP)
        (self.code / "notes.md").write_text("The order is checked.\n")
        (self.code / ".env").write_text("A=1\n")
        (self.docs / "design.md").write_text("# Design\nOrders are stored in a database.\n")
        (self.docs / "diagram.png").write_bytes(b"\x89PNG\0\0")

    def group(self, number=1):
        return json.loads((self.out / f"groups/{number:02}.json").read_text(encoding="ascii"))

    def findings(self, number=1):
        """Return right findings: each attack is not applicable."""
        group = self.group(number)
        return {"format_version": 1, "group": number, "threats": [], "results": [
            {"attack_id": attack["id"], "part": "+".join(group["parts"]),
             "result": "not applicable", "reason": "There is no such feature",
             "searched": ["app.py"]}
            for attack in group["attacks"]]}

    def write(self, data, number=1, cover=True):
        """Write findings. With cover, results that do not name their entries name E1."""
        path = self.out / f"findings/{number:02}.json"
        with contextlib.suppress(Exception):  # some tests write what is broken
            whole = {attack["id"] for attack in self.group(number)["attacks"]
                     if attack.get("per_entry")}
            for result in data["results"] if cover else ():
                if len(result.get("threat_keys", [])) > 1:  # then each threat has its own
                    for item in data["threats"]:
                        if item["key"] in result["threat_keys"]:
                            item.setdefault("evidence", result["evidence"])
                if result["attack_id"] in whole and result["result"] == "mitigated":
                    result.setdefault("entries_clear", ["E1"])
                if result["attack_id"] in whole and result["result"] == "threat" and not (
                        {"entries_clear", "entries_affected"} & set(result)):
                    result["entries_affected"] = ["E1"]
                    for item in data["threats"]:
                        if item["key"] in result["threat_keys"]:
                            item.setdefault("entries", ["E1"])
        path.write_bytes(data if isinstance(data, bytes) else json.dumps(data).encode())

    def check(self, number=1, **changes):
        options = {"code": [str(self.code)], "docs": [str(self.docs)], "out": str(self.out),
                   "group": number, "all": number is None, **changes}
        return check.run(SimpleNamespace(**options))

    def fails(self, data=None, number=1, status=1, **changes):
        """Return the message of a check that does not pass."""
        if data is not None:
            self.write(data, number or 1)
        with self.assertRaises(safefiles.Stop) as caught:
            self.check(number, **changes)
        self.assertEqual(status, caught.exception.code)
        return str(caught.exception)

    def passes(self, data=None, number=1):
        if data is not None:
            self.write(data, number or 1)
        self.assertTrue(self.check(number).startswith("Passed: CK1 to CK"))

    def assert_problem(self, data, *expected):
        """Assert that these, as (rule, part of the message), are all the problems."""
        message = self.fails(data)
        lines = message.split("\n  ")[2:]
        self.assertEqual(len(expected), len(lines), message)
        for (rule, text), line in zip(expected, lines):
            self.assertIn(f": {rule}: ", line)
            self.assertIn(text, line)
        return message

    def one(self, **result):
        """Return right findings, with the first result changed."""
        data = self.findings()
        if result.get("result", "not applicable") != "not applicable":
            del data["results"][0]["searched"]
        data["results"][0].update(result)
        return data

    def threatened(self, result=None, **changes):
        """Return findings with one confirmed threat for the first attack."""
        data = self.one(**{"result": "threat", "threat_keys": ["shared-login"],
                           "evidence": [cite()], **(result or {})})
        data["threats"] = [threat(attack_ids=[data["results"][0]["attack_id"]], **changes)]
        return data


class SchemaTest(CheckCase):
    """CK1."""

    def test_right_findings_pass(self):
        self.passes(self.findings())
        self.passes(self.threatened())

    def test_wrong_shape(self):
        cases = [(lambda d: d.pop("threats"), "'threats' is missing"),
                 (lambda d: d.update(format_version=2), "expected 1"),
                 (lambda d: d.update(score=9.1), "unknown field: score"),
                 (lambda d: d.update(count=1), "unknown field: count"),
                 (lambda d: d["results"][0].update(id="ORD-1"), "unknown field: id"),
                 (lambda d: d["threats"][0].update(id="ORD-1"), "unknown field: id"),
                 (lambda d: d["threats"][0].update(severity="High"), "unknown field: severity"),
                 (lambda d: d["threats"][0].pop("title"), "'title' is missing"),
                 (lambda d: d["threats"][0].update(title=""), "minLength"),
                 (lambda d: d["threats"][0].update(title="x" * 201), "longer than 200"),
                 (lambda d: d["results"][0].update(reason="x" * 2001), "longer than 2000"),
                 (lambda d: d["results"][0].update(evidence=[cite()] * 11), "more than 10"),
                 (lambda d: d.update(results=d["results"] * 3), "more than 16"),
                 (lambda d: d.update(results=[]), "minItems"),
                 (lambda d: d["results"][0].update(result="fine"), "use one of threat, mitigated"),
                 (lambda d: d["threats"][0].pop("status"),
                  "'status' is missing: use one of confirmed, needs confirmation, design-level"),
                 (lambda d: d["threats"][0].update(stride="Spying"), "use one of Spoofing"),
                 (lambda d: d["threats"][0].update(flows=[0]), "minimum"),
                 (lambda d: d["threats"][0].update(boundaries=["TB0"]), "pattern")]
        for change, message in cases:
            with self.subTest(message):
                data = self.threatened()
                change(data)
                found = self.fails(data)
                self.assertIn("findings/01.json: ", found)
                self.assertIn(": CK1: ", found)
                self.assertIn(message, found)
                self.assertNotIn("CK2", found)

    def test_hostile_files_give_a_message(self):
        deep = b'{"format_version": ' + b"[" * 100000
        nested = b'{"results": [{"result": ' + b"[" * 900 + b"]" * 900 + b"}]}"
        cases = {"Expecting value": b"", "utf-8": b"\xff\xfe{}",
                 "larger than": b" " * (1 << 20) + b"1",
                 "recursion": deep, "same key twice": b'{"a": 1, "a": 2}',
                 "too long": b'{"group": ' + b"9" * 100 + b"}", "not finite": b'{"group": NaN}',
                 "expected object": b"[]", "CK1": nested}
        for message, content in cases.items():
            with self.subTest(message):
                self.assertIn(message, self.fails(content))

    def test_what_is_not_a_regular_file(self):
        path = self.out / "findings/01.json"
        (self.temp / "right.json").write_text(json.dumps(self.findings()))
        os.symlink(self.temp / "right.json", path)
        self.assertIn("CK1: it cannot be read", self.fails())
        path.unlink()
        path.mkdir()
        self.assertIn("CK1: it cannot be read", self.fails())
        path.rmdir()
        if hasattr(os, "mkfifo"):
            os.mkfifo(path)
            self.assertIn("CK1: it cannot be read", self.fails())

    def test_names_and_texts_are_not_printed(self):
        data = self.one(reason=7)
        data["results"][0]["attack_id"] = FAKE_AWS_KEY
        data["results"][0][FAKE_AWS_KEY] = 1
        data["results"][0]["x\x1b[2J"] = 1
        message = self.fails(data)
        self.assertNotIn(FAKE_AWS_KEY, message)
        self.assertNotIn("\x1b", message)


class ResultsTest(CheckCase):
    """CK2."""

    def test_each_attack_has_one_result(self):
        data = self.findings()
        first = data["results"][0]["attack_id"]
        self.passes(data)
        self.assert_problem({**data, "results": data["results"][1:]},
                            ("CK2", f"no result for {first} and part orders"))
        self.assert_problem({**data, "results": data["results"] + data["results"][:1]},
                            ("CK2", f"more than one result for {first}"))
        extra = {**data["results"][0], "attack_id": "ZZZ-01"}
        self.assert_problem({**data, "results": [*data["results"], extra]},
                            ("CK2", "this attack is not in this group"))
        self.assert_problem(self.one(part="billing"), ("CK2", "Its part is orders"),
                            ("CK2", "no result for"))
        self.assert_problem({**data, "group": 2}, ("CK2", "group must be 1"))

    def test_threat_names_only_attacks_of_the_group(self):
        data = self.threatened()
        data["threats"][0]["attack_ids"].append("ZZZ-01")
        self.assert_problem(data, ("CK2", "attack_ids names an attack that is not in this group"))

    def test_not_done_is_not_wrong(self):
        message = self.fails()
        self.assertIn("Not done yet, with no findings/NN.json: 1 of 1 group(s): 1", message)
        self.assertNotIn("problem", message)
        total = self.group()["groups"]
        self.write(self.findings())
        message = self.fails(number=None)
        self.assertIn(f"{total - 1} of {total} group(s): 2, 3,", message)
        self.assertNotIn("problem", message)
        for number in range(2, total + 1):
            self.write(self.findings(number), number)
        self.passes(number=None)

    def test_files_without_a_group(self):
        total = self.group()["groups"]
        for number in range(1, total + 1):
            self.write(self.findings(number), number)
        (self.out / "findings/.DS_Store").write_text("x")
        self.passes(number=None)
        (self.out / f"findings/{total + 1}.json").write_text("{}")
        (self.out / "findings/a\x1b.json").write_text("{}")
        message = self.fails(number=None)
        self.assertIn("2 problem(s) found", message)
        self.assertIn(f"findings/{total + 1}.json: file: CK2: no group has this name", message)
        self.assertNotIn("\x1b", message)

    def test_groups_must_be_those_of_the_target(self):
        self.write(self.findings())
        path = self.out / "groups/01.json"
        content = path.read_bytes()
        path.write_bytes(content + b" ")
        self.assertIn("is not usable", self.fails())
        path.unlink()
        self.assertIn("groups/01.json is not there", self.fails())
        path.write_bytes(content)
        (self.out / "groups/note").write_text("x")
        self.assertIn("does not belong to the checklist", self.fails())
        (self.out / "groups/note").unlink()
        (self.out / "target.json").write_text(json.dumps(make_target(part("billing"))))
        self.assertIn("is for another target.json", self.fails())

    def test_wrong_options(self):
        self.write(self.findings())
        total = self.group()["groups"]
        for number in (0, -1, total + 1, 10**30):
            self.assertIn(f"there is no group {number}", self.fails(number=number, status=2))
        for changes in ({"code": []}, {"docs": []}, {"code": [str(self.code)] * 2}):
            self.assertIn("It had 1 --code and 1 --docs", self.fails(status=2, **changes))
        self.assertIn("not a folder that can be opened",
                      self.fails(status=2, code=[str(self.temp / "none")]))

    def test_files_json_must_be_usable(self):
        self.write(self.findings())
        path = self.out / "files.json"
        content = path.read_bytes()
        for wrong in (b"", b"[" * 100000, b'{"format_version": 1}', content[:-9]):
            path.write_bytes(wrong)
            self.assertIn("files.json is not usable", self.fails())
        path.unlink()
        self.assertIn("files.json in the --out folder cannot be read", self.fails())


class ReasonTest(CheckCase):
    """CK3."""

    def test_reasons(self):
        for kind in ("not applicable", "not assessed", "mitigated"):
            evidence = [cite()] if kind == "mitigated" else []
            with self.subTest(kind):
                self.passes(self.one(result=kind, reason="Because", evidence=evidence))
                for reason, also in (("", []), (" \u200b ", [("CK12", "invisible character")])):
                    self.assert_problem(self.one(result=kind, reason=reason, evidence=evidence),
                                        *also, ("CK3", "needs a reason"))
                data = self.one(result=kind, evidence=evidence)
                del data["results"][0]["reason"]
                self.assert_problem(data, ("CK3", "needs a reason"))

    def test_informational(self):
        good = {"result": "informational", "owner": "The provider", "assumption": "It logs"}
        self.passes(self.one(**good))
        for field in ("owner", "assumption"):
            self.assert_problem(self.one(**{**good, field: " "}), ("CK3", f"needs an {field}"))


class EvidenceTest(CheckCase):
    """CK4 and CK5."""

    def result(self, *evidence):
        return self.one(evidence=list(evidence))

    def test_right_evidence(self):
        self.passes(self.result(
            cite(), cite(start=5, end=6, quote="def read(order):return   db.get( order )"),
            cite(start=7, end=7, quote='PASSWORD = "[SECRET:assigned-secret]"'),
            {"source": "docs1", "path": "design.md", "section": "Design",
             "quote": "stored in a database"},
            {"source": "docs1", "path": "design.md", "start": 2, "end": 2, "quote": "Orders are"},
            {"source": "docs1", "path": "diagram.png", "section": "page 1", "quote": "Orders"}))

    def test_path_and_lines_must_be_listed(self):
        cases = {"not in files.json": [cite("no.py"), cite("App.py"), cite("../code/app.py"),
                                       cite(str(self.code / "app.py")), cite(source="code2"),
                                       cite(source="docs1")],
                 "the scan skipped this file (secret-file)": [cite(".env", 1, 1, "A=123")],
                 "the file has only 7 line(s)": [cite(end=8), cite(start=9, end=9)],
                 "lines need a start": [cite(start=6, end=5),
                                        {k: v for k, v in cite().items() if k != "end"},
                                        {k: v for k, v in cite().items() if k != "start"}],
                 "it needs a start and end line": [
                     {"source": "code1", "path": "app.py", "section": "x", "quote": QUOTE},
                     {"source": "docs1", "path": "design.md", "quote": QUOTE}],
                 "this file has no lines": [cite("diagram.png", 1, 1, "Orders", "docs1")]}
        for message, items in cases.items():
            for item in items:
                with self.subTest(message, item=item):
                    self.assert_problem(self.result(item), ("CK4", message))

    def test_quote_must_match_the_lines(self):
        cases = {"not in the cited part": [cite(start=5, end=5), cite(quote="db.got(order)"),
                                           cite(quote="Return db.get(order)"),
                                           cite(start=7, end=7,
                                                quote=f'PASSWORD = "{FAKE_PASSWORD}"'),
                                           {"source": "docs1", "path": "design.md",
                                            "section": "x", "quote": "kept in a file"}],
                 "a quote has at least 5 characters, not counting": [
                     cite(quote="db.g"), cite(quote="d b . g  ")]}
        for message, items in cases.items():
            for item in items:
                with self.subTest(message, item=item):
                    also = ([("CK12", "holds a secret")]
                            if FAKE_PASSWORD in item["quote"] else [])
                    found = self.assert_problem(self.result(item), *also, ("CK5", message))
                    self.assertNotIn(item["quote"], found)
                    self.assertNotIn(FAKE_PASSWORD, found)
        self.passes(self.result(cite(quote="db.ge")))
        self.assert_problem(self.result(cite(quote="x" * 201)),
                            ("CK1", "201 characters, longer than 200"))

    def test_changed_files(self):
        data = self.result(cite())
        path = self.code / "app.py"
        for content in (APP + "\n", APP.replace("db.get", "db.put"), ""):
            path.write_text(content)
            self.assert_problem(data, ("CK5", "code1/app.py has changed since the scan"))
        path.unlink()
        self.assert_problem(data, ("CK5", "has changed since the scan"))
        path.write_text(APP)
        self.passes(data)

    @needs_unix
    def test_never_follows_what_replaced_a_file(self):
        data, path = self.result(cite()), self.code / "app.py"
        outside = self.temp / "outside.py"
        outside.write_text(APP)
        path.unlink()
        for make in (lambda: path.symlink_to(outside), lambda: os.mkfifo(path), path.mkdir):
            make()
            self.assert_problem(data, ("CK5", "cannot be read"))
            path.rmdir() if path.is_dir() and not path.is_symlink() else path.unlink()

    def test_hostile_paths_in_files_json(self):
        listed = self.out / "files.json"
        files = json.loads(listed.read_text())
        record = next(item for item in files["files"] if item["path"] == "app.py")
        (self.temp / "app.py").write_text(APP)
        for path in ("../app.py", str(self.temp / "app.py"), "a\0b", "./app.py", "x" * 1000,
                     "app.py/x", "no/app.py"):
            with self.subTest(path[:20]):
                record["path"] = path
                listed.write_text(json.dumps(files))
                message = self.fails(self.result(cite(path)))
                self.assertIn(": CK5: ", message)
        record.update(path="app.py", size=-5)
        listed.write_text(json.dumps(files))
        self.assertIn("files.json is not usable", self.fails(self.result(cite())))

    def test_name_that_differs_on_disk(self):
        listed = self.out / "files.json"
        files = json.loads(listed.read_text())
        next(item for item in files["files"] if item["path"] == "app.py")["path_changed"] = True
        listed.write_text(json.dumps(files))
        self.assert_problem(self.result(cite()), ("CK5", "has another name on disk"))

    def test_each_file_is_read_once_in_a_group(self):
        (self.out / "entries.json").unlink()  # it cites another file
        data = self.findings()
        for result in data["results"]:
            result["evidence"] = [cite(), cite(start=5, end=6)]
        self.write(data)
        data2 = self.findings(2)
        data2["results"][0]["evidence"] = [cite()]
        self.write(data2, 2)
        with mock.patch.object(check, "read_listed", wraps=check.read_listed) as read:
            self.fails(number=None)
        self.assertEqual(2, read.call_count)

    def test_lines_are_counted_as_the_scan_does(self):
        content = "one\r\ntwo\rthree\nfour words"
        (self.code / "ends.py").write_bytes(content.encode())
        with contextlib.redirect_stderr(io.StringIO()):
            scan.run(SimpleNamespace(code=[str(self.code)], docs=[str(self.docs)],
                                     out=str(self.temp / "again")))
        (self.out / "files.json").write_bytes((self.temp / "again/files.json").read_bytes())
        self.passes(self.result(cite("ends.py", 4, 4, "four words"),
                                cite("ends.py", 2, 3, "twothree")))


class CommentTest(CheckCase):
    """CK6."""

    def write_sources(self):
        super().write_sources()
        (self.code / "requirements.txt").write_text("flask==1.0\n")
        (self.code / "hello.txt").write_text("authorization is checked\n")
        (self.docs / "gateway.yaml").write_text("require: login\n")

    def test_mitigated_needs_code(self):
        def mitigated(*evidence):
            return self.one(result="mitigated", reason="Checked", evidence=list(evidence))

        self.passes(mitigated(cite()))
        self.passes(mitigated(cite(start=3, end=6)))
        self.passes(mitigated(cite("requirements.txt", 1, 1, "flask==1.0")))
        comment = cite(start=3, end=3, quote="authorization is checked")
        self.passes(mitigated(comment, cite()))
        self.passes(mitigated(cite(start=3, end=6, quote="upstream /* not a comment")))
        # A quote from a comment does not count, though the cited lines also hold code.
        self.assert_problem(mitigated(cite(start=3, end=6, quote="authorization is checked")),
                            ("CK6", "a mitigated result"))
        for evidence in ([], [comment], [cite("notes.md", 1, 1, "order is checked")],
                         [cite("hello.txt", 1, 1, "is checked")],
                         [cite("design.md", 2, 2, "Orders are", "docs1")],
                         [cite("gateway.yaml", 1, 1, "require: login", "docs1")]):
            with self.subTest(evidence=evidence):
                self.assert_problem(mitigated(*evidence), ("CK6", "a mitigated result"))
        self.assert_problem(mitigated(cite(quote="nothing here")), ("CK5", "quote"),
                            ("CK6", "a mitigated result"))

    def test_confirmed_threat_needs_code(self):
        comment = cite(start=3, end=3, quote="authorization is checked")
        self.passes(self.threatened())
        self.assert_problem(self.threatened({"evidence": [comment]}),
                            ("CK6", "a confirmed threat"))
        for status in ("needs confirmation", "design-level"):
            self.passes(self.threatened({"evidence": [comment]}, status=status))

    def test_a_long_line_is_scanned_once(self):
        long = "/**/" * 250_000
        started = time.process_time()
        self.assertEqual("01", code_lines([long, long + "x"], "a.js"))
        self.assertLess(time.process_time() - started, 20)

    def test_comment_styles(self):
        cases = {
            "a.py": (["# x", "  #!y", "", "x = 1  # z", "/* z */", "// z"], "000111"),
            "Dockerfile": (["# x", "RUN a"], "01"),
            "a.java": (["// x", "/*", " * y", "*/", "/* z */ call();", "call(); // z", "# x",
                        "/* a */ /* b */", "*/ x", "/* c", "d */ go();"], "00001110101"),
            "a.js": (["s = '/*';", "code();"], "11"),
            "a.php": (["#[Route]", "# x", "// y"], "100"),
            "a.sql": (["-- x", "/* y */", "select 1;"], "001"),
            "a.ps1": (["<#", "x", "#>", "# y", "go"], "00001"),
            "a.html": (["<!-- x", "y -->", "<p>"], "001"),
            "a.tf": (["# x", "// y", "a = 1"], "001"),
            "a.properties": (["! x", "a=1"], "01"),
            "a.ini": (["; x", "a=1"], "01"),
            "a.unknown": (["# x", "// y", "", "/* z */", "a = 1 # x"], "00001"),
            "Makefile": (["# x", "a: # y"], "01")}
        for name, (lines, expected) in cases.items():
            with self.subTest(name):
                self.assertEqual(expected, code_lines(lines, name))


# File name, a comment that says a control exists, and a line of real code, for each family.
FAMILIES = [
    ("a.py", "# authorization checked", "check(user)  # authorization checked", "check(user)"),
    ("a.rb", "=begin\nauthorization checked\n=end", "check(user) # authorization checked",
     "check(user)"),
    ("a.sh", "# authorization checked", "check_user \"$1\" # authorization checked",
     "check_user \"$1\""),
    ("a.c", "/* authorization checked */", "check(user); // authorization checked",
     "check(user);"),
    ("a.java", "/**\n * authorization checked\n */", "/* authorization checked */ check(user);",
     "check(user);"),
    ("a.cs", "\ufeff/*\n authorization checked\n*/", "check(user); /* authorization checked */",
     "check(user);"),
    ("a.js", "\u200b// authorization checked", "check(user); // authorization checked",
     "check(user);"),
    ("a.tsx", "{/* authorization checked */}", "check(user); // authorization checked",
     "check(user);"),
    ("a.go", "// authorization checked", "check(user) /* authorization checked */", "check(user)"),
    ("a.rs", "// authorization checked", "check::<'a>(user); // it's authorization checked",
     "check::<'a>(user);"),
    ("a.php", "#authorization checked", "check($user); #authorization checked", "check($user);"),
    ("b.blade.php", "{{-- authorization checked --}}",
     "@can('view') <!-- authorization checked -->", "@can('view')"),
    ("a.tf", "# authorization checked", "auth = \"iam\" # authorization checked",
     "auth = \"iam\""),
    ("a.sql", "-- authorization checked", "grant select; -- authorization checked",
     "grant select;"),
    ("a.ps1", "<#\nauthorization checked\n#>", "Test-User $u # authorization checked",
     "Test-User $u"),
    ("a.xml", "<!--\nauthorization checked\n-->", "<auth/> <!-- authorization checked -->",
     "<auth/>"),
    ("a.vue", "<!-- authorization checked -->", "check(user); // authorization checked",
     "check(user);"),
    ("a.css", "/* authorization checked */", "a { b: c } /* authorization checked */",
     "a { b: c }"),
    ("a.lua", "--[[\nauthorization checked\n]]", "check(user) -- authorization checked",
     "check(user)"),
    ("tsconfig.json", "// authorization checked", "\"strict\": true // authorization checked",
     "\"strict\": true"),
    ("a.toml", "# authorization checked", "auth = true # authorization checked", "auth = true"),
    ("nginx.conf", "# authorization checked", "auth_request /a; # authorization checked",
     "auth_request /a;"),
    ("Dockerfile.prod", "# authorization checked", "USER app", "USER app"),
    ("api.dockerfile", "# authorization checked", "USER app", "USER app"),
    ("Makefile", "# authorization checked", "CFLAGS += -fPIE # authorization checked",
     "CFLAGS += -fPIE"),
    ("Jenkinsfile", "/* authorization checked */", "input 'approve' // authorization checked",
     "input 'approve'"),
    ("build.gradle", "// authorization checked", "signing { sign x } // authorization checked",
     "signing { sign x }"),
    ("app.cfg", "; authorization checked", "auth = required", "auth = required"),
    ("web.config", "<!-- authorization checked -->", "<deny users=\"?\" />",
     "<deny users=\"?\" />"),
    ("a.scala", "// authorization checked", "check(user) // authorization checked",
     "check(user)"),
    ("a.proto", "// authorization checked", "string token = 1; // authorization checked",
     "string token = 1;"),
    ("a.graphql", "# authorization checked", "a: Int @auth # authorization checked",
     "a: Int @auth"),
    ("a.bicep", "// authorization checked", "httpsOnly: true // authorization checked",
     "httpsOnly: true"),
    ("CMakeLists.txt", "#[[\nauthorization checked\n]]",
     "add_compile_options(-fPIE) # authorization checked", "add_compile_options(-fPIE)"),
    ("requirements.txt", "# authorization checked", "flask==1.0  # authorization checked",
     "flask==1.0"),
    ("other.zzz", "# authorization checked", "require authorization", "require authorization"),
]
PROSE = ("README", "LICENSE", "CHANGELOG", "README.txt", "NOTES.org", "a.mdx", "log.csv",
         "a.rst", "LICENSE-MIT", "README.html")


class FamilyTest(CheckCase):
    """CK6 for each family of languages: the comment does not count, and the code does."""

    def write_sources(self):
        super().write_sources()
        for name, comment, code, _ in FAMILIES:
            (self.code / name).write_text(f"{comment}\n{code}\n", encoding="utf-8")
        for name in PROSE:
            (self.code / name).write_text("authorization checked\n")

    def mitigated(self, *evidence):
        return self.one(result="mitigated", reason="Checked", evidence=list(evidence))

    def test_comment_and_code_of_each_family(self):
        for name, comment, _, quote in FAMILIES:
            last = comment.count("\n") + 2
            with self.subTest(name):
                self.assert_problem(
                    self.mitigated(cite(name, 1, last, "authorization checked")),
                    ("CK6", "a mitigated result"))
                self.passes(self.mitigated(cite(name, last, last, quote)))

    def test_whole_comment_and_one_character_of_code(self):
        # line 2 of a.py is: check(user)  # authorization checked
        for quote in ("# authorization checkedc", ") # authorization checked"):
            self.assert_problem(self.mitigated(cite("a.py", 1, 2, quote)),
                                ("CK6", "fewer than 5 characters of the quote"))

    def test_unknown_type_says_why(self):
        message = self.assert_problem(
            self.mitigated(cite("other.zzz", 1, 1, "authorization checked")),
            ("CK6", "comments of this file type are not known"))
        self.assertIn("cite another line", message)

    def test_prose_is_not_code_for_ck6_and_ck7(self):
        for name in PROSE:
            with self.subTest(name):
                evidence = [cite(name, 1, 1, "authorization checked")]
                self.assert_problem(self.mitigated(*evidence), ("CK6", "it is prose"))
                data = self.threatened({"evidence": evidence}, status="needs confirmation")
                self.assert_problem(data, ("CK7", "must list in searched"))

    def test_names_that_are_code(self):
        for name in ("license.py", "history.ts", "changes.yaml", "todo.go", "CMakeLists.txt"):
            self.assertFalse(comments.is_prose(name, False), name)
        self.assertFalse(comments.is_prose("requirements-dev.txt", True))
        self.assertTrue(comments.is_prose("requirements-notes.txt", False))


class ScannerTest(TempCase):
    def test_marks_inside_strings_do_not_hide_later_code(self):
        cases = {
            "a.js": ["s = `", "/* not a comment", "`;", "return u.ok;"],
            "b.js": ["a = '/*'; b = \"//\";", "return u.ok;"],
            "c.js": ["u = s.replace(/\\/*$/, '');", "return u.ok;"],
            "a.py": ["x = \"\"\"", "# data", "\"\"\"", "y = '#'; ok()"],
            "a.cs": ["p = @\"C:\\\"; q = @\"", "/* data", "\";", "return u.ok;"],
            "a.go": ["s := `", "/* data", "`", "return u.ok"],
            "a.sh": ["echo \"", "# data", "\"", "echo ${#x} a#b \\\"; run_check"],
            "a.yaml": ["a: don't # x", "url: http://h/#frag"],
            "a.sql": ["select '--', '/*';", "grant x;"],
        }
        for name, lines in cases.items():
            with self.subTest(name):
                masked = comments.mask(lines, name)
                self.assertEqual(lines[-1], masked[-1])
        for name in ("a.js", "a.py", "a.cs", "a.go", "a.sh", "a.sql"):
            self.assertEqual(cases[name][1], comments.mask(cases[name], name)[1])

    def test_python_docstrings(self):
        lines = ['"""Module."""', "def f():  # x", '    """', "    checked", '    """',
                 "    g(", '        """sql""")', "class A:", '    r"""checked"""']
        self.assertEqual("010001111", code_lines(lines, "a.py"))

    def test_invisible_characters_do_not_count(self):
        self.assertEqual("abc", comments.squeeze("\ufeff a\u200bb \u2060c\xad"))

    def test_hostile_lines_take_linear_time(self):
        size = 200_000
        hostile = {"a.js": ['"' + '\\"' * size, "'\\" * size, "/*" * size, "*/" * size,
                            "`" + "\\`" * size, "/**/" * size, "'\"`" * size],
                   "a.py": ['"""' + "\\" * size, "'" + "\\'" * size, '"' * size],
                   "a.rs": ["'" * size, "'\\" * size], "a.cs": ['@"' * size],
                   "a.ps1": ["<#" * size, "`" * size], "a.zzz": [" " * size + "x"],
                   "a.sh": ["\\" * size + "#" * size], "a.lua": ["--[[" * size]}
        started = time.process_time()
        for name, lines in hostile.items():
            for line in lines:
                self.assertEqual(1, len(comments.mask([line], name)))
                self.assertEqual(len(line), len(comments.mask([line, line], name)[1]))
        self.assertLess(time.process_time() - started, 30)

    def test_a_quote_that_is_often_in_comments_is_found_in_linear_time(self):
        text = check.prepare("x=1 # " + "a" * 900_000 + "\nok(aaaaaaa)\n", "a.py")
        started = time.process_time()
        for _ in range(20):
            self.assertEqual((True, True), check.find_quote(text, "aaaaaaa", 0, 2))
            self.assertEqual((True, False), check.find_quote(text, "aaaaaaa", 0, 1))
        self.assertLess(time.process_time() - started, 30)


class FileTypeTest(CheckCase):
    """The type in files.json decides how a file can be cited: R15-3, R15-4."""

    def write_sources(self):
        super().write_sources()
        (self.code / "plan.pdf").write_bytes(b"%PDF-1.4\n" + b"x" * 3_000_000)
        (self.code / "CMakeLists.txt").write_text("add_compile_options(-fstack-protector)\n")
        (self.code / "long.py").write_text("value = 1\n" * 300)

    pdf = {"source": "code1", "path": "plan.pdf", "section": "page 2", "quote": "invented"}

    def test_document_in_a_code_folder(self):
        self.passes(self.one(evidence=[self.pdf]))
        for change, message in (({"section": None}, "it needs a section"),
                                ({"section": " \u200b"}, "the section is blank"),
                                ({"start": 1, "end": 1}, "Give only a section")):
            changed = {**self.pdf, **change}
            item = {key: value for key, value in changed.items() if value is not None}
            also = ([("CK12", "invisible character")]
                    if "\u200b" in item.get("section", "") else [])
            found = self.assert_problem(self.one(evidence=[item]), *also, ("CK4", message))
            self.assertNotIn("start and end line", found)
        found = self.assert_problem(
            self.one(result="mitigated", evidence=[self.pdf]),
            ("CK6", "evidence[0]: a PDF, Office, or image file is never code or config"))
        self.assertNotIn(": CK4: ", found)

    def test_messages_say_how_to_correct(self):
        skipped = cite(".env", 1, 1, "A=123")
        self.assert_problem(self.one(evidence=[skipped]), ("CK4", "name it in searched"))
        item = {key: value for key, value in self.pdf.items() if key != "section"}
        self.assert_problem(self.one(evidence=[item]), ("CK4", "section, which can name a page"))

    def test_target_evidence_for_a_document_in_a_code_folder(self):
        fact = {"basis": "documented", "evidence": [self.pdf]}
        self.assertEqual([], list(target.evidence_problems(fact)))
        fact["evidence"] = [{"source": "code1", "path": "app.py", "section": "x", "quote": QUOTE}]
        self.assertEqual(1, len(list(target.evidence_problems(fact))))

    def test_invisible_characters_keep_the_line_numbers(self):
        text = check.prepare("a = 1\r\u200b\nb = 22222\n", "a.py")
        self.assertEqual((True, True), check.find_quote(text, "b=22222", 2, 3))

    def test_cmake_is_code(self):
        item = cite("CMakeLists.txt", 1, 1, "-fstack-protector")
        self.passes(self.one(result="mitigated", evidence=[item]))

    def test_one_citation_covers_at_most_100_lines(self):
        self.passes(self.one(evidence=[cite("long.py", 1, 100, "value = 1")]))
        self.assert_problem(self.one(evidence=[cite("long.py", 1, 101, "value = 1")]),
                            ("CK4", "cite at most 100 lines"))

    def test_uncompared_quotes_are_named(self):
        self.write(self.one(evidence=[cite(), self.pdf]))
        message = self.check()
        self.assertIn("1 quote(s) were not compared", message)
        self.assertIn("findings/01.json: results[0] (", message)
        self.assertIn("evidence[1]", message)
        self.assertNotIn("invented", message)
        self.write(self.one(evidence=[self.pdf] * 10))
        message = self.check()
        self.assertIn("10 quote(s) were not compared", message)
        self.assertEqual(5, message.count("findings/01.json"))
        self.write(self.findings())
        self.assertNotIn("not compared", self.check())

    def test_changed_or_missing_document(self):
        data, path = self.one(evidence=[self.pdf]), self.code / "plan.pdf"
        content = path.read_bytes()
        for wrong in (content[:-1], content[:-1] + b"y", content + b"y"):
            path.write_bytes(wrong)
            self.assert_problem(data, ("CK5", "code1/plan.pdf has changed since the scan"))
        path.unlink()
        self.assert_problem(data, ("CK5", "has changed since the scan"))
        path.write_bytes(content)
        self.passes(data)

    def test_document_is_hashed_in_pieces_once(self):
        self.write(self.one(evidence=[self.pdf] * 10))
        sizes = []
        real = check.open_listed

        @contextlib.contextmanager
        def spy(root, path):
            with real(root, path) as stream:
                read = stream.read
                yield SimpleNamespace(read=lambda size: sizes.append(size) or read(size))

        with mock.patch.object(check, "open_listed", spy):
            self.check()
        self.assertGreater(len(sizes), 2)
        self.assertLessEqual(max(sizes), 1024 * 1024)
        self.assertLess(sum(sizes), 5 * 1024 * 1024)

    def test_type_must_fit_the_name(self):
        listed = self.out / "files.json"
        files = json.loads(listed.read_text())
        next(item for item in files["files"] if item["path"] == "app.py")["type"] = "document"
        listed.write_text(json.dumps(files))
        item = {"source": "code1", "path": "app.py", "section": "x", "quote": "invented"}
        self.assert_problem(self.one(evidence=[item]), ("CK4", "does not fit its name"))


class MemoryTest(CheckCase):
    def write_sources(self):
        super().write_sources()
        for name in "abc":
            (self.code / f"{name}.py").write_text(f"ok_{name}()\n")

    def test_one_file_is_held_and_each_is_read_once(self):
        (self.out / "entries.json").unlink()  # it cites another file
        data = self.findings()
        for result in data["results"]:
            result["evidence"] = [cite(f"{name}.py", 1, 1, f"ok_{name}()") for name in "abcab"]
        self.write(data)
        held = []
        real = check.Sources.load

        def load(sources, record):
            held.append(len(sources.read))
            return real(sources, record)

        with mock.patch.object(check.Sources, "load", load):
            self.check()
        self.assertEqual([0, 0, 0], held)


class SafeguardTest(CheckCase):
    """R15-7."""

    def write_sources(self):
        super().write_sources()
        # Only a rule for some files, such as *.ini, labels this value.
        (self.code / "a.py").write_text("password = hunter2zz9q\n")

    def test_rules_for_some_files_do_not_apply_to_others(self):
        self.passes(self.one(evidence=[cite("a.py", 1, 1, "password = hunter2zz9q")]))

    def test_target_changed_during_the_check(self):
        self.write(self.findings())
        real = check.check_groups

        def changing(*args):
            (self.out / "target.json").write_text(
                json.dumps(make_target(part("billing"))))
            return real(*args)

        with mock.patch.object(check, "check_groups", changing):
            self.assertIn("target.json has changed during this run", self.fails())


class ThreatAttacksTest(CheckCase):
    """R15-5."""

    def test_attack_ids_are_those_of_the_results(self):
        data = self.threatened()
        first, second = (data["results"][n]["attack_id"] for n in (0, 1))
        expected = ("CK2", f"exactly the attacks whose threat results have this key: {first}")
        data["threats"][0]["attack_ids"] = [second]
        self.assert_problem(data, expected)
        data["threats"][0]["attack_ids"] = [first, second]
        self.assert_problem(data, expected)
        data["results"][1].update(result="threat", threat_keys=["shared-login"],
                                  evidence=[cite()])
        self.passes(data)
        data["threats"][0]["attack_ids"] = [second, first]
        self.passes(data)
        data["threats"][0]["attack_ids"] = [first]
        self.assert_problem(data, ("CK2", "have this key:"))


class SearchedTest(CheckCase):
    """CK7."""

    def test_threat_without_code_evidence_says_where_it_looked(self):
        docs = cite("design.md", 2, 2, "Orders are", "docs1")
        for evidence in ([], [docs]):
            status = {"status": "needs confirmation"}
            self.passes(self.threatened({"evidence": evidence, "searched": ["gateway/"]}, **status))
            for searched in ({}, {"searched": []}, {"searched": [" "]}):
                with self.subTest(searched=searched, evidence=evidence):
                    data = self.threatened({"evidence": evidence, **searched}, **status)
                    self.assert_problem(data, ("CK7", "must list in searched"))
        self.passes(self.threatened())
        self.passes(self.one(result="not applicable"))


class ReferenceTest(CheckCase):
    """Threat keys (CK8) and base vectors (CK11)."""

    def test_keys(self):
        self.assert_problem(self.threatened({"threat_keys": []}), ("CK8", "needs a threat key"),
                            ("CK8", "no result uses"), ("CK6", "confirmed"))
        data = self.threatened({"threat_keys": ["shared-login", "other"]}, evidence=[cite()])
        self.assert_problem(data, ("CK8", "no threat has the key other"))
        data = self.threatened()
        data["results"][1]["threat_keys"] = ["shared-login"]
        self.assert_problem(data, ("CK8", "only a threat result"))
        data = self.threatened()
        data["threats"] *= 2
        self.assert_problem(data, ("CK8", "used by another threat"))
        data = self.threatened()
        data["threats"].append(threat(key="unused", status="design-level",
                                      attack_ids=data["threats"][0]["attack_ids"]))
        self.assert_problem(data, ("CK8", "no result uses this threat"))

    def test_base_vectors(self):
        self.passes(self.threatened())
        cases = {BASE + "/MSI:S": "only the base", BASE + "/E:X": "only the base",
                 BASE + "/CR:H": "only the base", BASE[:-5]: "has no SA",
                 BASE + "/SA:N": "more than once", "AV:N": "must start with",
                 BASE + "/ZZ:1": "not a CVSS v4.0 metric", "": "must start with",
                 BASE.replace("AV:N", "AV:Z"): "AV must be one of"}
        for vector, message in cases.items():
            with self.subTest(vector):
                self.assert_problem(self.threatened(base_vector=vector), ("CK11", message))


class PairTest(CheckCase):
    target = make_target(part("orders", services=3), part("billing", services=3), level=3,
                         connections=[("billing", "orders")])

    def test_part_of_a_group_about_two_parts(self):
        number = next(n for n in range(1, self.group()["groups"] + 1)
                      if len(self.group(n)["parts"]) == 2)
        data = self.findings(number)
        self.assertEqual("orders+billing", data["results"][0]["part"])
        self.passes(data, number)
        for wrong in ("orders", "billing", "billing+orders"):
            data["results"][0]["part"] = wrong
            self.assertIn("Its part is orders+billing", self.fails(data, number))


class OutputTest(CheckCase):
    def test_count_and_limit(self):
        data = self.findings()
        for result in data["results"]:
            result["evidence"] = [cite(quote="absent text")] * 10
        message = self.fails(data)
        total = 10 * len(data["results"])
        self.assertIn(f"{total} problem(s) found. At most 20 are shown:", message)
        self.assertEqual(20, message.count("findings/01.json"))

    def test_command_line_and_nothing_written(self):
        self.write(self.findings())
        before = {path: path.read_bytes() for path in self.temp.rglob("*") if path.is_file()}
        args = ("check", "--out", self.out, "--code", self.code, "--docs", self.docs)
        result = run_sa(*args, "--group", "1")
        self.assertEqual((0, ""), (result.returncode, result.stderr))
        self.assertIn("Passed", result.stdout)
        result = run_sa(*args, "--all")
        self.assertEqual((1, ""), (result.returncode, result.stdout))
        self.assertIn("Not done yet", result.stderr)
        for wrong in ((), ("--all", "--group", "1"), ("--group", "x"), ("--group", FAKE_AWS_KEY)):
            result = run_sa(*args, *wrong)
            self.assertEqual(2, result.returncode)
            self.assertNotIn(FAKE_AWS_KEY, result.stderr)
            self.assertNotIn("Traceback", result.stderr)
        after = {path: path.read_bytes() for path in self.temp.rglob("*") if path.is_file()}
        self.assertEqual(before, after)

    def test_schema_is_in_the_limits_of_the_validator(self):
        from tests.support import load_script
        validator = load_script("validate-catalog")
        schema = json.loads((ROOT / "schemas/findings.schema.json").read_text())
        validator.usable_schema(schema, "findings")
