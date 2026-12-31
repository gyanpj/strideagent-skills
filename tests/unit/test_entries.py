"""entries.json: the search for ways in, CK15 and CK16, and the sample of look-alikes."""
import contextlib
import io
import json
import shutil
from types import SimpleNamespace

from tests.support import ROOT, TempCase, entry, make_entries, make_model, make_target
from tests.unit.test_check import cite, threat
from tests.unit.test_next import NextCase
from tests.unit.test_report import ReportCase

import check  # isort: skip
import entries  # isort: skip
import scan  # isort: skip

SAMPLE = ROOT / "shared-tests/look-alikes"


class SearchTest(TempCase):
    def hits(self, files):
        """Scan these files, and return (path, line, kind) of each place that is found."""
        code, out = self.temp / "code", self.temp / "out"
        for folder in (code, out):
            shutil.rmtree(folder, ignore_errors=True)
        for name, text in files.items():
            (code / name).parent.mkdir(parents=True, exist_ok=True)
            (code / name).write_text(text)
        return self.search(code, out)

    def search(self, code, out, docs=()):
        with contextlib.redirect_stderr(io.StringIO()):
            scan.run(SimpleNamespace(code=[str(code)], docs=list(docs), out=str(out)))
        (out / "target.json").write_text(json.dumps(make_target()))
        with check.opened_run(SimpleNamespace(code=[str(code)], docs=list(docs),
                                              out=str(out))) as run:
            return [hit[1:] for hit in entries.find_hits(run)]

    def test_each_framework(self):
        cases = {
            "A.java": ("class A {\n@GetMapping(\"/a\")\nObject a() {}\n@KafkaListener(\"t\")\n"
                       "void b() {}\n@Scheduled(cron = \"0\")\nvoid c() {}\n}",
                       [(2, "route"), (4, "consumer"), (6, "job")]),
            "B.java": ("@RequestMapping(\"/b\")\n@RestController\npublic class B {\n"
                       "@RequestMapping(\"/c\")\npublic Object c() {}\n}", [(4, "route")]),
            "flask.py": ('@app.route("/a", methods=["POST"])\ndef a(): pass\n@router.get("/b")\n'
                         "def b(): pass\n", [(1, "route"), (3, "route")]),
            "urls.py": ('path("admin/", admin.site.urls),\npath("a", a),\npath("b/", '
                        'include("b.urls")),\n', [(1, "route"), (2, "route")]),
            "main.go": ('r.HandleFunc("/a", a).Methods("GET")\nr.GET("/b", b)\nx.Get(key)\n',
                        [(1, "route"), (2, "route")]),
            "app.js": ("app.get('/a', a);\nmap.get('b');\nuserRouter.post(\"/c\", c);\n",
                       [(1, "route"), (3, "route")]),
            "tools.py": ('@mcp.tool()\ndef a(): pass\n@tool\ndef b(): pass\n@shared_task\n'
                         "def c(): pass\n", [(1, "tool"), (3, "tool"), (5, "job")]),
            "api.proto": ("service A {\n  rpc Read (R) returns (S);\n}\n", [(2, "route")]),
            "compose.yml": ("web:\n  image: mailhog/mailhog:v1\n", [(2, "admin page")]),
        }
        for name, (text, expected) in cases.items():
            with self.subTest(name):
                self.assertEqual([(name, *item) for item in expected], self.hits({name: text}))

    def test_comments_tests_and_documents_do_not_count(self):
        route = '@app.route("/a")\ndef a(): pass\n'
        self.assertEqual([], self.hits({"a.py": "# " + route, "tests/a.py": route,
                                        "test_b.py": route, "notes.md": route,
                                        "c.test.js": "app.get('/a', a)\n"}))

    def test_look_alikes(self):
        """All twelve routes of the sample are found, so none can be left out by oversight."""
        hits = self.search(SAMPLE / "code", self.temp / "sample", [str(SAMPLE / "docs")])
        lines = (SAMPLE / "code/shop/urls.py").read_text().splitlines()
        routes = [number for number, line in enumerate(lines, 1) if "path(\"" in line]
        self.assertEqual(12, len(routes))
        self.assertEqual([("shop/urls.py", line, "route") for line in routes], hits)
        expected = (SAMPLE / "expected.md").read_text(encoding="utf-8")
        for name in ("unlock", "videos/{number}", "customers", "orders", "admin/", "health"):
            self.assertIn(f"/{name}`", expected)


class EntriesFileTest(NextCase):
    """CK15, and what next asks for."""

    def entries(self, *listed, **more):
        (self.out / "entries.json").write_text(json.dumps({**make_entries(*listed), **more}))

    def test_problems(self):
        cases = {"used before": [entry(), entry(name="other")],
                 "same name and component as E1": [entry(), entry(2, name="get  /ORDERS/1")],
                 "not the id of a component": [entry(component_id="gone")],
                 "say in note why": [entry(login="not needed")],
                 "cite the line": [entry(evidence=[])],
                 "no visible character": [entry(unusual_values="\u200b")]}
        for text, listed in cases.items():
            with self.subTest(text):
                self.entries(*listed)
                self.assertRegex(self.fails(self.findings()), f"entries.json: .*CK15: .*{text}")
        self.entries(entry(login="not needed", note="Public prices"))
        self.passes(self.findings())

    def test_evidence_is_checked(self):
        self.entries(entry(evidence=[cite(quote="no such text")]))
        self.assertIn("entries.json: ", self.fails(self.findings()))
        self.assertIn("CK5", self.fails(self.findings()))

    def test_next_asks_for_what_is_missing_first(self):
        (self.out / "entries.json").unlink()
        self.assertIn("First write entries.json", self.next())
        (self.code / "routes.py").write_text('@app.route("/a")\ndef a(): pass\n')
        self.rescan()
        self.entries()
        text = self.next()
        self.assertIn("routes.py, line 1: route", text)
        self.assertNotIn("Group 1 of", text)
        self.entries(not_entries=[{"source": "code1", "path": "routes.py", "line": 1,
                                   "reason": "Only an example"}])
        self.assertIn("Group 1 of", self.next())
        self.entries(entry(evidence=[cite("routes.py", 1, 2, '@app.route("/a")')]))
        self.assertIn("Group 1 of", self.next())

    def test_one_entry_cannot_hide_two_routes(self):
        (self.code / "routes.py").write_text('@app.route("/a")\ndef a(): pass\n' * 2)
        self.rescan()
        self.entries(entry(evidence=[cite("routes.py", 1, 4, '@app.route("/a")')]))
        self.assertIn("routes.py, line 3: route", self.next())


class CoverageTest(ReportCase):
    """CK16: a result names every entry of its part, and each missing check has a threat."""

    def whole(self):
        """Return (group, attack) of the first attack that is asked for every entry."""
        for number in range(1, self.group()["groups"] + 1):
            for attack in self.group(number)["attacks"]:
                if attack.get("per_entry"):
                    return number, attack["id"]
        raise AssertionError("no such attack")

    def result(self, **fields):
        number, name = self.whole()
        data = self.findings(number)
        for result in data["results"]:
            if result["attack_id"] == name:
                result.pop("searched")
                result.update({"result": "threat", "threat_keys": ["shared-login"],
                               "evidence": [cite()], **fields})
        data["threats"] = [threat(attack_ids=[name], entries=["E1"])]
        self.write(data, number, cover=False)
        return number

    def test_every_entry_is_named(self):
        (self.out / "entries.json").write_text(json.dumps(make_entries(entry(), entry(2))))
        for fields, text in (({}, "Missing: E1, E2"),
                             ({"entries_affected": ["E1"]}, "Missing: E2"),
                             ({"entries_affected": ["E1", "E2"], "entries_clear": ["E2"]},
                              "E2 is in entries_affected and in entries_clear"),
                             ({"entries_affected": ["E1", "E2", "E9"]}, "E9 is no entry"),
                             # What a result and its threat say must fit (R27-6).
                             ({"entries_affected": ["E1", "E2"]}, "E2 is affected, but no"),
                             ({"entries_affected": ["E2"], "entries_clear": ["E1"]},
                              "entries names E1, but"),
                             ({"entries_affected": [], "entries_clear": ["E1", "E2"]},
                              "needs at least one entry")):
            with self.subTest(text):
                self.assertRegex(self.fails(number=self.result(**fields)), f"CK16: .*{text}")
        self.passes(number=self.result(entries_affected=["E1"], entries_clear=["E2"]))

    def test_a_missing_check_needs_a_threat(self):
        for field, value in entries.WEAK:
            with self.subTest(field):
                self.complete()
                (self.out / "entries.json").write_text(json.dumps(make_entries(
                    entry(**{field: value}))))
                self.assertIn(f"E1: CK16: {field} is {value}", self.all_fails())
                self.add("DATA-02", entries=["E1"])
                self.assertIn("Passed", self.check(None))
        (self.out / "entries.json").write_text(json.dumps(make_entries(entry(login="unknown"))))
        self.complete()
        self.assertIn("1 entry point with a check that is not known",
                      " ".join(item["reason"] for item in self.report()["reasons"]))

    def test_a_threat_names_only_known_entries(self):
        self.assertIn("entries names what", self.fails(self.threatened(entries=["E7"])))

    def test_several_threats_of_a_result_need_their_own_evidence(self):
        data = self.findings()
        name = data["results"][0]["attack_id"]
        data["results"][0].update(result="threat", threat_keys=["one", "two"], evidence=[cite()])
        data["threats"] = [threat(key=key, attack_ids=[name]) for key in ("one", "two")]
        self.write(data, cover=False)
        self.assertIn("Give two evidence of its own", self.fails())
        for item, quote in zip(data["threats"], ("return db.get(order)", "no such text")):
            item["evidence"] = [cite(quote=quote)]
        self.write(data, cover=False)
        self.assertRegex(self.fails(), r"threats\[1\][^\n]*CK5: evidence\[0\]")


class NoListTest(ReportCase):
    def test_a_report_without_the_list_is_partial(self):
        self.complete()
        self.assertEqual(["Complete"], self.report()["labels"])
        (self.out / "entries.json").unlink()
        data = self.report()
        self.assertEqual(["Partial"], data["labels"])
        self.assertIn("no list of the entry points", data["reasons"][0]["reason"])
        self.assertEqual(make_model()["components"][1]["id"], "api")
