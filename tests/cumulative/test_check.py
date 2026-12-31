"""Cycle 15: the installed plugin runs scan, questions, checklist, and check on a project."""
import csv
import io
import json
import os
from pathlib import Path

from tests.support import (
    FAKE_AWS_KEY,
    TempCase,
    entry,
    make_answers,
    make_entries,
    make_model,
    make_target,
    needs_unix,
    part,
    run_sa,
    run_script,
)

SERVICE = f"""import database

KEY = "{FAKE_AWS_KEY}"


def read_order(order_id):
    # the gateway checks who is asking
    return database.get(order_id)
"""


# Text that must come out of the report as text. CK12 refuses links and text directions before.
HOSTILE = """=x </script><img src=x onerror=alert(1)> "q" 'a' <!-- &lt;"""


def hostile(record, *fields):
    """Return the record with the hostile text in these fields."""
    return {**record, **{field: HOSTILE for field in fields}}


@needs_unix
class InstalledCheckTest(TempCase):
    def setUp(self):
        super().setUp()
        result = run_script("dev-install", env={**os.environ, "TMPDIR": str(self.temp)})
        self.assertEqual(0, result.returncode, result.stderr)
        self.script = Path(result.stdout.splitlines()[-1]) / "skills/strideagent/scripts/sa.py"
        self.code, self.docs, self.out = (self.temp / name for name in ("code", "docs", "out"))
        (self.code / "api").mkdir(parents=True)
        self.docs.mkdir()
        (self.code / "api/orders.py").write_bytes(SERVICE.replace("\n", "\r\n").encode())
        (self.docs / "design.md").write_text("# Access\nEach customer sees only their orders.\n")

    def sa(self, *args, status=0):
        result = run_sa(*args, script=self.script, cwd=self.temp)
        self.assertEqual(status, result.returncode, result.stdout + result.stderr)
        self.assertNotIn("Traceback", result.stderr)
        self.assertNotIn(FAKE_AWS_KEY, result.stdout + result.stderr)
        return result.stdout + result.stderr

    def check(self, *which, status=0):
        return self.sa("check", "--out", self.out, "--code", self.code, "--docs", self.docs,
                       *which, status=status)

    def entries(self):
        return make_entries(entry(evidence=[{
            "source": "code1", "path": "api/orders.py", "start": 6, "end": 8,
            "quote": "def read_order(order_id):"}]))

    def findings(self, group):
        cite = {"source": "code1", "path": "api/orders.py", "start": 6, "end": 8,
                "quote": "def read_order(order_id):"}
        results = [{"attack_id": attack["id"], "part": group["parts"][0],
                    "result": "not assessed", "reason": "No file answers this"}
                   for attack in group["attacks"]]
        threats = []
        if group["group"] == 1:
            results[0].update(result="threat", threat_keys=["open-orders"], evidence=[
                cite, {"source": "docs1", "path": "design.md", "section": "Access",
                       "quote": "Each customer sees only their orders."}])
            results[1].update(result="mitigated", evidence=[
                {**cite, "start": 3, "end": 3, "quote": 'KEY = "[SECRET:aws-key]"'}])
            threats.append({
                "component": "api", "gaps": [], "key": "open-orders", "attacker": "A customer",
                "title": "Any order can be read",
                "description": "The owner is not compared", "impact": "Orders are read",
                "mitigation": "Compare the owner", "stride": "Information disclosure",
                "status": "confirmed", "confidence": "high",
                "attack_ids": [results[0]["attack_id"]], "flows": [], "boundaries": [],
                "data_types": ["pii"], "affected": "All customers", "fix_owner": "Orders team",
                "base_vector": "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N"})
        return {"format_version": 1, "group": group["group"], "results": results,
                "threats": threats}

    def test_from_scan_to_check(self):
        self.sa("scan", "--code", self.code, "--docs", self.docs, "--out", self.out)
        target = make_target(part("orders", ["web-api"], ["Linux"]))
        (self.out / "target.json").write_text(json.dumps(target))
        (self.out / "model.json").write_text(json.dumps(make_model()))
        self.sa("questions", "--out", self.out)
        self.sa("checklist", "--out", self.out)
        (self.out / "answers.json").write_text(json.dumps(make_answers()))
        groups = [json.loads(path.read_text()) for path in sorted((self.out / "groups").iterdir())]
        self.assertIn(f"{len(groups)} of {len(groups)} group(s)", self.check("--all", status=1))
        (self.out / "findings").mkdir()
        for group in groups:
            path = self.out / f"findings/{group['group']:02}.json"
            path.write_text(json.dumps(self.findings(group)))
        before = {path: path.read_bytes() for path in self.temp.rglob("*") if path.is_file()}
        self.assertIn(f"for {len(groups)} group(s)", self.check("--all"))
        self.assertIn("for 1 group(s)", self.check("--group", "1"))
        self.assertEqual(before, {path: path.read_bytes() for path in self.temp.rglob("*")
                                  if path.is_file()})
        # The code changes after the scan: the evidence is no longer accepted.
        (self.code / "api/orders.py").write_text(SERVICE)
        message = self.check("--group", "1", status=1)
        self.assertIn("api/orders.py has changed since the scan", message)
        self.assertIn("Scan again", message)
        self.check("--group", "2")  # it cites nothing
        self.sa("questions", "--out", self.out)
        self.sa("checklist", "--out", self.out)

    def test_from_scan_to_results_twice(self):
        outputs = []
        for name in ("first", "second"):
            self.out = self.temp / name
            self.sa("scan", "--code", self.code, "--docs", self.docs, "--out", self.out)
            target = make_target(part("orders", ["web-api"], ["Linux"]))
            (self.out / "target.json").write_text(json.dumps(target))
            (self.out / "model.json").write_text(json.dumps(make_model()))
            self.sa("questions", "--out", self.out)
            self.sa("checklist", "--out", self.out)
            (self.out / "findings").mkdir()
            (self.out / "answers.json").write_text(json.dumps(make_answers()))
            (self.out / "entries.json").write_text(json.dumps(self.entries()))
            report = ("report", "--out", self.out, "--code", self.code, "--docs", self.docs,
                      "--details", "--no-pdf")
            self.assertIn("Label: Partial", self.sa(*report))  # no group has findings yet
            for path in sorted((self.out / "groups").iterdir()):
                group = json.loads(path.read_text())
                (self.out / f"findings/{path.name}").write_text(json.dumps(self.findings(group)))
            self.check("--all")
            self.assertIn("1 threat:", self.sa(*report))
            outputs.append(self.written())
            self.sa(*report)  # again, with the earlier files there
            outputs.append(self.written())
        self.assertEqual(1, len(set(outputs)))
        results, page, table = outputs[0]
        self.assertIn(b'"ORD-1"', page)
        self.assertIn(b'"ORD-1"', table)
        self.assertNotIn(FAKE_AWS_KEY.encode(), page + table)
        data = json.loads(results)
        self.assertEqual(["ORD-1"], [threat["id"] for threat in data["threats"]])
        self.assertNotIn(FAKE_AWS_KEY.encode(), results)

    def written(self):
        return tuple((self.out / name).read_bytes()
                     for name in ("results.json", "additional-details.html", "threats.csv"))

    def test_hostile_text_stays_text_in_the_report(self):
        (self.code / "<img src=x onerror=a>.env").write_text("A=1\n")
        self.sa("scan", "--code", self.code, "--docs", self.docs, "--out", self.out)
        target = make_target(part("orders", ["web-api"], ["Linux"]))
        target["level_reason"]["text"] = HOSTILE
        (self.out / "target.json").write_text(json.dumps(target))
        model = make_model(ai_model=HOSTILE, missing_artifacts=[HOSTILE])
        model["zones"] = [hostile(item, "name") for item in model["zones"]]
        model["components"] = [hostile(item, "name") for item in model["components"]]
        model["flows"] = [hostile(item, "use_case", "protocol", "port", "authentication",
                                  "authorization") for item in model["flows"]]
        model["boundaries"] = [{**hostile(item, "name"), "controls": [HOSTILE]}
                               for item in model["boundaries"]]
        model["public_key_use"] = [hostile(item, "use", "algorithm")
                                   for item in model["public_key_use"]]
        (self.out / "model.json").write_text(json.dumps(model))
        self.sa("questions", "--out", self.out)
        self.sa("checklist", "--out", self.out)
        answers = make_answers({"question": "CORE-02", "answer": HOSTILE, "basis": "confirmed"},
                               {"question": "CORE-80", "dropped": HOSTILE})
        (self.out / "answers.json").write_text(json.dumps(answers))
        (self.out / "findings").mkdir()
        for path in sorted((self.out / "groups").iterdir()):
            data = self.findings(json.loads(path.read_text()))
            for result in data["results"]:
                result.update(reason=HOSTILE, searched=[HOSTILE], conditions=[HOSTILE])
                if result["result"] == "not assessed" and data["group"] == 1:
                    result.update(result="informational", owner=HOSTILE, assumption=HOSTILE)
            data["threats"] = [hostile(item, "title", "attacker", "description", "impact",
                                       "mitigation", "affected", "fix_owner",
                                       "other_party_action") for item in data["threats"]]
            (self.out / f"findings/{path.name}").write_text(json.dumps(data))
        (self.out / "entries.json").write_text(json.dumps({"format_version": 1, "entries": [
            hostile(item, "name", "unusual_values") for item in self.entries()["entries"]]}))
        report = ("report", "--out", self.out, "--code", self.code, "--docs", self.docs,
                  "--details", "--no-pdf")
        self.assertNotIn("onerror", self.sa(*report))
        results, page, table = self.written()
        self.assertNotIn(b"<img", page)
        self.assertEqual(2, page.count(b"</script>"))
        block = page.split(b'id="results">')[1].split(b"</script>")[0]
        self.assertNotIn(b"<", block)
        for paper in self.out.glob("*_Report_*.html"):  # these have no script at all
            text = paper.read_text(encoding="utf-8")
            self.assertNotRegex(text, r"<(?!!|/?(?:html|head|meta|title|style|body|h[123]|p|ul|ol|"
                                      r"li|table|colgroup|col|thead|tbody|tr|th|td|br|section|div|svg|"
                                      r"rect|text|line|path|circle)\b)")
            self.assertIn("&lt;img src=x", text)
        self.assertEqual(json.loads(results), json.loads(block))
        rows = list(csv.reader(io.StringIO(table.decode("utf-8-sig"), newline="")))
        self.assertEqual("'" + HOSTILE, rows[1][rows[0].index("Title")])
        # Links and marks that turn the direction of text are refused, and nothing is replaced.
        for text in ("javascript:alert(1)", "abc\u202edef", "[x](y)"):
            data = json.loads((self.out / "findings/01.json").read_text())
            data["threats"][0]["title"] = text
            (self.out / "findings/01.json").write_text(json.dumps(data))
            self.assertIn("CK12", self.sa(*report, status=1))
            self.assertEqual((results, page, table), self.written())
