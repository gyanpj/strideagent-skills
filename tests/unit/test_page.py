"""Run the script of the report page with node. Users of the plugin never need it."""
import json
import os
import shutil
import subprocess
import unittest

from tests.support import ROOT
from tests.unit.test_report import ReportCase

import render  # isort: skip

NODE = shutil.which("node")


@unittest.skipUnless(NODE, "node is not installed, so the script of the report page is not run")
class PageScriptTest(ReportCase):
    def data(self):
        """Return real data of a report, with all that the page has to show."""
        self.complete()
        for number, attack in enumerate(("DATA-01", "DATA-02", "DATA-04")):
            self.add(attack, key=f"k{number}", title=f"Threat {number}", flows=[1])
        data = self.report()
        low, high, harm = data["threats"]
        low["title"] += " \u202e"  # the checks refuse it, but the page must not trust them
        low.update(level="Low", temporary_level=True)
        harm.update(level="Critical", people_can_be_harmed=True, needs_safety_review=True)
        high.update(searched=["the gateway"], conditions=["the service runs"])
        high["also_found"] = [{**{name: high[name] for name in (
            "attacker", "description", "impact", "mitigation", "stride", "status", "confidence",
            "affected", "fix_owner", "vector", "attack_ids", "evidence", "searched", "conditions",
            "reasons")}, "title": "A merged finding"}]
        data["informational"] = [{"part": "orders", "attack_id": "NET-09", "title": "No alarm",
                                  "owner": "Provider", "assumption": "Filtered",
                                  "searched": ["the gateway"], "conditions": ["the service runs"]}]
        data["other_results"][0].update(searched=["the gateway"], conditions=["the service runs"])
        data.update(labels=["Partial", "Preliminary"], main_assumptions=1, reasons=[
            {"label": "Partial", "reason": "Not checked: 1 attack"},
            {"label": "Preliminary", "reason": "there is no code"}])
        data["draft"]["attacks"] = ["DATA-01"]
        return data

    def test_the_script(self):
        data = self.data()
        order = [item["id"] for item in sorted(data["threats"], key=render.severity_order)]
        given = self.temp / "page.json"
        given.write_text(json.dumps({"template": str(ROOT / "report/template.html"),
                                     "data": data, "order": order}))
        run = subprocess.run([NODE, "--test", str(ROOT / "tests/unit/page.test.mjs")],
                             env={**os.environ, "PAGE_DATA": str(given)}, capture_output=True,
                             text=True, timeout=110)
        self.assertEqual(0, run.returncode, run.stdout + run.stderr)
