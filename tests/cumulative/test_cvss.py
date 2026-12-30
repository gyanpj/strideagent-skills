"""Cycle 12: the installed calculator gives official scores, and only with the right tables."""
import json
import os
import subprocess
import sys
from pathlib import Path

from tests.support import (
    ROOT,
    TempCase,
    fact,
    make_target,
    needs_unix,
    run_sa,
    run_script,
)

CODE = """
import sys
sys.path.insert(0, sys.argv[1])
import cvss, safefiles
try:
    for vector in sys.argv[2:]:
        value, cell = cvss.score(cvss.parse(vector))
        print(vector, cell, value)
except safefiles.Stop as stop:
    sys.exit(str(stop))
"""


@needs_unix
class InstalledCalculatorTest(TempCase):
    def setUp(self):
        super().setUp()
        result = run_script("dev-install", env={**os.environ, "TMPDIR": str(self.temp)})
        self.assertEqual(0, result.returncode, result.stderr)
        self.skill = Path(result.stdout.splitlines()[-1]) / "skills/strideagent"

    def scores(self, *vectors):
        return subprocess.run([sys.executable, "-B", "-c", CODE, str(self.skill / "scripts"),
                               *vectors], cwd=self.temp, capture_output=True, text=True, timeout=60)

    def test_official_scores_and_license(self):
        text = (ROOT / "shared-tests/cvss/cvss-v4-vectors.txt").read_text(encoding="ascii")
        lines = text.splitlines()[::4000]
        result = self.scores(*(line.split(" ")[0] for line in lines))
        self.assertEqual((0, ""), (result.returncode, result.stderr))
        self.assertEqual(lines, result.stdout.splitlines())
        notice = (self.skill / "assets/NOTICE").read_text(encoding="utf-8")
        for part in ("Copyright (c) 2023 FIRST.ORG, Inc., Red Hat, and contributors",
                     "c5b0d409ae9f57c44264c6ce5f27d89298e1d32a", "BSD-2-Clause",
                     "OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE."):
            self.assertIn(part, notice)

    def test_requirement_for_the_data_of_a_target(self):
        """The installed checklist accepts the target, and the calculator scores its attacks."""
        out = self.temp / "out"
        out.mkdir()
        target = make_target()
        target["data_types"] += [{"id": name, "name": f"The {name} data", "kind": kind, **fact()}
                                 for name, kind in (("card", "cardholder"), ("other", "unknown"),
                                                    ("docs", "public"))]
        (out / "target.json").write_text(json.dumps(target))
        result = run_sa("checklist", "--out", out, script=self.skill / "scripts/sa.py")
        self.assertEqual((0, ""), (result.returncode, result.stderr))
        code = """
import json, sys
sys.path.insert(0, sys.argv[1])
import cvss, scan, target
with scan.open_chosen("out", sys.argv[2]) as results:
    kinds = {item["id"]: item["kind"] for item in target.load_target(results)[0]["data_types"]}
with open(sys.argv[2] + "/groups/01.json") as stream:
    attack = json.load(stream)["attacks"][0]
base = cvss.parse(attack["severity"]["vector"])
found = []
for names in (["pii"], ["docs"], ["other"], ["docs", "other"], ["card", "other"]):
    affected = [kinds[name] for name in names]
    metrics, assumed, unknown = cvss.with_requirement(base, affected)
    found.append([*cvss.requirement(affected), metrics["CR"], cvss.score(metrics)[0]])
print(json.dumps([attack["id"], cvss.level_of(attack["severity"]), found]))
"""
        result = subprocess.run([sys.executable, "-B", "-c", code, str(self.skill / "scripts"),
                                 str(out)], cwd=self.temp, capture_output=True, text=True,
                                timeout=60)
        self.assertEqual((0, ""), (result.returncode, result.stderr))
        attack, level, (basic, public, unknown, mixed, card) = json.loads(result.stdout)
        # DATA-01 is unsure, so its temporary level counts, not the High of its vector.
        self.assertEqual(("DATA-01", "Low"), (attack, level))
        self.assertEqual(["M", False, [], "M"], basic[:4])
        self.assertEqual(["L", False, [], "L"], public[:4])
        self.assertEqual(["H", True, ["unknown"], "H"], unknown[:4])
        self.assertEqual(["H", True, ["unknown"], "H"], mixed[:4])
        self.assertEqual(["H", False, ["unknown"], "H"], card[:4])
        # It reads confidential data, so data that nobody can name never lowers its score.
        self.assertLessEqual(public[4], basic[4])  # CVSS scores this vector the same for L and M
        self.assertLess(basic[4], unknown[4])
        self.assertEqual({unknown[4]}, {mixed[4], card[4]})

    def test_damaged_or_changed_tables_give_no_score(self):
        path = self.skill / "assets/rules/cvss.json"
        content = path.read_bytes()
        data = json.loads(content)
        data["scores"][0]["score"] = 9.9
        vector = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"
        for damaged in (None, b"", content[:-9], content + b" ", json.dumps(data).encode()):
            path.unlink() if damaged is None else path.write_bytes(damaged)
            result = self.scores(vector)
            self.assertEqual((1, ""), (result.returncode, result.stdout))
            self.assertIn("assets/rules/cvss.json is missing or not usable", result.stderr)
            self.assertNotIn("Traceback", result.stderr)
        path.write_bytes(content)
        self.assertEqual(f"{vector} 000200 9.3\n", self.scores(vector).stdout)
