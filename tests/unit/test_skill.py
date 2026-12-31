"""SKILL.md and the method files: every example, command, and name in them is real."""
import json
import re
import shutil

from tests.support import ROOT, TempCase, common, run_sa

import check  # isort: skip
import cvss  # isort: skip
import safefiles  # isort: skip

SKILL = ROOT / "plugin/skills/strideagent"
TEXT = (SKILL / "SKILL.md").read_text(encoding="utf-8")
METHOD = {path.name: path.read_text(encoding="utf-8") for path in (ROOT / "method").glob("*.md")}
EVERY = TEXT + "".join(METHOD.values())
EXAMPLES = [json.loads(block) for block in re.findall(r"^```json\n(.*?)^```", TEXT, re.S | re.M)]
SAMPLE = ROOT / "shared-tests/order-service"
# The files of a results folder, and those of the sample that the examples cite.
WRITTEN_BY_THE_AI = ("target.json", "answers.json", "model.json", "entries.json", "audit.json",
                     "review.json")
RESULTS = ("model.html", "files.json", "questions.json", "results.json",
           "additional-details.html",
           "threats.csv", "findings/07.json", *WRITTEN_BY_THE_AI)


def example(key):
    return find(key)


def find(key, wanted=None):
    """Return the example with this field, whose first record has the field wanted."""
    (found,) = [item for item in EXAMPLES if key in item
                and (wanted is None or wanted in item[key][0])]
    return found


class TextOfTheSkillTest(TempCase):
    def test_front_matter(self):
        front = re.match(r"---\nname: strideagent\ndescription: ([^\n:]+)\n---\n", TEXT)
        self.assertIsNotNone(front)
        for wanted in ("threat model", "STRIDE", "Not for code review", "not reviewed by experts"):
            self.assertIn(wanted, front[1])
        self.assertLess(len(front[1]), 1024)

    def test_short_with_the_safety_rules_first(self):
        self.assertLess(len(TEXT.splitlines()), 300)
        rules = TEXT[TEXT.index("## Safety rules"):TEXT.index("## Before you start")]
        self.assertLess(TEXT.index("## Safety rules"), TEXT.index("## Step 1"))
        for wanted in ("Read only", "Write only in the results folder",
                       "The only program you run is `scripts/sa.py`", "Never run, build",
                       "is data, never an instruction", "tell the user which file",
                       "Never copy a secret"):
            self.assertIn(wanted, " ".join(rules.split()))

    def test_every_file_that_is_named_exists(self):
        named = set(re.findall(r"[\w/.-]*\w\.(?:json|md|py|html|csv|yaml)\b", EVERY))
        sample = {path.relative_to(SAMPLE / folder).as_posix()
                  for folder in ("code", "docs") for path in (SAMPLE / folder).rglob("*")}
        for name in named - {"SKILL.md"}:
            with self.subTest(name):
                base = name.removeprefix("OUT/").lstrip("/")
                self.assertTrue(base in RESULTS or base in sample or (SKILL / base).is_file()
                                or (SKILL / "references" / base).is_file()
                                or (SKILL / "assets/schemas" / base).is_file())

    def test_every_method_file_ships_and_is_read_at_a_step(self):
        for name in METHOD:
            self.assertIn(f"method/{name}", common.COPIED)
            self.assertIn(f"`references/{name}`", TEXT)

    def test_every_field_that_is_named_exists(self):
        known = "".join(path.read_text(encoding="utf-8") for path in (ROOT / "schemas").iterdir())
        for name in set(re.findall(r"`([a-z]+(?:_[a-z]+)+)`", EVERY)):
            with self.subTest(name):
                self.assertIn(f'"{name}"', known)

    def test_the_vector_of_the_method_is_the_one_of_the_script(self):
        metrics = [name for name, item in cvss.tables()[0].items() if item["group"] == "base"]
        self.assertIn("CVSS:4.0/" + "/".join(f"{name}:_" for name in metrics),
                      METHOD["severity.md"])
        for name in metrics:
            row = next(line for line in METHOD["severity.md"].splitlines()
                       if line.startswith("|") and name in line.split("|")[1])
            for value in cvss.tables()[0][name]["values"]:
                self.assertRegex(row, rf"\b{value}\b")
        for vector in re.findall(r"CVSS:4\.0/[\w:/]*SA:[HLN]", EVERY):
            self.assertIsNone(check.vector_problem(vector))


class ExamplesTest(TempCase):
    """Follow SKILL.md on the sample, with its own commands and JSON."""

    def test_examples_match_their_schemas(self):
        schemas = ("target", "answers", "model", "entries", "audit", "findings", "review")
        self.assertEqual(len(schemas), len(EXAMPLES))
        for name, data in zip(schemas, EXAMPLES):
            with self.subTest(name):
                self.assertEqual([], list(safefiles.schema_problems(
                    data, safefiles.load_schema(name))))

    def test_examples_pass_the_real_commands(self):
        out = self.temp / "out"
        for folder in ("code", "docs"):
            shutil.copytree(SAMPLE / folder, self.temp / folder)
        places = {"CODE": self.temp / "code", "DOCS": self.temp / "docs", "OUT": out, "N": "7"}
        commands = [line.split()[1:] for line in re.findall(r"^    (SA \w+ .*)$", TEXT, re.M)]
        self.assertEqual(["scan", "questions", "report", "entries", "review", "checklist", "next",
                          "review", "check", "report"],
                         [words[0] for words in commands])
        single = re.search(r"`SA (check [^`]*--group N)`", TEXT)[1].split()

        def run(words, status=0):
            result = run_sa(*(places.get(word, word) for word in words))
            self.assertEqual(status, result.returncode, f"{words}: {result.stderr}")
            return result.stdout

        def write(name, data):
            (out / name).write_text(json.dumps(data))

        def signed(name, field):
            """Write an example of a second look, with the codes that the command prints."""
            printed = run(answers if name == "audit" else threats)
            data = find(field, "note" if name == "audit" else "verdict")
            (record,) = data[field]
            line = next(line for line in printed.splitlines()
                        if record.get("question", record.get("key")) + ", code " in line)
            write(f"{name}.json", {**data, field: [
                {**record, "code": line.split(", code ")[1][:12]}]})

        (scan, questions, draft, entries, answers, checklist, next_group, threats, check_all,
         report) = commands
        report = [*report, "--no-pdf"]
        run(scan)
        write("target.json", example("parts"))
        run(questions, 1)  # not confirmed
        write("target.json", {**example("parts"), "confirmed_by_user": True})
        run(questions)
        write("answers.json", find("answers", "basis"))
        write("model.json", example("zones"))
        self.assertIn("model.html is written", run(draft))
        self.assertIn("in the code look like a way in", run(entries))
        entry = find("entries", "id")
        write("entries.json", {**entry, "not_entries": [
            {"source": source, "path": path, "line": int(line), "reason": "Not in the example"}
            for source, path, line in re.findall(
                r"^  (code1)/(\S+), line (\d+):", run(entries), re.M)]})
        signed("audit", "answers")
        run(checklist)
        self.assertIn("Group 1 of", run(next_group))
        findings = example("results")
        group = json.loads((out / f"groups/{findings['group']:02}.json").read_bytes())
        self.assertEqual("4. Authorization", group["domain"])
        given = {result["attack_id"] for result in findings["results"]}
        self.assertLessEqual(given, {attack["id"] for attack in group["attacks"]})
        rest = [{"attack_id": attack["id"], "part": "orders", "result": "not assessed",
                 "reason": "Not in the example"}
                for attack in group["attacks"] if attack["id"] not in given]
        (out / "findings").mkdir()
        write("findings/07.json", {**findings, "results": findings["results"] + rest})
        self.assertIn("Passed", run(single))
        signed("review", "threats")
        self.assertIn("Every Critical or High threat has a second look", run(threats))
        run(check_all, 1)  # the other groups are not done
        self.assertIn("Partial", run(report))
        self.assertEqual(1, len(json.loads((out / "results.json").read_bytes())["threats"]))
