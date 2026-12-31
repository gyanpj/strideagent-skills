import copy
import hashlib
import json
import os
import shutil
import time
import tracemalloc
from pathlib import Path

from tests.support import (
    ROOT,
    TempCase,
    files_below,
    load_script,
    needs_unix,
    run_script,
)

script = load_script("validate-catalog")
ATTACKS = json.loads((ROOT / "catalog/attacks.json").read_text(encoding="utf-8"))
QUESTIONS = json.loads((ROOT / "catalog/questions.json").read_text(encoding="utf-8"))
COPIES = {f"assets/{path}" for path in (
    "LICENSE", "NOTICE", "catalog/attacks.json", "catalog/questions.json", "rules/prices.json",
    "rules/cvss.json", "schemas/cvss.schema.json", "rules/secrets.json", "rules/skip.json",
    "schemas/archetypes.schema.json",
    "schemas/attacks.schema.json", "schemas/files.schema.json", "schemas/prices.schema.json",
    "schemas/findings.schema.json", "schemas/model.schema.json",
    "schemas/answers.schema.json", "schemas/results.schema.json",
    "schemas/questions.schema.json", "schemas/group.schema.json",
    "schemas/question-list.schema.json", "schemas/target.schema.json",
    "schemas/secrets.schema.json", "schemas/skip.schema.json",
    "schemas/entries.schema.json", "schemas/audit.schema.json", "schemas/review.schema.json",
    "schemas/usage.schema.json", "report/template.html")} | {f"references/{name}" for name in (
    "archetypes.json", "attacks.md", "design-only.md", "entries.md", "questions.md", "review.md",
    "scope.md", "severity.md", "system-model.md")}
NAMES = {"answers", "archetypes", "attacks", "audit", "cvss", "entries", "files", "findings",
         "group", "model",
         "prices", "question-list", "questions", "results", "review", "secrets", "skip",
         "target", "usage"}
SECRET = 'password = "' + 'not-a-real-secret"'  # fake


def small_catalog():
    """Return a valid part of the catalog, so that a test of one record does not check them all."""
    domains, attacks = [], []
    for attack in ATTACKS["attacks"]:
        if domains.count(attack["domain"]) < 2 or attack["domain"].startswith("16."):
            domains.append(attack["domain"])
            attacks.append(attack)
    known = {attack["id"] for attack in attacks}

    def kept(rows):
        return [{**row, "attacks": [name for name in row["attacks"] if name in known]}
                for row in rows]

    data = [{**ATTACKS, "attacks": attacks, "vehicle_safety": kept(ATTACKS["vehicle_safety"][:3])},
            {**QUESTIONS, "questions": kept(QUESTIONS["questions"][:8])}]
    for item in data:
        item["id_digests"] = {key: digest(item[key]) for key in item["id_digests"]}
    return copy.deepcopy(data)


def shrink_catalogs(root):
    """Save time in a test about another file: use small catalogs, equal in both places."""
    for name, data in zip(("attacks", "questions"), small_catalog()):
        for folder in ("catalog", "plugin/skills/strideagent/assets/catalog"):
            (root / folder / f"{name}.json").write_text(json.dumps(data), encoding="utf-8")


def digest(rows):
    text = "\n".join(sorted(row["id"] for row in rows))
    return f"{len(rows)}:{hashlib.sha256(text.encode()).hexdigest()}"


class ValidateCase(TempCase):
    def setUp(self):
        super().setUp()
        self.attacks, self.questions = small_catalog()

    def problems(self):
        for name, data in (("attacks", self.attacks), ("questions", self.questions)):
            (self.temp / f"{name}.json").write_text(json.dumps(data), encoding="utf-8")
        return script.validate(self.temp)[0]

    def assert_only(self, file, record, rule):
        self.assertEqual([(file, record, rule)], [problem[:3] for problem in self.problems()])


class ContentTest(ValidateCase):
    def test_valid(self):
        self.assertEqual([], self.problems())
        self.attacks, self.questions = ATTACKS, QUESTIONS
        self.assertEqual([], self.problems())

    def test_exact_values(self):
        attack = self.attacks["attacks"][0]
        cases = {"domain": "1. data classification", "platform": "Any ", "archetypes": ["web"],
                 "stride": ["spoofing"], "review": "Done", "how_verified": "Guess"}
        for field, value in cases.items():
            with self.subTest(field):
                self.attacks["attacks"][0] = {**attack, field: value}
                (problem,) = self.problems()
                self.assertEqual("allowed values", problem[2])
                self.assertIn(f"attacks[0] (DATA-01).{field}", problem[1])

    def test_shape(self):
        attack = self.attacks["attacks"][0]
        cases = [("attack", "", "minLength"), ("stride", [], "minItems"), ("attack", 7, "type"),
                 ("standards", ["A01", "A01"], "uniqueItems"), ("extra", "x", "unknown field"),
                 ("standards", "A01", "type"), ("attack_techniques", ["T12"], "pattern")]
        for field, value, rule in cases:
            with self.subTest(field=field, rule=rule):
                self.attacks["attacks"][0] = {**attack, field: value}
                self.assertEqual([rule], [problem[2] for problem in self.problems()])

    def test_missing_field_names_record_and_field(self):
        del self.questions["questions"][3]["review"]
        (problem,) = self.problems()
        self.assertEqual(("questions.json", "questions[3] (CORE-04)", "required"), problem[:3])
        self.assertIn("review", problem[3])

    def test_format_version(self):
        for value, rule in ((True, "type"), (2, "const")):
            with self.subTest(value=value):
                self.attacks["format_version"] = value
                self.assert_only("attacks.json", "format_version", rule)

    def test_malformed_ids(self):
        for bad in ("DATA-1", "data-01", "CAND-01", "DATA-01x", "DATA 01"):
            with self.subTest(bad):
                self.attacks["attacks"][1]["id"] = bad
                self.assertIn("pattern", [problem[2] for problem in self.problems()])

    def test_repeated_ids(self):
        self.attacks["attacks"].append(copy.deepcopy(self.attacks["attacks"][0]))
        self.assert_only("attacks.json", "DATA-01", "unique ID")
        self.attacks["attacks"].pop()
        self.questions["questions"].append(copy.deepcopy(self.questions["questions"][0]))
        self.assert_only("questions.json", "CORE-01", "unique ID")

    def test_must_be_answered_fits_the_text(self):
        first, second = self.questions["questions"][:2]
        self.assertEqual([], self.problems())
        for text in ("Assume no stop control", "Assume nothing stops them", "Stopped is assumed"):
            second["if_nobody_knows"] = text
            self.assertEqual([], self.problems())
            second["must_be_answered"] = True
            self.assert_only("questions.json", "CORE-02", "must be answered")
            del second["must_be_answered"]
        second.update(must_be_answered=True, if_nobody_knows="stop: nothing works without it")
        self.assertEqual([], self.problems())
        second["must_be_answered"] = False
        self.assert_only("questions.json", "questions[1] (CORE-02).must_be_answered", "const")
        del second["must_be_answered"], first["must_be_answered"]
        self.assertEqual([], self.problems())  # an older file of someone else, which has no field
        found = list(script.stop_problems(self.questions["questions"], True))
        self.assertEqual([("CORE-01", "must be answered"), ("CORE-02", "must be answered")],
                         [problem[:2] for problem in found])
        self.assertEqual([], list(script.stop_problems([None, {}, {"if_nobody_knows": 1}], True)))

    def test_question_bank_says_which_questions_must_be_answered(self):
        self.assertEqual(["CORE-01"], [item["id"] for item in QUESTIONS["questions"]
                                       if "must_be_answered" in item])

    def test_unknown_references(self):
        self.questions["questions"][0]["attacks"] = ["DATA-99"]
        self.assert_only("questions.json", "CORE-01", "attack reference")
        self.questions["questions"][0]["attacks"] = []
        self.attacks["vehicle_safety"][0]["attacks"] = ["VEH-99"]
        self.assert_only("attacks.json", "H-01", "attack reference")

    def test_missing_domain(self):
        self.attacks["vehicle_safety"] = []
        for question in self.questions["questions"]:
            question["attacks"] = []
        self.attacks["attacks"] = [attack for attack in self.attacks["attacks"]
                                   if attack["domain"] != "9. Network security"]
        (problem,) = self.problems()
        self.assertEqual("all domains", problem[2])
        self.assertIn("9. Network security", problem[3])

    def test_r155_forms(self):
        for text in ("R155", "UN R155", "r155 4.1", "R 155", "UN-R-155", "UN_R155", "UNECE R155",
                     "UN Regulation No. 155", "Regulation 155", "regulation (UN) 155", "R155.",
                     "\uff32\uff11\uff15\uff15", "R156, R155"):
            with self.subTest(text):
                self.attacks["attacks"][0]["standards"] = [text]
                self.assertEqual(["no R155"], [problem[2] for problem in self.problems()])

    def test_r155_lists_and_spacing(self):
        texts = ["UNECE 155", "UN/ECE 155", "UN Regulations 156 and 155",
                 "UN Regulations No. 10, 48 and 155", "UN R 1 5 5", "UN R 1-5-5", "UNECER155",
                 "UN Regulation \u2116 155", "UN\u2011R\u00a0155",
                 "regulation on cyber security 155"]
        self.attacks["attacks"][0]["standards"] = texts
        self.assertEqual(["no R155"] * len(texts), [problem[2] for problem in self.problems()])

    def test_r155_lookalikes_are_allowed(self):
        self.attacks["attacks"][0]["standards"] = ["UN R156", "CWE-155", "T1557", "R1550",
                                                   "Regulation 1551", "T1155", "CIS 1.5.5",
                                                   "UN R156, CWE-155", "Regulation 156, T1557",
                                                   "regulation, CWE-155", "UN R156 and T1557.001",
                                                   "R 2155", "CAPEC-155", "NIST SP 800-155",
                                                   "steps 1, 5, 5"]
        self.assertEqual([], self.problems())

    def test_any_other_155_is_refused(self):
        """Lists have too many forms to recognize, so an unrelated 155 is refused as well."""
        texts = ["UN Regulations 156 plus 155", "UN Regulations 156 as well as 155",
                 "UN Regulations 156, 157, 158, 159, 160, and also the one numbered 155",
                 "155", "error 155", "CWE-79 and 155", "CWE-155 and R155", "UN R 1 5 5", "R1_5_5",
                 "\uff11 \uff15 \uff15", "\u0661\u0665\u0665", "1\u03085\u03085", "1\u20115\u20145",
                 "\u2460\u2464\u2464", "UN R\u00b9\u2075\u2075"]
        self.attacks["attacks"][0]["standards"] = texts
        self.assertEqual(["no R155"] * len(texts), [problem[2] for problem in self.problems()])

    def test_footnote_mark_does_not_hide_the_number(self):
        texts = ["UN R155\u00b9", "UN R155\u00b2", "UN R155\u2460", "UN R155 \u00b9",
                 "UN R155\u00b9\u00b2", "UN Regulation No. 155\u00b9", "UN R155\u2474",
                 "UN R155\u2488", "UN R155\u2081", "\u00b9155", "UN R\u2460\u2464\u2464\u00b9",
                 "\uff11\uff15\uff15\u00b9", "CWE-155 and R155\u00b9"]
        self.attacks["attacks"][0]["standards"] = texts
        self.assertEqual(["no R155"] * len(texts), [problem[2] for problem in self.problems()])
        self.attacks["attacks"][0]["standards"] = [
            "CWE-155\u00b9", "CAPEC-155\u2460", "SP 800-155\u00b2", "CWE-\u00b9\u2075\u2075",
            "T1557\u00b9", "T1557.001\u2460", "UN R156\u00b9", "R1550\u00b9", "R2155\u00b9"]
        self.assertEqual([], self.problems())

    def test_links_and_control_characters(self):
        cases = {"https://a.test": "no web links", "See WWW.a.test": "no web links",
                 "[x](y)": "no web links", "javascript:x": "no web links",
                 "a\nb": "no control characters", "a\x1b[31m": "no control characters",
                 "a\u202eb": "no control characters", "a\u200bb": "no control characters",
                 "a\ud800": "no control characters"}
        for text, rule in cases.items():
            with self.subTest(ascii(text)):
                self.questions["questions"][0]["question"] = text
                self.assert_only("questions.json", "CORE-01.question", rule)

    def test_blank_text(self):
        for text in (" ", "\u00a0", "\u2003\u3000", "\u2800", "\u3164"):
            with self.subTest(ascii(text)):
                self.questions["questions"][0]["question"] = text
                self.assert_only("questions.json", "CORE-01.question", "not blank")

    def test_every_problem_is_reported(self):
        self.attacks["attacks"][0]["review"] = "Done"
        self.attacks["attacks"][1]["platform"] = "None"
        self.questions["questions"][0]["attacks"] = ["DATA-99"]
        self.assertEqual(3, len(self.problems()))


class SeverityTest(ValidateCase):
    BASE = "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N"
    NONE = "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:N/VI:N/VA:N/SC:N/SI:N/SA:N"

    def use(self, **changes):
        self.attacks["attacks"][0]["severity"] = {
            "vector": self.BASE, "reason": "Data can be read", "review": "Draft", "unsure": False,
            **changes}

    def test_accepted_vectors(self):
        for vector, review in ((self.BASE, "Draft"), (self.BASE + "/MSI:S", "Reviewed"),
                               (self.BASE + "/MSA:S", "Draft"),
                               (self.BASE + "/MSI:S/MSA:S", "Draft"),
                               (self.NONE + "/MSI:S", "Draft")):  # harm alone is above 0
            with self.subTest(vector):
                self.use(vector=vector, review=review)
                self.assertEqual([], self.problems())

    def test_refused_vectors_name_the_attack(self):
        swapped = self.BASE.replace("AV:N/AC:L", "AC:L/AV:N")
        cases = {
            "x": "must start with CVSS:4.0/", "CVSS:3.1/AV:N": "must start with",
            self.BASE.replace("/SA:N", ""): "has no SA", swapped: "AV must come before AC",
            self.BASE + "/SA:N": "SA is there more than once",
            self.BASE.replace("AV:N", "AV:Q"): "AV must be one of",
            self.BASE + "/ZZ:1": "is not a CVSS v4.0 metric",
            self.BASE + "/E:X": "value X", self.BASE + "/MSI:X": "value X",
            self.BASE + "/E:A": "not E", self.BASE + "/CR:H": "not CR",
            self.BASE + "/MSI:H": "not MSI", self.BASE + "/MSA:H": "not MSA",
            self.BASE + "/MVI:H": "not MVI", self.BASE + "/S:P": "not S",
            self.NONE: "its score is 0", self.BASE + " ": "must be one of"}
        for vector, message in cases.items():
            with self.subTest(vector):
                self.use(vector=vector)
                (problem,) = self.problems()
                self.assertEqual(("attacks.json", "DATA-01", "vector"), problem[:3])
                self.assertIn(message, problem[3])

    def test_shape_of_a_severity(self):
        good = {"vector": self.BASE, "reason": "x", "review": "Draft", "unsure": True}
        cases = [({**good, "review": "To review"}, "allowed values"),
                 ({**good, "reason": ""}, "minLength"), ({**good, "unsure": "Yes"}, "type"),
                 ({**good, "score": 7.1}, "unknown field"),
                 ({**good, "rating": "High"}, "unknown field"),
                 ({**good, "vector": 7}, "type"), ([], "type")]
        cases += [({key: value for key, value in good.items() if key != name}, "required")
                  for name in good]
        for severity, rule in cases:
            with self.subTest(rule, severity=severity):
                self.attacks["attacks"][0]["severity"] = severity
                (problem,) = self.problems()
                self.assertEqual(rule, problem[2])
                self.assertIn("(DATA-01).severity", problem[1])

    def test_temporary_level(self):
        for level in ("Low", "Informational"):
            self.use(level=level, unsure=True)
            self.assertEqual([], self.problems())
            self.use(level=level, unsure=True, review="Reviewed")
            (problem,) = self.problems()
            self.assertEqual(("attacks.json", "DATA-01", "level"), problem[:3])
        for level in ("Medium", "High", "None", "low", "", None):
            with self.subTest(level=level):
                self.use(level=level, unsure=True)
                (problem,) = self.problems()
                self.assertEqual("allowed values", problem[2])
        self.use(level="Low", unsure=True, vector=self.NONE)  # the vector is still checked
        self.assertEqual(["vector"], [problem[2] for problem in self.problems()])

    def test_a_level_needs_an_unsure_draft(self):
        self.use(level="Low")
        (problem,) = self.problems()
        self.assertEqual(("attacks.json", "DATA-01", "level",
                          "only an unsure draft may have one"), problem)

    def test_only_this_repository_needs_a_level_for_each_unsure_draft(self):
        wanted = ("attacks.json", "DATA-01", "level",
                  "this catalog needs one for each unsure draft")
        self.use(unsure=True)
        self.assertEqual([], self.problems())  # written, and right for a catalog of your own
        self.assertIn(wanted, script.validate(self.temp, complete=True)[0])
        for changes in ({"unsure": True, "level": "Low"}, {"unsure": False},
                        {"unsure": True, "review": "Reviewed"}):
            with self.subTest(changes):
                self.use(**changes)
                self.problems()  # writes the file
                self.assertEqual([], script.validate(self.temp, complete=True)[0])

    def test_only_this_repository_must_have_one_for_each_attack(self):
        del self.attacks["attacks"][0]["severity"]
        self.assertEqual([], self.problems())
        found = script.validate(self.temp, complete=True)[0]
        self.assertEqual([("attacks.json", "DATA-01", "severity",
                           "this catalog needs one for each attack")], found)


class InputTest(ValidateCase):
    def test_unusable_files(self):
        cases = {"missing": None, "Expecting value": b"", "Expecting": b'{"format_version": 1,',
                 "utf-8": b'{"a": "\xff"}', "larger": b" " * (script.MAX_BYTES + 1),
                 "recursion": b"[" * 200000, "same key twice": b'{"a": 1, "a": 2}'}
        path = self.temp / "attacks.json"
        for reason, content in cases.items():
            with self.subTest(reason):
                self.problems()
                if content is None:
                    path.unlink()
                else:
                    path.write_bytes(content)
                result = run_script("validate-catalog", "--catalog", self.temp)
                self.assertEqual(1, result.returncode)
                self.assertNotIn("Traceback", result.stderr)
                self.assertIn("attacks.json: file: readable", result.stderr)
                self.assertIn(reason, result.stderr)
                # The question bank must not add one false report per reference.
                self.assertIn("1 problem(s) found", result.stderr)

    @needs_unix
    def test_not_a_regular_file(self):
        self.problems()
        (self.temp / "attacks.json").unlink()
        os.mkfifo(self.temp / "attacks.json")
        self.assertIn("not a regular file", script.validate(self.temp)[0][0][3])

    def test_wrong_top_level(self):
        for data in ([], None, "text", {}):
            with self.subTest(data=data):
                self.attacks = data
                self.assertTrue(self.problems())

    def test_missing_folder(self):
        result = run_script("validate-catalog", "--catalog", self.temp / "none")
        self.assertEqual(1, result.returncode)
        self.assertIn("2 problem(s) found", result.stderr)

    def test_unreadable_file(self):
        self.problems()
        for name in ("attacks.json", "questions.json"):
            (self.temp / name).chmod(0)
        problems = script.validate(self.temp)[0]
        self.assertEqual(["attacks.json", "questions.json"], [problem[0] for problem in problems])
        for problem in problems:
            self.assertIn("Permission denied", problem[3])

    def test_output_escapes_hostile_text(self):
        self.attacks["attacks"][0]["id"] = "DATA-01\x1b[2J"
        self.problems()
        result = run_script("validate-catalog", "--catalog", self.temp)
        self.assertEqual(1, result.returncode)
        self.assertNotIn("\x1b", result.stderr)


    def test_numbers_are_bounded_and_finite(self):
        path = self.temp / "attacks.json"
        for text in ("9" * 1_600_000, "1." + "1" * 1_000_000, "1e999", "NaN", "Infinity",
                     "-Infinity"):
            with self.subTest(text[:9]):
                self.problems()
                path.write_text(f'{{"format_version": {text}}}')
                start = time.monotonic()
                (problem,) = script.validate(self.temp)[0]
                self.assertLess(time.monotonic() - start, 2)
                self.assertIn("too long or not finite", problem[3])

    def test_problems_and_long_ids_use_bounded_memory(self):
        self.attacks["attacks"][0].update(id="A" * 32000, standards=[0] * 5000)
        self.attacks["attacks"][0]["x" * 32000] = {"y" * 32000: ["\n"] * 5000}
        self.problems()
        tracemalloc.start()
        self.addCleanup(tracemalloc.stop)
        problems = script.validate(self.temp)[0]
        self.assertLess(tracemalloc.get_traced_memory()[1], 12_000_000)
        self.assertLess(len(problems), 6 * (script.MAX_PROBLEMS + 1))
        self.assertLess(max(len(part) for problem in problems for part in problem), 300)
        self.assertIn("too many problems", [problem[2] for problem in problems])

    def test_hostile_text_is_checked_in_time(self):
        for text in ("R 1 5 " * 40_000, "r " * 120_000, "un" * 120_000):
            with self.subTest(text[:9]):
                self.attacks["attacks"][0]["attack"] = text
                start = time.monotonic()
                self.problems()
                self.assertLess(time.monotonic() - start, 5)

    def test_combining_marks_are_checked_in_time(self):
        self.attacks["attacks"][0]["attack"] = "a" + "\u0315" * 100_000 + "\u0300" * 100_000
        start = time.monotonic()
        self.assertEqual([], self.problems())
        self.assertLess(time.monotonic() - start, 2)

    def test_references_of_a_record_without_an_id(self):
        self.questions["questions"][2]["attacks"] = ["VEH-99", "VEH-98"]
        for change in (lambda row: row.pop("id"), lambda row: row.update(id=7)):
            change(self.questions["questions"][2])
            found = [problem[1:3] for problem in self.problems()]
            self.assertEqual([("questions[2]", "attack reference")] * 2, found[1:])
            self.assertEqual(3, len(found))
            self.questions["questions"][2]["id"] = "x"

    def test_missing_lists_are_named(self):
        del self.questions["questions"]
        self.attacks["vehicle_safety"] = {}
        self.assertEqual({("attacks.json", "vehicle_safety", "type"),
                          ("attacks.json", "vehicle_safety", "expected list"),
                          ("questions.json", "top level", "required"),
                          ("questions.json", "questions", "expected list")},
                         {problem[:3] for problem in self.problems()})

    def test_undeclared_lists_are_only_unknown_fields(self):
        for value in (0, [{}], [{"id": "CORE-01"}] * 2):
            with self.subTest(value=value):
                self.attacks["questions"] = value
                self.assert_only("attacks.json", "top level", "unknown field")

    def test_valid_records_are_checked_beside_bad_ones(self):
        attacks = self.attacks["attacks"]
        del attacks[5]["review"]
        attacks.append(copy.deepcopy(attacks[0]))
        self.attacks["vehicle_safety"][0]["attacks"] = ["VEH-98", "VEH-99"]
        self.attacks["vehicle_safety"][1]["attacks"] = 7
        self.attacks["vehicle_safety"] += [None, {"id": ["H-01"]}]
        rules = [problem[2] for problem in self.problems()]
        self.assertEqual(1, rules.count("unique ID"))
        self.assertEqual(2, rules.count("attack reference"))
        self.assertIn("required", rules)
        self.assertGreaterEqual(rules.count("type"), 3)


class SecretTest(ValidateCase):
    def test_secrets_are_found_and_never_printed(self):
        def in_id(attack):
            attack["id"] = SECRET

        def in_text(attack):
            attack["attack_path"] = f"See {SECRET}"

        def in_enum(attack):
            attack["platform"] = SECRET

        def in_pattern(attack):
            attack["attack_techniques"] = [SECRET]

        def in_field_name(attack):
            attack[SECRET] = "x"

        def in_reference(_):
            self.attacks["vehicle_safety"][0]["attacks"] = [SECRET]

        def in_unknown_field(attack):
            attack["extra"] = {"inner": [SECRET]}

        for change in (in_id, in_text, in_enum, in_pattern, in_field_name, in_reference,
                       in_unknown_field):
            with self.subTest(change.__name__):
                self.attacks = small_catalog()[0]
                change(self.attacks["attacks"][0])
                self.assertIn("no secrets", [problem[2] for problem in self.problems()])
                result = run_script("validate-catalog", "--generic", "--catalog", self.temp)
                self.assertEqual(1, result.returncode)
                self.assertNotIn("not-a-real", result.stdout + result.stderr)


class CompleteTest(TempCase):
    """The command also looks for lost records and checks the shared files."""

    def setUp(self):
        super().setUp()
        self.root = self.copy_repository()

    def run_after(self, name, change, *args, catalog="catalog"):
        path = self.root / name
        original = path.read_text(encoding="utf-8")
        data = json.loads(original)
        change(data)
        path.write_text(json.dumps(data), encoding="utf-8")
        result = run_script("validate-catalog", *args, "--catalog", self.root / catalog,
                            root=self.root)
        path.write_text(original, encoding="utf-8")
        self.assertNotIn("Traceback", result.stderr)
        return result

    def test_lost_records(self):
        def one_attack(data):
            used = {name for row in data["vehicle_safety"] for name in row["attacks"]}
            used |= {name for row in QUESTIONS["questions"] for name in row["attacks"]}
            data["attacks"].remove(next(row for row in data["attacks"] if row["id"] not in used))

        def one_set(data):
            data["questions"] = [row for row in data["questions"]
                                 if row["question_set"] != "Severity scoring"]

        cases = [("questions", lambda data: data.update(questions=data["questions"][:1])),
                 ("questions", one_set), ("attacks", one_attack),
                 ("attacks", lambda data: data.update(vehicle_safety=[]))]
        for name, change in cases:
            with self.subTest(name):
                result = self.run_after(f"catalog/{name}.json", change)
                self.assertEqual(1, result.returncode)
                self.assertIn("complete list", result.stderr)
                self.assertIn("1 problem(s) found", result.stderr)
                result = self.run_after(f"catalog/{name}.json", change, "--generic")
                self.assertEqual(0, result.returncode, result.stderr)

    def test_validator_refuses_repeated_and_lost_records(self):
        for name, key, field in (("catalog/attacks.json", "attacks", "attack"),
                                 ("method/archetypes.json", "archetypes", "name"),
                                 ("rules/secrets.json", "patterns", "description")):
            changes = {"unique ID": lambda data, key=key, field=field: data[key].append(
                {**data[key][0], field: "Something else"})}
            if key == "attacks":
                changes["complete list"] = lambda data: data["attacks"].pop(0)
            for rule, change in changes.items():
                with self.subTest(name, rule=rule):
                    result = self.run_after(name, change)
                    self.assertEqual(1, result.returncode)
                    self.assertIn(f": {rule}: ", result.stderr)

    def test_missing_digests(self):
        shrink_catalogs(self.root)
        for value in (None, {}, "x"):
            result = self.run_after("catalog/attacks.json",
                                    lambda data, value=value: data.update(id_digests=value))
            self.assertIn("complete list", result.stderr)

    def test_older_file_without_digests_is_valid_only_with_generic(self):
        shrink_catalogs(self.root)
        for name in ("attacks", "questions"):
            for args, status in (((), 1), (("--generic",), 0)):
                result = self.run_after(f"catalog/{name}.json",
                                        lambda data: data.pop("id_digests"), *args)
                self.assertEqual(status, result.returncode, result.stderr)
                self.assertEqual(status == 1, "complete list" in result.stderr)

    def test_older_file_without_severity_is_valid_only_with_generic(self):
        shrink_catalogs(self.root)
        for args, status in (((), 1), (("--generic",), 0), (("--content",), 1)):
            result = self.run_after("catalog/attacks.json",
                                    lambda data: data["attacks"][0].pop("severity"), *args)
            self.assertEqual(status, result.returncode, result.stderr)
            self.assertEqual(status == 1, "DATA-01: severity: this catalog" in result.stderr)

    def test_vectors_are_checked_with_the_original_rules(self):
        """Just before sync-assets runs, the installed copy can be missing or older."""
        shrink_catalogs(self.root)
        shutil.rmtree(self.root / "plugin/skills/strideagent/assets/rules")

        def unknown(data):
            data["attacks"][0]["severity"]["vector"] += "/ZZ:1"

        for change, status, message in ((lambda data: None, 0, ""),
                                        (unknown, 1, "DATA-01: vector: 'ZZ' is not a CVSS")):
            result = self.run_after("catalog/attacks.json", change, "--content")
            self.assertEqual(status, result.returncode, result.stderr)
            self.assertIn(message, result.stderr)

    def test_damaged_cvss_tables_do_not_break_the_vector_check(self):
        shrink_catalogs(self.root)
        for change in (lambda data: data["metrics"].pop(0), lambda data: data["severity"].pop(0),
                       lambda data: data["scores"].clear(), lambda data: data.pop("metrics")):
            result = self.run_after("rules/cvss.json", change, "--content")
            self.assertEqual(1, result.returncode)
            self.assertNotIn("Traceback", result.stderr)
            self.assertIn(": vector: ", result.stderr)

    def test_text_beside_secret_patterns_is_checked(self):
        shrink_catalogs(self.root)
        cases = {"no secrets": SECRET, "no R155": "UN R155", "no control characters": "a\x1bb"}
        for rule, text in cases.items():
            for change in (lambda data, text=text: data.update(note=text),
                           lambda data, text=text: data["patterns"][0].update(description=text)):
                result = self.run_after("rules/secrets.json", change)
                self.assertEqual(1, result.returncode)
                self.assertIn(rule, result.stderr)
                self.assertNotIn("not-a-real", result.stderr)

    def test_installed_copy_must_equal_its_originals(self):
        """Each packaged file is compared, whatever is wrong with it, and never used."""
        skill = Path("plugin/skills/strideagent")
        for name in ("assets/schemas", "references"):
            (self.root / skill / name / ".DS_Store").write_bytes(b"\xff\x00")  # must be ignored
        written = {"SKILL.md", *(f"scripts/{name}.py" for name in (
            "check", "checklist", "comments", "cvss", "drawing", "entries", "model", "nextgroup",
            "office", "papers", "pdf", "questions", "redact", "render", "report", "review", "sa",
            "safefiles", "scan", "shipped", "target", "usage"))}
        self.assertEqual(COPIES | written, files_below(self.root / skill))
        (self.root / skill / "assets/.DS_Store2").write_bytes(b"\xff\x00")
        self.assertIn("assets/.DS_Store2", files_below(self.root / skill))
        copies = [self.root / skill / name for name in sorted(COPIES)]
        validator = load_script("validate-catalog", self.root)

        def problems():
            return list(validator.package_problems(self.root / skill))

        self.assertEqual([], problems())
        for path in copies:
            name = path.relative_to(self.root / skill).as_posix()
            original = path.read_bytes()
            for content in (None, b"[]", original + b"\n"):
                with self.subTest(name=name, content=(content or b"")[:3]):
                    path.unlink()
                    if content is not None:
                        path.write_bytes(content)
                    self.assertEqual([name], [problem[0] for problem in problems()])
                    path.write_bytes(original)

    def test_installed_template_must_equal_its_original(self):
        skill, name = self.root / "plugin/skills/strideagent", "assets/report/template.html"
        source, copy = self.root / "report/template.html", skill / name
        for original, installed, right in ((b"a", b"a", True), (b"a", None, False),
                                           (b"a", b"b", False)):
            with self.subTest(original=original, installed=installed):
                source.write_bytes(original)
                copy.parent.mkdir(exist_ok=True)
                self.assertEqual(0, run_script("sync-assets", root=self.root).returncode)
                if installed != original:
                    copy.unlink() if installed is None else copy.write_bytes(installed)
                result = run_script("validate-catalog", "--catalog", skill / "assets/catalog",
                                    root=self.root)
                self.assertEqual(0 if right else 1, result.returncode, result.stderr)
                self.assertEqual(not right, f"{name}: file: same as the" in result.stderr)

    @needs_unix
    def test_installed_copy_is_found_by_any_name(self):
        shrink_catalogs(self.root)
        skill = self.root / "plugin/skills/strideagent"
        (skill / "assets/rules/skip.json").unlink()
        folders = [skill / "ASSETS/catalog", skill / "Assets/Catalog"]
        folders = [folder for folder in folders if folder.exists()]  # case-insensitive volumes
        self.assert_damage_found(folders)
        (skill / "assets").rename(skill / "other")
        (skill / "assets").symlink_to("other")
        self.assert_damage_found([skill / "other/catalog", skill / "assets/catalog"])
        shutil.rmtree(skill / "other/catalog")  # only the typed path leads to the skill now
        (skill / "other/catalog").symlink_to(self.root / "catalog")
        self.assert_damage_found([folder for folder in folders if folder.exists()])

    def assert_damage_found(self, folders):
        for folder in folders:
            with self.subTest(folder):
                result = run_script("validate-catalog", "--catalog", folder, root=self.root)
                self.assertEqual(1, result.returncode)
                self.assertIn("assets/rules/skip.json: file: same as the original", result.stderr)

    def test_installed_patterns_are_not_run(self):
        shrink_catalogs(self.root)
        for regex, group in (("(", 0), ("a", 1), ("(a|a)*b", 1)):
            new = {"regex": regex, "group": group}
            result = self.run_after("plugin/skills/strideagent/assets/rules/secrets.json",
                                    lambda data, new=new: data["patterns"][0].update(new),
                                    catalog="plugin/skills/strideagent/assets/catalog")
            self.assertEqual(1, result.returncode)
            self.assertIn("assets/rules/secrets.json: file: same as the original", result.stderr)
            self.assertNotIn("bad pattern", result.stderr)

    @needs_unix
    def test_links_do_not_hide_an_installed_copy(self):
        shrink_catalogs(self.root)
        catalog = self.root / "plugin/skills/strideagent/assets/catalog"
        (catalog.parent / "rules/skip.json").unlink()
        link = self.temp / "link"
        link.symlink_to(catalog)
        self.assertEqual(1, run_script("validate-catalog", "--catalog", link).returncode)
        shutil.rmtree(catalog)
        catalog.symlink_to(self.root / "catalog")
        self.assertEqual(1, run_script("validate-catalog", "--catalog", catalog).returncode)

    def test_shared_files_are_checked(self):
        shrink_catalogs(self.root)
        for name in ("method/archetypes.json", "rules/cvss.json", "rules/prices.json",
                     "rules/skip.json", "rules/secrets.json"):
            with self.subTest(name):
                result = self.run_after(name, lambda data: data.update(format_version=2))
                self.assertEqual(1, result.returncode)
                self.assertIn(f"{Path(name).name}: format_version: const", result.stderr)

    def test_cvss_tables_are_complete(self):
        shrink_catalogs(self.root)
        for change, message in (
                (lambda data: data["scores"].pop(),
                 "scores: complete list: it needs each of the 270"),
                (lambda data: data["scores"].append(data["scores"][0]), "scores: complete list"),
                (lambda data: data["scores"][5].update(cell="002000"), "scores: complete list"),
                (lambda data: data["scores"][5].update(cell="000003"), "cell: pattern"),
                (lambda data: data["scores"][0].update(score=10.1),
                 "scores (000000): maximum: score is above 10"),
                (lambda data: data["scores"][0].update(score=-0.1), "score: minimum"),
                (lambda data: data["scores"][0].update(score="10"), "score: type"),
                (lambda data: data["levels"].pop(), "levels: complete list"),
                (lambda data: data["levels"][5].update(level="0"), "levels: complete list"),
                (lambda data: data["metrics"].clear(), "metrics: minItems"),
                (lambda data: data.pop("levels"), "'levels' is missing")):
            result = self.run_after("rules/cvss.json", change)
            with self.subTest(message):
                self.assertEqual(1, result.returncode)
                self.assertIn(message, result.stderr)
                self.assertNotIn("Traceback", result.stderr)

    def test_missing_shared_file(self):
        (self.root / "rules/skip.json").unlink()
        result = self.run_after("catalog/attacks.json", lambda data: None)
        self.assertIn("skip.json: file: readable", result.stderr)

    def test_catalog_on_its_own(self):
        shutil.copytree(self.root / "catalog", self.temp / "alone/catalog")
        result = run_script("validate-catalog", "--catalog", self.temp / "alone/catalog")
        self.assertEqual(0, result.returncode, result.stderr)


class SchemaTest(TempCase):
    def rules(self, value, schema):
        script.check_schema(schema, "test")
        return [problem[1] for problem in script.schema_problems(value, schema)]

    def test_each_keyword(self):
        numbers = {"type": "array", "items": {"type": "integer"}}
        fields = {"type": "object", "properties": {"a": {"type": "string"}, "b": {
            "type": "integer"}}, "additionalProperties": False}
        rows = {"type": "array", "uniqueItems": True}  # items of any type, so not checked itself
        cases = [(rows, [[1, True], [0, False], [{"a": 1}, {"a": 2}], [{"a": 1}, {"b": 1}],
                         [[1], [[1]]], [{}, []], ["1", 1]],
                  [[1, 1.0], [{"a": 1, "b": 2}, {"b": 2, "a": 1}], [{"a": 1}, {"a": 1.0}],
                   [{"a": [{"b": 1, "c": None}]}, {"a": [{"c": None, "b": 1}]}]], "uniqueItems"),
                 ({"type": "number"}, [1, 1.5], ["1", True], "type"),
                 ({"type": "boolean"}, [True], [1], "type"),
                 ({"type": "integer", "const": 3}, [3], [4], "const"),
                 ({"type": "number", "const": 1}, [1, 1.0], [2], "const"),
                 ({"type": "boolean", "const": True}, [True], [False], "const"),
                 ({"enum": [1, "1"]}, [1, "1"], [True, 2, [1], {"1": 1}], "allowed values"),
                 ({"enum": [False]}, [False], [0, 0.0, None], "allowed values"),
                 ({"type": "number", "minimum": 0.5}, [0.5, 1], [0, -1.5], "minimum"),
                 ({"type": "string", "pattern": "^a$"}, ["a"], ["a\n", "a\n\n"], "pattern"),
                 ({"enum": [None, "a"]}, [None, "a"], ["b", 0], "allowed values"),
                 ({"type": "string", "minLength": 3}, ["abc"], ["ab"], "minLength"),
                 ({"type": "string", "maxLength": 3}, ["", "abc"], ["abcd"], "maxLength"),
                 ({**numbers, "maxItems": 2}, [[], [1, 2]], [[1, 2, 3], [1, 1, "x"]], "maxItems"),
                 ({"type": "string", "pattern": "^a"}, ["ab"], ["ba"], "pattern"),
                 ({"type": "integer", "minimum": 1}, [1, 2], [0, -3], "minimum"),
                 ({**numbers, "minItems": 2}, [[1, 2]], [[1]], "minItems"),
                 ({**numbers, "uniqueItems": True}, [[1, 2]], [[1, 1]], "uniqueItems"),
                 ({**numbers, "uniqueItems": False}, [[1, 1]], [["1"]], "type"),
                 ({**fields, "required": ["a"]}, [{"a": "x"}], [{"b": 1}], "required"),
                 ({**fields, "required": ["a"]}, [{"a": "x", "b": 1}], [{"a": 1}], "type"),
                 ({**fields, "required": ["a"]}, [{"a": "x"}], [{"a": "x", "c": 1}],
                  "unknown field")]
        for schema, good, bad, rule in cases:
            with self.subTest(schema=schema):
                rules = self.rules if schema is not rows else lambda value, schema: [
                    problem[1] for problem in script.schema_problems(value, schema)]
                for value in good:
                    self.assertEqual([], rules(value, schema))
                for value in bad:
                    self.assertEqual([rule], rules(value, schema))

    def test_unsupported_schemas_are_refused(self):
        for schema in ({"maxItems": 3}, {"minItems": "3"}, {"minItems": True}, {"type": "null"},
                       {"type": ["string", "null"]}, {"required": [["a"]]}, {"pattern": "("},
                       {"minItems": -1}, {"type": "string", "maxLength": -1},
                       {"type": "array", "items": {"type": "string"}, "maxItems": "3"},
                       {"minimum": "1"}, {"$ref": "#/$defs/a"},
                       {"$defs": {}}, {"minLength": -1}, {"pattern": "a{999999999999999}"},
                       {"pattern": "(?L)a"},
                       {"items": {"oneOf": []}}, {"properties": {"a": []}},
                       {"properties": {"items": {"format": "date"}}, "items": {}}):
            with self.subTest(schema=schema), self.assertRaises(ValueError):
                script.check_schema(schema, "test")

    def test_each_keyword_is_only_accepted_where_it_works(self):
        """Every keyword with every type and every kind of value, so also what nobody reported."""
        def usable(schema):
            try:
                script.check_schema(schema, "test", ["#/$defs/a"])
                return True
            except ValueError:
                return False

        base = {"string": {}, "integer": {}, "number": {}, "boolean": {},
                "array": {"items": {"type": "string"}},
                "object": {"properties": {"a": {"type": "string"}}, "required": ["a"],
                           "additionalProperties": False}}
        base = {kind: {"type": kind, **more} for kind, more in base.items()}
        values = (None, True, False, 0, 1, -1, 1.0, 1.5, "", "a", "(", [], ["a"], [1], [True],
                  [1.0], ["a", "a"], ["b"], [["a"]], [{}], {}, {"a": {}}, {"a": {"type": "string"}},
                  {"b": {"type": "string"}}, {"type": "string"}, {"$ref": "#/$defs/a"})
        texts = ["", "a"]
        counts, names = [0, 1], [["a"]]
        right = {
            "string": {"minLength": counts, "maxLength": counts, "pattern": texts,
                       "const": ["", "a", "("], "enum": [["a"], ["a", "a"], ["b"]]},
            "integer": {"minimum": [0, 1, -1, 1.0, 1.5], "const": [0, 1, -1], "enum": [[1]]},
            "number": {"minimum": [0, 1, -1, 1.0, 1.5], "const": [0, 1, -1, 1.0, 1.5],
                       "enum": [[1], [1.0]]},
            "boolean": {"const": [True, False], "enum": [[True]]},
            "array": {"minItems": counts, "maxItems": counts, "uniqueItems": [True, False],
                      "items": [{"type": "string"}, {"$ref": "#/$defs/a"}]},
            "object": {"required": names, "additionalProperties": [False],
                       "properties": [{"a": {"type": "string"}}]}}
        keywords = {key for allowed in right.values() for key in allowed} | {
            "maxLength", "maximum", "exclusiveMinimum", "format", "oneOf", "allOf", "not", "$defs",
            "$schema", "$id", "$anchor", "patternProperties", "nullable", "default", "Type", "",
            "$ref", "multipleOf", "maxItems", "prefixItems", "contains", "if", "$comment"}
        for kind, schema in base.items():
            self.assertTrue(usable(schema))
            for key in sorted(keywords):
                for value in values:
                    with self.subTest(kind, key=key, value=value):
                        allowed = map(json.dumps, right[kind].get(key, []))  # 1 is not true or 1.0
                        self.assertEqual(json.dumps(value) in allowed,
                                         usable({**schema, key: value}))
            for key in set(schema) - {"type"}:
                self.assertFalse(usable({name: item for name, item in schema.items()
                                         if name != key}), key)
        for schema in ({}, {"title": "x"}, {"const": 1}, {"enum": []}, {"enum": [[1]]},
                       {"type": None}, {"type": None, "enum": ["a"]},
                       {"type": None, "enum": [None]}, {"type": ["string"]}, {"type": {}},
                       {"type": "String"},
                       {"type": "string", "title": 1}, {"type": "string", "description": None},
                       {"$ref": "#/$defs/b"}, {"$ref": "a"}, {"$ref": "#/$defs/"}, {"$ref": "#"},
                       {"$ref": ["#/$defs/a"]}, {"$ref": "#/$defs/a", "type": "string"}, True, [],
                       {"$ref": "#/$defs/a", "description": "x"}, None, "a"):
            with self.subTest(schema=schema):
                self.assertFalse(usable(schema))

    def test_definitions_and_references(self):
        def usable(definitions, reference, **more):
            data = {"type": "object", "additionalProperties": False, "required": ["format_version"],
                    "properties": {"format_version": {"type": "integer", "const": 1},
                                   "x": {"$ref": reference}}, "$defs": definitions, **more}
            try:
                return script.usable_schema(data, "test")["properties"]["x"]
            except ValueError as error:
                self.assertIn("test.schema.json", str(error))
                return None

        text = {"type": "string"}
        self.assertEqual(text, usable({"a": text}, "#/$defs/a"))
        for definitions, reference in (
                ({"a": text}, "a"), ({"a": text}, "#/$defs/b"), ({"a": text}, "#/$defs/#/$defs/a"),
                ({"a": text}, "other.json#/$defs/a"), ({"a": text}, "#/definitions/a"),
                ({"a": text}, "/$defs/a"), ({"a/b": text}, "#/$defs/a/b"), (123, "#/$defs/a"),
                ({"a": text}, 5), ([], "a"), (None, "a"), ({"a": 5}, "#/$defs/a"),
                ({"a": {}}, "#/$defs/a"), ({"a": text, "b": {"$ref": "#/$defs/a"}}, "#/$defs/b"),
                ({"a": {"$ref": "#/$defs/a"}}, "#/$defs/a"), ({"a": text, "b": {}}, "#/$defs/a")):
            with self.subTest(definitions, reference=reference):
                self.assertIsNone(usable(definitions, reference))
        self.assertIsNone(usable({"a": text}, "#/$defs/a", **{"$schema": "draft-04"}))
        for version in ({"type": "integer", "const": True}, {"type": "integer", "const": 2},
                        {"type": "integer", "const": 1.0}, {"type": "number", "const": 1},
                        {"type": "integer"}, {"enum": [1]}):
            with self.subTest(version):
                self.assertIsNone(usable({"a": text}, "#/$defs/a", properties={
                    "format_version": version, "x": {"$ref": "#/$defs/a"}}))

    def test_patterns_that_languages_read_differently_are_refused(self):
        for pattern in (r"\s", r"^\d+$", r"\w", r"\bx", r"a\Z", r"\Aa", "(?i)a", "(?=a)",
                        "(?P<x>a)", r"(a)\1", "a$|b", r"a\$", "a++", "a{2}+",
                        "[[a]", "a(?i)", "(", 5, None):
            with self.subTest(pattern), self.assertRaises(ValueError):
                script.check_schema({"type": "string", "pattern": pattern}, "test")
        for pattern in ("^a$", "[^/\\\\]+", "(?:a|b)", r"^\.[0-9]{1,3}$", ""):
            script.check_schema({"type": "string", "pattern": pattern}, "test")

    def test_repeats_that_go_refuses(self):
        """Go allows 1,000 repeats, also for counts inside each other. Checked with Go 1.27."""
        for good, bad in (("a{1000}", "a{1001}"), ("a{1000,}", "a{1001,}"),
                          ("a{0,1000}", "a{0,1001}"), ("[a}]{1000}", "[a}]{1001}"),
                          ("(?:a{100}){10}", "(?:a{100}){11}"), ("(a{10}b){100}", "(a{11}b){100}"),
                          ("(?:(?:a{10}){10}){10}", "(?:(?:a{10}){10}){11}"),
                          ("(?:(?:a{500})*){2}", "(?:(?:a{500})*){3}"),
                          ("(?:b|a{500}){2}", "(?:a{501}|b){2}"),
                          ("a{600}b{600}", "(?:a{600}b){2}"), (r"\({1000}", r"\({1001}"),
                          ("(?:[(]a{2}){500}", "(?:[(]a{2}){501}"), ("a{5}", "a{,5}")):
            with self.subTest(good, bad=bad):
                script.check_schema({"type": "string", "pattern": good}, "test")
                with self.assertRaises(ValueError):
                    script.check_schema({"type": "string", "pattern": bad}, "test")

    def test_broken_schema_is_named(self):
        root = self.copy_repository()
        shrink_catalogs(root)
        path = root / "schemas/attacks.schema.json"
        for text in ("[]", "null", "{", '{"type": "object", "properties": []}', "{}",
                     '{"type": "object", "properties": {"format_version": {}, "attacks": {}}}',
                     '{"properties": {"a": {"pattern": "a{999999999999999}"}}}',
                     '{"items": ' * 900 + "{}" + "}" * 900,
                     '{"properties": {"attacks": {"items": {"type": 5}}}}'):
            with self.subTest(text):
                path.write_text(text)
                result = run_script("validate-catalog", root=root)
                self.assertEqual(1, result.returncode)
                self.assertIn("attacks.schema.json", result.stderr)
                self.assertNotIn("Traceback", result.stderr)

    def test_broken_secret_rules_are_named(self):
        root = self.copy_repository()
        shrink_catalogs(root)
        for text in ("{}", "[]", '{"patterns": [{"regex": "("}]}', '{"patterns": [{"regex": 5}]}',
                     '{"patterns": [{"regex": "a{999999999999999}", "group": 0}]}',
                     '{"patterns": [{"regex": "a", "group": 1}]}',
                     '{"patterns": [{"regex": "(?u)a", "group": 0}]}',
                     '{"patterns": [], "not_secret": {"regex": "(?u)^example$"}}',
                     '{"patterns": [], "not_secret": {"regex": "a(?i)"}}',
                     '{"patterns": [], "not_secret": {"regex": "[[a]"}}',
                     '{"patterns": [{"regex": "a", "group": "1"}]}'):
            with self.subTest(text):
                (root / "rules/secrets.json").write_text(text)
                result = run_script("validate-catalog", root=root)
                self.assertEqual(1, result.returncode)
                self.assertIn("rules/secrets.json", result.stderr)
                self.assertNotIn("Traceback", result.stderr)

    def test_broken_rules_do_not_hide_other_problems(self):
        root = self.copy_repository()
        (root / "rules/secrets.json").write_text("{}")
        path = root / "catalog/questions.json"
        path.write_text(path.read_text(encoding="utf-8").replace("DATA-01", "DATA-99"),
                        encoding="utf-8")
        self.assertIn("DATA-99 is not in the catalog",
                      run_script("validate-catalog", root=root).stderr)

    def schema_names(self, root):
        return {path.name[:-len(".schema.json")]
                for path in (root / "schemas").glob("*.schema.json")}

    def test_every_schema_is_tested(self):
        root = self.copy_repository()
        (root / "schemas/.DS_Store").write_bytes(b"\xff\x00")
        self.assertEqual(NAMES, self.schema_names(root))

    def test_shipped_schemas_are_strict(self):
        def walk(schema):
            if schema.get("type") == "object":
                self.assertIs(False, schema["additionalProperties"])
                self.assertLessEqual(set(schema["required"]), set(schema["properties"]))
            for child in schema.get("properties", {}).values():
                walk(child)
            walk(schema["items"]) if "items" in schema else None

        self.assertEqual(NAMES, self.schema_names(ROOT))
        for name in NAMES:
            with self.subTest(name):
                walk(script.load_schema(name))
