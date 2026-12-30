"""The CVSS v4.0 calculator, compared with the official one, and its confidentiality requirement."""
import hashlib
import itertools
import json
import unittest

from tests.support import FAKE_AWS_KEY, ROOT

import cvss  # isort: skip

FOLDER = ROOT / "shared-tests/cvss"
BASE = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"
TABLES = json.loads((ROOT / "rules/cvss.json").read_text(encoding="utf-8"))


class OfficialVectorsTest(unittest.TestCase):
    def test_all_vectors_give_the_official_score_and_cell(self):
        raw = (FOLDER / "cvss-v4-vectors.txt").read_bytes()
        self.assertEqual("5f1e1bada32516496efece80057bc0ccebe553ffa8def2cae2a2a0e4c2ffda05",
                         hashlib.sha256(raw).hexdigest())
        lines = [line.split(" ") for line in raw.decode("ascii").splitlines()]
        self.assertEqual(40_000, len(lines))
        wrong = []
        for vector, cell, expected in lines:
            found = cvss.score(cvss.parse(vector))
            if (str(found[0]), found[1]) != (expected, cell):
                wrong.append((vector, cell, expected, found))
        self.assertEqual([], wrong[:5], f"{len(wrong)} of {len(lines)} are wrong")
        self.assertEqual({item["cell"] for item in TABLES["scores"]}, {row[1] for row in lines})
        self.assertEqual({f"{number / 10}" for number in range(101)}, {row[2] for row in lines})

    def test_script_that_made_the_vectors_is_unchanged(self):
        self.assertEqual("bbd2ae90e97306f36c9592620f0d6c51dc171df3b3b5d4223aaceeb7002cac92",
                         hashlib.sha256((FOLDER / "make-cvss-vectors.js").read_bytes()).hexdigest())

    def test_every_value_has_a_most_severe_vector_above_it(self):
        """So the parts of a vector can be handled one by one, unlike in the official code."""
        severity = {item["metric"]: dict(zip(item["values"], item["severity"]))
                    for item in TABLES["severity"]}
        levels = {}
        for item in TABLES["levels"]:
            levels[item["part"], item["level"]] = [
                dict(pair.split(":") for pair in text.split("/")) for text in item["highest"]]
        start = {name: next(iter(values)) for name, values in severity.items()}
        checked = 0
        for part, places in (("eq1", (0,)), ("eq2", (1,)), ("eq3eq6", (2, 5)), ("eq4", (3,)),
                             ("eq5", (4,))):
            names = list(levels[part, "00" if part == "eq3eq6" else "0"][0])
            for chosen in itertools.product(*(severity[name] for name in names)):
                values = {**start, **dict(zip(names, chosen))}
                cell = cvss.cell_of(values)
                above = [vector for vector in levels[part, "".join(cell[at] for at in places)]
                         if all(severity[name][values[name]] >= severity[name][vector[name]]
                                for name in names)]
                self.assertTrue(above, (part, chosen))
                checked += 1
        self.assertEqual(36 + 4 + 729 + 48 + 3, checked)


class ParseTest(unittest.TestCase):
    def test_errors_name_the_metric(self):
        for vector, message in (
                (None, "must start with CVSS:4.0/"), ("", "must start with"),
                (BASE.replace("4.0", "3.1"), "must start with"), (BASE[9:], "must start with"),
                (" " + BASE, "must start with"), (BASE.lower(), "must start with"),
                ("CVSS:4.0/", "'' is not a CVSS v4.0 metric"),
                (BASE + "/", "'' is not a CVSS v4.0 metric"),
                (BASE + "/ZZ:H", "'ZZ' is not a CVSS v4.0 metric"),
                (BASE.replace("AV:", "av:"), "'av' is not a CVSS v4.0 metric"),
                (BASE + "/AV:N", "AV is there more than once"),
                (BASE + "/E:X/E:A", "E is there more than once"),
                (BASE.replace("AV:N", "AV:X"), "AV must be one of N, A, L, P"),
                (BASE.replace("AV:N", "AV"), "AV must be one of N, A, L, P"),
                (BASE.replace("SI:N", "SI:S"), "SI must be one of H, L, N"),
                (BASE + "/E:H", "E must be one of X, A, P, U"),
                (BASE + "/E:A\n", "E must be one of"), (BASE + "/E:A:A", "E must be one of"),
                (BASE + "/U:red", "U must be one of X, Clear, Green, Amber, Red"),
                (BASE.replace("/VC:H", ""), "the vector has no VC"),
                ("CVSS:4.0/E:A", "has no AV, AC, AT, PR, UI, VC, VI, VA, SC, SI, SA"),
                (BASE.replace("AV:N/AC:L", "AC:L/AV:N"), "AV must come before AC"),
                (BASE + "/CR:H/E:A", "E must come before CR")):
            with self.subTest(vector), self.assertRaises(ValueError) as caught:
                cvss.parse(vector)
            self.assertIn(message, str(caught.exception))

    def test_errors_do_not_repeat_a_secret(self):
        with self.assertRaises(ValueError) as caught:
            cvss.parse(f"{BASE}/{FAKE_AWS_KEY}:N")
        self.assertNotIn(FAKE_AWS_KEY[:8], str(caught.exception))

    def test_written_x_means_the_same_as_nothing(self):
        plain, written = cvss.parse(BASE), cvss.parse(BASE + "/E:X/CR:X/MAV:X/MSI:X/U:X")
        self.assertEqual(plain, written)
        self.assertEqual(BASE, cvss.join(written))
        self.assertEqual("CVSS-B", cvss.groups(written))

    def test_join_gives_the_official_order(self):
        text = BASE + "/E:P/CR:H/AR:L/MAV:A/MSI:S/AU:Y/U:Amber"
        self.assertEqual(text, cvss.join(dict(reversed(list(cvss.parse(text).items())))))


class ScoreTest(unittest.TestCase):
    def test_scores_worked_out_by_hand(self):
        for vector, expected in (
                (BASE, (9.3, "000200")),  # the most severe one of its cell, so its table value
                (BASE.replace("SC:N/SI:N/SA:N", "SC:H/SI:H/SA:H"), (10.0, "000100")),
                (BASE + "/MSI:S", (10.0, "000000")),
                # No impact at all, also if only the modified metrics say so.
                (BASE.replace("VC:H/VI:H/VA:H", "VC:N/VI:N/VA:N"), (0.0, "002201")),
                (BASE + "/MVC:N/MVI:N/MVA:N", (0.0, "002201"))):
            self.assertEqual(expected, cvss.score(cvss.parse(vector)), vector)

    def test_undefined_metrics_count_as_the_worst(self):
        for metric, worst in (("E", "A"), ("CR", "H"), ("IR", "H"), ("AR", "H")):
            self.assertEqual(cvss.score(cvss.parse(BASE)),
                             cvss.score(cvss.parse(f"{BASE}/{metric}:{worst}")))

    def test_supplemental_metrics_change_nothing(self):
        metrics = cvss.parse(BASE + "/S:P/AU:Y/R:I/V:C/RE:H/U:Red")
        self.assertEqual((9.3, "000200"), cvss.score(metrics))
        self.assertEqual("CVSS-B", cvss.groups(metrics))

    def test_ratings(self):
        for value, name in ((0.0, "None"), (0.1, "Low"), (3.9, "Low"), (4.0, "Medium"),
                            (6.9, "Medium"), (7.0, "High"), (8.9, "High"), (9.0, "Critical"),
                            (10.0, "Critical")):
            self.assertEqual(name, cvss.rating(value), value)

    def test_metric_groups(self):
        for more, name in (("", "CVSS-B"), ("/E:A", "CVSS-BT"), ("/CR:H", "CVSS-BE"),
                           ("/MSA:N", "CVSS-BE"), ("/E:U/AR:L", "CVSS-BTE"),
                           ("/E:U/MAV:P/U:Red", "CVSS-BTE")):
            self.assertEqual(name, cvss.groups(cvss.parse(BASE + more)), more)


class LevelTest(unittest.TestCase):
    def test_temporary_level_replaces_the_calculated_one(self):
        for vector, expected in ((BASE, "Critical"), (BASE.replace(":H", ":L"), "Medium")):
            self.assertEqual(expected, cvss.level_of({"vector": vector}))
            for level in ("Low", "Informational"):
                self.assertEqual(level, cvss.level_of({"vector": vector, "level": level}))

    def test_shipped_levels(self):
        attacks = json.loads((ROOT / "catalog/attacks.json").read_text(encoding="utf-8"))["attacks"]
        self.assertEqual({attack["id"] for attack in attacks if attack["severity"]["unsure"]},
                         {attack["id"] for attack in attacks if "level" in attack["severity"]})
        for attack in attacks:
            severity = attack["severity"]
            calculated = cvss.rating(cvss.score(cvss.parse(severity["vector"]))[0])
            self.assertEqual(severity.get("level", calculated), cvss.level_of(severity))


class RequirementTest(unittest.TestCase):
    def test_each_row_of_the_table(self):
        for kind, level in (("phi", "H"), ("phr", "H"), ("cardholder", "H"), ("credentials", "H"),
                            ("pii", "H"), ("pii-contact", "M"), ("internal", "M"),
                            ("public", "L")):
            self.assertEqual((level, False, []), cvss.requirement([kind]), kind)

    def test_most_sensitive_data_wins(self):
        for kinds, level in ((["public", "internal"], "M"), (["pii-contact", "public"], "M"),
                             (["pii-contact", "internal"], "M"), (["pii-contact", "pii"], "H"),
                             (["public", "internal", "credentials"], "H"),
                             (["public", "public"], "L")):
            for order in itertools.permutations(kinds):
                self.assertEqual((level, False, []), cvss.requirement(order), order)

    def test_unknown_data_never_lowers_a_score(self):
        for kinds, assumed, unknown in (
                ([], True, []), (["unknown"], True, ["unknown"]), ([None], True, [None]),
                (["PUBLIC"], True, ["PUBLIC"]), ("public", True, list("public")),
                (["public", "unknown"], True, ["unknown"]),
                (["unknown", "pii-contact"], True, ["unknown"]),
                (["unknown", "phi"], False, ["unknown"]),  # H without the unknown one
                (["phi", "unknown"], False, ["unknown"]),
                (["keys", "credentials", "public", "PII"], False, ["keys", "PII"])):
            for given in (kinds, iter(kinds)):
                self.assertEqual(("H", assumed, unknown), cvss.requirement(given), kinds)
            metrics, *rest = cvss.with_requirement(cvss.parse(BASE), kinds)
            self.assertEqual([assumed, unknown], rest, kinds)
            self.assertEqual(cvss.score(cvss.parse(BASE)), cvss.score(metrics))

    def test_vector_with_its_requirement(self):
        given = cvss.parse(BASE + "/E:P/IR:L/MAV:A/U:Red")
        metrics, assumed, unknown = cvss.with_requirement(given, ["public"])
        self.assertEqual(BASE + "/E:P/CR:L/IR:L/MAV:A/U:Red", cvss.join(metrics))
        self.assertEqual((False, []), (assumed, unknown))
        self.assertNotIn("CR", given)
        self.assertEqual("CVSS-BE", cvss.groups(cvss.with_requirement(cvss.parse(BASE), [])[0]))

    def test_other_requirement_is_not_replaced(self):
        for written, kinds in (("H", ["public"]), ("L", ["phi"]), ("M", [])):
            with self.assertRaisesRegex(ValueError, f"has CR:{written}, but the data affected"):
                cvss.with_requirement(cvss.parse(f"{BASE}/CR:{written}"), kinds)
        for written in ("M", "X"):  # the same one, and none
            metrics, *_ = cvss.with_requirement(cvss.parse(f"{BASE}/CR:{written}"), ["internal"])
            self.assertEqual(BASE + "/CR:M", cvss.join(metrics))
