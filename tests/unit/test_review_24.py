"""R24-1 to R24-8: IDs with repeats, what the reader sees, the approval, and changed folders."""
import csv
import io
import json
import re
from types import SimpleNamespace
from unittest import mock

from tests.support import ROOT, component, make_model, make_target, part
from tests.unit.test_check import cite, threat
from tests.unit.test_report import LOWER, ReportCase

import check  # isort: skip
import checklist  # isort: skip
import model  # isort: skip
import nextgroup  # isort: skip
import report  # isort: skip
import scan  # isort: skip

def target(level):
    if level == 2:
        return make_target()
    parts = [part(name, services=3 if level == 3 else 5)
             for name in ("orders", "billing", "mail", "shop")[:2 if level == 3 else 4]]
    return make_target(*parts, level=level, connections=[("orders", "billing")])


class RunsCase(ReportCase):
    def groups(self):
        return {number: self.group(number) for number in range(1, self.group()["groups"] + 1)}

    def where(self, attack, pair=False):
        """Return the group of an attack, in the part orders or in its pair."""
        return next(number for number, group in self.groups().items()
                    if attack in [item["id"] for item in group["attacks"]]
                    and group["parts"][0] == "orders" and (len(group["parts"]) > 1) == pair)

    def put(self, place, key, repeat_of=None, **changes):
        attack, pair = place
        if repeat_of:
            changes["same_weakness_as"] = {"group": self.where(*repeat_of), "key": "main"}
        self.add(attack, number=self.where(attack, pair), key=key, **changes)

    def four_runs(self):
        """Report four times, and return the ID of each threat, which never changes."""
        seen = []
        for _ in range(4):
            seen.append({item["key"]: item["id"] for item in self.report()["threats"]})
        self.assertEqual([seen[0]] * 4, seen)
        return seen[0]


class RepeatOrderTest(RunsCase):
    """R24-1, at levels 2, 3, and 4."""

    def places(self, level):
        """Return (main, repeat) places: the repeat after and before its main threat."""
        late = ("AUTHN-20", level > 2)  # in levels 3 and 4 the group of the pair, which is last
        return {"after": (("DATA-02", False), late), "before": (("LOG-01", False), late),
                "repeat first": (("LOG-01", False), ("DATA-02", False))}

    def each_level(self, check):
        for level in (2, 3, 4):
            for order, places in self.places(level).items():
                with self.subTest(level=level, order=order):
                    (self.out / "target.json").write_text(json.dumps(target(level)))
                    for name in ("groups", "findings", "results.json", "additional-details.html",
                                 "threats.csv"):
                        path = self.out / name
                        if path.exists():
                            path.rename(self.temp / f"{level}-{order[-5:]}-{name}")
                    self.check_out(*places, check)

    def check_out(self, main, repeat, check):
        checklist.run(SimpleNamespace(out=str(self.out)))
        (self.out / "findings").mkdir()
        self.complete()
        self.put(main, "main")
        self.put(repeat, "again", repeat_of=main)
        check(main, repeat)

    def test_the_id_stays_over_runs(self):
        self.each_level(lambda main, repeat: self.assertEqual({"main": "ORD-1"}, self.four_runs()))

    def test_repeat_becomes_the_main_threat_and_back(self):
        def check(main, repeat):
            self.assertEqual({"main": "ORD-1"}, self.four_runs())
            self.assertEqual("ORD-2", self.turned(repeat, "again", main, "main"))
            self.assertEqual("ORD-1", self.turned(main, "main", repeat, "again"))

        self.each_level(check)

    def turned(self, first, key, second, other):
        """Make the second a repeat of the first, run four times, and return the ID of the first."""
        for number in {self.where(*first), self.where(*second)}:
            self.write(self.findings(number), number)
        self.add(first[0], number=self.where(*first), key=key)
        self.add(second[0], number=self.where(*second), key=other,
                 same_weakness_as={"group": self.where(*first), "key": key})
        return self.four_runs()[key]


class OlderFileTest(RunsCase):
    """results.json of cycle 24 did not store the first attack of the main finding."""

    def start(self):
        self.complete()
        self.put(("LOG-01", False), "main")
        self.put(("DATA-02", False), "again", repeat_of=("LOG-01", False))
        self.report()
        data = self.results()
        del data["threats"][0]["first_attack"]
        return data

    def save(self, data):
        for name in ("additional-details.html", "threats.csv"):
            (self.out / name).unlink()
        (self.out / "results.json").write_text(json.dumps(data))

    def test_an_older_file_keeps_the_id(self):
        self.save(self.start())
        self.assertEqual({"main": "ORD-1"}, self.four_runs())

    def test_a_file_that_the_fault_damaged_is_used_again(self):
        """Its last run gave ORD-2, and retired ORD-1 with the same four values."""
        data = self.start()
        data["threats"][0]["id"] = "ORD-2"
        data["last_threat_number"] = 2
        data["retired"] = [{"id": "ORD-1", "part": "orders", "attack_id": "DATA-02",
                            "component": "api", "key": "main"}]
        self.save(data)
        self.assertEqual({"main": "ORD-2"}, self.four_runs())
        self.assertEqual((2, ["ORD-1"]), (self.results()["last_threat_number"],
                                          [item["id"] for item in self.results()["retired"]]))


class ApprovalTest(ReportCase):
    """R24-3."""

    def texts(self):
        return nextgroup.run(self.options()), self.report()

    def reasons(self, data):
        return [item["reason"] for item in data["reasons"]]

    def test_an_approval_holds_until_the_diagrams_change(self):
        unapproved = "the user has not approved the diagrams of this system model"
        self.complete()
        text, data = self.texts()
        self.assertNotIn("Not approved", text)
        self.assertNotIn(unapproved, self.reasons(data))
        approved = json.loads((self.out / "model.json").read_text())
        changes = {"none": lambda item: item.pop("diagrams_approved"),
                   "another flow": lambda item: item["flows"][0].update(port="8443"),
                   "another code": lambda item: item.update(diagrams_approved="0" * 12)}
        for name, change in changes.items():
            with self.subTest(name):
                changed = json.loads(json.dumps(approved))
                change(changed)
                (self.out / "model.json").write_text(json.dumps(changed))
                text, data = self.texts()
                self.assertIn("Not approved: the user has not approved", text)
                self.assertIn(unapproved, self.reasons(data))
                self.assertIn("Preliminary", data["labels"])
        for field, value in (("missing_artifacts", []), ("ai_model", "Another")):
            (self.out / "model.json").write_text(json.dumps({**approved, field: value}))
            self.assertNotIn(unapproved, self.reasons(self.report()))  # not drawn

    def test_the_draft_prints_the_code(self):
        options = self.options()
        options.diagrams = True
        self.assertIn(model.approval(make_model()), report.run(options))


class SeenRepeatTest(ReportCase):
    """R24-2: what a reader sees of a repeat."""

    def test_page_data_table_and_summary(self):
        self.model(components=[*make_model()["components"], component("worker")])
        self.complete()
        self.add("DATA-02", key="main", title="Unproven here", status="needs confirmation")
        self.add("AUTHN-01", number=3, key="again", title="Proven there", component="worker",
                 status="confirmed", base_vector=LOWER,
                 same_weakness_as={"group": 1, "key": "main"})
        (found,) = self.report()["threats"]
        (view,) = found["also_found"]
        # What is proven is shown, and its note tells that it may be more severe.
        self.assertEqual(("confirmed", "worker", "api", "needs confirmation"), (
            found["status"], found["component"], view["component"], view["status"]))
        self.assertIn(view["level"], report.LEVELS)
        self.assertGreater(view["score"], found["score"])
        self.assertIn(f"up to {view['score']}", found["notes"])
        self.assertEqual("threat", found["kind"])
        self.assertIn("1 repeat of these threats are listed inside them", self.text)
        self.assertEqual(1, self.results()["counts"]["repeats"])
        head, row = csv.reader(io.StringIO((self.out / "threats.csv").read_text("utf-8-sig")))
        self.assertEqual("Proven there", row[head.index("Title")])
        self.assertEqual("The worker", row[head.index("Component")])
        self.assertEqual("The api, The worker", row[head.index("All affected components")])
        self.assertEqual({"main": "ORD-1"}, {item["key"]: item["id"]
                                             for item in self.report()["threats"]})

    def test_the_shown_component_is_that_of_the_shown_texts(self):
        self.model(components=[*make_model()["components"], component("worker")])
        self.complete()
        self.add("DATA-02", key="main", base_vector=LOWER)
        self.add("AUTHN-01", number=3, key="again", component="worker",
                 same_weakness_as={"group": 1, "key": "main"})
        for _ in range(3):
            (found,) = self.report()["threats"]
            self.assertEqual(("ORD-1", "worker", "api"), (
                found["id"], found["component"], found["main_component"]))


class RetiredTest(RunsCase):
    def only(self, key=None):
        self.write(self.findings(1), 1)
        if key:
            self.put(("DATA-02", False), key)
        return [item["id"] for item in self.report()["threats"]]

    def test_a_retired_number_comes_back_only_for_the_same_four(self):
        self.complete()
        self.assertEqual(["ORD-1"], self.only("a"))
        self.assertEqual([], self.only())
        self.assertEqual(["ORD-2"], self.only("b"))  # not the retired number of another threat
        self.assertEqual([], self.only())
        self.assertEqual(["ORD-1"], self.only("a"))


class FoldersTest(ReportCase):
    """R24-4, R24-5, and R24-8."""

    def test_more_than_a_scan_can_list_blocks_nothing(self):
        self.complete()
        for number in range(12):
            (self.code / f"new{number}.py").write_text("x = 1\n")
        with mock.patch.dict(scan.LIMITS, {"files": 10}):
            for text in (nextgroup.run(self.options()), self.check(None)):
                self.assertIn("more than a scan can list", text)
            data = self.report()
        self.assertIn("Preliminary", data["labels"])
        self.assertIn(check.TOO_MANY, [item["reason"] for item in data["reasons"]])

    def test_new_secret_files_links_and_large_files_are_named(self):
        self.complete()
        (self.code / "app/new").mkdir(parents=True)
        (self.code / "app/new/.env").write_text("A=1\n")
        (self.code / "link.py").symlink_to(self.docs / "design.md")
        (self.code / "large.py").write_bytes(b"x" * (scan.MAX_TEXT + 1))
        text = self.check(None)
        for name in ("app/new/.env", "link.py", "large.py"):
            self.assertIn(f"new: code1/{name}", text)

    def test_one_threat_about_two_stores(self):
        stores = [component(name, "store") for name in ("db", "files")]
        self.model(components=[*make_model()["components"], *stores],
                   stores=[{"component": name, "data_types": ["pii"], "encryption": "none",
                            "key_location": key} for name, key in (("db", "none"),
                                                                   ("files", "unknown"))],
                   encryption_at_rest=[{"component": name, "stops": [], "does_not_stop": []}
                                       for name in ("db", "files")])
        data = self.one(result="threat", threat_keys=["k"], evidence=[cite()])
        gaps = [{"component": "db", "gap": "encryption"},
                {"component": "files", "gap": "encryption"},
                {"component": "files", "gap": "key_location"}]
        data["threats"] = [threat(key="k", attack_ids=["DATA-01"], gaps=gaps)]
        self.passes(data)
        data["threats"][0]["gaps"] = gaps[2:]
        self.assertIn("CK8: gaps[0] is about another component", self.fails(data))


class LowAndBlindTest(ReportCase):
    """R24-6, R24-7, and what the second blind run missed."""

    def draw(self):
        options = self.options()
        options.diagrams = True
        return report.run(options)

    def test_draft_refuses_a_wrong_answer_already(self):
        (self.out / "answers.json").write_text(json.dumps({"format_version": 1, "answers": [
            {"question": "CORE-01", "answer": "unknown", "basis": "assumed"}]}))
        with self.assertRaisesRegex(Exception, "model.html was not written(.|\\n)*answers.json"):
            self.draw()
        (self.out / "answers.json").unlink()
        self.draw()

    def test_a_line_break_in_a_target_quote_is_named(self):
        data = make_target()
        data["users"][0]["evidence"] = [cite(quote="import\ndb")]
        (self.out / "target.json").write_text(json.dumps(data))
        with self.assertRaisesRegex(Exception, "a line break, tab, or invisible character"):
            self.draw()

    def test_the_schemas_agree_on_the_length_of_a_quote(self):
        lengths = set()
        for name in ("answers", "findings", "model"):
            text = (ROOT / f"schemas/{name}.schema.json").read_text(encoding="utf-8")
            lengths.update(re.findall(r'"quote": \{"type": "string", "maxLength": (\d+)', text))
        self.assertEqual({str(check.QUOTE[1])}, lengths)

    def test_the_text_says_what_the_second_blind_run_missed(self):
        def read(name):
            return " ".join((ROOT / name).read_text(encoding="utf-8").split())

        for name, wanted in (
                ("method/attacks.md", "in a quote of 5 to 200 characters. Write a space"),
                ("method/attacks.md", "with 3 also in `flows`"),
                ("method/system-model.md", "on the flow that reaches the API"),
                ("plugin/skills/strideagent/SKILL.md", "A default key in the source is one too"),
                ("plugin/skills/strideagent/SKILL.md", "unless they have already said it"),
                ("plugin/skills/strideagent/SKILL.md", "in the results folder that only saves "
                 "JSON you decided, removed at the end")):
            with self.subTest(wanted):
                self.assertIn(wanted, read(name))
