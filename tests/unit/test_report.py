"""The report command: scores, levels, merging, threat IDs, and writing results.json safely."""
import contextlib
import json
import os
from types import SimpleNamespace
from unittest import mock

from tests.support import component, flow, make_model, make_target, needs_unix, part
from tests.unit.test_check import BASE, cite, threat
from tests.unit.test_model_checks import ModelCase

import check  # isort: skip
import checklist  # isort: skip
import cvss  # isort: skip
import report  # isort: skip
import review  # isort: skip
import safefiles  # isort: skip

LOWER = BASE.replace("VC:H/VI:H", "VC:L/VI:N")


class ReportCase(ModelCase):
    def options(self):
        return SimpleNamespace(code=[str(self.code)], docs=[str(self.docs)], out=str(self.out),
                               diagrams=False, details=True, no_pdf=True)

    def results(self):
        return json.loads((self.out / "results.json").read_bytes())

    def look_again(self, verdict="keep"):
        """Audit every answer and look again at every threat, as SKILL.md says."""
        with check.opened_run(self.options()) as opened:
            answers = [{"question": item["question"], "code": review.answer_code(opened, item),
                        "verdict": "supported", "note": "Seen in the code"}
                       for item in review.given_answers(opened)]
            threats = [{"group": number, "key": key, "verdict": verdict, "code": code,
                        "checks": dict.fromkeys(("control", "reachable", "settings", "data"),
                                                "Looked at"), "reason": "It stands"}
                       for (number, key), (_, code, _) in review.all_threats(opened).items()]
        for name, field, items in (("audit", "answers", answers), ("review", "threats", threats)):
            (self.out / f"{name}.json").write_text(json.dumps({"format_version": 1,
                                                               field: items}))

    def report(self, again=True):
        with contextlib.suppress(Exception):  # what is broken is for the report to say
            if again:
                self.look_again()
        self.text = report.run(self.options())
        return self.results()

    def refused(self, *texts):
        """Assert that nothing changes, and return why."""
        before = self.snapshot()
        with self.assertRaises(safefiles.Stop) as caught:
            report.run(self.options())
        self.assertEqual(before, self.snapshot())
        for text in texts:
            self.assertIn(text, str(caught.exception))
        return str(caught.exception)

    def snapshot(self):
        return {path.name: path.read_bytes() if path.is_file() else "other"
                for path in self.out.iterdir()}

    def add(self, *attacks, number=1, key="login", **changes):
        """Add a threat for these attacks to the findings of a group, which exist already."""
        path = self.out / f"findings/{number:02}.json"
        data = json.loads(path.read_text())
        for result in data["results"]:
            if result["attack_id"] in attacks:
                if result["result"] != "threat":
                    result.pop("searched", None)  # what was looked for where nothing applies
                result.update(result="threat", evidence=[cite()])
                result.setdefault("searched", []).append(f"search {key}")
                result.setdefault("threat_keys", []).append(key)
        data["threats"].append(threat(key=key, attack_ids=list(attacks), **changes))
        self.write(data, number)

    def kind(self, kind):
        data = make_target()
        data["data_types"][0]["kind"] = kind
        for name in ("groups", "findings", "results.json"):  # of the earlier target
            if (self.out / name).exists():
                (self.out / name).rename(self.temp / f"{kind}-{name}")
        (self.out / "findings").mkdir()
        (self.out / "target.json").write_text(json.dumps(data))
        checklist.run(SimpleNamespace(out=str(self.out)))


class ScoreTest(ReportCase):
    def one(self, *attacks, number=1, **changes):
        self.complete()
        self.add(*attacks, number=number, **changes)
        (found,) = self.report()["threats"]
        return found

    def test_requirement_follows_the_data(self):
        cases = {"pii-contact": ("M", False), "public": ("L", False), "unknown": ("H", True),
                 "pii": ("H", False)}  # the last one is checked below against the spec sample
        for kind, (level, assumed) in cases.items():
            with self.subTest(kind):
                self.kind(kind)
                found = self.one("DATA-02")
                self.assertEqual(f"{BASE}/CR:{level}", found["vector"])
                self.assertEqual(assumed, found["cr_assumed"])
                value = cvss.score(cvss.parse(found["vector"]))[0]
                self.assertEqual((value, cvss.rating(value), "CVSS-BE"),
                                 (found["score"], found["rating"], found["metric_groups"]))
        self.assertEqual((8.6, "High"), tuple(map(self.one("DATA-02").get, ("score", "rating"))))

    def test_no_data_is_assumed_high(self):
        found = self.one("DATA-02", data_types=[])
        self.assertEqual((f"{BASE}/CR:H", True), (found["vector"], found["cr_assumed"]))

    def test_levels(self):
        cases = [(1, ("DATA-01", "DATA-03"), "Low", True),
                 (1, ("DATA-01", "DATA-02"), None, False),
                 (1, ("DATA-02",), None, False),
                 (10, ("TLS-03", "TLS-07"), "Informational", True),
                 (12, ("NET-05", "NET-09"), "Low", True)]
        for number, attacks, level, temporary in cases:
            with self.subTest(attacks):
                found = self.one(*attacks, number=number)
                self.assertEqual((level or found["rating"], temporary),
                                 (found["level"], found["temporary_level"]))
                self.assertEqual("High", found["rating"])  # the calculated one stays beside it
                (self.out / "results.json").unlink()

    def test_harm(self):
        self.assertFalse(self.one("DATA-02")["people_can_be_harmed"])
        (self.out / "results.json").unlink()
        self.assertFalse(self.one("EXPO-07", number=2)["people_can_be_harmed"])  # not a vehicle
        found = self.one("EXPO-07", number=2, needs_safety_review=True)
        self.assertTrue(found["needs_safety_review"])


class MergeTest(ReportCase):
    def test_threats_with_different_keys_are_never_merged(self):
        self.complete()
        self.add("DATA-02", key="proven", title="Proven", status="confirmed", base_vector=LOWER)
        self.add("DATA-02", key="unchecked", title="Not checked", status="needs confirmation")
        found = self.report()["threats"]
        self.assertEqual([("Proven", "confirmed", []), ("Not checked", "needs confirmation", [])],
                         [(item["title"], item["status"], item["also_found"]) for item in found])
        self.assertEqual(["ORD-1", "ORD-2"], [item["id"] for item in found])

    def test_a_repeat_is_shown_inside_its_main_threat(self):
        self.complete()
        self.add("DATA-02", key="one", base_vector=LOWER, title="Weaker", flows=[1],
                 boundaries=[], status="confirmed", confidence="low")
        self.add("DATA-02", key="two", title="Stronger", flows=[], status="needs confirmation",
                 same_weakness_as={"group": 1, "key": "one"})
        (found,) = self.report()["threats"]
        # Status and confidence are those of the finding whose texts are shown (R17-6).
        # A proven one goes first, and tells that it may be worse.
        self.assertEqual(("Weaker", "ORD-1", [1], ["TB1"], "confirmed", "low"), tuple(
            found[name] for name in ("title", "id", "flows", "boundaries", "status",
                                     "confidence")))
        self.assertEqual(["search one", "search two"], found["searched"])  # one result
        (other,) = found["also_found"]
        self.assertEqual(("Stronger", "needs confirmation", "high"), tuple(
            other[name] for name in ("title", "status", "confidence")))
        self.assertEqual([1, 1], [len(view["evidence"]) for view in (found, other)])
        self.assertEqual(f"{LOWER}/CR:M", found["vector"])
        self.assertIn(f"up to {other['score']}", found["notes"])

    def test_other_component_or_attack_is_another_threat(self):
        self.model(components=[*make_model()["components"], component("worker")])
        self.complete()
        self.add("DATA-02", key="one")
        self.add("DATA-02", key="two", component="worker")
        self.add("DATA-04", key="three")
        self.assertEqual(["ORD-1", "ORD-2", "ORD-3"],
                         [item["id"] for item in self.report()["threats"]])

    def test_evidence_of_both_is_kept(self):
        self.complete()
        self.add("DATA-02", "DATA-04", key="one")
        self.add("DATA-02", key="two", same_weakness_as={"group": 1, "key": "one"})
        (found,) = self.report()["threats"]
        self.assertEqual(["DATA-02", "DATA-04"], found["attack_ids"])
        views = [found, *found["also_found"]]
        # A result with two threats says nothing about which line shows which, so each has its own.
        self.assertEqual([1, 1], [len(view["evidence"]) for view in views])
        self.assertTrue(all(item["compared"] for item in found["evidence"]))


class RepeatTest(ReportCase):
    """Threats that name the main threat that they repeat."""

    def main(self):
        self.complete()
        self.add("DATA-02", key="main", title="Main")

    def test_a_repeat_of_another_group_counts_once_and_in_both_domains(self):
        self.main()
        self.add("AUTHN-01", number=3, key="again", title="Again", base_vector=LOWER,
                 same_weakness_as={"group": 1, "key": "main"})
        data = self.report()
        (found,) = data["threats"]
        self.assertEqual(("Main", ["DATA-02", "AUTHN-01"], ["Again"]), (
            found["title"], found["attack_ids"], [item["title"] for item in found["also_found"]]))
        self.assertEqual({"1.": ["ORD-1"], "3.": ["ORD-1"]}, {
            item["domain"].split()[0]: item["threats"]
            for item in data["domains"] if item["threats"]})
        self.assertEqual(1, data["counts"]["High"] + data["counts"]["Medium"])

    def test_wrong_reference_is_told_and_nothing_is_left_out(self):
        self.main()
        cases = (({"group": 3, "key": "again"}, "names this threat itself"),
                 ({"group": 1, "key": "none"}, "names no threat"),
                 ({"group": 2, "key": "main"}, "names no threat"),
                 ({"group": 99, "key": "main"}, "names no threat"))
        clean = (self.out / "findings/03.json").read_bytes()
        for target, message in cases:
            with self.subTest(target):
                self.write(clean, 3)
                self.add("AUTHN-01", number=3, key="again", same_weakness_as=target)
                self.refused("findings/03.json: threats[0] (again): CK8: same_weakness_as "
                             + message.split()[0], message)
        (self.out / "findings/01.json").unlink()  # the group of the main threat is not done
        self.write(clean, 3)
        self.add("AUTHN-01", number=3, key="again", same_weakness_as={"group": 1, "key": "main"})
        self.refused("same_weakness_as names no threat")

    def test_a_repeat_of_a_repeat_is_refused(self):
        self.main()
        self.add("AUTHN-01", number=3, key="again", same_weakness_as={"group": 1, "key": "main"})
        self.add("AUTHN-02", number=3, key="third", same_weakness_as={"group": 3, "key": "again"})
        self.refused("CK8: same_weakness_as names a threat that is a repeat itself")


class PairRepeatTest(ReportCase):
    target = make_target(part("orders", services=3), part("billing", services=3), level=3,
                         connections=[("orders", "billing")])

    def test_a_repeat_across_parts_lists_both(self):
        self.model(components=[*make_model()["components"], component("bill", part_id="billing")])
        self.complete()
        groups = [self.group(number) for number in range(1, self.group()["groups"] + 1)]
        other = next(item for item in groups if item["parts"] == ["billing"])
        self.add("DATA-02", key="main")
        self.add(other["attacks"][0]["id"], number=other["group"], key="again", component="bill",
                 same_weakness_as={"group": 1, "key": "main"})
        data = self.report(again=False)
        (item,) = data["threats"]
        self.assertEqual(["billing", "orders"], item["parts"])
        self.assertEqual(["api", "bill"], item["components"])
        self.assertEqual(1, data["counts"]["repeats"])
        self.assertEqual(1, data["counts"]["threats"])
        self.assertEqual(1, len(item["also_found"]))

        def queue():
            return review.run(SimpleNamespace(**vars(self.options()), answers=False, threats=True))

        text = queue()
        self.assertIn("1 threat(s) need a second look", text)
        self.assertIn("component bill", text)
        self.look_again()
        path = self.out / "review.json"
        data = json.loads(path.read_text())
        main, repeat = data["threats"]
        cover = {field: repeat[field] for field in ("group", "key", "code")}
        path.write_text(json.dumps({**data, "threats": [{**main, "covers": [cover]}]}))
        self.assertIn("Every Critical or High", queue())
        first = self.out / "findings/01.json"
        first.write_text(first.read_text().replace("Shared login", "Updated main"))
        self.assertIn("key again, code", queue())
        self.assertEqual(["Complete"], self.report()["labels"])


class PairTest(ReportCase):
    target = make_target(part("orders", services=3), part("billing", services=3), level=3,
                         connections=[("orders", "billing")])

    def test_group_of_a_pair_merges_by_the_part_of_the_component(self):
        self.complete()
        groups = [self.group(number) for number in range(1, self.group()["groups"] + 1)]
        same = [item["group"] for item in groups
                if "AUTHN-20" in [attack["id"] for attack in item["attacks"]]]
        self.assertEqual(3, len(same))
        for number in same:
            self.add("AUTHN-20", number=number)
        (found,) = self.report()["threats"]
        self.assertEqual(("orders", ["AUTHN-20"]), (found["part"], found["attack_ids"]))


class NumberTest(ReportCase):
    """A threat keeps its ID, and no ID goes to two threats."""

    def run_with(self, *keys):
        """Report with these keys for DATA-02, and return the ID of each."""
        self.write(self.findings(1), 1)
        for key in keys:
            self.add("DATA-02", key=key)
        return {item["key"]: item["id"] for item in self.report()["threats"]}

    def test_ids_over_runs(self):
        self.complete()
        self.assertEqual({"a": "ORD-1", "b": "ORD-2"}, self.run_with("a", "b"))
        self.assertEqual({"a": "ORD-1", "b": "ORD-2"}, self.run_with("b", "a"))  # other order
        self.assertEqual({"a": "ORD-1", "renamed": "ORD-2"}, self.run_with("a", "renamed"))
        # One threat split: the key that stays keeps the ID, and the new one gets a new number.
        self.assertEqual({"a": "ORD-1", "renamed": "ORD-2", "c": "ORD-3"},
                         self.run_with("a", "renamed", "c"))
        self.assertEqual({"a": "ORD-1"}, self.run_with("a"))
        # Two retired threats are left, so another key is a new threat.
        self.assertEqual({"a": "ORD-1", "d": "ORD-4"}, self.run_with("a", "d"))
        self.assertEqual({"a": "ORD-1", "renamed": "ORD-2"}, self.run_with("a", "renamed"))

    def test_split_into_two_new_keys_gives_new_numbers(self):
        self.complete()
        self.assertEqual({"a": "ORD-1"}, self.run_with("a"))
        self.assertEqual({"b": "ORD-2", "c": "ORD-3"}, self.run_with("b", "c"))
        self.assertEqual(["ORD-1"], [item["id"] for item in self.results()["retired"]])

    def test_results_of_an_earlier_version_without_keys(self):
        self.complete()
        self.run_with("a")
        data = self.results()
        del data["threats"][0]["key"]
        (self.out / "results.json").write_text(json.dumps(data))
        for name in ("additional-details.html", "threats.csv"):
            (self.out / name).unlink()
        self.assertEqual({"a": "ORD-1"}, self.run_with("a"))


class IdTest(ReportCase):
    def ids(self):
        data = self.report()
        return ({item["attack_ids"][0]: item["id"] for item in data["threats"]},
                data["last_threat_number"])

    def test_ids_stay_and_are_not_reused(self):
        self.complete()
        self.add("DATA-04", key="four")
        self.add("AUTHN-01", number=3, key="login")
        self.assertEqual(({"DATA-04": "ORD-1", "AUTHN-01": "ORD-2"}, 2), self.ids())
        first = (self.out / "results.json").read_bytes()
        self.ids()
        self.assertEqual(first, (self.out / "results.json").read_bytes())
        self.add("DATA-02", key="two")  # before the others, but new
        self.assertEqual(({"DATA-04": "ORD-1", "AUTHN-01": "ORD-2", "DATA-02": "ORD-3"}, 3),
                         self.ids())
        self.write(self.findings(3), 3)
        self.assertEqual(({"DATA-04": "ORD-1", "DATA-02": "ORD-3"}, 3), self.ids())
        self.add("AUTHN-02", number=3, key="other")
        self.assertEqual("ORD-4", self.ids()[0]["AUTHN-02"])

    def test_same_bytes_without_an_earlier_file(self):
        self.complete()
        self.add("DATA-04", key="four")
        self.report()
        first = (self.out / "results.json").read_bytes()
        (self.out / "results.json").unlink()
        self.report()
        self.assertEqual(first, (self.out / "results.json").read_bytes())
        self.assertEqual([], [name for name in os.listdir(self.out) if name.endswith(".tmp")])


class RefuseTest(ReportCase):
    def setUp(self):
        super().setUp()
        self.complete()
        self.add("DATA-02")
        self.report()

    def test_failed_check_keeps_the_earlier_file(self):
        right = (self.out / "findings/01.json").read_bytes()
        cases = {"CK2": lambda data: data["results"].pop(),
                 "CK4": lambda data: data["results"][1].update(evidence=[cite("gone.py")]),
                 "CK5": lambda data: data["results"][1].update(evidence=[cite(quote="no such")]),
                 "CK12": lambda data: data["threats"][0].update(title="www.example"),
                 "CK1": lambda data: data.pop("threats")}
        for rule, change in cases.items():
            with self.subTest(rule):
                data = json.loads(right)
                change(data)
                self.write(data)
                message = self.refused("results.json was not written", rule, "findings/01.json",
                                       "earlier results.json was kept, and is out of date")
                self.assertNotIn("www.example", message)

    def test_missing_model(self):
        (self.out / "model.json").unlink()
        self.refused("model.json: file: CK8")

    def test_gap_without_a_threat(self):
        self.model(flows=[flow(transport="clear")])
        self.write(self.findings())
        self.refused("CK10")

    def test_unusable_earlier_file(self):
        right = self.results()
        item = right["threats"][0]
        cases = [b"", b"[" * 100000, b"[]", b"{}", b'{"threats": 1, "last_threat_number": 1}',
                 *(json.dumps(data).encode() for data in (
                     {**right, "format_version": 2}, {**right, "threats": {}},
                     {**right, "last_threat_number": -5}, {**right, "last_threat_number": 1.5},
                     {**right, "last_threat_number": True}, {**right, "last_threat_number": 0},
                     {**right, "threats": [item, item]},
                     {**right, "threats": [{**item, "id": "PAY-1"}]},
                     {**right, "threats": [{**item, "id": 1}]},
                     {**right, "threats": [{**item, "component": []}]},
                     {**right, "threats": [{**item, "attack_ids": []}]}))]
        for content in cases:
            with self.subTest(content[:60]):
                (self.out / "results.json").write_bytes(content)
                self.refused("the earlier results.json is not usable", "It was kept")

    @needs_unix
    def test_earlier_file_that_is_no_file(self):
        path = self.out / "results.json"
        outside = self.temp / "outside.json"
        outside.write_bytes(path.read_bytes())
        for make in (lambda: path.symlink_to(outside), lambda: os.mkfifo(path), path.mkdir):
            path.unlink()
            make()
            self.refused("the earlier results.json cannot be read")
            path.rmdir() if path.is_dir() else path.unlink()
            path.write_bytes(b"")
        self.assertEqual(json.loads(outside.read_text())["last_threat_number"], 1)

    def test_failed_swap_keeps_the_earlier_file(self):
        self.add("DATA-04", key="four")
        for error in (OSError(28, "No space left"), KeyboardInterrupt()):
            with self.subTest(error=error), mock.patch.object(os, "replace",
                                                              side_effect=error):
                before = self.snapshot()
                with self.assertRaises((safefiles.Stop, KeyboardInterrupt)):
                    report.run(self.options())
                self.assertEqual(before, self.snapshot())
        self.assertEqual(2, len(self.report()["threats"]))

    def test_too_large(self):
        (self.out / "results.json").unlink()
        with mock.patch.object(report, "MAX_RESULTS", 500):
            self.refused("would be larger than")

    def test_change_during_the_run(self):
        real = checklist.check_unchanged

        def changed(*args):
            real(*args)
            (self.out / "results.json").write_bytes(other)

        other = (self.out / "results.json").read_bytes() + b" "
        with mock.patch.object(checklist, "check_unchanged", changed), \
                self.assertRaisesRegex(safefiles.Stop, "changed during this run"):
            report.run(self.options())
        self.assertEqual(other, (self.out / "results.json").read_bytes())

    def test_printed_text_repeats_nothing_from_the_findings(self):
        self.add("DATA-04", key="four", title="A title to look for")
        self.report()
        self.assertNotIn("A title to look for", self.text)
        self.assertIn("2 threats", self.text)
