"""The checklist command: which attacks it chooses, and what it does with earlier groups."""
import contextlib
import errno
import hashlib
import io
import itertools
import json
import os
import re
import shutil
import signal
import sys
import tracemalloc
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from tests.support import (
    ROOT,
    SHIPPED_SCRIPTS,
    TempCase,
    expected_groups,
    fact,
    load_script,
    make_target,
    needs_unix,
    part,
    run_together,
)

import checklist  # isort: skip
import safefiles  # isort: skip
import scan  # isort: skip

validator = load_script("validate-catalog")
RAW = (ROOT / "catalog/attacks.json").read_bytes()
CATALOG = json.loads(RAW)
ATTACKS = {attack["id"]: attack for attack in CATALOG["attacks"]}
PLATFORMS = ("Kubernetes and containers", "Linux", "Windows")
ARCHETYPES = [item["id"] for item in json.loads(
    (ROOT / "method/archetypes.json").read_text(encoding="utf-8"))["archetypes"]]


class ChecklistCase(TempCase):
    def setUp(self):
        super().setUp()
        self.out = self.temp / "out"
        self.out.mkdir()
        self.addCleanup(signal.signal, signal.SIGINT, signal.getsignal(signal.SIGINT))

    def run_checklist(self, target=None):
        if target:
            (self.out / "target.json").write_text(json.dumps(target))
        with contextlib.redirect_stderr(io.StringIO()) as self.warnings:
            self.printed = checklist.run(SimpleNamespace(out=str(self.out)))
        return self.groups()

    def groups(self):
        paths = sorted((self.out / "groups").glob("[0-9]*.json"), key=lambda path: int(path.stem))
        return [json.loads(path.read_text(encoding="ascii")) for path in paths]

    def contents(self):
        return {path.name: path.read_bytes() for path in (self.out / "groups").iterdir()}

    def assert_stops(self, message, target=None):
        with self.assertRaisesRegex(safefiles.Stop, message) as caught:
            self.run_checklist(target)
        self.assertEqual(1, caught.exception.code)


class SelectionTest(ChecklistCase):
    def summary(self, groups):
        return [(group["parts"], None if group["domain"] == checklist.BETWEEN
                 else int(group["domain"].split(".")[0]),
                 [attack["id"] for attack in group["attacks"]]) for group in groups]

    def test_each_archetype_on_each_choice_of_platforms(self):
        """Compared with a separate count, which uses none of the shipped code."""
        sizes, choices = {}, [chosen for size in range(4)
                              for chosen in itertools.combinations(PLATFORMS, size)]
        for archetype in ARCHETYPES:
            for platforms in choices:
                target = make_target(part("orders", [archetype], platforms))
                found = [(names, int(attacks[0]["domain"].split(".")[0]),
                          [item["id"] for item in attacks])
                         for names, attacks in checklist.build_groups(target)]
                expected = expected_groups(target, CATALOG["attacks"])
                self.assertEqual(expected, found)
                ids = [name for *_, names in found for name in names]
                self.assertEqual(len(ids), len(set(ids)))
                sizes[archetype, platforms] = len(ids), len(found)
        # Fixed numbers from a one-time count of the catalog, so that a change of it is noticed.
        self.assertEqual({"web-api": (129, 22), "event-data": (98, 18), "cloud-k8s": (103, 20),
                          "ai-agentic": (124, 22), "cicd": (81, 16), "self-hosted": (134, 22),
                          "vehicle-os": (113, 19)}, {name: sizes[name, ()] for name in ARCHETYPES})
        self.assertEqual({"web-api": (160, 26), "event-data": (129, 22), "cloud-k8s": (153, 26),
                          "ai-agentic": (156, 26), "cicd": (114, 20), "self-hosted": (165, 26),
                          "vehicle-os": (126, 21)},
                         {name: sizes[name, PLATFORMS] for name in ARCHETYPES})

    def test_groups_hold_exact_copies_and_say_what_they_are_from(self):
        target = make_target(part("orders", ["web-api", "ai-agentic"], ["Linux"]))
        groups = self.run_checklist(target)
        self.assertEqual(expected_groups(target, CATALOG["attacks"]), self.summary(groups))
        schemas = [validator.load_schema(name) for name in ("group", "attacks")]
        for number, group in enumerate(groups, 1):
            self.assertEqual([], list(validator.schema_problems(group, schemas[0])))
            self.assertLessEqual(len(group["attacks"]), 8)
            for attack in group["attacks"]:
                self.assertEqual(ATTACKS[attack["id"]], attack)
                self.assertEqual(group["domain"], attack["domain"])
            self.assertEqual((number, len(groups), len(group["attacks"])),
                             (group["group"], group["groups"], group["unreviewed"]))
            self.assertEqual({"version": CATALOG["catalog_version"],
                              "sha256": hashlib.sha256(RAW).hexdigest()}, group["catalog"])
            self.assertEqual(hashlib.sha256((self.out / "target.json").read_bytes()).hexdigest(),
                             group["target_sha256"])
            self.assertEqual(["web-api", "ai-agentic"], group["draft_archetypes"])
        self.assertEqual([f"{number:02}.json" for number in range(1, len(groups) + 1)],
                         sorted(os.listdir(self.out / "groups")))
        self.assertIn("have no expert review yet", self.printed)
        self.assertIn("web-api, ai-agentic", self.printed)
        self.assertIn("No attack was checked yet", self.printed)

    def test_group_schema_has_all_fields_of_an_attack(self):
        copied = validator.load_schema("group")["properties"]["attacks"]["items"]
        original = validator.load_schema("attacks")["properties"]["attacks"]["items"]
        self.assertEqual(original["required"], copied["required"])
        self.assertEqual({key: field.get("type", "string")
                          for key, field in original["properties"].items()},
                         {key: field["type"] for key, field in copied["properties"].items()})

    def test_severity_reaches_the_groups_and_the_printed_text(self):
        groups = self.run_checklist(make_target())
        attacks = [attack for group in groups for attack in group["attacks"]]
        self.assertEqual([ATTACKS[attack["id"]]["severity"] for attack in attacks],
                         [attack["severity"] for attack in attacks])
        temporary = sum("level" in attack["severity"] for attack in attacks)
        self.assertGreater(temporary, 0)
        self.assertIn(f" Severity ratings are drafts: {len(attacks)} are not reviewed, and "
                      f"{temporary} of them have a temporary level. Catalog version 0.3.0.",
                      self.printed)
        schema = validator.load_schema("group")["properties"]["attacks"]["items"]
        severity = validator.load_schema("attacks")["properties"]["attacks"]["items"][
            "properties"]["severity"]
        self.assertEqual(severity["required"], schema["properties"]["severity"]["required"])
        self.assertEqual(set(severity["properties"]),
                         set(schema["properties"]["severity"]["properties"]))

    def test_temporary_levels_that_hide_harm_to_people_are_named(self):
        self.run_checklist(make_target(part("orders", ["ai-agentic", "cicd"])))
        listed = {attack["id"] for group in self.groups() for attack in group["attacks"]}
        hidden = {name for name in listed if "level" in ATTACKS[name]["severity"]
                  and ("/MSI:S" in ATTACKS[name]["severity"]["vector"]
                       or "/MSA:S" in ATTACKS[name]["severity"]["vector"])}
        self.assertEqual({"INPUT-15", "INPUT-25", "CONF-14"}, hidden)
        (line,) = [line for line in self.printed.splitlines() if "People can be harmed" in line]
        self.assertEqual(hidden, set(re.findall(r"[A-Z]+-[0-9]+", line.split("counts for:")[1])))
        rows = [{"id": name, "severity": {"vector": vector, **extra}} for name, vector, extra in (
            ("A-01", "x/MSA:S", {"level": "Low"}), ("A-02", "x/MSI:S", {"level": "Low"}),
            ("A-03", "x/MSI:S", {}), ("A-04", "x/MSI:N", {"level": "Low"}))]
        self.assertEqual(["A-01", "A-02"], checklist.harm_hidden([*rows, rows[0], {"id": "A-05"}]))

        def none_hidden(target):
            return []

        with mock.patch.object(checklist, "harm_hidden", none_hidden):
            self.run_checklist()
        self.assertNotIn("People can be harmed", self.printed)

    def test_only_reviewed_severities_are_not_counted(self):
        rows = [{"severity": {"review": "Reviewed"}}, {"severity": {"review": "Draft"}}, {}]
        self.assertEqual(2, checklist.unreviewed_severity(rows))
        real = checklist.build_groups

        def reviewed(target):
            return [(names, [{**attack, "severity": {"review": "Reviewed"}} for attack in same])
                    for names, same in real(target)]

        with mock.patch.object(checklist, "build_groups", reviewed):
            self.run_checklist(make_target())
        self.assertNotIn("Severity ratings", self.printed)

    def test_stray_names_in_groups(self):
        self.run_checklist(make_target())
        folder = self.out / "groups"
        (self.out / "findings").mkdir()
        (self.out / "findings/01.json").write_text("{}")
        (folder / "notes.txt").write_text("x")
        (folder / "a copy").mkdir()
        self.assert_stops("^groups/a copy and 1 more in groups in the --out folder do not belong "
                          r"to the checklist for this target\.json\. Nothing was replaced\. "
                          "Removing or moving these 2 files is enough for that$")
        (folder / "a copy").rmdir()
        self.assert_stops("^groups/notes.txt in the --out folder does not belong.*that one file "
                          "is enough for that$")
        # A finding without its group is a second problem, so it is named as well.
        (self.out / "findings/99.json").write_text("{}")
        self.assert_stops("^groups/notes.txt .* for that. Also, there are findings, but no groups")
        (self.out / "findings/99.json").unlink()
        # With a group that is not right, moving the stray file alone would not be enough.
        content = (folder / "02.json").read_bytes()
        (folder / "02.json").write_bytes(b"{}")
        self.assert_stops("other content")
        (folder / "02.json").write_bytes(content)
        (folder / "notes.txt").unlink()
        self.run_checklist()
        self.assertTrue((self.out / "findings/01.json").exists())

    def test_parts_and_connected_pairs(self):
        parts = (part("orders"), part("billing", ["event-data"], ["Linux"]),
                 part("agent", ["ai-agentic"], ["Kubernetes and containers"]), part("alone"))
        target = make_target(*parts, level=3,
                             connections=[("agent", "orders"), ("orders", "billing")])
        groups = self.run_checklist(target)
        self.assertEqual(expected_groups(target, CATALOG["attacks"]), self.summary(groups))
        units = [names for names, _ in itertools.groupby(group["parts"] for group in groups)]
        self.assertEqual([["orders"], ["billing"], ["agent"], ["alone"], ["orders", "billing"],
                          ["orders", "agent"]], units)
        shared = [group for group in groups if len(group["parts"]) == 2]
        self.assertEqual({checklist.BETWEEN}, {group["domain"] for group in shared})
        self.assertEqual(2, len(shared))  # one short group for each pair
        self.assertGreater(sum(len(group["attacks"]) for group in shared[:9]), 8)  # not cut to 8
        for names in units:
            ids = [attack["id"] for group in groups if group["parts"] == names
                   for attack in group["attacks"]]
            self.assertEqual(len(ids), len(set(ids)))
        self.assertIn("orders with billing: ", self.printed)
        self.assertNotIn("No connected parts", self.printed)
        with mock.patch.object(checklist, "write_groups", return_value=0):
            self.run_checklist(make_target(*parts, level=3))
        self.assertIn("No connected parts are recorded", self.printed)

    def test_attack_of_a_pair_fits_one_part_as_a_whole(self):
        """An archetype of one part with a platform of the other part is not a match."""
        wrong = [attack["id"] for attack in ATTACKS.values()
                 if attack["platform"] == "Linux" and "web-api" in attack["archetypes"]]
        self.assertTrue(wrong)
        fake = {**ATTACKS[wrong[0]], "domain": "4. Authorization", "archetypes": ["web-api"]}
        target = make_target(part("a"), part("b", ["cicd"], ["Linux"]), part("c"), level=3,
                             connections=[("a", "b")])
        with mock.patch.object(checklist, "load_shared",
                               return_value=({"attacks": [fake, ATTACKS["DATA-01"]]}, "")):
            groups = checklist.build_groups(target)
        self.assertEqual([["DATA-01"]] * 3, [[attack["id"] for attack in attacks]
                                             for _, attacks in groups])

    def test_order_is_numeric(self):
        def attack(name, domain):
            return {**ATTACKS["DATA-01"], "id": name, "domain": domain}

        given = [attack("INPUT-01", "10. Input"), attack("EXPO-100", "2. Exposure"),
                 attack("EXPO-99", "2. Exposure"), attack("LNX-01", "15. OS"),
                 attack("K8S-02", "15. OS")]
        for attacks in itertools.permutations(given):
            with mock.patch.object(checklist, "load_shared",
                                   return_value=({"attacks": attacks}, "")):
                groups = checklist.build_groups(make_target())
            self.assertEqual([["EXPO-99", "EXPO-100"], ["INPUT-01"], ["K8S-02", "LNX-01"]],
                             [[item["id"] for item in same] for _, same in groups])

    def test_no_valid_target_has_too_many_groups(self):
        """The largest one: 100 parts of every kind, all connected."""
        parts = [part(f"p{number}", ARCHETYPES, PLATFORMS, services=1) for number in range(100)]
        pairs = list(itertools.combinations([item["id"] for item in parts], 2))
        groups = checklist.build_groups(make_target(*parts, level=4, connections=pairs))
        small = make_target(*parts[:2], level=4, connections=pairs[:1])
        expected = expected_groups(small, CATALOG["attacks"])
        ends = [sum(len(names) == size for names, *_ in expected) for size in (1, 2)]
        self.assertEqual(50 * ends[0] + 4950 * ends[1], len(groups))
        self.assertEqual([ids for _, _, ids in expected[-ends[1]:]],
                         [[item["id"] for item in same] for _, same in groups[-ends[1]:]])

        contents = {}  # each group is made only when it is needed

        def write_groups(results, made, target_hash, out):
            contents.update(made)
            return 0

        target = make_target(*parts, level=4, connections=pairs)
        with mock.patch.object(checklist, "write_groups", write_groups):
            tracemalloc.start()
            self.addCleanup(tracemalloc.stop)
            self.run_checklist(target)
            self.assertLess(tracemalloc.get_traced_memory()[1], 100 * 1024 * 1024)
        self.assertEqual(len(groups), len(contents))
        last = json.loads(contents[f"{len(groups)}.json"]())
        self.assertEqual((len(groups), ["p98", "p99"]), (last["group"], last["parts"]))
        self.assertLess(len(self.printed), 10_000)
        self.assertIn("  p99: ", self.printed)
        self.assertIn("and 4950 more connected pairs", self.printed)

    def test_target_that_cannot_be_broken_down(self):
        whole = part("all", ["web-api"], services=20)
        reason = {"text": "One shared process", **fact("confirmed"), "confirmed_by_user": True}
        target = make_target(whole, level=4, cannot_break_down=reason)
        groups = self.run_checklist(target)
        self.assertEqual(expected_groups(target, CATALOG["attacks"]), self.summary(groups))
        schema = validator.load_schema("group")
        for group in groups:
            self.assertIs(True, group["high_level"])
            self.assertEqual([], list(validator.schema_problems(group, schema)))
        self.assertIn("must be labeled high-level", self.printed)
        self.assertNotIn("No connected parts", self.printed)
        self.out = self.temp / "broken-down"
        self.out.mkdir()
        groups = self.run_checklist(make_target(*(part(name, services=5) for name in "abcd"),
                                                level=4))
        self.assertFalse([group for group in groups if "high_level" in group])
        self.assertNotIn("high-level", self.printed)


class RerunTest(ChecklistCase):
    def test_same_target_gives_the_same_bytes_and_changes_nothing(self):
        self.run_checklist(make_target())
        first = self.contents()
        times = {path: path.stat().st_mtime_ns for path in (self.out / "groups").iterdir()}
        (self.out / "findings").mkdir()
        (self.out / "findings/01.json").write_text("{}")
        (self.out / "groups/.DS_Store").write_text("x")
        self.run_checklist()
        self.assertIn("0 of them new", self.printed)
        self.assertEqual(times, {path: path.stat().st_mtime_ns for path in times})
        self.out = self.temp / "again"
        self.out.mkdir()
        self.run_checklist(make_target())
        self.assertEqual(first, self.contents())

    def test_changed_target_or_catalog_replaces_nothing(self):
        self.run_checklist(make_target())
        first = self.contents()
        self.assert_stops("other content.*Nothing was replaced",
                          make_target(part("orders", ["cicd"])))
        self.assert_stops("other content", make_target(name="Another name"))
        self.assertEqual(first, self.contents())
        (self.out / "target.json").write_text(json.dumps(make_target()))
        real = checklist.load_shared
        with mock.patch.object(checklist, "load_shared", lambda name: (real(name)[0], "0" * 64)):
            self.assert_stops("other content")
        self.assertEqual(first, self.contents())
        self.run_checklist()

    def test_anything_unexpected_in_the_folder_stops_the_run(self):
        self.run_checklist(make_target())
        folder = self.out / "groups"
        (folder / "99.json").write_text("{}")
        self.assert_stops("groups/99.json in the --out folder does not belong.*Removing or moving "
                          "that one file is enough")
        (folder / "99.json").unlink()
        for content in (b"", (folder / "03.json").read_bytes() + b" ", b"{}"):
            (folder / "03.json").write_bytes(content)
            (folder / "05.json").unlink(missing_ok=True)
            self.assert_stops("other content")
            self.assertEqual(content, (folder / "03.json").read_bytes())
            self.assertFalse((folder / "05.json").exists())

    def test_findings_without_groups(self):
        (self.out / "findings").mkdir()
        (self.out / "findings/.DS_Store").write_text("x")
        self.run_checklist(make_target())
        for path in (self.out / "groups").iterdir():
            path.unlink()
        (self.out / "findings/01.json").write_text("{}")
        self.assert_stops("findings, but no groups that they belong to")
        (self.out / "groups").rmdir()
        self.assert_stops("findings, but no groups that they belong to")
        self.assertFalse((self.out / "groups").exists())

    def test_findings_need_a_group_from_before_the_run(self):
        self.run_checklist(make_target())
        whole = self.contents()
        (self.out / "findings").mkdir()
        for kept, finding in (("02.json", "01.json"), ("01.json", "99.json"),
                              ("01.json", "notes.txt"), ("01.json", "02.json")):
            for name in whole:
                (self.out / "groups" / name).unlink(missing_ok=True)
            (self.out / "groups" / kept).write_bytes(whole[kept])
            (self.out / "findings" / kept).write_text("{}")
            (self.out / "findings" / finding).write_text("{}")
            with self.subTest(finding):
                self.assert_stops("findings, but no groups that they belong to")
                self.assertEqual({kept: whole[kept]}, self.contents())
            (self.out / "findings" / finding).unlink()
            self.run_checklist()  # with a finding for the group that was there
            self.assertIn("21 of them new", self.printed)
            self.assertEqual(whole, self.contents())
            (self.out / "findings" / kept).unlink()

    def during(self, action, name="03.json"):
        """Do something, as another program could, just before this group is written."""
        real = checklist.save

        def save(folder, group, content):
            if group == name:
                action()
            real(folder, group, content)

        return mock.patch.object(checklist, "save", save)

    def test_only_what_is_true_at_the_end_is_reported(self):
        self.run_checklist(make_target())
        whole, folder, path = self.contents(), self.out / "groups", self.out / "target.json"

        def write_all():
            for name, content in whole.items():
                (folder / name).write_bytes(content)

        def stop():
            os.kill(os.getpid(), signal.SIGINT)

        def finished_by_another(then=lambda: None):
            write_all()
            then()

        def moved():
            folder.rename(self.temp / "moved")

        def reset():
            for name in whole:
                (folder / name).unlink(missing_ok=True)

        reset()
        for then in (lambda: None, stop):  # the set is complete, so Ctrl+C does not say otherwise
            with self.during(lambda then=then: finished_by_another(then)):
                self.run_checklist()
            self.assertIn("22 group(s) in groups, 2 of them new", self.printed)
            self.assertEqual(whole, self.contents())
            reset()
        with self.during((folder / "01.json").unlink):
            self.assert_stops("^Groups were moved or deleted.*21 of 22 groups are there, and this "
                              "run wrote 22. Run this again")
        self.run_checklist()
        self.assertIn("1 of them new", self.printed)
        reset()
        with self.during(lambda: (folder / "02.json").write_text("other")):
            self.assert_stops("other content")
        reset()
        with self.during(lambda: (folder / "99.json").write_text("{}")):
            self.assert_stops("groups/99.json in the --out folder does not belong")
        (folder / "99.json").unlink()
        reset()
        for target in (make_target(confirmed_by_user=False), make_target(name="Another name")):
            with self.during(lambda target=target: path.write_text(json.dumps(target))):
                self.assert_stops("target.json has changed during this run.*with 22 of its 22")
            self.assertEqual(whole, self.contents())
            path.write_text(json.dumps(make_target()))
            reset()
        with self.during(path.unlink):
            self.assert_stops("target.json in the --out folder cannot be read: No such file")
        reset()
        with self.during(moved):
            self.assert_stops("not complete: 0 of 22 groups are there, and this run wrote",
                              make_target())

    def test_results_folder_is_still_the_chosen_one(self):
        """Whatever is now at the path, and at whatever moment it was put there."""
        target, elsewhere = json.dumps(make_target()), self.temp / "elsewhere"
        elsewhere.mkdir()

        def same_again():
            self.out.mkdir()
            (self.out / "target.json").write_text(target)

        for number, (then, message) in enumerate((
                (lambda: None, "No such file"), (same_again, "moved or replaced"),
                (lambda: shutil.copytree(self.out.with_suffix(".old"), self.out), "moved or"),
                (lambda: self.out.write_text("x"), "moved or replaced"),
                (lambda: self.out.symlink_to(elsewhere), "moved or replaced"),
                (lambda: self.out.symlink_to(self.out.with_suffix(".old")), None))):
            for name in ("01.json", "22.json"):
                self.out = self.temp / f"out-{number}-{name[:2]}"
                self.out.mkdir()

                def move(then=then):
                    self.out.rename(self.out.with_suffix(".old"))
                    then()

                with self.subTest(number, name=name), self.during(move, name):
                    if message:
                        self.assert_stops(f"--out .*no longer leads to the folder .*{message}.*Run "
                                          "this again", make_target())
                    else:  # the path leads to the same folder, so the result is where it should be
                        self.run_checklist(make_target())
                self.assertEqual(22, len(os.listdir(self.out.with_suffix(".old") / "groups")))
        self.assertEqual([], os.listdir(elsewhere))

    def test_link_to_the_results_folder_that_is_changed(self):
        real, link = self.out, self.temp / "link"
        (self.temp / "other").mkdir()
        link.symlink_to(real)
        (real / "target.json").write_text(json.dumps(make_target()))

        def change():
            link.unlink()
            link.symlink_to(self.temp / "other")

        with self.during(change), self.assertRaisesRegex(safefiles.Stop, "no longer leads to"):
            checklist.run(SimpleNamespace(out=str(link)))
        self.assertEqual([], os.listdir(self.temp / "other"))

    def test_several_causes_are_all_reported(self):
        def fail():
            self.out.rename(self.temp / "moved")
            raise safefiles.Stop("No space")

        with self.during(fail):
            self.assert_stops("^No space. --out .*no longer leads to", make_target())

    def test_finding_that_arrives_at_any_moment(self):
        """Just before or after each system call for a group, and in each kind of finding."""
        for call in ("mkdir", "fsync", "link", "unlink", "rmdir"):
            for before in (True, False):
                for make in (Path.touch, Path.mkdir, lambda path: path.symlink_to("none")):
                    self.out = self.temp / "late"
                    (self.out / "findings").mkdir(parents=True)
                    finding, count, real = self.out / "findings/03.json", [], getattr(os, call)

                    def changed(*args, real=real, before=before, make=make,
                                count=count, finding=finding, call=call, **options):
                        there = (self.out / "groups/02.json").exists()
                        if there and not count and before:
                            count.append(make(finding))
                        result = real(*args, **options)
                        if there and not count:
                            count.append(make(finding))
                        return result

                    with self.subTest(call, before=before), mock.patch.object(os, call, changed):
                        self.assert_stops("findings, but no groups", make_target())
                    self.assertEqual([None], count)
                    for _ in range(2):  # and each later run finds the same
                        self.assertEqual(["01.json", "02.json"], sorted(self.contents()))
                        self.assert_stops("findings, but no groups")
                    finding.rmdir() if finding.is_dir() else finding.unlink()
                    self.run_checklist()
                    self.assertIn("20 of them new", self.printed)
                    shutil.rmtree(self.out)

    def test_group_is_not_even_created_if_its_finding_is_there(self):
        """A run that is killed could otherwise leave it there."""
        (self.out / "findings").mkdir()
        real, linked = os.link, []

        def link(source, name, **options):
            linked.append(name)
            real(source, name, **options)

        with mock.patch.object(os, "link", link), self.during(
                (self.out / "findings/05.json").touch):
            self.assert_stops("findings, but no groups", make_target())
        self.assertEqual([f"0{number}.json" for number in range(1, 5)], linked)

    def test_group_that_cannot_be_taken_back_is_named(self):
        (self.out / "findings").mkdir()
        real = os.unlink

        def link(source, name, real=os.link, **options):
            real(source, name, **options)
            if name == "03.json":
                (self.out / "findings/03.json").touch()

        def unlink(name, **options):
            if name == "03.json":
                raise OSError(errno.EROFS, "Read-only")
            real(name, **options)

        with mock.patch.object(os, "link", link), mock.patch.object(os, "unlink", unlink):
            self.assert_stops("^there are findings, but no groups|not complete", make_target())
        self.assertIn("groups/03.json may be newer than its finding, but could not be deleted: "
                      "Read-only. Delete it yourself", self.warnings.getvalue())

    def test_group_that_is_not_taken_back_is_never_a_success(self):
        """Also for the last group, or if another run has added all the others."""
        self.run_checklist(make_target())
        whole, real, real_unlink = self.contents(), os.link, os.unlink
        for name, others in (("22.json", False), ("03.json", True), ("03.json", False)):
            shutil.rmtree(self.out)
            (self.out / "findings").mkdir(parents=True)

            def link(source, made, name=name, others=others, **options):
                real(source, made, **options)
                if made == name:
                    (self.out / "findings" / name).touch()
                    for other in whole if others else ():
                        (self.out / "groups" / other).write_bytes(whole[other])

            def unlink(made, name=name, **options):
                if made == name:
                    raise OSError(errno.EROFS, "Read-only")
                real_unlink(made, **options)

            with self.subTest(name, others=others), mock.patch.object(os, "link", link), \
                    mock.patch.object(os, "unlink", unlink):
                self.assert_stops("findings, but no groups.*Do not use the checklist",
                                  make_target())
                self.assertIn(f"groups/{name} may be newer", self.warnings.getvalue())

    def test_finding_of_another_run_that_is_done_is_no_conflict(self):
        self.run_checklist(make_target())
        whole = self.contents()
        for path in (self.out / "groups").iterdir():
            path.unlink()

        def other():
            for name, content in whole.items():
                (self.out / "groups" / name).write_bytes(content)
            (self.out / "findings").mkdir()
            (self.out / "findings/02.json").touch()

        with self.during(other):
            self.run_checklist()
        self.assertIn("2 of them new", self.printed)

    def test_every_system_error_names_its_item_and_cause(self):
        """Each call fails once, at each of the moments when a run without findings uses it."""
        self.run_checklist(make_target())
        whole = self.contents()
        for call in ("open", "fstat", "stat", "scandir", "mkdir", "link", "fsync", "close"):
            for moment in (1, 2, 3, 4, 7, 12, 20, 40):
                self.out = self.temp / f"{call}-{moment}"
                (self.out / "findings").mkdir(parents=True)
                (self.out / "target.json").write_text(json.dumps(make_target()))
                safefiles.installed(), checklist.load_shared("archetypes")
                safefiles.load_schema("target")
                calls, real = [], getattr(os, call)

                def failing(*args, call=call, calls=calls, real=real, moment=moment, **options):
                    calls.append(args)
                    if len(calls) == moment:
                        if call == "close":
                            real(*args)
                        raise OSError(errno.EIO, "Broken disk")
                    return real(*args, **options)

                with self.subTest(call, moment=moment):
                    with mock.patch.object(os, call, failing):
                        try:
                            self.run_checklist()
                            message = self.warnings.getvalue()
                        except safefiles.Stop as stop:
                            message = f"{stop} {self.warnings.getvalue()}"
                    if len(calls) >= moment and message:
                        self.assertIn("Broken disk", message)
                        self.assertRegex(message, "--out|groups|findings|target.json|json|late")
                    self.run_checklist()
                    for path in (self.out / "groups").glob(".*.tmp"):
                        shutil.rmtree(path)  # named in the warning
                    self.assertEqual(whole, self.contents())

    def test_failure_is_reported_with_what_is_there_at_the_end(self):
        """Another run has added groups before this one fails."""
        self.run_checklist(make_target())
        whole, folder = self.contents(), self.out / "groups"
        real = checklist.save
        for others, error in ((("04.json", "05.json"), "4 of 22 groups are there, and this run "
                                                       "wrote 2"), (tuple(whole), None)):
            for name in whole:
                (folder / name).unlink()

            def save(target, name, content, others=others):
                if name == "03.json":
                    for other in others:
                        (folder / other).write_bytes(whole[other])
                    raise safefiles.Stop("No space")
                real(target, name, content)

            with mock.patch.object(checklist, "save", save):
                if error:
                    self.assert_stops(f"^No space. The checklist is not complete: {error}")
                    self.run_checklist_after(whole)
                else:
                    self.run_checklist()
                    self.assertIn("2 of them new", self.printed)

    def run_checklist_after(self, whole):
        with mock.patch.object(checklist, "save", scan.save):
            self.run_checklist()
        self.assertEqual(whole, self.contents())

    def test_read_error_is_not_reported_as_other_content(self):
        self.run_checklist(make_target())
        whole, real = self.contents(), os.open
        for path, message in (("05.json", "groups/05.json cannot be read: Broken disk. Nothing was "
                                          "replaced. Run this again"),
                              ("groups", "groups in the --out folder .*Broken disk"),
                              ("target.json", "target.json .*cannot be read: Broken disk")):
            def failing(name, *args, path=path, **options):
                if os.path.basename(name) == path:
                    raise OSError(errno.EIO, "Broken disk")
                return real(name, *args, **options)

            with self.subTest(path), mock.patch.object(os, "open", failing):
                self.assert_stops(message)
            self.assertEqual(whole, self.contents())
            self.run_checklist()
            self.assertIn("0 of them new", self.printed)

    def test_second_interrupt_takes_effect_at_once(self):
        def twice():
            os.kill(os.getpid(), signal.SIGINT)
            os.kill(os.getpid(), signal.SIGINT)

        with self.during(twice), self.assertRaises(KeyboardInterrupt):
            self.run_checklist(make_target())
        self.assertEqual(["01.json", "02.json"], sorted(self.contents()))

    def test_run_that_stops_halfway_is_visibly_incomplete_and_can_go_on(self):
        self.run_checklist(make_target())
        whole = self.contents()
        for number, (call, error) in enumerate((
                ("link", OSError(errno.ENOSPC, "No space")),
                ("fsync", OSError(errno.EIO, "Broken")),
                ("link", KeyboardInterrupt()))):
            self.out = self.temp / f"stopped{number}"
            self.out.mkdir()
            calls, real = [], getattr(os, call)

            def failing(*args, calls=calls, real=real, error=error, **options):
                calls.append(args)
                if len(calls) == 6:
                    raise error
                return real(*args, **options)

            with self.subTest(call, error=error), mock.patch.object(os, call, failing):
                if isinstance(error, OSError):
                    self.assert_stops(f"{error.strerror}.*not complete: 5 of 22 groups are there",
                                      make_target())
                else:
                    with self.assertRaises(KeyboardInterrupt):
                        self.run_checklist(make_target())
            self.assertEqual({name: whole[name] for name in sorted(whole)[:5]}, self.contents())
            self.assertEqual({22}, {group["groups"] for group in self.groups()})
            self.run_checklist()
            self.assertIn("17 of them new", self.printed)
            self.assertEqual(whole, self.contents())

    def test_interrupt_takes_effect_between_two_groups(self):
        for last in (False, True):
            self.out = self.temp / f"last-{last}"
            self.out.mkdir()
            calls, real = [], checklist.save

            def save(folder, name, content, last=last, calls=calls, real=real):
                calls.append(name)
                if len(calls) == (22 if last else 3):
                    os.kill(os.getpid(), signal.SIGINT)
                real(folder, name, content)

            with mock.patch.object(checklist, "save", save):
                if last:
                    self.run_checklist(make_target())
                else:
                    self.assert_stops("interrupted. .*not complete: 3 of 22", make_target())
            self.assertEqual(22 if last else 3, len(self.contents()))

    @needs_unix
    def test_links_and_files_in_place_of_a_folder(self):
        elsewhere = self.temp / "elsewhere"
        elsewhere.mkdir()
        for name in ("groups", "findings"):
            for make in (lambda path: path.symlink_to(elsewhere),
                         lambda path: path.write_text("x")):
                path = self.out / name
                make(path)
                self.assert_stops(f"{name} in the --out folder is not a folder", make_target())
                path.unlink()
        self.assertEqual([], os.listdir(elsewhere))

    @needs_unix
    def test_simultaneous_runs(self):
        (self.out / "target.json").write_text(json.dumps(make_target()))
        command = [sys.executable, SHIPPED_SCRIPTS / "sa.py", "checklist", "--out", self.out]
        for status, _, error in run_together(command):
            self.assertEqual((0, ""), (status, error))
        whole = self.contents()
        self.assertEqual(22, len(whole))
        self.run_checklist()

    def test_groups_of_another_run_are_not_mixed(self):
        real = checklist.save

        def save(folder, name, content):
            (self.out / "groups" / name).write_text("other run")
            real(folder, name, content)

        with mock.patch.object(checklist, "save", save):
            self.assert_stops("other content", make_target())
        self.assertEqual({"01.json": b"other run"}, self.contents())

    def test_wrong_folder(self):
        for out in ("", str(self.temp / "none"), str(ROOT / "README.md")):
            with self.assertRaisesRegex(safefiles.Stop, "--out .*not a folder") as caught:
                checklist.run(SimpleNamespace(out=out))
            self.assertEqual(2, caught.exception.code)
        self.assert_stops("target.json in the --out folder cannot be read")
        self.assertEqual([], os.listdir(self.out))
