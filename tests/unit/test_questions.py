"""The questions command: which questions it lists, in which order, and what it never replaces."""
import contextlib
import copy
import errno
import hashlib
import io
import itertools
import json
import os
import shutil
import signal
from types import SimpleNamespace
from unittest import mock

from tests.support import (
    ROOT,
    TempCase,
    expected_questions,
    fact,
    load_script,
    make_target,
    part,
)

import checklist  # isort: skip
import questions  # isort: skip
import safefiles  # isort: skip

validator = load_script("validate-catalog")
RAW = (ROOT / "catalog/questions.json").read_bytes()
BANK = json.loads(RAW)
RECORDS = {question["id"]: question for question in BANK["questions"]}
ATTACKS = json.loads((ROOT / "catalog/attacks.json").read_text(encoding="utf-8"))["attacks"]
ARCHETYPES = json.loads((ROOT / "method/archetypes.json").read_text(encoding="utf-8"))["archetypes"]
KINDS = [item["id"] for item in ARCHETYPES]


class QuestionsCase(TempCase):
    def setUp(self):
        super().setUp()
        self.out = self.temp / "out"
        self.out.mkdir()
        self.addCleanup(signal.signal, signal.SIGINT, signal.getsignal(signal.SIGINT))

    def run_questions(self, target=None):
        if target:
            (self.out / "target.json").write_text(json.dumps(target))
        with contextlib.redirect_stderr(io.StringIO()) as self.warnings:
            self.printed = questions.run(SimpleNamespace(out=str(self.out)))
        return json.loads((self.out / "questions.json").read_text(encoding="ascii"))

    def assert_stops(self, message, target=None):
        with self.assertRaisesRegex(safefiles.Stop, message) as caught:
            self.run_questions(target)
        self.assertEqual(1, caught.exception.code)


class ChoiceTest(QuestionsCase):
    def check(self, target):
        """Compared with a separate selection and ranking, which uses none of the shipped code."""
        expected = expected_questions(target, BANK["questions"], ATTACKS, ARCHETYPES)
        chosen = questions.choose(target)["questions"]
        self.assertEqual(expected, [(item["id"], item["checklist_attacks"]) for item in chosen])
        self.assertEqual(list(range(1, len(chosen) + 1)), [item["rank"] for item in chosen])
        self.assertEqual(len(chosen), len({item["id"] for item in chosen}))
        return chosen

    def test_each_archetype_alone(self):
        sizes = {}
        for kind in KINDS:
            for platforms in ((), ("Linux", "Windows", "Kubernetes and containers")):
                chosen = self.check(make_target(part("orders", [kind], platforms)))
            sizes[kind] = len(chosen), sum(item["needed_before_start"] for item in chosen)
        # Fixed numbers from a one-time count of the bank, so that a change of it is noticed.
        self.assertEqual({"web-api": (131, 31), "event-data": (126, 31), "cloud-k8s": (136, 36),
                          "ai-agentic": (142, 42), "cicd": (130, 36), "self-hosted": (140, 38),
                          "vehicle-os": (102, 28)}, sizes)

    def test_several_archetypes_and_parts(self):
        for kinds in itertools.combinations(KINDS, 2):
            one = self.check(make_target(part("orders", kinds)))
            parts = [part("a", kinds[:1]), part("b", kinds[1:]), part("c", kinds)]
            self.assertEqual(one, self.check(make_target(  # each question and attack counts once
                *parts, level=3, connections=[("a", "b"), ("c", "b")])))
        everything = self.check(make_target(part("orders", KINDS)))
        left = set(RECORDS) - {item["id"] for item in everything}
        self.assertEqual({"SCORE-01", "SCORE-02", "CORE-11"}, left)  # every other one can be asked

    def test_order_does_not_depend_on_the_order_of_archetypes(self):
        target = make_target(part("orders", ["cicd", "web-api"]))
        other = make_target(part("orders", ["web-api", "cicd"]))
        self.assertEqual(*map(questions.choose, (target, other)))

    def test_file_holds_exact_records_and_says_what_it_is_from(self):
        data = self.run_questions(make_target(part("orders", ["web-api", "event-data"])))
        self.assertEqual([], list(validator.schema_problems(
            data, validator.load_schema("question-list"))))
        for item in data["questions"]:
            self.assertEqual(["rank", "checklist_attacks"], list(item)[:2])
            del item["rank"], item["checklist_attacks"]
            self.assertEqual(json.dumps(RECORDS[item["id"]]), json.dumps(item))
        self.assertEqual({"version": BANK["question_bank_version"],
                          "sha256": hashlib.sha256(RAW).hexdigest()}, data["question_bank"])
        self.assertEqual(hashlib.sha256((ROOT / "catalog/attacks.json").read_bytes()).hexdigest(),
                         data["catalog"]["sha256"])
        self.assertEqual(hashlib.sha256((self.out / "target.json").read_bytes()).hexdigest(),
                         data["target_sha256"])
        self.assertEqual((10, ["web-api", "event-data"], [], ["SCORE-01", "SCORE-02", "CORE-11"]),
                         (data["ask_at_most"], data["draft_archetypes"],
                          data["archetypes_without_questions"], data["scoring_questions"]))
        self.assertEqual({"Reviewed"}, {item["review"] for item in data["questions"]})
        self.assertEqual(0, data["unreviewed"])
        for text in ("155 question(s) are in questions.json", "written by this run",
                     "asked and answered none", "First finish looking in the code and documents",
                     "ONE list, ordered by rank, of at most the first 10 that are still open and "
                     "whose answer could change a result or a score",
                     "every question that still applies and has no answer becomes an assumption",
                     "except where that text says to stop", "the user skipped among the 10",
                     "CORE-01 must have an answer", "it counts as one of the 10",
                     "The order by rank holds for any subset", "SCORE-01, SCORE-02, CORE-11",
                     "all 155 questions were reviewed. 281 of the 281 attacks in the catalog and "
                     "the archetypes web-api, event-data were not"):
            self.assertIn(text, self.printed)
        self.assertLess(len(self.printed), 2500)
        self.assertNotIn("No question set", self.printed)
        self.assertNotIn("high-level", self.printed)
        lines = (self.out / "questions.json").read_text().count("\n")
        self.assertIn(f"({lines:,} lines)", self.printed)

    def test_question_list_schema_has_all_fields_of_a_question(self):
        copied = validator.load_schema("question-list")["properties"]["questions"]["items"]
        original = validator.load_schema("questions")["properties"]["questions"]["items"]
        self.assertEqual(["rank", "checklist_attacks", *original["required"]], copied["required"])
        self.assertEqual({"rank", "checklist_attacks", *original["properties"]},
                         set(copied["properties"]))

    def with_bank(self, change):
        """Use a changed copy of the question bank."""
        bank, real = copy.deepcopy(BANK), questions.load_shared
        change({item["id"]: item for item in bank["questions"]})
        return mock.patch.object(questions, "load_shared", lambda name: (
            (bank, "0" * 64) if name == "questions" else real(name)))

    def test_unreviewed_questions_are_counted(self):
        def change(records):
            for name in ("CORE-02", "WEB-01", "AI-01"):  # the last one is not for this target
                records[name]["review"] = "To review"

        with self.with_bank(change):
            data = self.run_questions(make_target())
        self.assertEqual(2, data["unreviewed"])
        self.assertIn("Draft: 129 of these 131 questions were reviewed. 281 of the", self.printed)

    def test_question_that_must_be_answered_is_first(self):
        for kind in KINDS:
            chosen = questions.choose(make_target(part("orders", [kind])))["questions"]
            self.assertEqual((["CORE-01"], "CORE-01"), (
                [item["id"] for item in chosen if "must_be_answered" in item], chosen[0]["id"]))
        # The field decides, and not the text: it also goes before those needed at the start.
        with self.with_bank(lambda records: (records["CORE-01"].pop("must_be_answered"),
                                             records["WEB-02"].update(must_be_answered=True,
                                                                      needed_before_start=False))):
            data = self.run_questions(make_target())
        self.assertEqual("WEB-02", data["questions"][0]["id"])
        self.assertNotIn("CORE-01 must", self.printed)
        with self.with_bank(lambda records: records["CORE-01"].pop("must_be_answered")):
            data = questions.choose(make_target())
        self.assertGreater([item["id"] for item in data["questions"]].index("CORE-01"), 10)

    def test_archetype_without_questions_is_named(self):
        for kinds in (["vehicle-os"], ["web-api", "vehicle-os"]):
            self.out = self.temp / str(len(kinds))
            self.out.mkdir()
            data = self.run_questions(make_target(part("car", kinds)))
            self.assertEqual(["vehicle-os"], data["archetypes_without_questions"])
            self.assertIn("No question set exists for vehicle-os.", self.printed)
            self.assertIn("nothing asks about what is special to it", self.printed)

    def test_target_that_cannot_be_broken_down(self):
        reason = {"text": "One shared process", **fact("confirmed"), "confirmed_by_user": True}
        data = self.run_questions(make_target(part("all", services=20), level=4,
                                              cannot_break_down=reason))
        self.assertIs(True, data["high_level"])
        self.assertIn("must be labeled high-level", self.printed)


class OtherCommandTest(QuestionsCase):
    """Both commands must refuse to work beside output of the other one for another target."""

    def setUp(self):
        super().setUp()
        self.target = make_target()

    def use(self, target):
        (self.out / "target.json").write_text(json.dumps(target))

    def run_command(self, module):
        with contextlib.redirect_stderr(io.StringIO()):
            return module.run(SimpleNamespace(out=str(self.out)))

    def everything(self):
        return {str(path.relative_to(self.out)): path.is_file() and path.read_bytes()
                for path in self.out.rglob("*")}

    def assert_refused(self, module, *texts,
                       advice="Nothing was written. Use a new --out folder, or move"):
        before = self.everything()
        with self.assertRaises(safefiles.Stop) as caught:
            self.run_command(module)
        self.assertEqual(before, self.everything())  # not even an empty groups folder
        for text in (*texts, advice):
            self.assertIn(text, str(caught.exception))

    GROUPS = ("groups/01.json", "or move groups, findings, and results away")
    LIST = ("questions.json in", "or move questions.json and answers.json away")

    def test_target_changed_between_the_commands(self):
        other, stale = make_target(part("car", ["vehicle-os"])), "is for another target.json"
        for first, second, texts in ((checklist, questions, self.GROUPS),
                                     (questions, checklist, self.LIST)):
            shutil.rmtree(self.out)
            self.out.mkdir()
            self.use(self.target)
            self.run_command(first)
            self.use(other)
            self.assert_refused(second, stale, *texts)
            self.assert_refused(second, stale, *texts)  # nor does a rerun accept it
            self.use(self.target)
            for module in (second, first, second):  # all of it matches again
                self.run_command(module)
            self.use(other)
            self.assert_refused(first, "is for another target.json")
            self.assert_refused(second, "is for another target.json")

    def test_rerun_whose_own_output_matches(self):
        other = make_target(name="Another name")
        self.use(other)
        self.run_command(checklist)
        self.out.rename(self.temp / "other")
        self.out.mkdir()
        self.use(self.target)
        self.run_command(questions)
        shutil.copytree(self.temp / "other/groups", self.out / "groups")
        self.assert_refused(questions, *self.GROUPS)  # its own list is right
        self.use(other)
        self.assert_refused(checklist, *self.LIST)  # its own groups are right
        (self.out / "questions.json").unlink()  # what the message says
        self.run_command(checklist)
        self.run_command(questions)

    def test_other_attack_catalog(self):
        real = checklist.load_shared
        newer = mock.patch.object(checklist, "load_shared", lambda name: (
            real(name)[0], "0" * 64 if name == "attacks" else real(name)[1]))
        for first, second, texts in ((checklist, questions, self.GROUPS),
                                     (questions, checklist, self.LIST)):
            self.out = self.temp / first.NAME
            self.out.mkdir()
            self.use(self.target)
            self.run_command(first)
            with newer:
                self.assert_refused(second, "attack catalog", *texts)
            self.run_command(second)

    def test_damaged_output_of_the_other_command(self):
        for first, second, name, texts in (
                (checklist, questions, "groups/01.json", self.GROUPS),
                (questions, checklist, "questions.json", self.LIST)):
            self.out = self.temp / first.NAME
            self.out.mkdir()
            self.use(self.target)
            self.run_command(first)
            path = self.out / name
            good = path.read_bytes()
            for content in (b"", b"\xff", b"{}", b"[]", b"null", good[:-9], b"[" * 100_000,
                            good.replace(b'"target_sha256": "', b'"target_sha256": "x'),
                            good.replace(b'"catalog": {', b'"catalog": 1, "x": {'),
                            b" " * 5 * 1024 * 1024 + good, good + b"x",
                            good.ljust(5 * 1024 * 1024) + b"x"):
                path.write_bytes(content)
                with self.subTest(name, content=content[:20]):
                    self.assert_refused(second, "is not usable: ", *texts)
            path.unlink()
            path.mkdir()
            self.assert_refused(second, "is not usable: it changed, or is not of the right kind",
                                *texts)
            path.rmdir()
            path.write_bytes(good)
            self.run_command(second)

    def test_groups_that_are_not_there_or_not_a_folder(self):
        self.use(self.target)
        groups = self.out / "groups"
        groups.mkdir()
        (groups / ".DS_Store").write_text("x")
        self.run_command(questions)
        shutil.rmtree(groups)
        groups.write_text("x")
        with self.assertRaisesRegex(safefiles.Stop, "groups in the --out folder is not a folder"):
            self.run_command(questions)

    def test_every_group_is_checked(self):
        """Also the last one, if others are missing, and before anything is written."""
        self.use(make_target(part("car", ["vehicle-os"])))
        self.run_command(checklist)
        other = {path.name: path.read_bytes() for path in (self.out / "groups").iterdir()}
        shutil.rmtree(self.out / "groups")
        self.use(self.target)
        self.run_command(checklist)
        folder, away = self.out / "groups", self.GROUPS[1]
        catalog = json.loads((folder / "02.json").read_text())["catalog"]["sha256"].encode()
        for name in ("02.json", "13.json", "22.json"):
            path = folder / name
            good = path.read_bytes()
            for content, why in (
                    (b"", "is not usable: it was changed or damaged"),
                    (other.get(name, other["19.json"]), "is for another target.json, such as"),
                    (good.replace(catalog, b"0" * 64), "is for another attack catalog, such as"),
                    ((folder / "01.json").read_bytes(), "is not usable: it was changed")):
                path.write_bytes(content)
                with self.subTest(name, why=why):
                    self.assert_refused(questions, f"groups/{name} in the --out", why, away)
            path.write_bytes(good)
        for name in list(other)[::2]:  # a set that is not complete, but right
            (folder / name).unlink()
        self.run_command(questions)
        (self.out / "questions.json").unlink()
        (folder / "22.json").write_text("damaged")
        self.assert_refused(questions, "groups/22.json in the --out folder is not usable", away)

    def test_group_that_is_not_in_the_checklist(self):
        self.use(self.target)
        self.run_command(checklist)
        folder = self.out / "groups"
        for name in ("23.json", "1.json", "01 copy.json", "notes\n.txt"):
            path = folder / name
            for make in (path.mkdir, lambda path=path: shutil.copy(folder / "01.json", path)):
                make()
                with self.subTest(name):
                    self.assert_refused(
                        questions, f"groups/{ascii(name)[1:-1]} in the --out folder does not "
                        "belong to the checklist", advice="Nothing was written. Removing or "
                        "moving that one file is enough")
                path.rmdir() if path.is_dir() else path.unlink()
        self.run_command(questions)

    def test_several_stray_names_in_groups(self):
        self.use(self.target)
        self.run_command(checklist)
        for name in ("z.txt", "b.txt", "c.txt"):
            (self.out / "groups" / name).write_text("x")
        self.assert_refused(questions, "groups/b.txt and 2 more in groups in the --out folder do "
                            "not belong to the checklist for this target.json",
                            advice="Nothing was written. Removing or moving these 3 files is "
                            "enough")

    def test_changed_records_that_still_fit_the_schema(self):
        """In both directions: what is lost, changed, or contradicts the rest is seen."""
        def lose(data):
            del data["questions" if "questions" in data else "attacks"][0]

        def swap(data):
            data["questions" if "questions" in data else "attacks"].reverse()

        def set_to(key, value):
            return lambda data: data.update({key: value})

        def rename(data):
            data["questions" if "questions" in data else "attacks"][0]["id"] = "OTHER-01"

        both = (lose, swap, rename, set_to("high_level", True), set_to("draft_archetypes", []),
                set_to("unreviewed", 1), lambda data: data["catalog"].update(version="9.9.9"))
        for first, second, name, schema, changes, texts in (
                (checklist, questions, "groups/01.json", "group", (
                    set_to("group", 0), set_to("groups", 21), set_to("parts", ["other"]),
                    lambda data: data["attacks"][0].update(review="Reviewed")), self.GROUPS),
                (questions, checklist, "questions.json", "question-list", (
                    set_to("ask_at_most", 0), set_to("scoring_questions", []),
                    lambda data: data["questions"][0].update(rank=2)), self.LIST)):
            self.out = self.temp / first.NAME
            self.out.mkdir()
            self.use(self.target)
            self.run_command(first)
            path = self.out / name
            good = path.read_bytes()
            for number, change in enumerate((*both, *changes)):
                data = json.loads(good)
                change(data)
                self.assertEqual([], list(validator.schema_problems(
                    data, validator.load_schema(schema))))
                path.write_bytes(checklist.encode(data))
                self.assertNotEqual(good, path.read_bytes())
                with self.subTest(name, number=number):
                    self.assert_refused(second, "is not usable: it was changed or damaged", *texts)
            path.write_text(json.dumps(json.loads(good), indent=1, sort_keys=True) + "\n")
            self.assert_refused(second, "is not usable: it was changed or damaged", *texts)
            path.write_bytes(good)
            self.run_command(second)

    def test_list_from_another_question_bank(self):
        """The groups do not depend on the bank, but the list cannot be checked without it."""
        self.use(self.target)
        self.run_command(questions)
        real = questions.load_shared
        with mock.patch.object(questions, "load_shared", lambda name: (
                real(name)[0], "0" * 64 if name == "questions" else real(name)[1])):
            self.assert_refused(checklist, "is for another question bank, such as", *self.LIST)
            (self.out / "questions.json").unlink()  # what the message says
            self.run_command(checklist)
            self.run_command(questions)


class RerunTest(QuestionsCase):
    def test_same_target_gives_the_same_bytes_and_changes_nothing(self):
        self.run_questions(make_target())
        path = self.out / "questions.json"
        first, changed = path.read_bytes(), path.stat().st_mtime_ns
        (self.out / "answers.json").write_text("{}")
        self.run_questions()
        self.assertIn("which was there already", self.printed)
        self.assertIn("answers.json is there already. This command has not read", self.printed)
        self.assertEqual((first, changed), (path.read_bytes(), path.stat().st_mtime_ns))
        self.out = self.temp / "again"
        self.out.mkdir()
        self.run_questions(make_target())
        self.assertNotIn("answers.json", self.printed)
        self.assertEqual(first, (self.out / "questions.json").read_bytes())

    def test_other_content_is_never_replaced(self):
        self.run_questions(make_target())
        path = self.out / "questions.json"
        first = path.read_bytes()
        self.assert_stops("other content.*Nothing was replaced", make_target(name="Another name"))
        self.assertEqual(first, path.read_bytes())
        (self.out / "target.json").write_text(json.dumps(make_target()))
        real = questions.load_shared
        with mock.patch.object(questions, "load_shared", lambda name: (real(name)[0], "0" * 64)):
            self.assert_stops("other content")  # another question bank
        for content in (b"", first[:-1], first + b" "):
            path.write_bytes(content)
            self.assert_stops("other content")
            self.assertEqual(content, path.read_bytes())
        path.unlink()
        path.mkdir()
        self.assert_stops("other content")

    def test_answers_without_their_questions(self):
        answers = self.out / "answers.json"
        for make in (answers.touch, answers.mkdir, lambda: answers.symlink_to("none")):
            make()
            self.assert_stops("answers.json is in the --out folder without the questions.json",
                              make_target())
            self.assertEqual({"answers.json", "target.json"}, set(os.listdir(self.out)))
            answers.rmdir() if answers.is_dir() else answers.unlink()
        real = os.link

        def link(*args, **options):  # they arrive while the questions are written
            real(*args, **options)
            answers.touch()

        with mock.patch.object(os, "link", link):
            self.assert_stops("answers.json is in the --out folder without")
        self.assertFalse((self.out / "questions.json").exists())

    def test_changes_during_the_run(self):
        """Another program acts just before the file is written."""
        text, real, path = json.dumps(make_target()), checklist.save, self.out / "questions.json"

        def moved():
            self.out.rename(self.temp / "moved")

        def replaced():
            shutil.copytree(self.out, self.temp / "copy")
            self.out.rename(self.temp / "moved")
            (self.temp / "copy").rename(self.out)

        for action, message in (
                (lambda: (self.out / "target.json").write_text("{}"),
                 "target.json has changed during this run, so questions.json is for the earlier"),
                (lambda: path.write_text("other"), "other content"),
                (moved, "--out .*no longer leads to the folder.*No such file"),
                (replaced, "--out .*no longer leads to the folder.*moved or replaced")):
            def save(*args, action=action):
                action()
                real(*args)

            shutil.rmtree(self.temp / "moved", ignore_errors=True)
            self.out.mkdir(exist_ok=True)
            path.unlink(missing_ok=True)
            with self.subTest(message), mock.patch.object(checklist, "save", save):
                self.assert_stops(message, make_target())
            self.out.mkdir(exist_ok=True)
            path.unlink(missing_ok=True)
            (self.out / "target.json").write_text(text)
            self.run_questions()

    def test_same_list_from_another_run_is_right(self):
        self.run_questions(make_target())
        path = self.out / "questions.json"
        content, real = path.read_bytes(), checklist.save
        path.unlink()

        def save(*args):
            path.write_bytes(content)
            real(*args)

        with mock.patch.object(checklist, "save", save):
            self.run_questions()
        self.assertIn("which was there already", self.printed)

    def test_errors_name_the_item_and_cause(self):
        for call in ("link", "fsync"):
            with mock.patch.object(os, call, side_effect=OSError(errno.ENOSPC, "No space")):
                self.assert_stops("^questions.json could not be written.*No space", make_target())
            self.assertEqual(["target.json"], os.listdir(self.out))
        self.run_questions()
        real = os.open

        def failing(name, *args, **options):
            if name == "questions.json":
                raise OSError(errno.EIO, "Broken disk")
            return real(name, *args, **options)

        with mock.patch.object(os, "open", failing):
            self.assert_stops("^questions.json cannot be read: Broken disk")

    def test_interrupt_while_writing_does_not_hide_a_finished_list(self):
        real = os.link

        def link(*args, **options):
            os.kill(os.getpid(), signal.SIGINT)
            real(*args, **options)

        with mock.patch.object(os, "link", link):
            self.run_questions(make_target())
        self.assertIn("written by this run", self.printed)

    def test_wrong_use_and_unusable_targets(self):
        for out in ("", str(self.temp / "none"), str(ROOT / "README.md")):
            with self.assertRaisesRegex(safefiles.Stop, "--out .*not a folder") as caught:
                questions.run(SimpleNamespace(out=out))
            self.assertEqual(2, caught.exception.code)
        self.assert_stops("target.json in the --out folder cannot be read")
        self.assert_stops("target.json is not confirmed", make_target(confirmed_by_user=False))
        self.assert_stops("allowed values", make_target(part("orders", ["mainframe"])))
        self.assertEqual(["target.json"], os.listdir(self.out))
