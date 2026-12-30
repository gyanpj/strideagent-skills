"""target.json is written by an AI tool from untrusted files, so all of it is checked."""
import copy
import itertools
import json
import os
import re
from unittest import mock

from tests.support import (
    FAKE_AWS_KEY,
    FAKE_PASSWORD,
    TempCase,
    clear_rules,
    fact,
    make_target,
    needs_unix,
    part,
)

import cvss  # isort: skip
import safefiles  # isort: skip
import target  # isort: skip


class TargetTest(TempCase):
    def load(self, content):
        if not isinstance(content, (bytes, str)):
            content = json.dumps(content)
        raw = content if isinstance(content, bytes) else content.encode()
        (self.temp / "target.json").write_bytes(raw)
        with safefiles.Folder(str(self.temp)) as results:
            return target.load_target(results)

    def refused(self, content):
        with self.assertRaises(safefiles.Stop) as caught:
            self.load(content)
        message = str(caught.exception)
        self.assertEqual(1, caught.exception.code)
        self.assertIn("target.json", message)
        for private in (FAKE_AWS_KEY, FAKE_PASSWORD, "\x1b", "\u202e"):
            self.assertNotIn(private, message)
        return message

    def changed(self, path, value, base=None):
        """Return a target with another value at a path such as parts.0.id."""
        data = copy.deepcopy(base or make_target())
        *folders, last = [int(key) if key.isdigit() else key for key in path.split(".")]
        inner = data
        for key in folders:
            inner = inner[key]
        inner[last] = value
        return data

    def test_valid_targets(self):
        large = [part(f"p{number}", services=5) for number in range(20)]
        for data in (make_target(), make_target(part("a", services=5)),
                     make_target(part("a", services=5), part("b", services=1), level=3),
                     make_target(*large[:10], level=3, connections=[("p1", "p0"), ("p2", "p1")]),
                     make_target(*large[:4], level=4), make_target(*large, level=4),
                     make_target(part("a", ["web-api", "vehicle-os"], ["Linux", "Windows"])),
                     make_target(name="\u00c9l\u00e8ve \u6ce8\u6587", data_types=[], users=[]),
                     self.changed("level_reason", {"text": "x", "basis": "assumed",
                                                   "evidence": []})):
            loaded, digest = self.load(data)
            self.assertEqual(data, loaded)
            self.assertRegex(digest, "^[0-9a-f]{64}$")

    def test_problems_name_the_record_and_the_rule(self):
        three = make_target(part("a"), part("b"), part("c"), level=3, connections=[("a", "b")])
        pair = three["connections"][0]
        cases = [
            ("format_version", 2, "format_version: const"), ("extra", 1, "unknown field: extra"),
            ("format_version", True, "format_version: type"), ("level", 1, "level: allowed values"),
            ("level", "2", "level: type"), ("level", 2.0, "level: type"), ("parts", {}, "type"),
            ("parts", [], "minItems"), ("parts.0", 5, r"parts\[0\]: type"),
            ("parts.0.other", 1, r"parts\[0\] \(orders\): unknown field"),
            ("code", "ord", "code: pattern"), ("code", "../A", "code: pattern"),
            ("confirmed_by_user", "yes", "type"),
            ("parts.0.archetypes", [], "archetypes: minItems"),
            ("parts.0.archetypes", ["web-api"] * 2, "uniqueItems"),
            ("parts.0.archetypes", ["blockchain"], r"parts.0.archetypes: .*use only web-api, "),
            ("parts.0.platforms", ["linux"], r"parts.0.platforms: .*use only Kubernetes and "),
            ("parts.0.platforms", ["Any"], r"parts.0.platforms: allowed values"),
            ("parts.0.services", [], "minItems"),
            ("parts.0.evidence", [], "parts.0: evidence"),
            ("parts.0.evidence.0.source", "other", "source: pattern"),
            ("level_reason.evidence", [], "level_reason: evidence"),
            ("users", make_target()["users"] * 2, "users.1: no repeats: this ID in users"),
            ("data_types", make_target()["data_types"] * 2, "data_types.1: no repeats")]
        cases = [(self.changed(path, value), message) for path, value, message in cases]
        cases += [(self.changed(path, value, three), message) for path, value, message in (
            ("parts.1.id", "a", "parts.1: no repeats: this ID in parts"),
            ("parts.1.services", ["a service 0"], "parts.1: no repeats: this service"),
            ("connections.0.to", "nobody", "connections.0: two known parts"),
            ("connections.0.to", "a", "connections.0: two known parts"),
            ("connections", [pair, {**pair, "from": "b", "to": "a"}],
             "connections.1: no repeats: this pair"),
            ("connections", [pair, pair], "connections.1: no repeats: this pair"))]
        for data, message in cases:
            with self.subTest(message):
                self.assertRegex(self.refused(data), message)

    def test_number_of_services_for_each_level(self):
        def of(count, level, size=5):
            sizes = [min(size, count - start) for start in range(0, count, size)]
            return make_target(*(part(f"p{number}", services=services)
                                 for number, services in enumerate(sizes)), level=level)

        for count, level in ((1, 2), (5, 2), (6, 3), (50, 3), (20, 4), (100, 4)):
            self.load(of(count, level))
        for count, level, message in ((6, 2, "6 services, but level 2 has 1 to 5"),
                                      (6, 2, "a level 2 target is one part"),
                                      (5, 3, "level 3 has 6 to 50"), (51, 3, "level 3 has"),
                                      (19, 4, "level 4 has 20 to 100"),
                                      (101, 4, "Split a target above 100 services first")):
            with self.subTest(count, level=level):
                self.assertIn(message, self.refused(of(count, level)))
        self.assertIn("parts.1: services: a part has at most 5",
                      self.refused(make_target(part("a"), part("b", services=6), level=3)))
        self.assertIn("one part", self.refused(make_target(part("a"), part("b"))))

    def test_evidence_says_where_to_look(self):
        """For every kind of fact, because each has its own copy of the same rules."""
        base = make_target(part("a"), part("b"), part("c"), level=3, connections=[("a", "b")])
        places = ("level_reason", "parts.2", "connections.0", "data_types.0", "users.0")
        code, document = ({"source": source, "path": "a.md", "quote": "import db"}
                          for source in ("code1", "docs2"))
        good = [{**code, "start": 1, "end": 1}, {**document, "start": 3, "end": 40},
                {**document, "section": "Page 4"}, {**code, "start": 1, "end": 2, "section": "x"}]
        bad = [(code, "evidence: it needs a start"), (document, "evidence: it needs a start"),
               ({**code, "section": "Page 4"}, "evidence: it needs a start")]
        bad += [({**document, "section": "Page 4", **lines}, "evidence: lines need a start")
                for lines in ({"start": 1}, {"end": 1}, {"start": 4, "end": 2})]
        bad += [({**good[0], **change}, rule) for change, rule in (
            ({"start": 0}, "start: minimum"), ({"start": -2, "end": -4}, "start: minimum"),
            ({"end": 0}, "end: minimum"), ({"start": 1.0}, "start: type"),
            ({"end": True}, "end: type"), ({"path": ""}, "path: minLength"),
            ({"quote": ""}, "quote: minLength"), ({"quote": "  "}, "quote: not blank"),
            ({"section": ""}, "section: minLength"))]
        for place in places:
            self.load(self.changed(f"{place}.evidence", good, base))
            for basis in ("documented", "confirmed", "assumed"):
                data = self.changed(f"{place}.basis", basis, base)
                for item, message in bad if basis == "documented" else bad[:4]:
                    with self.subTest(place, item=item, basis=basis):
                        self.assertRegex(
                            self.refused(self.changed(f"{place}.evidence", [good[0], item], data)),
                            r"evidence(\.1|\[1\])[.:] ?" + message)

    def test_level_4_target_that_cannot_be_broken_down(self):
        reason = {"text": "One team, one shared process", **fact("confirmed"),
                  "confirmed_by_user": True}
        for services in (20, 100):
            whole = make_target(part("all", services=services), level=4, cannot_break_down=reason)
            self.assertEqual(whole, self.load(whole)[0])
        parts = [part(name, services=5) for name in "abcd"]
        for data, message in (
                (make_target(part("all", services=20), level=4), "a part has at most 5 services"),
                (make_target(*parts, level=4, cannot_break_down=reason), "is one part"),
                (make_target(part("all", services=19), level=4, cannot_break_down=reason),
                 "level 4 has 20 to 100"),
                (make_target(part("all", services=101), level=4, cannot_break_down=reason),
                 "Split a target above 100"),
                (make_target(part("all", services=20), level=3, cannot_break_down=reason),
                 "only a level 4 target"),
                (make_target(cannot_break_down=reason), "only a level 4 target"),
                (self.changed("cannot_break_down.confirmed_by_user", False, whole),
                 "Show the user why the target cannot be broken down"),
                (self.changed("confirmed_by_user", False, whole), "is not confirmed"),
                (self.changed("cannot_break_down", True, whole), "cannot_break_down: type"),
                (self.changed("cannot_break_down.text", " ", whole), "text: not blank"),
                (self.changed("cannot_break_down.basis", "documented", self.changed(
                    "cannot_break_down.evidence", [], whole)), "cannot_break_down: evidence")):
            with self.subTest(message):
                self.assertIn(message, self.refused(data))

    def test_all_connected_parts_with_evidence_fit(self):
        """No target within the limits of the levels is refused because of the size of the file."""
        parts = [part(f"a-long-name-of-a-part-{number:03}", services=1) for number in range(100)]
        pairs = itertools.combinations([item["id"] for item in parts], 2)
        data = make_target(*parts, level=4, connections=pairs)
        for pair in data["connections"]:
            pair["evidence"] = [{**pair["evidence"][0], "path": "a/" * 100, "quote": "x " * 100}]
        self.assertGreater(len(json.dumps(data)), 2 * 1024 * 1024)
        self.load(data)

    def test_each_data_type_needs_a_kind(self):
        schema = safefiles.load_schema("target")["properties"]["data_types"]["items"]
        kinds = schema["properties"]["kind"]["enum"]
        # The calculator is the source of the names. unknown is not one of its kinds, so it needs H.
        self.assertEqual({*cvss.REQUIREMENTS, "unknown"}, set(kinds))
        self.assertEqual(len(set(kinds)), len(kinds))
        self.assertNotIn("unknown", cvss.REQUIREMENTS)
        self.assertEqual(("H", True, ["unknown"]), cvss.requirement(["unknown"]))
        for kind in kinds:
            with self.subTest(kind):
                self.load(self.changed("data_types.0.kind", kind))
        for kind in ("PII", "keys", "", None, ["pii"]):
            with self.subTest(kind=kind):
                self.assertIn("kind: allowed values",
                              self.refused(self.changed("data_types.0.kind", kind)))
        target = make_target()
        del target["data_types"][0]["kind"]
        self.assertIn("data_types[0] (pii): required: 'kind' is missing: use one of "
                      f"{', '.join(kinds)}", self.refused(target))
        message = self.refused(self.changed("data_types.0.kind", FAKE_AWS_KEY))
        self.assertIn(f"allowed values: this value is not allowed: use one of {', '.join(kinds)}",
                      message)
        self.assertNotIn(FAKE_AWS_KEY, message)

    def test_names_that_could_become_paths(self):
        for name in ("../x", "a/b", "a\\b", ".", "..", ".hidden", "C:x", "a*", "x.", " x", "x ", "",
                     "x" * 101, "<b>", "a|b"):
            for path in ("name", "parts.0.name", "parts.0.services.0", "users.0.name",
                         "data_types.0.name"):
                with self.subTest(name, path=path):
                    self.assertIn("pattern", self.refused(self.changed(path, name)))
        for name in ("A", "a/b", "../a", "a.b", "", "a b", "1a", "a" * 41, "a\n"):
            self.assertIn("pattern", self.refused(self.changed("parts.0.id", name)))
        self.load(self.changed("name", "x" * 100))

    def test_control_characters_and_secrets_are_refused_everywhere(self):
        paths = ("name", "level_reason.text", "parts.0.name", "parts.0.services.1", "users.0.name",
                 "data_types.0.name", "parts.0.evidence.0.path", "parts.0.evidence.0.quote")
        for path in paths:
            where = re.escape(f"top level.{path}")
            for hidden in "\0\x1b\x7f\x85\u00ad\u200b\u202e\u2028\u2066\ufeff\ud800\U000e0041":
                with self.subTest(path, hidden=ascii(hidden)):
                    self.assertRegex(self.refused(self.changed(path, f"a{hidden}b")),
                                     f"{where}: no control characters")
            self.assertRegex(self.refused(self.changed(path, f"a {FAKE_AWS_KEY} b")),
                             f"{where}: no secrets")
        self.refused(self.changed(FAKE_AWS_KEY, 1))
        self.refused(self.changed("parts.0.archetypes", [FAKE_AWS_KEY]))
        self.refused(self.changed("level_reason.text", f'password = "{FAKE_PASSWORD}"'))

    def test_files_that_are_not_usable(self):
        good = json.dumps(make_target())
        for content, message in (
                ("", "Expecting value"), ("{", "line 1 column 2"), (b"\xff{}", "utf-8"),
                ("[" * 100_000, "recursion"), ("9" * 5000, "number is too long"),
                ("NaN", "not finite"), ("[]", "top level: type"), ("null", "type"),
                (good[:-1] + ', "name": "x"}', "same key twice: top level"),
                (good.replace('"id": "orders"', '"id": "x", "id": "orders"'),
                 "same key twice: parts[0] (orders)"),
                (good.replace('"id": "orders"', '"id": "x y", "id": "x y"'),
                 "same key twice: parts[0]"),
                (good.replace('"path": ', '"path": "x", "path": '),
                 "same key twice: level_reason.evidence[0]"),
                ('{"parts": [{"x": 1, "x": 2}], "parts": []}', "same key twice: top level"),
                (f'{{"{FAKE_AWS_KEY}": {{"x": 1, "x": 2}}}}', "same key twice: (not shown)"),
                (json.dumps(["x"] * 200_000)[:-1] + ', {"x": 1, "x": 1}' * 50_000 + "]",
                 "same key twice: top level[200000]"),
                (good + " " * target.MAX_BYTES, "larger than 5,242,880 bytes")):
            with self.subTest(message):
                self.assertIn(message, self.refused(content))
        self.load(good + " " * (target.MAX_BYTES - len(good)))

    def test_long_list_of_problems_is_cut(self):
        data = self.changed("parts.0.services", ["/"] * 50_000)
        self.assertEqual(target.MAX_PROBLEMS, self.refused(data).count("\n"))

    @needs_unix
    def test_only_a_regular_file_is_read(self):
        with safefiles.Folder(str(self.temp)) as results:
            path = self.temp / "target.json"
            (self.temp / "real").write_text(json.dumps(make_target()))
            for make in (lambda: None, path.mkdir, lambda: os.mkfifo(path),
                         lambda: path.symlink_to("real")):
                make()
                with self.assertRaisesRegex(safefiles.Stop, "target.json .*cannot be read"):
                    target.load_target(results)
                if path.is_dir():
                    path.rmdir()
                elif path.is_symlink() or path.exists():
                    path.unlink()

    def test_unconfirmed_target(self):
        self.assertIn("not confirmed", self.refused(make_target(confirmed_by_user=False)))
        # A wrong target is not worth a question to the user yet.
        self.assertNotIn("not confirmed", self.refused(make_target(confirmed_by_user=False,
                                                                   level=3)))

    def test_text_that_only_looks_filled_in_is_refused(self):
        """In every text field, for everything that looks like a space or like nothing."""
        whole = make_target(part("all", services=20), level=4, cannot_break_down={
            "text": "One process", **fact(), "confirmed_by_user": True})
        three = make_target(part("a"), part("b"), part("c"), level=3, connections=[("a", "b")])
        for item in (whole, three):
            item["users"][0]["evidence"][0].update(source="docs1", section="Page 2")

        def texts(value, path=""):
            if isinstance(value, str):
                yield path[1:]
            elif isinstance(value, (dict, list)):
                for key, item in value.items() if isinstance(value, dict) else enumerate(value):
                    yield from texts(item, f"{path}.{key}")

        spaces = {char for char in map(chr, range(0x110000)) if char.isspace()}
        self.assertEqual([], [ascii(char) for char in spaces if not safefiles.is_blank(char)])
        blanks = [*spaces, "", "   ", "\u00a0 \u2003", "\u2800", "\u3164", "\u115f\u1160", "\uffa0",
                  "\u034f", "\ufe0f", "\u200b", "\u2060", "\U000e0101", "\U0001d159", "\u180b"]
        free = 0
        for base in (whole, three):
            for path in texts(base):
                last = path.split(".")[-1]
                is_free = last in ("text", "path", "quote", "section")
                free += is_free
                for blank in blanks if is_free or last == "name" else blanks[-14:]:
                    with self.subTest(path, blank=ascii(blank)):
                        message = self.refused(self.changed(path, blank, base))
                        if is_free and blank:
                            self.assertRegex(message, rf"{re.escape(path)}: not blank")
        self.assertGreater(free, 25)
        for text in ("x", "\u00a0x", ".", "\u6ce8", "0", "\u0e01"):
            self.load(self.changed("level_reason.text", text, three))

    def test_installed_schema_that_is_not_the_original_is_refused(self):
        self.addCleanup(clear_rules)
        real = safefiles.installed_files

        def changed(skill):
            for path, content, problem in real(skill):
                yield path, content, "Broken disk" if "target" in path else problem

        with mock.patch.object(safefiles, "installed_files", changed):
            clear_rules()
            with self.assertRaisesRegex(safefiles.Stop, "target.schema.json .*Broken disk"):
                self.load(make_target())
