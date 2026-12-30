"""The scan command, on small folders made for each test."""
import contextlib
import errno
import gc
import hashlib
import io
import json
import os
import shutil
import signal
import stat
import threading
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from tests.support import (
    FAKE_AWS_KEY,
    FAKE_PASSWORD,
    FAKE_PRIVATE_KEY,
    TOKENS,
    TempCase,
    clear_rules,
    load_script,
    needs_unix,
)

import safefiles  # isort: skip
import scan  # isort: skip

validator = load_script("validate-catalog")
MB = 1024 * 1024


class ScanCase(TempCase):
    def setUp(self):
        super().setUp()
        self.code, self.out = self.temp / "code", self.temp / "out"
        self.code.mkdir()
        # A run ignores Ctrl+C from the moment it writes its list.
        self.addCleanup(signal.signal, signal.SIGINT, signal.getsignal(signal.SIGINT))

    def put(self, name, content="x\n"):
        path = self.code / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content if isinstance(content, bytes) else content.encode())
        return path

    def scan(self, code=None, docs=(), out=None):
        """Scan, check the result against its schema, and return it."""
        out = out or self.out
        with contextlib.redirect_stderr(io.StringIO()) as warnings:
            self.printed = scan.run(SimpleNamespace(
                code=[str(self.code)] if code is None else code, docs=list(docs), out=str(out)))
        self.warnings = warnings.getvalue()
        self.text = (out / "files.json").read_text(encoding="ascii")
        data = json.loads(self.text)
        self.assertEqual([], list(validator.schema_problems(data, validator.load_schema("files"))))
        return data

    def records(self, **options):
        data = self.scan(**options)
        return ({item["path"]: item for item in data["files"]},
                {item["path"]: item["reason"] for item in data["skipped"]})

    def assert_stops(self, status, message, **options):
        with self.assertRaisesRegex(safefiles.Stop, message) as caught:
            self.scan(**options)
        self.assertEqual(status, caught.exception.code)
        self.assertNotIn("\n", str(caught.exception))
        return str(caught.exception)


class ListTest(ScanCase):
    def test_records(self):
        self.put("src/app.py", "a = 1\nb = 2")
        self.put("empty.txt", "")
        self.put("go.mod", "module x\n")
        self.put("Dockerfile", "FROM x\r\nRUN y\r\n")
        self.put("notes.unknown", "\u00e4\n".encode("latin-1"))
        self.put("wide.sql", "select 1\nselect 2\n".encode("utf-16"))
        files, skipped = self.records()
        self.assertEqual({}, skipped)
        self.assertEqual({
            "source": "code1", "path": "src/app.py", "type": "text", "size": 11,
            "sha256": hashlib.sha256(b"a = 1\nb = 2").hexdigest(), "lines": 2,
            "language": "Python", "secrets": []}, files["src/app.py"])
        self.assertEqual({"empty.txt": 0, "go.mod": 1, "Dockerfile": 2, "notes.unknown": 1,
                          "wide.sql": 2, "src/app.py": 2},
                         {path: item["lines"] for path, item in files.items()})
        self.assertEqual(["go.mod"], [path for path in files if "dependency_list" in files[path]])
        self.assertNotIn("language", files["notes.unknown"])
        self.assertEqual("Dockerfile", files["Dockerfile"]["language"])

    def test_same_input_gives_identical_bytes_without_private_paths(self):
        for name in ("b/x.py", "a.txt", "a/z.md", "B.txt"):
            self.put(name)
        docs = self.temp / "docs"
        docs.mkdir()
        (docs / "plan.md").write_text("x")
        self.scan(docs=[str(docs)])
        first = self.text
        listing = safefiles.Folder.names
        with mock.patch.object(safefiles.Folder, "names",
                               lambda folder: reversed(list(listing(folder)))):
            self.scan(docs=[str(docs)], out=self.temp / "again")
        self.assertEqual(first, self.text)
        self.assertNotIn(self.temp.name, first)
        self.assertEqual([("code1", "B.txt"), ("code1", "a.txt"), ("code1", "a/z.md"),
                          ("code1", "b/x.py"), ("docs1", "plan.md")],
                         [(item["source"], item["path"]) for item in json.loads(first)["files"]])

    def test_repeated_folders_get_their_own_source(self):
        folders = []
        for number in range(11):
            (self.code / str(number)).mkdir()
            self.put(f"{number}/x")
            folders.append(str(self.code / str(number)))
        data = self.scan(code=folders, docs=folders[:1])
        expected = [f"code{number}" for number in range(1, 12)] + ["docs1"]
        self.assertEqual(expected, [item["id"] for item in data["sources"]])
        self.assertEqual(expected, [item["source"] for item in data["files"]])

    def test_skip_rules_and_their_order(self):
        for name in ("package.json", "requirements-dev.txt", "a.min.js", "B.MIN.JS", ".env",
                     ".env.local", "server.PEM", "id_rsa", "node_modules/x/index.js", "BUILD/x",
                     "lib/build", "src/vendor/y", "certs.key/inner.txt", ".git", "module/.git"):
            self.put(name)
        opened, real = [], safefiles.Folder.open_file

        def open_file(folder, name):
            opened.append(name)
            return real(folder, name)

        with mock.patch.object(safefiles.Folder, "open_file", open_file):
            files, skipped = self.records()
        self.assertEqual({"package.json", "requirements-dev.txt", "lib/build"}, set(files))
        self.assertEqual({
            "a.min.js": "skipped-name", "B.MIN.JS": "skipped-name", ".env": "secret-file",
            ".env.local": "secret-file", "server.PEM": "secret-file", "id_rsa": "secret-file",
            "node_modules": "skipped-folder", "BUILD": "skipped-folder",
            "src/vendor": "skipped-folder", "certs.key": "secret-file",
            # A worktree or submodule has a file that points to its version control data.
            ".git": "skipped-name", "module/.git": "skipped-name"}, skipped)
        self.assertEqual({"package.json", "requirements-dev.txt", "build"}, set(opened))

    def test_always_keep_wins_over_files_but_not_over_secret_files(self):
        self.put("keep.lock")
        self.put("both.key")
        rules = {"folders": ["x"], "files": ["*.lock"], "secret_files": ["*.key"],
                 "always_keep": ["keep.lock", "both.key"]}
        with mock.patch.object(scan, "load_rules", return_value=rules):
            files, skipped = self.records()
        self.assertTrue(files["keep.lock"]["dependency_list"])
        self.assertEqual({"both.key": "secret-file"}, skipped)

    def test_name_rules_treat_only_the_star_as_special(self):
        pattern = scan.name_pattern(["a?.[x]", "*.min.*"])
        self.assertTrue(pattern.fullmatch("A?.[X]"))
        self.assertTrue(pattern.fullmatch("a\n.min.js"))
        for name in ("ab.x", "a.minijs", "xa?.[x]"):
            self.assertFalse(pattern.fullmatch(name), name)

    def test_binary_content(self):
        for name, content in {"early": b"ab\0cd", "late": b"a" * 9000 + b"\0",
                              "coded": b"\x89\x01\x02\xff", "bad-wide": b"\xff\xfea",
                              "large": b"\0" * (MB + 1)}.items():
            self.put(name, content)
        self.put("wide.txt", b"\xff\xfe" + "x\U0001f600".encode("utf-16-le") * 4000)
        files, skipped = self.records()
        self.assertEqual({"wide.txt"}, set(files))
        self.assertEqual({"binary"}, set(skipped.values()))
        self.assertEqual(5, len(skipped))

    def test_control_characters_in_every_encoding(self):
        """Valid UTF-8, an older encoding, and UTF-16 are all judged in the same way."""
        ordinary = "a\tb\f\v\a\b\x1b[31m\r\n\x1a"
        for number in range(32):
            text = f"a{chr(number)}b"
            for ending, content in (("utf8", text.encode()), ("old", text.encode() + b"\xff"),
                                    ("wide", text.encode("utf-16"))):
                self.put(f"{number}.{ending}", content)
        self.put("ordinary.utf8", ordinary)
        self.put("ordinary.old", ordinary.encode() + b"\xe4")
        self.put("ordinary.wide", ordinary.encode("utf-16"))
        self.put("only-controls", bytes(range(1, 7)) * 200)
        files, skipped = self.records()
        kept = {str(number) for number in range(32) if chr(number) in ordinary} | {"ordinary"}
        self.assertEqual({f"{name}.{ending}" for name in kept
                          for ending in ("utf8", "old", "wide")}, set(files))
        self.assertEqual({"binary"}, set(skipped.values()))
        self.assertIn("only-controls", skipped)

    def test_byte_order_mark_does_not_hide_the_first_line(self):
        cases = {"utf8.yaml": f"\ufeffpassword: {FAKE_PASSWORD}\n".encode(),
                 "utf8.ini": f"\ufeffpassword = {FAKE_PASSWORD}\r\n[a]\r\n".encode(),
                 "twice.ini": f"\ufeff\ufeffpassword = {FAKE_PASSWORD}\n".encode(),
                 "wide.yaml": f"password: {FAKE_PASSWORD}\n".encode("utf-16"),
                 "big.yaml": f"\ufeffpassword: {FAKE_PASSWORD}\n".encode("utf-16-be"),
                 "second.yaml": f"\ufeffa: 1\n\ufeffpassword: {FAKE_PASSWORD}\n".encode()}
        for name, content in cases.items():
            self.put(name, content)
        files, _ = self.records()
        self.assertEqual({name: [2 if name == "second.yaml" else 1] for name in cases},
                         {name: [found["line"] for found in item["secrets"]]
                          for name, item in files.items()})
        for name, content in cases.items():
            self.assertEqual((hashlib.sha256(content).hexdigest(), len(content)),
                             (files[name]["sha256"], files[name]["size"]))
        self.assertEqual(2, files["utf8.ini"]["lines"])

    def test_line_breaks_of_every_kind(self):
        cases = {"\n": 4, "\r\n": 4, "\r": 4, "\n\r": 8}
        for number, newline in enumerate(cases):
            lines = "one", "two", f"key {FAKE_AWS_KEY}", "four", ""
            self.put(f"{number}.txt", newline.join(lines))
        self.put("mixed.txt", f"a\rb\r\nc\nd {FAKE_AWS_KEY}\r\r\n{FAKE_AWS_KEY}")
        self.put("other.txt", f"a\fb\vc\u2028d\x85{FAKE_AWS_KEY}")  # none of these is a break
        self.put("wide.txt", f"a\rb\r\n{FAKE_AWS_KEY}".encode("utf-16"))
        files, _ = self.records()
        self.assertEqual({"0.txt": (4, [3]), "1.txt": (4, [3]), "2.txt": (4, [3]),
                          "3.txt": (8, [5]), "mixed.txt": (6, [4, 6]), "other.txt": (1, [1]),
                          "wide.txt": (3, [3])},
                         {path: (item["lines"], [found["line"] for found in item["secrets"]])
                          for path, item in files.items()})

    def test_size_limits(self):
        self.put("text.txt", b"a" * MB)
        self.put("large.txt", b"a" * (MB + 1))
        self.put("package-lock.json", b" " * (MB + 1))
        self.put("plan.docx", b"\0" * (20 * MB))
        self.put("large.pdf", b"\0" * (20 * MB + 1))
        data = self.scan()
        self.assertEqual(["plan.docx", "text.txt"], [item["path"] for item in data["files"]])
        self.assertEqual({"large.txt": "too-large", "package-lock.json": "too-large",
                          "large.pdf": "too-large"},
                         {item["path"]: item["reason"] for item in data["skipped"]})
        self.assertTrue(data["skipped"][2]["dependency_list"])
        self.assertEqual({"source": "code1", "path": "plan.docx", "type": "document",
                          "size": 20 * MB, "text_problem": "damaged or wrong format",
                          "text_extracted": False,
                          "sha256": hashlib.sha256(b"\0" * (20 * MB)).hexdigest()},
                         data["files"][0])
        self.assertIn("text of 1 document(s) was not extracted", self.printed)

    def test_file_that_grows_while_it_is_read(self):
        self.put("log.txt", b"a" * (MB + 1))
        with mock.patch.object(scan, "os", mock.Mock(wraps=os, path=os.path)) as fake:
            fake.fstat = lambda handle: SimpleNamespace(st_size=5)
            _, skipped = self.records()
        self.assertEqual({"log.txt": "too-large"}, skipped)


class LimitTest(ScanCase):
    def limited(self, **limits):
        return mock.patch.dict(scan.LIMITS, {key.replace("_", " "): value
                                             for key, value in limits.items()})

    def test_garbage_collection_is_on_again_after_a_run(self):
        self.put("a.txt")
        self.addCleanup(gc.enable)
        for change, state in ((gc.enable, True), (gc.disable, False)):  # as it was before
            change()
            self.scan(out=self.temp / f"out-{state}")
            self.assertEqual(state, gc.isenabled())
            with self.assertRaises(safefiles.Stop):  # the list exists
                self.scan(out=self.temp / f"out-{state}")
            self.assertEqual(state, gc.isenabled())

    def test_results_folder_that_is_moved_during_the_run(self):
        """The list is then not where the user was told that it is, so this is no success."""
        self.put("a.txt")
        real = scan.save
        for number, (then, message) in enumerate((
                (lambda out: None, "No such file"), (os.mkdir, "moved or replaced"),
                (lambda out: out.write_text("x"), "moved or replaced"),
                (lambda out: out.symlink_to("elsewhere"), "No such file"))):
            out = self.temp / f"moved-{number}"

            def save(*args, out=out, then=then):
                out.rename(f"{out}.old")
                then(out)
                real(*args)

            with self.subTest(number), mock.patch.object(scan, "save", save):
                self.assert_stops(1, f"--out .*no longer leads to the folder .*{message}", out=out)
            self.assertEqual(["files.json"], os.listdir(f"{out}.old"))

    def test_system_errors_are_named(self):
        """Not only that a folder or an installed file cannot be used, but also why."""
        self.put("a.txt")
        self.addCleanup(clear_rules)
        broken = OSError(errno.EIO, "Broken disk")
        for change, message in (
                (mock.patch.object(scan, "Folder", side_effect=broken), "opened: Broken disk"),
                (mock.patch.object(os, "makedirs", side_effect=broken), "created: Broken disk"),
                (mock.patch.object(scan.Scan, "walk", side_effect=broken), "listed: Broken disk"),
                (mock.patch.object(os.path, "samefile", side_effect=broken),
                 "cannot be compared with the other folders: Broken disk"),
                (mock.patch.object(safefiles, "open_shared", side_effect=broken),
                 "not usable .Broken disk.. Install")):
            clear_rules()
            with self.subTest(message), change, self.assertRaisesRegex(safefiles.Stop, message):
                self.scan()

    def test_run_limits_are_those_of_the_requirements(self):
        self.assertEqual((20_000, 100 * MB),
                         (scan.LIMITS["files"], scan.LIMITS["bytes of text files"]))

    def test_each_limit_stops_the_run_and_names_large_folders(self):
        for number in range(4):
            self.put(f"src/big/deep/{number}.txt", f'password = "{FAKE_PASSWORD}"\n')
        self.put("small/a.pdf", "12345")
        size = 4 * len(f'password = "{FAKE_PASSWORD}"\n')
        for limit, enough in {"files": 5, "bytes_of_text_files": size, "folder_entries": 9,
                              "bytes_of_document_files": 5}.items():
            with self.subTest(limit):
                with self.limited(**{limit: enough}):
                    self.scan(out=self.temp / f"enough-{limit}")
                out = self.temp / f"above-{limit}"
                with self.limited(**{limit: enough - 1}):
                    message = self.assert_stops(1, "To exclude folders.*split the target", out=out)
                self.assertRegex(message, r"so far: code1/(src/big|small)")
                self.assertEqual([], os.listdir(out))

    def test_many_secrets_do_not_stop_the_run_and_are_counted(self):
        for name, count in (("few.txt", 20), ("many.txt", 21), ("most.txt", 25_000)):
            self.put(name, f'\npassword = "{FAKE_PASSWORD}"' * count)
        with mock.patch.dict(scan.LIMITS, {"secrets": 1}):  # there was such a limit
            files, _ = self.records()
        self.assertEqual({"few.txt": (20, None), "many.txt": (20, 21), "most.txt": (20, 25_000)},
                         {path: (len(item["secrets"]), item.get("secrets_found"))
                          for path, item in files.items()})
        self.assertEqual(list(range(2, 22)),
                         [found["line"] for found in files["most.txt"]["secrets"]])
        self.assertIn("Found 25041 secret(s)", self.printed)

    def test_huge_folder_is_not_read_to_the_end(self):
        seen = []

        def names(folder):
            for number in range(10_000):
                seen.append(number)
                yield str(number)

        with self.limited(folder_entries=50), mock.patch.object(safefiles.Folder, "names", names):
            scanner = scan.Scan(SimpleNamespace(info=os.stat(self.temp)))
            with safefiles.Folder(str(self.code)) as folder:
                with self.assertRaises(safefiles.Stop):
                    scanner.walk(folder, "code1")
        self.assertEqual(51, len(seen))

    def test_deep_and_long_folders_are_listed_but_not_entered(self):
        self.put("d/" * 64 + "in.txt")
        self.put("d/" * 65 + "out.txt")
        files, skipped = self.records()
        self.assertEqual(["d/" * 64 + "in.txt"], list(files))
        self.assertEqual({("d/" * 65)[:-1]: "too-deep"}, skipped)
        with mock.patch.object(scan, "MAX_PATH", 9):
            files, skipped = self.records(out=self.temp / "long")
        self.assertEqual({"d/d/d/d/d/d": "too-deep"}, skipped)


class SecretTest(ScanCase):
    def test_places_are_listed_without_values(self):
        self.put("app.py", f'x = 1\nkey = "{FAKE_AWS_KEY}"\n{FAKE_PRIVATE_KEY}\n'
                           f"db://user:{FAKE_PASSWORD}@db.test\n")
        self.put("wide.ps1", f"\n$x = '{FAKE_AWS_KEY}'".encode("utf-16"))
        self.put("old.txt", f"\u00e4\n{FAKE_AWS_KEY}".encode("latin-1"))
        files, _ = self.records()
        self.assertEqual([{"label": "aws-key", "line": 2}, {"label": "private-key", "line": 3},
                          {"label": "url-password", "line": 7}], files["app.py"]["secrets"])
        for name in ("wide.ps1", "old.txt"):
            self.assertEqual([{"label": "aws-key", "line": 2}], files[name]["secrets"])
        self.assertIn("Found 5 secret(s)", self.printed)
        for secret in (FAKE_AWS_KEY, FAKE_PASSWORD, "RkFL"):
            self.assertNotIn(secret, self.text + self.printed)

    @needs_unix
    def test_names_with_secrets_and_control_characters(self):
        self.put(f"{FAKE_AWS_KEY}/a\x1b[31m\nb.txt")
        self.put(f"{FAKE_AWS_KEY}/build/x")
        data = self.scan()
        (item,), (skipped,) = data["files"], data["skipped"]
        self.assertEqual("[SECRET:aws-key]/a\x1b[31m\nb.txt", item["path"])
        self.assertEqual("[SECRET:aws-key]/build", skipped["path"])
        self.assertTrue(item["path_changed"] and skipped["path_changed"])
        self.assertNotIn(FAKE_AWS_KEY, self.text + self.printed)
        self.assertNotIn("\x1b", self.text)
        with mock.patch.dict(scan.LIMITS, {"files": 0}):
            message = self.assert_stops(1, r"code1/\[SECRET:aws-key\]", out=self.temp / "2")
        self.assertNotIn(FAKE_AWS_KEY, message)

    @needs_unix
    def test_names_that_become_equal_are_numbered(self):
        keys = ["AKIA" + letter * 16 for letter in "ABC"]
        label = "[SECRET:aws-key]"
        for key in keys:
            self.put(f"{key}.log", key[-1])
            self.put(f"{key}.zip")
            self.put(f"{key}/build/x")
            self.put(f"{key}/a.txt")
        self.put(f"{label}.log", "literal")
        self.put(f"{label}.log (3)", "literal")
        self.put(f"{label}.zip")
        data = self.scan(docs=[str(self.code / keys[0])])
        paths = {(item["source"], item["path"]): item for item in data["files"] + data["skipped"]}
        self.assertEqual(len(data["files"] + data["skipped"]), len(paths))
        logs = {path: item for (_, path), item in paths.items() if ".log" in path}
        self.assertEqual({f"{label}.log": "literal", f"{label}.log (3)": "literal",
                          f"{label}.log (2)": "A", f"{label}.log (4)": "B",
                          f"{label}.log (5)": "C"},
                         {path: next(text for text in ("literal", "A", "B", "C") if hashlib.sha256(
                             text.encode()).hexdigest() == item["sha256"])
                          for path, item in logs.items()})
        self.assertEqual({f"{label}.log", f"{label}.log (3)"},
                         {path for path, item in logs.items() if "path_changed" not in item})
        self.assertEqual({f"{label}.zip{end}" for end in ("", " (2)", " (3)", " (4)")}
                         | {f"{label}/build{end}" for end in ("", " (2)", " (3)")},
                         {item["path"] for item in data["skipped"] if item["source"] == "code1"})
        self.assertIn(("code1", f"{label}/a.txt (3)"), paths)
        self.assertIn(("docs1", "a.txt"), paths)
        for key in keys:
            self.assertNotIn(key, self.text + self.printed)
        first = self.text
        self.scan(docs=[str(self.code / keys[0])], out=self.temp / "again")
        self.assertEqual(first, self.text)

    def test_values_without_quotes(self):
        self.put("settings.properties", f"a=1\r\ndb.password={FAKE_PASSWORD}\r\n")
        self.put("settings.yaml", f"a: 1\nb:\n  password: {FAKE_PASSWORD}  # why\n")
        self.put("app.py", "def run(token: string):\n    password=other_value\n")
        self.put(f"password={FAKE_PASSWORD}/a.txt")
        files, _ = self.records()
        self.assertEqual([{"label": "assigned-secret-line", "line": 2}],
                         files["settings.properties"]["secrets"])
        self.assertEqual([{"label": "assigned-secret-plain", "line": 3}],
                         files["settings.yaml"]["secrets"])
        self.assertEqual([], files["app.py"]["secrets"])
        self.assertIn("password=[SECRET:assigned-secret-line]/a.txt", files)
        self.assertNotIn(FAKE_PASSWORD, self.text + self.printed)

    def test_tokens_beside_other_characters_in_names(self):
        for number, (rule, token) in enumerate(TOKENS.items()):
            with self.subTest(rule):
                self.code = self.temp / f"code{number}"
                self.put(f"src/name_{token}.txt")
                self.put(f"src/{token}_name/a.txt")
                self.put(f"src/a-{token}/a.txt")
                self.put(f"src/a_{token}_b/build/x", f"\nx_{token}_b\n")
                self.put("src/text.txt", f"\nx_{token}_b\ny-{token}\n")
                data = self.scan(out=self.temp / f"out{number}")
                self.assertNotIn(token, self.text + self.printed)
                changed = [item for item in data["files"] + data["skipped"]
                           if f"[SECRET:{rule}]" in item["path"] and item["path_changed"]]
                self.assertEqual(4, len(changed))
                self.assertEqual([{"label": rule, "line": 2}, {"label": rule, "line": 3}],
                                 data["files"][-1]["secrets"])

    def test_name_that_is_not_valid_text(self):
        info, real = mock.Mock(st_mode=stat.S_IFIFO, st_file_attributes=0), safefiles.Folder.stat
        with mock.patch.object(safefiles.Folder, "names", lambda _: iter(["bad\udcff"])), \
                mock.patch.object(safefiles.Folder, "stat", lambda folder, name: (
                    info if name.startswith("bad") else real(folder, name))):
            data = self.scan()
        self.assertEqual([{"source": "code1", "path": "bad\\udcff", "path_changed": True,
                           "reason": "special-file"}], data["skipped"])


@needs_unix
class HostileFolderTest(ScanCase):
    def setUp(self):
        super().setUp()
        self.outside = self.temp / "outside"
        self.outside.mkdir()
        (self.outside / "private.txt").write_text("outside content")
        self.private = hashlib.sha256(b"outside content").hexdigest()

    def test_links_pipes_and_hard_links(self):
        self.put("real.txt")
        links = {"file": self.outside / "private.txt", "folder": self.outside, "loop": self.code,
                 "inside": self.code / "real.txt", "broken": self.temp / "nowhere",
                 "device": "/dev/zero"}
        for name, target in links.items():
            (self.code / name).symlink_to(target)
        (self.code / ".env").symlink_to(self.outside / "private.txt")
        os.mkfifo(self.code / "pipe")
        os.link(self.code / "real.txt", self.code / "same.txt")
        for handles in (True, False):
            with self.subTest(handles=handles), mock.patch.object(safefiles, "HANDLES", handles):
                files, skipped = self.records(out=self.temp / f"out-{handles}")
                self.assertEqual({**dict.fromkeys(links, "link"), ".env": "secret-file",
                                  "pipe": "special-file"}, skipped)
                self.assertEqual({"real.txt", "same.txt"}, set(files))
                self.assertNotIn(self.private, self.text)

    def test_chosen_folder_may_be_a_link(self):
        self.put("a.txt")
        (self.temp / "link").symlink_to(self.code)
        files, _ = self.records(code=[str(self.temp / "link")])
        self.assertEqual({"a.txt"}, set(files))

    def test_unreadable_items_are_listed(self):
        self.put("a.txt").chmod(0)
        self.put("closed/b.txt")
        (self.code / "closed").chmod(0)
        self.addCleanup((self.code / "closed").chmod, 0o700)
        data = self.scan()
        self.assertEqual([("a.txt", "unreadable", False), ("closed", "unreadable", True)],
                         [(item["path"], item["reason"], "folder" in item)
                          for item in data["skipped"]])
        self.assertIn('"unreadable": 2', self.printed)

    def test_chosen_folder_that_cannot_be_listed(self):
        self.code.chmod(0o300)
        self.addCleanup(self.code.chmod, 0o700)
        with mock.patch.object(safefiles, "HANDLES", False):
            self.assert_stops(1, "--code .* cannot be listed")
        self.assertEqual([], os.listdir(self.out))

    def swap(self, path):
        path.rename(self.temp / "moved")
        path.symlink_to(self.outside)

    def swap_back(self, path):
        path.unlink()
        (self.temp / "moved").rename(path)

    def test_item_swapped_for_a_link_after_it_was_listed(self):
        """A file, a folder, or the folder above a file changes between the check and the open."""
        self.put("sub/private.txt", "inside")
        real = safefiles.Folder.stat
        for handles in (True, False):
            for asked, swapped in (("private.txt", "sub/private.txt"), ("sub", "sub"),
                                   ("private.txt", "sub")):
                done = []

                def info_of(folder, name, asked=asked, swapped=swapped, done=done):
                    info = real(folder, name)
                    if name == asked and not done:
                        done.append(name)
                        path = self.code / swapped
                        path.rename(self.temp / "moved")
                        path.symlink_to(self.outside / Path(swapped).relative_to("sub"))
                    return info

                out = self.temp / f"{handles}-{asked}-{swapped.replace('/', '-')}"
                with self.subTest(out.name), mock.patch.object(safefiles, "HANDLES", handles), \
                        mock.patch.object(safefiles.Folder, "stat", info_of):
                    self.scan(out=out)
                self.assertTrue(done)
                self.assertNotIn(self.private, self.text)
                if not handles or asked == swapped:
                    self.assertRegex(self.text, '"reason": "(changed|unreadable)"')
                self.swap_back(self.code / swapped)

    def test_folder_swapped_only_while_a_file_is_opened(self):
        """Without folder handles, the open file must still be the one at the path."""
        self.put("sub/private.txt", "inside")
        real = os.open

        def opened(path, *args, **options):
            if not str(path).endswith("private.txt"):
                return real(path, *args, **options)
            self.swap(self.code / "sub")
            try:
                return real(path, *args, **options)
            finally:
                self.swap_back(self.code / "sub")

        with mock.patch.object(safefiles, "HANDLES", False), mock.patch.object(os, "open", opened):
            _, skipped = self.records()
        self.assertEqual({"sub/private.txt": "changed"}, skipped)
        self.assertNotIn(self.private, self.text)

    def test_file_swapped_for_a_pipe_does_not_block(self):
        self.put("a.txt")
        real, regular = safefiles.Folder.stat, os.lstat(self.code / "a.txt")
        (self.code / "a.txt").unlink()
        os.mkfifo(self.code / "a.txt")
        with mock.patch.object(safefiles.Folder, "stat", lambda folder, name: (
                regular if name == "a.txt" else real(folder, name))):
            _, skipped = self.records()
        self.assertEqual({"a.txt": "changed"}, skipped)

    def test_windows_redirections_are_links(self):
        info = SimpleNamespace(st_mode=stat.S_IFDIR, st_file_attributes=0x410, st_ino=1)
        self.assertTrue(safefiles.is_link(info))
        self.assertFalse(safefiles.is_same(info, info))
        info.st_file_attributes = 0x10
        self.assertFalse(safefiles.is_link(info))


class ResultsFolderTest(ScanCase):
    def test_overlap_is_refused_however_it_is_written(self):
        self.put("sub/a.txt")
        link = self.temp / "link"
        cases = [self.code, self.code / "new", self.code / "sub", self.temp, self.code / "a/../b",
                 self.temp / "x/../code/new", Path(str(self.code).upper()) / "new"]
        with contextlib.suppress(OSError, NotImplementedError):
            link.symlink_to(self.code)
            cases += [link, link / "new"]
        if not os.path.exists(str(self.code).upper()):  # this disk tells upper from lower case
            cases.remove(Path(str(self.code).upper()) / "new")
        before = sorted(self.temp.rglob("*"))
        for out in cases:
            for options in ({}, {"code": [], "docs": [str(self.code)]}):
                with self.subTest(out=out):
                    self.assert_stops(2, "--out must not be", out=out, **options)
        self.assertEqual(before, sorted(self.temp.rglob("*")))

    def test_results_folder_found_during_the_walk(self):
        self.put("sub/a.txt")
        with mock.patch.object(scan, "is_within", return_value=False):
            self.assert_stops(2, "--out is inside", out=self.code / "sub")
        self.assertEqual(["a.txt"], os.listdir(self.code / "sub"))

    def test_wrong_folders(self):
        file = self.put("a.txt")
        for options in ({"code": []}, {"code": [""]}, {"code": [str(self.temp / "absent")]},
                        {"code": [str(file)]}, {"docs": [str(file)]}):
            with self.subTest(options):
                self.assert_stops(2, "folder", **options)
        self.assertFalse(self.out.exists())
        other = self.temp / "file"
        other.write_text("keep")
        for out in (other, other / "x"):
            self.assert_stops(2, "cannot be created", out=out)
        self.assertEqual("keep", other.read_text())

    def test_existing_files_are_kept(self):
        self.put("a.txt")
        self.out.mkdir()
        (self.out / "mine.txt").write_text("keep")
        self.scan()
        self.assertEqual({"mine.txt", "files.json"}, set(os.listdir(self.out)))
        first = self.text
        self.put("b.txt")
        self.assert_stops(2, "never replaced. Choose a new folder")
        self.assertEqual(first, (self.out / "files.json").read_text())
        if os.name == "posix":
            self.assertEqual(0o600, stat.S_IMODE((self.out / "files.json").stat().st_mode))

    def test_second_run_that_finishes_first_is_kept(self):
        self.put("a.txt")
        real = scan.Scan.walk

        def walk(*args):
            (self.out / "files.json").write_text("other run")
            return real(*args)

        for error, message in ((None, "never replaced"),
                               (OSError(errno.ENOTSUP, "Not supported"), "Not supported")):
            with mock.patch.object(scan.Scan, "walk", walk), \
                    mock.patch.object(os, "link", side_effect=error, wraps=os.link):
                self.assert_stops(1, message)
            self.assertEqual(["files.json"], os.listdir(self.out))
            self.assertEqual("other run", (self.out / "files.json").read_text())
            (self.out / "files.json").unlink()

    def test_failed_link_never_falls_back_to_a_rename(self):
        """Without hard links, for example, nothing else creates a complete file safely."""
        self.put("a.txt")
        for error, cause in ((errno.ENOTSUP, "Not supported"), (errno.EIO, "Broken disk"),
                             (errno.EPERM, "Not permitted")):
            with mock.patch.object(os, "link", side_effect=OSError(error, cause)), \
                    mock.patch.object(os, "rename", side_effect=AssertionError), \
                    mock.patch.object(os, "replace", side_effect=AssertionError):
                self.assert_stops(1, f"could not be written .*: {cause}.*hard links")
            self.assertEqual([], os.listdir(self.out))

    def test_report_whose_name_differs_only_in_case_is_kept(self):
        """The disk decides whether both names are one file. Either way, nothing is lost."""
        self.put("a.txt")
        self.out.mkdir()
        (self.out / "FILES.JSON").write_text("keep")
        real = safefiles.Folder.stat
        for late in (False, True):  # late: it appears only after the first check
            def info_of(folder, name, late=late):
                if late and name == "files.json":
                    raise FileNotFoundError
                return real(folder, name)

            with self.subTest(late=late), mock.patch.object(safefiles.Folder, "stat", info_of):
                if (self.out / "files.json").exists():
                    self.assert_stops(1 if late else 2, "never replaced")
                    self.assertEqual(["FILES.JSON"], os.listdir(self.out))
                elif not late:
                    self.scan()
                    (self.out / "files.json").unlink()
            self.assertEqual("keep", (self.out / "FILES.JSON").read_text())

    def race(self, number, barrier, outcomes):
        """Publish one file at the same moment as others, and record how that ended."""
        try:
            with safefiles.Folder(str(self.out)) as folder:
                barrier.wait(10)
                folder.publish("files.json", b"%d" % number * 50_000)
            outcomes[number] = "won"
        except FileExistsError:
            outcomes[number] = "exists"
        except BaseException as error:  # reported by the test
            barrier.abort()  # nobody waits for a writer that has failed
            outcomes[number] = error

    def run_race(self, writers=8):
        outcomes, barrier = {}, threading.Barrier(writers)
        threads = [threading.Thread(target=self.race, args=(number, barrier, outcomes),
                                    daemon=True) for number in range(writers)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(20)
        self.assertFalse(any(thread.is_alive() for thread in threads), "a writer hangs")
        return outcomes

    def test_one_of_many_writers_wins(self):
        self.out.mkdir()
        for _ in range(20):
            outcomes = self.run_race()
            self.assertEqual(["exists"] * 7 + ["won"], sorted(map(str, outcomes.values())))
            (winner,) = [number for number, outcome in outcomes.items() if outcome == "won"]
            self.assertEqual(["files.json"], os.listdir(self.out))
            self.assertEqual(b"%d" % winner * 50_000, (self.out / "files.json").read_bytes())
            (self.out / "files.json").unlink()

    def test_writer_that_fails_does_not_stop_the_others_for_long(self):
        """The test above must end, and say so, if one of its writers cannot even start."""
        self.out.mkdir()
        real, calls = safefiles.Folder.__init__, []

        def opened(folder, *args):
            calls.append(args)
            if len(calls) == 1:
                raise PermissionError(13, "Denied")
            real(folder, *args)

        with mock.patch.object(safefiles.Folder, "__init__", opened):
            outcomes = self.run_race()
        self.assertEqual(8, len(outcomes))
        self.assertEqual(1, sum(isinstance(error, PermissionError) for error in outcomes.values()))
        self.assertEqual(7, sum(isinstance(error, threading.BrokenBarrierError)
                                for error in outcomes.values()))
        self.assertEqual([], os.listdir(self.out))

    def staged(self):
        """Return the only temporary folder that a run has left."""
        (folder,) = self.out.glob(".files.json.*.tmp")
        return folder

    def test_nothing_that_belongs_to_others_is_deleted(self):
        """Another file under the temporary name, beside it, or in place of the whole folder."""
        self.put("a.txt")
        real = os.link

        def replaced(folder):
            (folder / folder.name).unlink()
            (folder / folder.name).write_text("other")

        def added(folder):
            (folder / "other").write_text("other")

        def swapped(folder):
            folder.rename(self.temp / f"moved{len(list(self.temp.iterdir()))}")
            folder.mkdir()
            (folder / folder.name).write_text("other")

        for handles in (True, False):
            for change in (replaced, added, swapped):
                for error in (None, OSError(errno.EIO, "Broken disk")):
                    def link(source, target, error=error, change=change, **options):
                        if error is None:
                            real(source, target, **options)
                        change(self.staged())
                        if error:
                            raise error

                    with self.subTest(change.__name__, handles=handles, error=error), \
                            mock.patch.object(safefiles, "HANDLES",
                                              handles and safefiles.HANDLES), \
                            mock.patch.object(os, "link", link):
                        if error:
                            with contextlib.redirect_stderr(io.StringIO()) as warnings:
                                with self.assertRaisesRegex(safefiles.Stop, "Broken disk"):
                                    scan.run(SimpleNamespace(code=[str(self.code)], docs=[],
                                                             out=str(self.out)))
                            self.warnings = warnings.getvalue()
                        else:
                            self.assertEqual(1, len(self.scan()["files"]))
                        left = self.staged()
                        self.assertIn(f"warning: the temporary folder {left.name} may still be",
                                      self.warnings)
                        self.assertEqual(["other"], [path.read_text() for path in left.iterdir()])
                    shutil.rmtree(self.out)

    def test_temporary_file_is_in_a_private_folder(self):
        self.put("a.txt")
        real, seen = os.link, []

        def link(source, target, **options):
            folder = self.staged()
            seen.append(folder.name)
            self.assertEqual([folder.name], os.listdir(folder))
            if os.name == "posix":
                self.assertEqual(0o700, stat.S_IMODE(folder.stat().st_mode))
            real(source, target, **options)

        with mock.patch.object(os, "link", link):
            for _ in range(2):
                self.scan()
                self.assertEqual(["files.json"], os.listdir(self.out))
                (self.out / "files.json").unlink()
        self.assertEqual(2, len(set(seen)))

    def test_failed_cleanup_is_reported_and_changes_no_outcome(self):
        """The list is complete, or the original cause is named. Either way, so is what is left."""
        self.put("a.txt")
        failed, denied = OSError(errno.ENOSPC, "No space"), PermissionError(13, "Denied")
        for handles in (True, False):
            for call in ("unlink", "rmdir"):
                for broken in (None, "fsync", "link"):
                    with self.subTest(handles=handles, call=call, broken=broken), \
                            mock.patch.object(safefiles, "HANDLES",
                                              handles and safefiles.HANDLES), \
                            mock.patch.object(os, call, side_effect=denied), \
                            contextlib.redirect_stderr(io.StringIO()) as warnings, \
                            contextlib.ExitStack() as stack:
                        if broken:
                            stack.enter_context(mock.patch.object(os, broken, side_effect=failed))
                            stack.enter_context(self.assertRaisesRegex(
                                safefiles.Stop, "could not be written .*: No space"))
                        printed = scan.run(SimpleNamespace(code=[str(self.code)], docs=[],
                                                           out=str(self.out)))
                        self.assertIn("Listed 1 file(s)", printed)
                    left = self.staged()
                    self.assertIn(f"warning: the temporary folder {left.name} may still be",
                                  warnings.getvalue())
                    self.assertEqual(not broken, (self.out / "files.json").exists())
                    shutil.rmtree(self.out)

    @needs_unix
    def test_folder_that_cannot_be_closed_changes_no_outcome(self):
        """For the temporary folder, the results folder, and the chosen folder, one at a time."""
        self.put("a.txt")
        self.out.mkdir()
        real = os.close
        for place in ("staging", "results", "chosen"):
            for broken in (None, "fsync", "link"):
                closed = []

                def close(handle, place=place, closed=closed):
                    info = os.fstat(handle)
                    known = {self.out.stat().st_ino: "results", self.code.stat().st_ino: "chosen"}
                    real(handle)
                    if known.get(info.st_ino, "staging") == place:
                        closed.append(place)
                        raise OSError(errno.EIO, "Broken disk")

                with self.subTest(place, broken=broken), contextlib.ExitStack() as stack:
                    if broken:
                        stack.enter_context(mock.patch.object(
                            os, broken, side_effect=OSError(errno.ENOSPC, "No space")))
                        stack.enter_context(self.assertRaisesRegex(
                            safefiles.Stop, "could not be written .*: No space"))
                    warnings = stack.enter_context(contextlib.redirect_stderr(io.StringIO()))
                    stack.enter_context(mock.patch.object(os, "close", close))
                    printed = scan.run(SimpleNamespace(code=[str(self.code)], docs=[],
                                                       out=str(self.out)))
                    self.assertIn("Listed 1 file(s)", printed)
                self.assertEqual([place], closed)
                self.assertEqual(1, warnings.getvalue().count("could not be closed properly"))
                self.assertEqual([] if broken else ["files.json"], os.listdir(self.out))
                if not broken:
                    self.assertEqual(1, len(json.loads(
                        (self.out / "files.json").read_text())["files"]))
                    (self.out / "files.json").unlink()

    def test_error_after_the_list_is_published_is_not_a_failure(self):
        """A network disk, for example, can create a link and still report an error."""
        self.put("a.txt")
        real = os.link
        for error in (OSError(errno.EIO, "Broken"), FileExistsError(17, "Exists"),
                      KeyboardInterrupt()):
            def link(source, target, error=error, **options):
                real(source, target, **options)
                raise error

            with self.subTest(error=error), mock.patch.object(os, "link", link):
                self.assertEqual(1, len(self.scan()["files"]))
            self.assertEqual(("", ["files.json"]), (self.warnings, os.listdir(self.out)))
            (self.out / "files.json").unlink()

    def test_unusable_rules_stop_the_run_before_it_changes_anything(self):
        self.put("a.txt")
        self.addCleanup(clear_rules)
        for number, (name, change) in enumerate((
                ("skip", {"secret_files": []}), ("secrets", {"patterns": []}),
                ("skip", {"note": [1]}), ("secrets", {"not_secret": {"regex": "x"}}))):
            skill = self.temp / f"skill-{number}"
            shutil.copytree(safefiles.SKILL, skill)
            path = skill / f"assets/rules/{name}.json"
            path.write_text(json.dumps({**json.loads(path.read_text(encoding="utf-8")), **change}))
            clear_rules()
            with self.subTest(name), mock.patch.object(safefiles, "SKILL", str(skill)):
                self.assert_stops(1, f"assets/rules/{name}.json .*Install the skill again")
            self.assertFalse(self.out.exists())

    def test_overlapping_folders_are_reported(self):
        self.put("docs/a.md")
        other = self.temp / "code-2"
        other.mkdir()
        code, docs = str(self.code), str(self.code / "docs")
        cases = [({"code": [code], "docs": [docs]}, ["code1 and docs1"]),
                 ({"code": [docs], "docs": [code]}, ["code1 and docs1"]),
                 ({"code": [code, code + "/."]}, ["code1 and code2"]),
                 ({"code": [code, str(other), docs]}, ["code1 and code3"]),
                 ({"code": [code, str(other)]}, [])]
        for number, (options, pairs) in enumerate(cases):
            with self.subTest(options):
                self.scan(out=self.temp / f"out{number}", **options)
                self.assertEqual(len(pairs), self.warnings.count("\n"))
                for pair in pairs:
                    self.assertIn(f"{pair} overlap", self.warnings)

    def test_interrupted_or_failed_run_leaves_no_list(self):
        self.put("a.txt")
        for name in ("fsync", "link"):
            with mock.patch.object(os, name, side_effect=KeyboardInterrupt):
                with self.assertRaises(KeyboardInterrupt):
                    self.scan()
            self.assertEqual([], os.listdir(self.out))
        with mock.patch.object(os, "fsync", side_effect=OSError("disk full")):
            self.assert_stops(1, "could not be written")
        with mock.patch.object(os, "fsync", side_effect=OSError(errno.ENOSPC, "No space left")):
            self.assert_stops(1, "could not be written to the --out folder: No space left")
        self.assertEqual([], os.listdir(self.out))
        with mock.patch.object(scan.Scan, "read", side_effect=KeyboardInterrupt):
            with self.assertRaises(KeyboardInterrupt):
                self.scan()
        self.assertEqual([], os.listdir(self.out))
