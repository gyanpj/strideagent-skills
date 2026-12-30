"""Cycle 5: the installed plugin scans an invented project, and catches secrets and links."""
import json
import os
import subprocess
import sys
from pathlib import Path

from tests.support import (
    FAKE_AWS_KEY,
    FAKE_PASSWORD,
    FAKE_PRIVATE_KEY,
    INTERRUPTED,
    TOKENS,
    TempCase,
    files_below,
    load_script,
    needs_unix,
    run_changed_scan,
    run_scan,
    run_script,
    run_together,
)

validator = load_script("validate-catalog")
OUTSIDE = "text that is outside the chosen folders"


@needs_unix
class InstalledScanTest(TempCase):
    def setUp(self):
        super().setUp()
        self.env = {**os.environ, "TMPDIR": str(self.temp)}
        result = run_script("dev-install", env=self.env)
        self.assertEqual(0, result.returncode, result.stderr)
        self.plugin = Path(result.stdout.splitlines()[-1])
        self.script = self.plugin / "skills/strideagent/scripts/sa.py"

    def sample(self):
        """Write a small order service with planted fake secrets and links that lead outside."""
        project, outside = self.temp / "project", self.temp / "outside"
        outside.mkdir()
        (outside / "private.txt").write_text(OUTSIDE)
        files = {
            "code/orders/app.py": f'import db\n\nAWS = "{FAKE_AWS_KEY}"\n',
            "code/orders/settings.yaml": f"url: db://orders:{FAKE_PASSWORD}@db.test/orders\r\n",
            "code/orders/signing.txt": f"# test key\n{FAKE_PRIVATE_KEY}\n# end\n",
            "code/.env": f"PASSWORD={FAKE_PASSWORD}\n",
            "code/requirements.txt": "example==1.0\n",
            "code/node_modules/lib/index.js": "x",
            f"code/dumps/{FAKE_AWS_KEY}.log": "ok\n",
            "docs/design.md": "# Orders\n",
            "docs/diagram.png": "\x00",
        }
        for name, text in files.items():
            path = project / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(text.encode())
        (project / "code/outside").symlink_to(outside)
        (project / "code/orders/notes.txt").symlink_to(outside / "private.txt")
        (project / "docs/up").symlink_to("../..")
        os.mkfifo(project / "code/pipe")
        return project

    def test_scan_of_a_hostile_sample(self):
        project = self.sample()
        before = files_below(self.temp)
        arguments = ("--code", project / "code", "--docs", project / "docs", "--out")
        result = run_scan(*arguments, self.temp / "results", script=self.script, cwd=project)
        self.assertEqual((0, ""), (result.returncode, result.stderr))
        # Nothing else was written: not in the project, and no compiled files in the plugin.
        self.assertEqual({"results/files.json"}, files_below(self.temp) - before)
        text = (self.temp / "results/files.json").read_text(encoding="ascii")
        data = json.loads(text)
        self.assertEqual([], list(validator.schema_problems(data, validator.load_schema("files"))))
        self.assertEqual({
            "code/dumps/[SECRET:aws-key].log": [], "code/orders/app.py": [("aws-key", 3)],
            "code/orders/settings.yaml": [("url-password", 1)],
            "code/orders/signing.txt": [("private-key", 2)], "code/requirements.txt": [],
            "docs/design.md": [], "docs/diagram.png": None},
            {f"{item['source'][:-1]}/{item['path']}": item.get("secrets") and [
                (secret["label"], secret["line"]) for secret in item["secrets"]] if item[
                    "type"] == "text" else None for item in data["files"]})
        self.assertEqual({
            "code/.env": "secret-file", "code/node_modules": "skipped-folder",
            "code/orders/notes.txt": "link", "code/outside": "link", "code/pipe": "special-file",
            "docs/up": "link"},
            {f"{item['source'][:-1]}/{item['path']}": item["reason"] for item in data["skipped"]})
        for private in (FAKE_AWS_KEY, FAKE_PASSWORD, "RkFL", OUTSIDE, str(self.temp)):
            self.assertNotIn(private, text + result.stdout)
        self.assertIn("No threat model was made", result.stdout)

        again = run_scan(*arguments, self.temp / "again", script=self.script)
        self.assertEqual(0, again.returncode)
        self.assertEqual(text, (self.temp / "again/files.json").read_text(encoding="ascii"))
        refused = run_scan(*arguments, self.temp / "again", script=self.script)
        self.assertEqual(2, refused.returncode)
        inside = run_scan(*arguments, project / "code/results", script=self.script)
        self.assertEqual(2, inside.returncode)
        self.assertFalse((project / "code/results").exists())
        self.assertEqual(0, run_script("dev-install", "--remove", self.plugin,
                                       env=self.env).returncode)

    def test_existing_report_is_never_replaced(self):
        code, out = self.temp / "code", self.temp / "out"
        for folder in (code, out):
            folder.mkdir()
        (code / "a.txt").write_text("x")
        (out / "FILES.JSON").write_text("keep")
        result = run_scan("--code", code, "--out", out, script=self.script)
        self.assertEqual("keep", (out / "FILES.JSON").read_text())
        names = set(os.listdir(out))
        if result.returncode:  # this disk treats both names as one
            self.assertEqual((2, {"FILES.JSON"}), (result.returncode, names))
            self.assertIn("never replaced", result.stderr)
        else:
            self.assertEqual({"FILES.JSON", "files.json"}, names)

        runs = run_together([sys.executable, self.script, "scan", "--code", code, "--out",
                             self.temp / "shared"])
        self.assertEqual(1, [status for status, *_ in runs].count(0))
        self.assertEqual({"files.json"}, set(os.listdir(self.temp / "shared")))
        self.assertEqual(1, len(json.loads((self.temp / "shared/files.json").read_text())["files"]))

    def test_values_without_quotes_and_split_keys(self):
        code = self.temp / "code"
        code.mkdir()
        begin, *body, end = FAKE_PRIVATE_KEY.splitlines()
        joined = ('"' + " " * 11 + '"').join([begin, *body, end])
        for name, text in {
                "settings.properties": f"a=1\ndb.password={FAKE_PASSWORD}\n",
                "settings.yaml": f"a: 1\rb: 2\r  password: {FAKE_PASSWORD} # why\r",
                "run.sh": f"export DB_PASSWORD={FAKE_PASSWORD}\n",
                "clean.yaml": "password: ${DB_PASSWORD}\ntoken: string\n",
                "key.py": f'a = 1\nkey = "{joined}"\n'}.items():
            (code / name).write_bytes(text.encode())
        result = run_scan("--code", code, "--out", self.temp / "out", script=self.script)
        self.assertEqual((0, ""), (result.returncode, result.stderr))
        text = (self.temp / "out/files.json").read_text()
        self.assertEqual({
            "settings.properties": [("assigned-secret-line", 2)],
            "settings.yaml": [("assigned-secret-plain", 3)],
            "run.sh": [("assigned-secret-inline", 1)], "clean.yaml": [],
            "key.py": [("private-key", 2)]},
            {item["path"]: [(found["label"], found["line"]) for found in item["secrets"]]
             for item in json.loads(text)["files"]})
        self.assertNotIn(FAKE_PASSWORD, text + result.stdout)
        # The label covers the whole key, not only its first part.
        code = f"import sys; sys.path.insert(0, {str(self.script.parent)!r}); import redact; " \
               "print(redact.redact(sys.stdin.read()))"
        hidden = subprocess.run([sys.executable, "-B", "-c", code], input=f'key = "{joined}"',
                                capture_output=True, text=True, timeout=30)
        self.assertEqual('key = "[SECRET:private-key]"\n', hidden.stdout)

    def test_names_of_quoted_values_and_byte_order_marks(self):
        code = self.temp / "code"
        code.mkdir()
        names = ("api-key", "api_key", "apiKey", "access-key", "x-api-key", "API-KEY")
        for number, name in enumerate(names):
            for ending, line in (("json", f'{{"{name}": "{FAKE_PASSWORD}"}}'),
                                 ("js", f"const a = {{'{name}': '{FAKE_PASSWORD}'}}"),
                                 ("yaml", f"\ufeff{name}: {FAKE_PASSWORD}"),
                                 ("ini", f"\ufeff{name} = {FAKE_PASSWORD}")):
                (code / f"{number}.{ending}").write_bytes(f"{line}\r\nb\r\n".encode())
        result = run_scan("--code", code, "--out", self.temp / "out", script=self.script)
        self.assertEqual((0, ""), (result.returncode, result.stderr))
        labels = {"json": "assigned-secret", "js": "assigned-secret-single",
                  "yaml": "assigned-secret-plain", "ini": "assigned-secret-line"}
        text = (self.temp / "out/files.json").read_text()
        self.assertEqual({f"{number}.{ending}": [{"label": label, "line": 1}]
                          for number in range(len(names)) for ending, label in labels.items()},
                         {item["path"]: item["secrets"] for item in json.loads(text)["files"]})
        self.assertNotIn(FAKE_PASSWORD, text + result.stdout)

    def test_interrupts_and_failures_while_the_list_is_written(self):
        code = self.temp / "code"
        code.mkdir()
        (code / "a.txt").write_text("x")
        for call in ("fsync", "link", "unlink"):
            out = self.temp / call
            arguments = ("--code", code, "--out", out)
            result = run_changed_scan(INTERRUPTED.format(call=call, before=False), *arguments,
                                      script=self.script)
            self.assertEqual((0, ""), (result.returncode, result.stderr))
            self.assertIn("Listed 1 file(s)", result.stdout)
            self.assertEqual(["files.json"], os.listdir(out))
            self.assertEqual(2, run_scan(*arguments, script=self.script).returncode)
        change = ("def failed(number):\n    def call(*_, **__): raise OSError(number, "
                  "os.strerror(number))\n    return call\n"
                  "os.fsync, os.unlink = failed(28), failed(13)")
        out = self.temp / "failed"
        result = run_changed_scan(change, "--code", code, "--out", out, script=self.script)
        self.assertEqual((1, ""), (result.returncode, result.stdout))
        (left,) = os.listdir(out)
        self.assertIn(f"warning: the temporary folder {left} may still be", result.stderr)
        self.assertIn(f"could not be written to the --out folder: {os.strerror(28)}", result.stderr)
        again = run_scan("--code", code, "--out", out, script=self.script)
        self.assertEqual((0, ""), (again.returncode, again.stderr))

    def test_folder_that_cannot_be_closed_changes_no_outcome(self):
        """Every folder reports an error when it is closed, as a network disk can."""
        code = self.temp / "code"
        code.mkdir()
        (code / "a.txt").write_text("x")
        change = ("def closed(handle, real=os.close):\n    real(handle)\n"
                  "    raise OSError(5, os.strerror(5))\nos.close = closed\n")
        out = self.temp / "out"
        result = run_changed_scan(change, "--code", code, "--out", out, script=self.script)
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertIn("Listed 1 file(s)", result.stdout)
        self.assertEqual(3, result.stderr.count("could not be closed properly"))
        self.assertEqual(["files.json"], os.listdir(out))
        self.assertEqual(2, run_scan("--code", code, "--out", out,
                                     script=self.script).returncode)
        change += "def full(_): raise OSError(28, os.strerror(28))\nos.fsync = full\n"
        out = self.temp / "full"
        result = run_changed_scan(change, "--code", code, "--out", out, script=self.script)
        self.assertEqual((1, ""), (result.returncode, result.stdout))
        self.assertIn(f"could not be written to the --out folder: {os.strerror(28)}", result.stderr)
        self.assertEqual([], os.listdir(out))

    def test_touching_secrets_are_all_listed_and_counted(self):
        code = self.temp / "code"
        code.mkdir()
        pair = FAKE_AWS_KEY + TOKENS["jwt"]
        (code / "two.txt").write_text(f"a\r\nb {pair} c\n")
        (code / "many.txt").write_text(f"{pair}\n" * 11)
        result = run_scan("--code", code, "--out", self.temp / "out", script=self.script)
        self.assertEqual((0, ""), (result.returncode, result.stderr))
        many, two = json.loads((self.temp / "out/files.json").read_text())["files"]
        self.assertEqual([("aws-key", 2), ("jwt", 2)],
                         [(found["label"], found["line"]) for found in two["secrets"]])
        self.assertEqual(22, many["secrets_found"])
        self.assertEqual([(name, line) for line in range(1, 11) for name in ("aws-key", "jwt")],
                         [(found["label"], found["line"]) for found in many["secrets"]])

    def test_files_full_of_values_that_end_in_a_mark(self):
        """Such values once took more than twice as long. The lines and numbers stay right."""
        code = self.temp / "full"
        code.mkdir()
        for number in range(20):
            (code / f"{number}.properties").write_text(f"password={FAKE_PASSWORD}|\n" * 500)
        result = run_scan("--code", code, "--out", self.temp / "out", script=self.script)
        self.assertEqual((0, ""), (result.returncode, result.stderr))
        self.assertIn("Found 10000 secret(s)", result.stdout)
        text = (self.temp / "out/files.json").read_text(encoding="ascii")
        self.assertNotIn(FAKE_PASSWORD, text)
        for record in json.loads(text)["files"]:
            self.assertEqual(500, record["secrets_found"])
            self.assertEqual([{"label": "assigned-secret-line", "line": line}
                              for line in range(1, 21)], record["secrets"])

    def test_damaged_rules_stop_the_scan_before_it_writes(self):
        rules = self.script.parent.parent / "assets/rules"
        for name, old, new in (
                ("skip", '"secret_files": [', '"secret_files": ["x"], "secret_files": ['),
                ("skip", '"note": "', '"note": [1], "old": "'),
                ("secrets", '"format_version": 1', '"format_version": 1, "format_version": 1'),
                ("secrets", '"not_secret": {', '"not_secret": {"other": 1, ')):
            original = (rules / f"{name}.json").read_text(encoding="utf-8")
            self.assertEqual(1, original.count(old))
            (rules / f"{name}.json").write_text(original.replace(old, new), encoding="utf-8")
            result = run_scan("--code", self.plugin, "--out", self.temp / "never",
                              script=self.script)
            self.assertEqual((1, ""), (result.returncode, result.stdout))
            self.assertRegex(result.stderr, f"assets/rules/{name}.json .*Install the skill again")
            self.assertFalse((self.temp / "never").exists())
            (rules / f"{name}.json").write_text(original, encoding="utf-8")

    def test_schema_that_was_cut_down_does_not_let_wrong_rules_through(self):
        assets = self.script.parent.parent / "assets"
        for name in ("skip", "secrets"):
            rules, schema = assets / f"rules/{name}.json", assets / f"schemas/{name}.schema.json"
            before = rules.read_text(encoding="utf-8"), schema.read_text(encoding="utf-8")
            for version in (1, 2):
                rules.write_text(before[0].replace('"format_version": 1',
                                                   f'"format_version": {version}'))
                for text in ("{}", before[1].replace('"const": 1', '"const": 2'),
                             before[1].replace(', "const": 1', "")):
                    schema.write_text(text)
                    result = run_scan("--code", self.plugin, "--out", self.temp / "never",
                                      script=self.script)
                    self.assertEqual((1, ""), (result.returncode, result.stdout))
                    damaged = f"schemas/{name}.schema" if version == 1 else f"rules/{name}"
                    self.assertRegex(result.stderr, f"assets/{damaged}.json .*Install the skill")
                    self.assertFalse((self.temp / "never").exists())
            for path, text in zip((rules, schema), before):
                path.write_text(text, encoding="utf-8")

    def test_health_check_and_scan_refuse_the_same_schemas(self):
        """A schema that lost a limit, with an equal copy in the plugin, is refused by both."""
        root = self.copy_repository()
        (self.temp / "code").mkdir()
        skill = root / "plugin/skills/strideagent"
        for name, change in (
                ("skip", lambda data: data["properties"]["folders"].pop("minItems")),
                ("skip", lambda data: data["required"].remove("folders")),
                ("secrets", lambda data: data["properties"]["patterns"].pop("minItems")),
                ("secrets", lambda data: data["required"].remove("patterns"))):
            paths = [root / f"schemas/{name}.schema.json",
                     skill / f"assets/schemas/{name}.schema.json"]
            text = paths[0].read_text(encoding="utf-8")
            data = json.loads(text)
            change(data)
            for path in paths:
                path.write_text(json.dumps(data), encoding="utf-8")
            health = run_script("validate-catalog", root=root)
            result = run_scan("--code", self.temp / "code", "--out", self.temp / "out",
                              script=skill / "scripts/sa.py")
            self.assertEqual((1, 1), (health.returncode, result.returncode))
            self.assertIn(f"{name}.schema.json", health.stderr)
            self.assertIn("Install the skill again", result.stderr)
            self.assertFalse((self.temp / "out").exists())
            for path in paths:
                path.write_text(text, encoding="utf-8")

    def test_health_check_on_an_empty_folder(self):
        (self.temp / "empty").mkdir()
        result = run_scan("--code", self.temp / "empty", "--out", self.temp / "out",
                          script=self.script)
        self.assertEqual((0, ""), (result.returncode, result.stderr))
        data = json.loads((self.temp / "out/files.json").read_text())
        self.assertEqual(([], []), (data["files"], data["skipped"]))

    @needs_unix
    def test_results_folder_that_is_moved_during_the_scan(self):
        out = self.temp / "out"
        change = (f"import scan\nout = {str(out)!r}\n"
                  "def save(*args, real=scan.save):\n"
                  "    os.rename(out, out + '.old')\n    os.mkdir(out)\n    real(*args)\n"
                  "scan.save = save")
        result = run_changed_scan(change, "--code", self.plugin, "--out", out, script=self.script)
        self.assertEqual((1, ""), (result.returncode, result.stdout))
        self.assertIn("no longer leads to the folder that this run has used", result.stderr)
        self.assertEqual([], os.listdir(out))
        self.assertEqual(0, run_scan("--code", self.plugin, "--out", out,
                                     script=self.script).returncode)

    def test_one_file_too_many(self):
        code = self.temp / "many"
        for folder in range(20):
            (code / f"part{folder}").mkdir(parents=True)
            for number in range(1000):
                (code / f"part{folder}/{number}.txt").touch()
        result = run_scan("--code", code, "--out", self.temp / "enough", script=self.script)
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertIn("Listed 20000 file(s)", result.stdout)
        (code / "one-more.txt").touch()
        result = run_scan("--code", code, "--out", self.temp / "above", script=self.script)
        self.assertEqual((1, ""), (result.returncode, result.stdout))
        self.assertIn("more than 20,000 files", result.stderr)
        self.assertIn("split the target", result.stderr)
        self.assertIn("code1/part", result.stderr)
        self.assertEqual([], os.listdir(self.temp / "above"))

    def test_shipped_script_works_without_the_repository(self):
        """Nothing that ships may need a developer script or this repository's folders."""
        code = "import sys; sys.argv = ['sa.py', 'scan', '--help']; import runpy; " \
               f"sys.path.insert(0, {str(self.script.parent)!r}); " \
               f"runpy.run_path({str(self.script)!r}, run_name='__main__')"
        result = subprocess.run(["python3", "-I", "-B", "-c", code], cwd=self.temp,
                                capture_output=True, text=True, timeout=30)
        self.assertEqual(0, result.returncode, result.stderr)
