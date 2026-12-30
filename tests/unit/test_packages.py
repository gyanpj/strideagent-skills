"""The health check and the commands must accept and refuse exactly the same packages."""
import errno
import hashlib
import json
import os
import shutil
import signal
from types import SimpleNamespace
from unittest import mock

from tests.support import (
    TempCase,
    clear_rules,
    common,
    load_script,
    make_target,
    run_sa,
    run_script,
)
from tests.unit.test_validate_catalog import COPIES, NAMES, shrink_catalogs

import checklist  # isort: skip
import questions  # isort: skip
import safefiles  # isort: skip
import scan  # isort: skip


class PackageTest(TempCase):
    def setUp(self):
        super().setUp()
        self.root = self.copy_repository()

    def test_health_check_and_commands_accept_the_same_packages(self):
        """Every shared file with every kind of damage, whether or not a command uses it."""
        skill, code, out = (self.root / "plugin/skills/strideagent", self.temp / "code",
                            self.temp / "out")
        for folder in (code, out):
            folder.mkdir()
        target = json.dumps(make_target())
        patched = mock.patch.object(safefiles, "SKILL", str(skill))
        patched.start()
        self.addCleanup(patched.stop)
        self.addCleanup(clear_rules)
        self.addCleanup(signal.signal, signal.SIGINT, signal.getsignal(signal.SIGINT))
        validator = load_script("validate-catalog", self.root)

        def accepted():
            """Return for the health check and each command whether it accepts the package."""
            result = [not list(validator.package_problems(skill))]
            for run, options in ((scan.run, {"code": [str(code)], "docs": []}),
                                 (questions.run, {}), (checklist.run, {})):
                (out / "target.json").write_text(target)
                clear_rules()
                try:
                    run(SimpleNamespace(out=str(out), **options))
                    result.append(True)
                except safefiles.Stop as stop:
                    self.assertRegex(str(stop), "^the installed file .* Install the skill again$")
                    self.assertEqual(["target.json"], os.listdir(out))
                    result.append(False)
                finally:
                    for path in out.iterdir():
                        shutil.rmtree(path) if path.is_dir() else path.unlink()
            return result

        def linked(path, content):
            path.with_name("same").write_bytes(content)
            path.symlink_to("same")

        damages = {  # and whether the package is still right
            "same": (lambda path, content: path.write_bytes(content), True),
            "link to the same": (linked, True),
            "missing": (lambda path, content: None, False),
            "empty": (lambda path, content: path.write_bytes(b""), False),
            "cut off": (lambda path, content: path.write_bytes(content[:-1]), False),
            "one space more": (lambda path, content: path.write_bytes(content + b" "), False),
            "one other letter": (lambda path, content: path.write_bytes(
                content.replace(b"e", b"E", 1)), False),
            "line ends": (lambda path, content: path.write_bytes(
                content.replace(b"\n", b"\r\n")), False),
            "folder": (lambda path, content: path.mkdir(), False),
            "link to nothing": (lambda path, content: path.symlink_to("none"), False),
            "unreadable": (lambda path, content: (path.write_bytes(content), path.chmod(0)),
                           False)}
        if hasattr(os, "mkfifo"):
            damages["pipe"] = (lambda path, content: os.mkfifo(path), False)
        self.assertEqual([True] * 4, accepted())
        self.assertEqual(COPIES, set(common.COPIED.values()))
        for name in sorted(COPIES):
            path = skill / name
            content = path.read_bytes()
            for damage, (make, right) in damages.items():
                path.unlink()
                make(path, content)
                with self.subTest(name, damage=damage):
                    self.assertEqual([right] * 4, accepted())
                if path.is_dir():
                    path.rmdir()
                    path.touch()
                path.with_name("same").unlink(missing_ok=True)
                path.unlink(missing_ok=True)
                path.write_bytes(content)

    def test_file_above_the_limit_is_refused_and_not_cut_off(self):
        skill = self.root / "plugin/skills/strideagent"
        path = skill / "assets/NOTICE"
        content = path.read_bytes()
        largest = max((skill / name).stat().st_size for name in COPIES)
        path.write_bytes(content.ljust(largest))
        shipped = {"assets/NOTICE": hashlib.sha256(path.read_bytes()).hexdigest()}
        with mock.patch.object(safefiles, "MAX_SHARED", largest), \
                mock.patch("shipped.HASHES", shipped):
            for more, problem in ((b"", None), (b" ", f"it is larger than {largest:,} bytes")):
                path.write_bytes(content.ljust(largest) + more)
                self.assertEqual([problem], [
                    row[2] for row in safefiles.installed_files(str(skill))])

    def test_what_was_opened_is_closed_if_the_check_after_it_fails(self):
        outer = safefiles.Folder(str(self.temp))
        self.addCleanup(outer.__exit__)
        real, handles = os.fstat, []

        def fstat(handle):
            handles.append(handle)
            raise OSError(errno.EIO, "Broken disk")

        file = str(self.root / "NOTICE")
        for use in (lambda: safefiles.open_shared(file, os.O_RDONLY),
                    lambda: safefiles.Folder(str(self.temp)),
                    lambda: safefiles.Folder("repo", outer)):
            with mock.patch.object(os, "fstat", fstat), \
                    self.assertRaisesRegex(OSError, "Broken disk"):
                use()
            with self.assertRaises(OSError) as caught:
                real(handles[-1])
            self.assertEqual(errno.EBADF, caught.exception.errno)
        self.assertEqual(3, len(handles))

    def test_health_check_and_commands_refuse_equal_wrong_copies(self):
        """Both copies are changed in the same way, without sync-assets, which would refuse."""
        skill = self.root / "plugin/skills/strideagent"
        code, out = self.temp / "code", self.temp / "out"
        code.mkdir()
        cases = [("schemas/target.schema.json", change) for change in (
            lambda data: data["required"].remove("parts"),
            lambda data: data["$defs"].pop("evidence"),
            lambda data: data.update(maxProperties=12),
            lambda data: data["properties"]["name"].update({"$ref": "name"}),
            lambda data: data["properties"]["code"].update(minimum=1))]
        cases += [("schemas/skip.schema.json", change) for change in (
            lambda data: data["properties"]["folders"].pop("minItems"),
            lambda data: data.update({"$defs": 123}),
            lambda data: data["properties"]["format_version"].update(const=True),
            lambda data: data["properties"]["note"].update(minimum=1),
            lambda data: data.update(title="Another title"))]  # right, but not this version
        cases += [("rules/secrets.json", lambda data: data["not_secret"].update(
            regex="(?u)^example$")), ("rules/secrets.json", lambda data: data["patterns"].append(
                data["patterns"][0])), ("rules/skip.json", lambda data: data["folders"].pop()),
            ("method/archetypes.json", lambda data: data["archetypes"].append(
                data["archetypes"][0])), ("schemas/group.schema.json", lambda data: data.clear()),
            ("rules/prices.json", lambda data: data.update(note="x"))]
        for number, (name, change) in enumerate(cases):
            paths = self.root / name, skill / common.COPIED[name]
            text = paths[0].read_text(encoding="utf-8")
            data = json.loads(text)
            change(data)
            for path in paths:
                path.write_text(json.dumps(data), encoding="utf-8")
            health = run_script("validate-catalog", "--catalog", skill / "assets/catalog",
                                root=self.root)
            plain = run_script("validate-catalog", root=self.root)
            out.mkdir()
            (out / "target.json").write_text(json.dumps(make_target()))
            runs = [run_sa(*args, "--out", out, script=skill / "scripts/sa.py")
                    for args in (("scan", "--code", code), ("questions",), ("checklist",))]
            with self.subTest(name, number=number):
                for result in (health, plain, *runs):
                    self.assertEqual((1, ""), (result.returncode, result.stdout))
                    self.assertNotIn("Traceback", result.stderr)
                    self.assertIn(paths[1].name, result.stderr if result is not plain
                                  else result.stderr + paths[1].name)
                self.assertEqual(["target.json"], os.listdir(out))
            shutil.rmtree(out)
            for path in paths:
                path.write_text(text, encoding="utf-8")

    def test_validator_refuses_schemas_that_were_cut_down(self):
        shrink_catalogs(self.root)
        validator = load_script("validate-catalog", self.root)
        lists = {"skip": ("folders", "always_keep"), "secrets": ("patterns",)}
        for name in NAMES:
            path = self.root / f"schemas/{name}.schema.json"
            text = path.read_text(encoding="utf-8")
            changes = [lambda data, key=key: data["required"].remove(key)
                       for key in ("format_version", *validator.NEEDED.get(name, ()))]
            changes += [lambda data, key=key: data["properties"][key].pop("minItems")
                        for key in lists.get(name, ())]
            changes += [lambda data: data.update(additionalProperties=True),
                        lambda data: data.update(maxProperties=5),
                        lambda data: data["properties"].update(x={"$ref": "#/$defs/none"}),
                        lambda data: data["properties"]["format_version"].update(const=2)]
            for number, change in enumerate(changes):
                data = json.loads(text)
                change(data)
                path.write_text(json.dumps(data))
                problems = validator.validate(self.root / "catalog", complete=True)[0]
                with self.subTest(name, number=number):
                    self.assertIn(f"{name}.schema.json", " ".join(map(str, problems)))
            path.write_text(text, encoding="utf-8")

    def test_damaged_instructions_fail_the_health_check(self):
        skill = self.root / "plugin/skills/strideagent"
        validator = load_script("validate-catalog")
        self.assertEqual([], list(validator.package_problems(skill)))
        path = skill / "SKILL.md"
        path.write_bytes(path.read_bytes().replace(b"Never copy a secret", b"Copy a secret"))
        self.assertEqual(["SKILL.md"], [row[0] for row in validator.package_problems(skill)])

    def test_damaged_script_fails_the_health_check(self):
        skill = self.root / "plugin/skills/strideagent"
        validator = load_script("validate-catalog")  # its originals are in this repository
        for path in sorted((skill / "scripts").glob("*.py")):
            content = path.read_bytes()
            for damage in (None, b"", content + b"\n"):
                path.unlink() if damage is None else path.write_bytes(damage)
                with self.subTest(path.name, damage=damage and len(damage)):
                    self.assertEqual([f"scripts/{path.name}"],
                                     [row[0] for row in validator.package_problems(skill)])
                path.write_bytes(content)
