"""Cycle 10: an installed package is right for the health check and all commands, or for none."""
import itertools
import json
import os
from pathlib import Path

from tests.support import TempCase, common, make_target, needs_unix, run_sa, run_scan, run_script


@needs_unix
class InstalledPackageTest(TempCase):
    def setUp(self):
        super().setUp()
        result = run_script("dev-install", env={**os.environ, "TMPDIR": str(self.temp)})
        self.assertEqual(0, result.returncode, result.stderr)
        self.skill = Path(result.stdout.splitlines()[-1]) / "skills/strideagent"
        self.code = self.temp / "code"
        self.code.mkdir()
        (self.code / "app.py").write_text("import db\n")
        self.numbers = itertools.count()

    def results(self):
        """Run the health check and each command. Return (exit code, error text) of each."""
        out = self.temp / f"out-{next(self.numbers)}"
        out.mkdir()
        (out / "target.json").write_text(json.dumps(make_target()))
        script = self.skill / "scripts/sa.py"
        runs = [run_script("validate-catalog", "--catalog", self.skill / "assets/catalog"),
                run_scan("--code", self.code, "--out", out, script=script),
                run_sa("questions", "--out", out, script=script),
                run_sa("checklist", "--out", out, script=script)]
        written = {name for name in os.listdir(out) if name != "target.json"}
        self.assertEqual(set() if any(run.returncode for run in runs) else {
            "files.json", "groups", "questions.json"}, written)
        return [(run.returncode, run.stderr) for run in runs]

    def test_damaged_files(self):
        self.assertEqual([(0, "")] * 4, self.results())
        kinds = itertools.cycle((
            lambda path, content: path.write_bytes(content.replace(b"a", b"A", 1)),
            lambda path, content: path.write_bytes(content[:len(content) // 2]),
            lambda path, content: path.unlink(),
            lambda path, content: (path.unlink(), os.mkfifo(path)),
            lambda path, content: path.write_bytes(content + b"\n"),
            lambda path, content: (path.unlink(), path.mkdir())))
        names = sorted(common.COPIED.values())
        for name in names:
            path = self.skill / name
            content = path.read_bytes()
            next(kinds)(path, content)
            with self.subTest(name):
                for status, error in self.results():
                    self.assertEqual(1, status)
                    self.assertIn(name, error)
                    self.assertNotIn("Traceback", error)
            path.rmdir() if path.is_dir() else path.unlink(missing_ok=True)
            path.write_bytes(content)
        self.assertEqual([(0, "")] * 4, self.results())

    def test_damaged_scripts(self):
        """Without its list of files, or a part of the program, nothing runs either."""
        for name in ("shipped", "scan", "checklist", "questions", "target", "redact", "safefiles",
                     "comments"):
            path = self.skill / f"scripts/{name}.py"
            content = path.read_bytes()
            for damage in (None, b"", b"<<<<<<< x\n"):
                path.unlink() if damage is None else path.write_bytes(damage)
                with self.subTest(name, damage=damage):
                    health, *commands = self.results()
                    self.assertEqual([1, 1, 1], [status for status, _ in commands])
                    self.assertIn(f"scripts/{name}.py: file: same as the original", health[1])
                    if name == "shipped":
                        for _, error in commands:
                            self.assertIn("scripts/shipped.py is missing or not usable", error)
                path.write_bytes(content)
