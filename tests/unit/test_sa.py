"""The command line of sa.py, run as a separate program."""
import ast
import contextlib
import io
import json
import os
import subprocess
import sys
from unittest import mock

from tests.support import (
    FAKE_AWS_KEY,
    INTERRUPTED,
    ROOT,
    SHIPPED_SCRIPTS,
    TempCase,
    needs_unix,
    run_changed_scan,
    run_scan,
)

import sa  # isort: skip
import scan  # isort: skip

SCRIPT = SHIPPED_SCRIPTS / "sa.py"


class CommandTest(TempCase):
    def test_old_python_gets_a_message(self):
        for version in ((2, 7, 18), (3, 4, 0), (3, 8, 20)):
            code = (f"import runpy, sys; sys.version_info = {version}; "
                    "sys.modules['argparse'] = None; "  # nothing may be imported before the check
                    f"runpy.run_path({str(SCRIPT)!r}, run_name='__main__')")
            result = subprocess.run([sys.executable, "-B", "-c", code], capture_output=True,
                                    text=True, timeout=30)
            self.assertEqual((3, ""), (result.returncode, result.stdout))
            self.assertEqual("StrideAgent needs Python 3.9 or later. Nothing was done.\n",
                             result.stderr)

    def test_script_parses_on_old_python(self):
        """The version check only helps if an old Python can read the whole file."""
        source = SCRIPT.read_bytes()
        source.decode("ascii")
        tree = ast.parse(source, feature_version=(3, 4))
        newer = (ast.JoinedStr, ast.NamedExpr, ast.AnnAssign, ast.AsyncFunctionDef, ast.Await,
                 ast.Starred)
        self.assertEqual([], [node for node in ast.walk(tree) if isinstance(node, newer)])
        first = [type(node).__name__ for node in tree.body[:3]]
        self.assertEqual(["Expr", "Import", "If"], first)
        self.assertEqual(["sys"], [name.name for name in tree.body[1].names])

    def test_wrong_use(self):
        for args in ([], ["other"], ["scan"], ["scan", "--out", "x"], ["scan", "--code", "x"],
                     ["scan", "--cod", "x", "--out", "y"], ["scan", "--code", "", "--out", "y"]):
            with self.subTest(args):
                result = subprocess.run([sys.executable, str(SCRIPT), *args], cwd=self.temp,
                                        capture_output=True, text=True, timeout=30)
                self.assertEqual((2, ""), (result.returncode, result.stdout))
                self.assertRegex(result.stderr, r"\nsa\.py: |^sa\.py: ")
                self.assertNotIn("Traceback", result.stderr)
        self.assertEqual([], os.listdir(self.temp))

    def test_messages_repeat_no_secret_or_control_character(self):
        bad = f"a\x1b[31m\n{FAKE_AWS_KEY}"
        for args in (("--out", "x", bad), ("--code", bad, "--out", "x"),
                     ("--code", self.temp, "--out", f"{SCRIPT}/{bad}")):
            result = run_scan(*args, cwd=self.temp)
            self.assertEqual(2, result.returncode)
            self.assertNotIn(FAKE_AWS_KEY, result.stderr)
            self.assertNotIn("\x1b", result.stderr)
            self.assertNotIn("Traceback", result.stderr)

    def test_unexpected_error_and_interruption(self):
        for error, message in ((RuntimeError(FAKE_AWS_KEY), "unexpected RuntimeError"),
                               (OSError(5, "Broken disk", FAKE_AWS_KEY),
                                "unexpected OSError: Broken disk"),
                               (KeyboardInterrupt(), "interrupted")):
            with mock.patch.object(scan, "run", side_effect=error), \
                    mock.patch.object(sys, "argv", ["sa.py", "scan", "--out", "x"]), \
                    mock.patch.object(sys, "stderr") as stderr:
                self.assertEqual(1, sa.main())
            stderr.write.assert_called_once_with(f"sa.py: {message}\n")

    def test_exit_code_stays_if_no_message_can_be_shown(self):
        closed = io.StringIO()
        closed.close()
        for stream in (None, closed, mock.Mock(write=mock.Mock(side_effect=OSError("Full")))):
            for args, code in ((["scan", "--out", "x"], 2), (["bogus"], 2), (["checklist"], 2),
                               (["questions"], 2)):
                with self.subTest(args, stream=stream), mock.patch.object(sys, "stderr", stream), \
                        mock.patch.object(sys, "argv", ["sa.py", *args]), \
                        contextlib.redirect_stdout(io.StringIO()):
                    self.assertEqual(code, sa.main())

    def small_scan(self, change, out, **options):
        (self.temp / "code").mkdir(exist_ok=True)
        (self.temp / "code/a.py").write_text("x = 1\n")
        return run_changed_scan(change, "--code", self.temp / "code", "--out", self.temp / out,
                                **options)

    @needs_unix
    def test_interrupt_while_the_list_is_written(self):
        """Once writing has begun, Ctrl+C changes nothing: the list is there, and so is status 0."""
        for call in ("fsync", "link", "unlink", "rmdir"):
            for before in (True, False):
                with self.subTest(call, before=before):
                    out = f"{call}-{before}"
                    (self.temp / out).mkdir()
                    result = self.small_scan(INTERRUPTED.format(call=call, before=before), out)
                    self.assertEqual((0, ""), (result.returncode, result.stderr))
                    self.assertIn("Listed 1 file(s)", result.stdout)
                    self.assertEqual(["files.json"], os.listdir(self.temp / out))

    @needs_unix
    def test_interrupt_before_the_list_is_written(self):
        result = self.small_scan(INTERRUPTED.format(call="scandir", before=False), "out")
        self.assertEqual((1, "", "sa.py: interrupted\n"),
                         (result.returncode, result.stdout, result.stderr))
        self.assertEqual([], os.listdir(self.temp / "out"))

    @needs_unix
    def test_result_that_cannot_be_printed_is_not_a_failure(self):
        reader, writer = os.pipe()
        os.close(reader)
        try:
            result = self.small_scan("", "out", stdout=writer)
        finally:
            os.close(writer)
        self.assertEqual((0, "sa.py: warning: the command finished, but its result could not be "
                             "printed: Broken pipe\n"), (result.returncode, result.stderr))
        self.assertEqual(["files.json"], os.listdir(self.temp / "out"))
        result = self.small_scan("sys.stdout = sys.stderr = None", "none")
        self.assertEqual((0, "", ""), (result.returncode, result.stdout, result.stderr))

    def test_test_that_hangs_is_ended(self):
        code = ("import threading, unittest\nfrom tests.support import TempCase\n"
                "class Hanging(TempCase):\n    longest = 0.5\n"
                "    def test(self): threading.Event().wait()\nunittest.main()")
        result = subprocess.run([sys.executable, "-B", "-c", code], cwd=ROOT, capture_output=True,
                                text=True, timeout=30)
        self.assertEqual(1, result.returncode)
        self.assertIn("in test\n", result.stderr)

    @needs_unix
    def test_exit_codes_and_working_folder(self):
        (self.temp / "code").mkdir()
        (self.temp / "code/a.py").write_text("x = 1\n")
        result = run_scan("--code", "code", "--out", "new/out", cwd=self.temp)
        self.assertEqual((0, ""), (result.returncode, result.stderr))
        self.assertIn("No threat model was made", result.stdout)
        data = json.loads((self.temp / "new/out/files.json").read_text())
        self.assertEqual(["a.py"], [item["path"] for item in data["files"]])
        self.assertEqual(2, run_scan("--code", "code", "--out", "new/out",
                                     cwd=self.temp).returncode)
