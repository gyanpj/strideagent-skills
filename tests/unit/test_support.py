"""The helper that runs several programs at the same time must leave none behind."""
import contextlib
import io
import operator
import subprocess
import sys
import traceback
from unittest import mock

from tests.support import TempCase, run_together

SLEEP = [sys.executable, "-c", "import time; time.sleep(60)"]


class RunTogetherTest(TempCase):
    longest = 40

    def started(self):
        """Record every program that is really started."""
        runs, real = [], subprocess.Popen

        def start(*args, **options):
            if len(runs) == self.most:
                raise OSError(35, "No more programs")
            runs.append(real(*args, **options))
            return runs[-1]

        patched = mock.patch.object(subprocess, "Popen", start)
        patched.start()
        self.addCleanup(patched.stop)
        return runs

    def assert_ended(self, runs, count):
        self.assertEqual(count, len(runs))
        for run in runs:
            self.assertIsNotNone(run.returncode, "it was not reaped")
            self.assertTrue(run.stdout.closed and run.stderr.closed)

    def test_results(self):
        self.most = 9
        runs = self.started()
        code = "import sys; print('out'); sys.stderr.write('err'); sys.exit(3)"
        self.assertEqual([(3, "out\n", "err")] * 3, run_together([sys.executable, "-c", code], 3))
        self.assert_ended(runs, 3)

    def test_failed_start(self):
        self.most = 2
        runs = self.started()
        with self.assertRaisesRegex(OSError, "No more programs"):
            run_together(SLEEP)
        self.assert_ended(runs, 2)

    def test_timeout(self):
        self.most = 9
        runs = self.started()
        with self.assertRaises(subprocess.TimeoutExpired):
            run_together(SLEEP, 3, timeout=0.2)
        self.assert_ended(runs, 3)

    def test_program_that_cannot_be_reaped_does_not_stop_the_cleanup(self):
        runs = []

        def start(*_, **__):
            run = mock.Mock(returncode=None)
            for call in (run.communicate, run.wait):
                call.side_effect = subprocess.TimeoutExpired("x", 1)
            runs.append(run)
            return run

        with mock.patch.object(subprocess, "Popen", start), \
                contextlib.redirect_stderr(io.StringIO()), \
                self.assertRaises(subprocess.TimeoutExpired):
            run_together(SLEEP, 3)
        for run in runs:
            for call in (run.kill, run.wait, run.stdout.close, run.stderr.close):
                call.assert_called_once()

    def doubles(self, *failing, count=3, printed=None, error=OSError):
        """Run stand-ins for programs, of which the first fails in these calls. Return them."""
        runs = []

        def start(*_, **__):
            run = mock.Mock(returncode=None)
            run.communicate.side_effect = self.primary
            run.communicate.return_value = ("", "")
            for name in () if runs else failing:
                operator.attrgetter(name)(run).side_effect = error(f"second error in {name}")
            runs.append(run)
            return run

        with mock.patch.object(subprocess, "Popen", start), \
                contextlib.redirect_stderr(printed or io.StringIO()) as self.printed:
            try:
                run_together(SLEEP, count)
            finally:
                for run in runs:
                    for call in (run.kill, run.wait, run.stdout.close, run.stderr.close):
                        call.assert_called_once()

    def test_error_in_the_cleanup_does_not_stop_it_or_hide_the_first_error(self):
        calls = ("kill", "wait", "stdout.close", "stderr.close")
        for failing in [(), *((call,) for call in calls), calls]:
            with self.subTest(failing):
                self.primary = subprocess.TimeoutExpired("x", 1)
                try:
                    self.doubles(*failing)
                except subprocess.TimeoutExpired as error:
                    self.assertIs(self.primary, error)
                    self.assertIn("_execute_mock_call",  # where it was raised
                                  [frame.name for frame
                                   in traceback.extract_tb(error.__traceback__)])
                else:
                    self.fail("nothing was raised")
                for call in failing:
                    self.assertIn(f"second error in {call}", self.printed.getvalue())
                self.assertEqual(len(failing), self.printed.getvalue().count("\n"))
                self.primary = None
                if failing:  # then the first of them is raised, and the others are printed
                    with self.assertRaisesRegex(OSError, f"second error in {failing[0]}"):
                        self.doubles(*failing)
                    self.assertEqual([f"second error in {call}" in self.printed.getvalue()
                                      for call in failing], [False] + [True] * (len(failing) - 1))

    def test_first_error_is_kept_if_the_others_cannot_be_printed(self):
        calls = ("kill", "wait", "stdout.close", "stderr.close")
        for primary in (subprocess.TimeoutExpired("x", 1), KeyboardInterrupt(), None):
            for broken in ("closed", "failing"):
                self.primary = primary
                stream = io.StringIO()
                stream.close()
                if broken == "failing":
                    stream = mock.Mock(write=mock.Mock(side_effect=OSError("No terminal")))
                with self.subTest(primary=primary, broken=broken), \
                        self.assertRaises(type(primary) if primary else OSError) as caught:
                    self.doubles(*calls, printed=stream)
                if primary:
                    self.assertIs(primary, caught.exception)
                else:
                    self.assertEqual("second error in kill", str(caught.exception))

    def test_interrupt_during_the_cleanup_does_not_stop_it(self):
        self.primary = None
        with self.assertRaises(KeyboardInterrupt):
            self.doubles("wait", error=KeyboardInterrupt)
