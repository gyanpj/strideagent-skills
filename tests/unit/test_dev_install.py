"""Every folder passed to remove() here is inside the test's own temporary folder."""
import contextlib
import os
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
from pathlib import Path
from unittest import mock

from tests.support import (
    ROOT,
    TempCase,
    common,
    load_script,
    needs_unix,
    run_script,
    swap_for_link,
)

script = load_script("dev-install")
# Runs dev-install, but stops at a chosen call, so that a test can interrupt it or run beside it.
PAUSED = f"""
import pathlib, shutil, sys
sys.path.insert(0, {str(ROOT)!r})
from tests.support import load_script
script = load_script("dev-install")
owner, name, call = %s
real, calls = getattr(owner, name), []
def paused(*args, **options):
    calls.append(args)
    if len(calls) == call:
        print("ready", flush=True)
        sys.stdin.read()  # until the test closes it
    return real(*args, **options)
setattr(owner, name, paused)
sys.argv = ["dev-install", *%r]
script.main()
"""
THIRD_FILE = 'pathlib.Path, "write_bytes", 3'
DELETION = 'shutil, "rmtree", 1'


@needs_unix
class DevInstallTest(TempCase):
    def setUp(self):
        super().setUp()
        self.system_temp = self.temp / "system-temp"
        self.system_temp.mkdir()
        patch = mock.patch.object(tempfile, "tempdir", str(self.system_temp))
        patch.start()
        self.addCleanup(patch.stop)

    def test_install_and_remove(self):
        first, second = script.install(), script.install()
        self.assertNotEqual(first, second)
        self.assertEqual(self.system_temp, first.parent)
        self.assertEqual((ROOT / "plugin/skills/strideagent/SKILL.md").read_bytes(),
                         (first / "skills/strideagent/SKILL.md").read_bytes())
        script.remove(first)
        self.assertFalse(first.exists())
        self.assertTrue(second.exists())

    def test_last_line_is_the_folder(self):
        result = run_script("dev-install", env={**os.environ, "TMPDIR": str(self.system_temp)})
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertTrue(Path(result.stdout.splitlines()[-1], "skills").is_dir())

    def assert_refused(self, folder):
        with self.assertRaisesRegex(ValueError, "refusing"):
            script.remove(Path(folder))

    def test_refuses_other_folders(self):
        folder = script.install()
        plain = self.system_temp / "strideagent-dev-other"
        plain.mkdir()
        copied = self.system_temp / "strideagent-dev-copied"
        shutil.copytree(folder, copied)
        for path in (plain, copied, self.system_temp, folder / "skills", folder / "..",
                     self.system_temp / "none"):
            with self.subTest(str(path)):
                self.assert_refused(path)
        self.assertTrue((copied / "skills").exists())
        self.assertTrue((folder / "skills").exists())
        self.assertTrue(plain.exists())

    def test_refuses_links(self):
        folder = script.install()
        link = self.system_temp / "link"
        link.symlink_to(folder)
        self.assert_refused(link)
        self.assert_refused(f"{link}/")
        self.assert_refused(link / "skills" / "..")
        (link / "inner").symlink_to(folder / "skills")
        self.assert_refused(link / "inner" / "..")
        record = script.registry() / f"{folder.name}.json"
        record.rename(self.temp / "record")
        record.symlink_to(self.temp / "record")
        with self.assertRaises(ValueError):
            script.remove(folder)
        record.unlink()
        os.link(self.temp / "record", record)
        with self.assertRaises(ValueError):
            script.remove(folder)
        self.assertTrue((folder / "skills").exists())

    def test_folder_cannot_claim_to_be_an_install(self):
        """Nothing written inside a folder, in or outside the temp folder, makes it removable."""
        for parent in (self.temp, self.system_temp):
            with self.subTest(parent=parent):
                foreign = parent / "strideagent-dev-x"
                foreign.mkdir()
                marker = foreign / ".strideagent-dev-install"  # what cycle 1 trusted
                marker.write_bytes(os.fsencode(foreign))
                self.assert_refused(foreign)
                self.assertTrue(marker.exists())

    def test_refuses_another_folder_with_the_same_name(self):
        folder = script.install()
        folder.rename(self.temp / "moved")
        shutil.copytree(self.temp / "moved", folder)
        self.assert_refused(folder)
        self.assertTrue((folder / "skills").exists())

    def test_folder_swapped_during_removal_is_put_back(self):
        folder = script.install()
        with mock.patch.object(script, "is_recorded", side_effect=[True, False]):
            self.assert_refused(folder)
        self.assertTrue((folder / "skills").exists())
        script.remove(folder)

    def test_refuses_a_private_folder_that_others_can_change(self):
        private = script.registry()
        private.chmod(0o777)
        with self.assertRaisesRegex(ValueError, "not a private folder"):
            script.install()
        shutil.rmtree(private)
        (self.temp / "other").mkdir(mode=0o700)
        private.symlink_to(self.temp / "other")
        with self.assertRaisesRegex(ValueError, "not a private folder"):
            script.install()

    def test_remove_does_not_follow_links_inside(self):
        folder = script.install()
        outside = self.temp / "outside"
        outside.mkdir()
        (outside / "keep.txt").write_text("keep")
        (folder / "link").symlink_to(outside)
        script.remove(folder)
        self.assertFalse(folder.exists())
        self.assertTrue((outside / "keep.txt").exists())

    def test_stopped_removal_can_be_repeated(self):
        folder = script.install()
        with mock.patch.object(shutil, "rmtree", side_effect=KeyboardInterrupt):
            with self.assertRaises(KeyboardInterrupt):
                script.remove(folder)
        script.remove(folder)
        self.assertFalse(folder.exists())
        self.assertEqual(["lock"], os.listdir(script.registry()))

    def test_failed_copy_leaves_nothing(self):
        for error in (OSError("disk full"), KeyboardInterrupt()):
            with mock.patch.object(Path, "write_bytes", side_effect=error):
                with self.assertRaises(type(error)):
                    script.install()
            private = script.registry()
            self.assertEqual([private], list(self.system_temp.iterdir()))
            self.assertEqual(["lock"], os.listdir(private))

    def install_from(self, root):
        with mock.patch.object(script, "ROOT", root):
            return script.install()

    def assert_not_installed(self, root, reason):
        before = os.listdir(self.system_temp)
        with self.assertRaisesRegex(ValueError, reason):
            self.install_from(root)
        self.assertEqual(before, os.listdir(self.system_temp))

    def test_plugin_that_is_not_ready_is_refused(self):
        """An extra item, such as what a killed sync left, or a stale copy stops the install."""
        root = self.copy_repository()
        for name in (".sync-0a1b", "draft.md"):
            extra = root / "plugin/skills/strideagent/assets/catalog" / name
            extra.write_text("x")
            self.assert_not_installed(root, f"extra: .*{name}")
            extra.unlink()
        link = root / "plugin/skills/link"
        link.symlink_to(self.temp / "target")
        self.assert_not_installed(root, "extra: plugin/skills/link")
        link.unlink()
        notice = root / "plugin/skills/strideagent/assets/NOTICE"
        notice.write_text("old")
        self.assert_not_installed(root, "changed: .*NOTICE")

    def test_compiled_scripts_are_not_installed(self):
        root = self.copy_repository()
        cache = root / "plugin/skills/strideagent/scripts/__pycache__"
        shutil.rmtree(cache, ignore_errors=True)
        cache.mkdir()
        (cache / "sa.cpython-39.pyc").write_bytes(b"x")
        scripts = self.install_from(root) / "skills/strideagent/scripts"
        self.assertEqual(["check.py", "checklist.py", "comments.py", "cvss.py", "drawing.py",
                          "entries.py", "model.py", "nextgroup.py", "office.py", "papers.py",
                          "pdf.py", "questions.py", "redact.py", "render.py", "report.py",
                          "review.py", "sa.py", "safefiles.py", "scan.py", "shipped.py",
                          "target.py", "usage.py"],
                         sorted(os.listdir(scripts)))
        (cache / "notes.txt").write_text("x")
        self.assert_not_installed(root, "extra: .*notes.txt")

    def test_plugin_root_link_hard_link_and_pipe_are_refused(self):
        root = self.copy_repository()
        skill = root / "plugin/skills/strideagent/SKILL.md"
        skill.rename(root / "SKILL.md")
        self.assert_not_installed(root, "SKILL.md: file is missing")
        os.link(root / "SKILL.md", skill)
        self.assert_not_installed(root, "hard link")
        skill.unlink()
        os.mkfifo(skill)
        self.assert_not_installed(root, "not a regular file")
        skill.unlink()
        (root / "SKILL.md").rename(skill)
        (root / "plugin").rename(root / "moved")
        (root / "plugin").symlink_to(root / "moved")
        with self.assertRaises((OSError, ValueError)):
            self.install_from(root)

    def swapped_install(self, moment):
        """Install while the catalog folder becomes a link, before or after it is opened."""
        root, real, swapped = self.copy_repository(), common.open_folder, []
        catalog, canary = root / "plugin/skills/strideagent/assets/catalog", self.temp / "canary"
        canary.mkdir()
        for name in ("attacks.json", "questions.json"):
            (canary / name).write_text("canary")

        @contextlib.contextmanager
        def swapping(folder, name, *args):
            matches = name == catalog.relative_to(root).as_posix() and not swapped
            if matches and moment == "before":
                swapped.append(swap_for_link(catalog, self.temp / "moved", canary))
            with real(folder, name, *args) as handle:
                if matches and moment == "after":
                    swapped.append(swap_for_link(catalog, self.temp / "moved", canary))
                yield handle

        with mock.patch.object(common, "open_folder", swapping):
            try:
                return self.install_from(root)
            finally:
                self.assertTrue(swapped)

    def test_folder_swapped_for_a_link_during_install(self):
        for moment in ("before", "after"):
            with self.subTest(moment):
                with self.assertRaises(ValueError):
                    self.swapped_install(moment)
                self.assertEqual([], list(self.system_temp.iterdir()))
            for path in self.temp.iterdir():
                if path != self.system_temp:
                    shutil.rmtree(path)

    def test_only_what_was_checked_is_written(self):
        """A file changed after the comparison does not reach the new folder."""
        root, real = self.copy_repository(), script.registry
        name = "skills/strideagent/SKILL.md"
        original = (root / "plugin" / name).read_text()

        def registry():
            (root / "plugin" / name).write_text("changed later")
            return real()

        with mock.patch.object(script, "registry", registry):
            installed = self.install_from(root)
        self.assertEqual(original, (installed / name).read_text())

    def test_modes_do_not_affect_the_install_and_old_marker_is_refused(self):
        root = self.copy_repository()
        marker = root / "plugin/.strideagent-dev-install"
        marker.write_text("supplied")
        self.assert_not_installed(root, "extra: plugin/.strideagent-dev-install")
        marker.unlink()
        folders = [root / "plugin", root / "plugin/skills"]
        for folder in folders:
            folder.chmod(0o555)
            self.addCleanup(folder.chmod, 0o755)
        previous = os.umask(0o027)
        self.addCleanup(os.umask, previous)
        installed = self.install_from(root)
        self.assertEqual(0o027, os.umask(0o027))
        for path in [installed, *installed.rglob("*")]:
            self.assertEqual(0o700 if path.is_dir() else 0o600, stat.S_IMODE(path.stat().st_mode))
        script.remove(installed)
        self.assertFalse(installed.exists())

    def test_install_waits_for_sync_and_blocks_it(self):
        root = self.copy_repository()
        with common.locked(root / "scripts/sync-assets"):
            self.assert_not_installed(root, "busy")
        real = script.write_install

        def write_install(*args):
            self.assertIn("busy", run_script("sync-assets", root=root).stderr)
            return real(*args)

        with mock.patch.object(script, "write_install", write_install):
            self.assertTrue(self.install_from(root).is_dir())

    def test_unsafe_locks_are_refused_promptly(self):
        """run_here() has a deadline, so a wait for a pipe fails the test."""
        lock, outside = script.registry() / "lock", self.temp / "outside"
        every = ((), ("--list",), ("--reclaim",), ("--remove", self.system_temp / "x"))
        for make, runs in ((os.mkfifo, every), (lambda path: path.symlink_to(outside), every[:1])):
            make(lock)
            for args in runs:
                with self.subTest(args=args):
                    result = self.run_here(*args)
                    self.assertEqual((1, ""), (result.returncode, result.stdout))
                    self.assertRegex(result.stderr, "not a regular file|symbolic link")
            self.assertFalse(outside.exists())
            lock.unlink()
        self.assertEqual(0, self.run_here("--list").returncode)
        self.assertEqual(0o600, stat.S_IMODE(lock.stat().st_mode))
        root = self.copy_repository()
        (root / "scripts/sync-assets").unlink()
        os.mkfifo(root / "scripts/sync-assets")
        result = run_script("dev-install", root=root,
                            env={**os.environ, "TMPDIR": str(self.system_temp)})
        self.assertIn("not a regular file", result.stderr)

    def test_changed_template_is_installed_only_after_a_sync(self):
        root, name = self.copy_repository(), "skills/strideagent/assets/report/template.html"
        (root / "report/template.html").write_text("<p>new")
        self.assert_not_installed(root, "changed: .*template.html")
        self.assertEqual(0, run_script("sync-assets", root=root).returncode)
        self.assertEqual("<p>new", (self.install_from(root) / name).read_text())
        (root / "report/template.html").unlink()
        self.assert_not_installed(root, "template.html")

    def run_here(self, *args):
        return run_script("dev-install", *args, env={**os.environ, "TMPDIR": str(self.system_temp)})

    def paused_run(self, where=THIRD_FILE, *args):
        code = PAUSED % (where, args)
        process = subprocess.Popen([sys.executable, "-B", "-c", code], stdout=subprocess.PIPE,
                                   stdin=subprocess.PIPE,
                                   env={**os.environ, "TMPDIR": str(self.system_temp)})
        self.addCleanup(process.stdout.close)
        self.addCleanup(process.stdin.close)
        self.addCleanup(process.wait)
        self.addCleanup(process.kill)
        self.assertEqual(b"ready\n", process.stdout.readline())
        return process

    def test_stopped_install_cleans_up(self):
        for number in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
            with self.subTest(number):
                process = self.paused_run()
                process.send_signal(number)
                self.assertEqual(128 + number, process.wait(10))
                self.assertEqual(["lock"], os.listdir(script.registry()))

    def test_killed_install_is_listed_and_reclaimed(self):
        kept = self.run_here().stdout.strip()
        process = self.paused_run()
        busy = self.run_here("--reclaim")
        self.assertEqual((1, True), (busy.returncode, "busy" in busy.stderr))
        process.kill()
        process.wait(10)
        # Only complete installs are ever visible outside the private folder.
        self.assertEqual({Path(kept).name, script.registry().name},
                         set(os.listdir(self.system_temp)))
        listed = self.run_here("--list").stdout.splitlines()
        self.assertEqual(f"installed: {kept}", listed[0])
        self.assertRegex(listed[1], "^unfinished: .*strideagent-dev-")
        self.assertEqual("Reclaimed 1 unfinished folder(s)\n", self.run_here("--reclaim").stdout)
        self.assertEqual([f"installed: {kept}"], self.run_here("--list").stdout.splitlines())
        self.assertEqual(0, self.run_here("--remove", kept).returncode)

    def test_second_removal_is_busy_and_the_first_completes(self):
        folder = script.install()
        process = self.paused_run(DELETION, "--remove", str(folder))
        for args in (("--remove", folder), ("--reclaim",), ("--list",), ()):
            result = self.run_here(*args)
            self.assertEqual((1, True), (result.returncode, "busy" in result.stderr), args)
        process.stdin.close()
        self.assertEqual(0, process.wait(10))
        self.assertEqual(["lock"], os.listdir(script.registry()))

    def test_removal_can_be_repeated_after_a_kill(self):
        folder = script.install()
        process = self.paused_run(DELETION, "--remove", str(folder))
        process.kill()
        process.wait(10)
        self.assertEqual(0, self.run_here("--remove", folder).returncode)
        self.assertEqual(["lock"], os.listdir(script.registry()))

    def test_unreadable_registry_is_an_error(self):
        folder, private = script.install(), script.registry()
        (private / "strideagent-dev-unfinished").mkdir()
        private.chmod(0o300)
        self.addCleanup(private.chmod, 0o700)
        for option in ("--list", "--reclaim"):
            result = self.run_here(option)
            self.assertEqual((1, ""), (result.returncode, result.stdout))
            self.assertIn("Permission denied", result.stderr)
        private.chmod(0o700)
        self.assertEqual(1, script.reclaim())
        script.remove(folder)

    def test_nothing_is_reclaimed_if_a_record_cannot_be_read(self):
        private = script.registry()
        unfinished = private / "strideagent-dev-a"
        unfinished.mkdir()
        (private / "strideagent-dev-b.json").symlink_to("nowhere")
        with self.assertRaises(ValueError):
            script.reclaim()
        self.assertTrue(unfinished.exists())

    def test_reclaim_forgets_folders_deleted_by_hand(self):
        shutil.rmtree(script.install())
        self.assertEqual(0, script.reclaim())
        self.assertEqual(["lock"], os.listdir(script.registry()))

    def test_output_escapes_names(self):
        result = self.run_here("--remove", self.system_temp / "a\x1b[31m\nb")
        self.assertEqual(1, result.returncode)
        self.assertNotIn("\x1b", result.stderr)
        self.assertEqual(1, len(result.stderr.splitlines()))
        self.system_temp = self.system_temp / "line\nbreak"
        self.system_temp.mkdir()
        result = self.run_here()
        self.assertEqual((1, ""), (result.returncode, result.stdout))
        self.assertIn("control characters", result.stderr)
