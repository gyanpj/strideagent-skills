"""Every test works on a copy of the repository in its own temporary folder."""
import contextlib
import io
import os
import shutil
import stat
import subprocess
import sys
from unittest import mock

from tests.support import (
    ROOT,
    TempCase,
    common,
    load_script,
    needs_unix,
    run_scan,
    run_script,
    run_together,
    swap_for_link,
)

COPY = "plugin/skills/strideagent/assets/catalog/attacks.json"
HASHES = "changed: plugin/skills/strideagent/scripts/shipped.py"


@needs_unix
class SyncTest(TempCase):
    def setUp(self):
        super().setUp()
        self.root = self.copy_repository()
        self.script = load_script("sync-assets", self.root)
        self.script.sync(check=False)
        self.skill = self.root / "plugin/skills/strideagent"
        self.copy = self.skill / "assets/catalog/attacks.json"

    def snapshot(self):
        return {str(path): (path.lstat().st_mtime_ns, path.is_symlink() or path.read_bytes())
                for path in self.root.rglob("*") if path.is_symlink() or path.is_file()}

    def differences(self, check=True):
        return [f"{kind}: {name}" for kind, name in self.script.sync(check)]

    def assert_repaired(self):
        self.script.sync(check=False)
        self.assertEqual([], self.script.sync(check=True))

    def test_clean_run_writes_nothing(self):
        before = self.snapshot()
        self.assertEqual([], self.script.sync(check=False))
        self.assertEqual(before, self.snapshot())

    def test_missing_changed_and_extra(self):
        self.copy.write_text("{}")
        (self.skill / "assets/rules/skip.json").unlink()
        (self.skill / "references/old.md").write_text("old")
        expected = ["changed: plugin/skills/strideagent/assets/catalog/attacks.json",
                    "extra: plugin/skills/strideagent/references/old.md",
                    "missing: plugin/skills/strideagent/assets/rules/skip.json"]
        self.assert_waits_for_removal(expected, self.skill / "references/old.md")

    def assert_waits_for_removal(self, expected, path):
        """Neither mode writes or deletes anything until the person removes the extra item."""
        before = self.snapshot()
        self.assertEqual(expected, self.differences(check=True))
        for option in ((), ("--check",)):
            result = run_script("sync-assets", *option, root=self.root)
            self.assertEqual(1, result.returncode)
            self.assertEqual(expected, result.stdout.splitlines()[:-1])
            self.assertIn("Inspect each extra item", result.stderr)
            self.assertIn("cannot tell where an item came from", result.stderr)
            self.assertNotRegex(result.stderr, "can be deleted|was left")
        self.assertEqual(before, self.snapshot())
        path.rename(self.temp / "removed-by-hand")
        self.assert_repaired()

    def test_first_run_and_file_mode(self):
        for name in ("references", "assets"):
            (self.skill / name).rename(self.temp / name)
        self.assertGreater(len(self.script.sync(check=True)), 5)
        self.assert_repaired()
        self.assertEqual(0o644, stat.S_IMODE(self.copy.stat().st_mode))

    def test_newly_listed_file_is_copied(self):
        (self.root / "rules/new.json").write_text("{}")
        self.assertEqual(["extra: rules/new.json"], self.differences())
        with mock.patch.dict("common.COPIED", {"rules/new.json": "assets/rules/new.json"}):
            self.assertEqual([HASHES, "missing: plugin/skills/strideagent/assets/rules/new.json"],
                             sorted(self.differences()))
            self.assert_repaired()

    def test_template_is_copied_and_required(self):
        name, source = "assets/report/template.html", self.root / "report/template.html"
        source.write_bytes(b"<p>new")
        self.assertEqual({HASHES, f"changed: plugin/skills/strideagent/{name}"},
                         set(self.differences()))
        self.assert_repaired()
        self.assertEqual(b"<p>new", (self.skill / name).read_bytes())
        (self.skill / name).write_bytes(b"edited")
        self.assertEqual([f"changed: plugin/skills/strideagent/{name}"], self.differences())
        self.assert_repaired()
        (source.parent / "draft.html").write_text("x")
        self.assertEqual(["extra: report/draft.html"], self.differences())
        (source.parent / "draft.html").unlink()
        self.block(source.parent)
        with self.assertRaises(PermissionError):
            self.script.sync(check=True)
        source.parent.chmod(0o755)
        source.unlink()
        with self.assertRaisesRegex(ValueError, "template.html: file is missing"):
            self.script.sync(check=True)

    def test_only_accepted_content_gets_a_recorded_hash(self):
        """The shipped scripts trust what is recorded, so a wrong file must never get that far."""
        before = self.snapshot()
        for name, old, new in (
                ("schemas/target.schema.json", '"minLength": 1', '"minLenght": 1'),
                ("schemas/skip.schema.json", '"const": 1', '"const": true'),
                ("schemas/group.schema.json", '"additionalProperties": false', '"x": 1'),
                ("schemas/secrets.schema.json", "{", "["),
                ("rules/secrets.json", '"regex": "(?i)^', '"regex": "(?u)^'),
                ("rules/skip.json", '"folders": [', '"folders": [], "x": ['),
                ("method/archetypes.json", '"id": "web-api"', '"id": "cicd"'),
                ("catalog/attacks.json", '"id": "DATA-01"', '"id": "DATA-99"')):
            path = self.root / name
            text = path.read_text(encoding="utf-8")
            self.assertIn(old, text)
            path.write_text(text.replace(old, new, 1), encoding="utf-8")
            result = run_script("sync-assets", root=self.root)
            with self.subTest(name):
                self.assertEqual((1, ""), (result.returncode, result.stdout))
                self.assertIn("nothing was written, because scripts/", result.stderr)
                self.assertIn(path.name, result.stderr)
                self.assertNotIn("Traceback", result.stderr)
                path.write_text(text, encoding="utf-8")
                after = self.snapshot()  # names only, because a comparison of the texts is slow
                self.assertEqual([], [key for key in {**before, **after}
                                      if before.get(key, "")[1:] != after.get(key, "")[1:]])
            self.assertEqual([], self.differences())

    def test_edited_schema_is_accepted_after_a_sync(self):
        """What a developer does: edit, run sync-assets. Until then the validator reminds them."""
        path, script = self.root / "schemas/skip.schema.json", self.skill / "scripts/sa.py"
        path.write_text(path.read_text(encoding="utf-8").replace('"Files and', '"All files and'),
                        encoding="utf-8")
        result = run_script("validate-catalog", root=self.root)
        self.assertEqual(1, result.returncode)
        self.assertIn("Run scripts/sync-assets", result.stderr)
        for damage in (None, b"", b"<<<<<<< x", b"HASHES = {}", b"HASHES = 5"):  # also repaired
            hashes = self.skill / "scripts/shipped.py"
            hashes.unlink() if damage is None else hashes.write_bytes(damage)
            self.assertEqual(0, run_script("sync-assets", root=self.root).returncode)
            self.assertEqual(0, run_script("validate-catalog", root=self.root).returncode)
        (self.temp / "code").mkdir()
        result = run_scan("--code", self.temp / "code", "--out", self.temp / "out", script=script)
        self.assertEqual((0, ""), (result.returncode, result.stderr))

    def test_link_inside_target_is_replaced_not_followed(self):
        outside = self.temp / "outside.json"
        outside.write_text("keep")
        self.copy.unlink()
        self.copy.symlink_to(outside)
        self.assertEqual([f"changed: {COPY}"], self.differences())
        self.assert_repaired()
        self.assertEqual("keep", outside.read_text())
        self.assertFalse(self.copy.is_symlink())

    def test_linked_folder_inside_target_is_not_followed(self):
        outside = self.temp / "outside"
        self.copy.parent.rename(outside)
        (outside / "private.txt").write_text("keep")
        self.copy.parent.symlink_to(outside)
        self.assert_refused_unchanged("must be a real folder")
        self.assertEqual("keep", (outside / "private.txt").read_text())
        self.copy.parent.unlink()
        self.assert_repaired()

    def test_linked_target_is_refused(self):
        for path in (self.skill / "assets", self.skill):
            with self.subTest(path.name):
                outside = self.temp / f"moved-{path.name}"
                path.rename(outside)
                path.symlink_to(outside)
                for option in ((), ("--check",)):
                    result = run_script("sync-assets", *option, root=self.root)
                    self.assertEqual(1, result.returncode)
                    self.assertIn("must be a real folder", result.stderr)
                path.unlink()
                outside.rename(path)

    def test_bad_sources_are_refused_and_copies_kept(self):
        source = self.root / "catalog/attacks.json"
        source.rename(self.temp / "moved.json")
        source.symlink_to(self.temp / "moved.json")
        with self.assertRaisesRegex(ValueError, "link"):
            self.script.sync(check=False)
        (self.root / "catalog").rename(self.temp / "catalog")
        with self.assertRaisesRegex(ValueError, "missing"):
            self.script.sync(check=False)
        self.assertTrue(self.copy.is_file())

    def test_folder_where_a_file_belongs(self):
        self.copy.unlink()
        self.copy.mkdir()
        (self.copy / ".DS_Store").write_text("x")
        self.assert_waits_for_removal([f"changed: {COPY}", f"extra: {COPY}"], self.copy)

    def test_file_where_a_folder_belongs(self):
        self.copy.parent.rename(self.temp / "moved")
        self.copy.parent.write_text("x")
        with self.assertRaisesRegex(ValueError, "must be a real folder"):
            self.script.sync(check=False)
        self.assertEqual("x", self.copy.parent.read_text())
        self.copy.parent.unlink()
        self.assert_repaired()

    def test_extra_folder_is_reported_without_looking_inside(self):
        hidden = self.skill / "references/hidden"
        hidden.mkdir()
        self.block(hidden)
        for check in (True, False):
            self.assertEqual(["extra: plugin/skills/strideagent/references/hidden"],
                             self.differences(check))

    def outside(self):
        """Make a folder that no sync may touch, with files that sync would like to replace."""
        folder = self.temp / "outside"
        folder.mkdir()
        for name in ("attacks.json", "questions.json", "private.txt"):
            (folder / name).write_text("keep")
        return folder

    def assert_untouched(self, folder):
        self.assertEqual({"attacks.json": "keep", "questions.json": "keep", "private.txt": "keep"},
                         {path.name: path.read_text() for path in folder.iterdir()})

    def test_folder_swapped_for_a_link_during_sync(self):
        """Nothing outside the generated folders changes, whenever the swap happens."""
        opened, outside = common.open_folder, self.outside()
        for module, moment in (("common", "before"), ("common", "after"),
                               (self.script, "before"), (self.script, "after")):
            swapped = []

            @contextlib.contextmanager
            def swapping(root, name, *args, moment=moment, swapped=swapped, **options):
                def swap():
                    if name == os.path.dirname(COPY) and not swapped:
                        swapped.append(name)
                        swap_for_link(self.copy.parent, self.temp / "moved", outside)
                if moment == "before":
                    swap()
                with opened(root, name, *args, **options) as handle:
                    if moment == "after":
                        swap()
                    yield handle

            with self.subTest(module=str(module), moment=moment):
                self.copy.write_text("old")
                patch = (mock.patch("common.open_folder", swapping) if module == "common"
                         else mock.patch.object(module, "open_folder", swapping))
                with patch, self.assertRaisesRegex(ValueError, "must be a real folder"):
                    self.script.sync(check=False)
                self.assertTrue(swapped)
                self.assert_untouched(outside)
                self.copy.parent.unlink()
                (self.temp / "moved").rename(self.copy.parent)
                self.assert_repaired()

    def test_folder_swapped_just_before_the_replace(self):
        outside, real = self.outside(), os.replace

        def replace(*args, **options):
            swap_for_link(self.copy.parent, self.temp / "moved", outside)
            return real(*args, **options)

        self.copy.write_text("old")
        with mock.patch.object(os, "replace", replace), self.assertRaises(ValueError):
            self.script.sync(check=False)
        self.assert_untouched(outside)

    def test_interrupted_write_keeps_old_file_and_reports_the_temporary(self):
        self.copy.write_text("old")
        for error in (OSError("disk full"), KeyboardInterrupt()):
            message = self.stopped_sync(type(error), mock.patch.object(
                os, "replace", side_effect=error))
            self.assertEqual("old", self.copy.read_text())
            (left,) = self.skill.rglob(".sync-*")
            self.assertIn(f"{left.relative_to(self.root)} exists, inspect it", message)
            self.assertEqual([f"changed: {COPY}", f"extra: {left.relative_to(self.root)}"],
                             sorted(self.differences(check=False)))
            left.unlink()
        self.assert_repaired()

    def stopped_sync(self, error, patch):
        """Run a sync that fails, and return what it printed."""
        with patch, contextlib.redirect_stderr(io.StringIO()) as printed:
            with self.assertRaises(error):
                self.script.sync(check=False)
        return printed.getvalue()

    def put_foreign_file(self, name, parent):
        """Do what another process could: put its own file at the temporary name."""
        with contextlib.suppress(FileNotFoundError):
            os.rename(name, "moved-aside", src_dir_fd=parent, dst_dir_fd=parent)
        with open(os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL, dir_fd=parent), "w") as file:
            file.write("foreign")

    def assert_foreign_file_kept(self, copy):
        (left,) = self.skill.rglob(".sync-*")
        self.assertEqual("foreign", left.read_text())
        self.assertEqual(copy, self.copy.read_bytes())

    def test_file_that_already_has_the_temporary_name_is_kept(self):
        real = os.open

        def opened(path, flags, *args, dir_fd=None, **options):
            if str(path).startswith(".sync-"):
                with mock.patch.object(os, "open", real):
                    self.put_foreign_file(path, dir_fd)
            return real(path, flags, *args, dir_fd=dir_fd, **options)

        self.copy.write_text("old")
        self.stopped_sync(FileExistsError, mock.patch.object(os, "open", opened))
        self.assert_foreign_file_kept(b"old")

    def test_file_put_at_the_temporary_name_before_a_failure_is_kept(self):
        def replace(name, *_, src_dir_fd, **__):
            self.put_foreign_file(name, src_dir_fd)
            raise OSError("fake disk error")

        self.copy.write_text("old")
        self.stopped_sync(OSError, mock.patch.object(os, "replace", replace))
        self.assert_foreign_file_kept(b"old")

    def test_file_put_at_the_temporary_name_is_not_published(self):
        real = os.fchmod

        def fchmod(handle, mode):
            real(handle, mode)
            (left,) = self.skill.rglob(".sync-*")
            with common.open_folder(left.parent, "") as parent:
                self.put_foreign_file(left.name, parent)

        self.copy.write_text("old")
        self.stopped_sync(ValueError, mock.patch.object(os, "fchmod", fchmod))
        self.assert_foreign_file_kept(b"old")

    def test_file_put_at_the_temporary_name_after_the_replace_is_kept(self):
        real, source = os.replace, (self.root / "catalog/attacks.json").read_bytes()
        for error in (OSError, KeyboardInterrupt):
            def replace(name, *args, src_dir_fd, error=error, **options):
                real(name, *args, src_dir_fd=src_dir_fd, **options)
                self.put_foreign_file(name, src_dir_fd)
                raise error

            with self.subTest(error):
                self.copy.write_text("old")
                self.stopped_sync(error, mock.patch.object(os, "replace", replace))
                self.assert_foreign_file_kept(source)
                next(self.skill.rglob(".sync-*")).unlink()

    def test_interruption_just_after_the_replace_is_not_hidden(self):
        real = os.replace

        def replace(*args, **options):
            real(*args, **options)
            raise KeyboardInterrupt

        self.copy.write_text("old")
        self.stopped_sync(KeyboardInterrupt, mock.patch.object(os, "replace", replace))
        self.assertEqual([], self.script.sync(check=True))

    def test_leftover_of_a_killed_run_is_reported_and_kept(self):
        leftover = self.copy.parent / ".sync-abc"
        leftover.write_text("half")
        self.assert_waits_for_removal(
            ["extra: plugin/skills/strideagent/assets/catalog/.sync-abc"], leftover)

    def test_compiled_scripts_are_accepted_and_nothing_else_beside_them(self):
        cache = self.skill / "scripts/__pycache__"
        command = [sys.executable, "-X", "pycache_prefix=", "-m", "compileall", "-q",
                   str(self.root / "plugin")]  # Apple's Python has a prefix, which hides the folder
        self.assertEqual(0, subprocess.run(command, timeout=60).returncode)
        self.assertTrue(list(cache.glob("sa.*.pyc")))
        self.assertEqual([], self.script.sync(check=True))
        tag = next(cache.glob("sa.*.pyc")).name.split(".", 1)[1]
        for name in ("notes.txt", "sa.py", f"private.{tag}", f"sa.{tag}.123", ".env", ".sync-ab"):
            with self.subTest(name):
                (cache / name).write_text("x")
                self.assert_waits_for_removal(
                    [f"extra: {(cache / name).relative_to(self.root)}"], cache / name)
        (cache / f"sa.{tag}").unlink()
        for make in (lambda path: path.symlink_to(self.copy), lambda path: path.mkdir()):
            make(cache / f"sa.{tag}")
            self.assertEqual([f"extra: {(cache / f'sa.{tag}').relative_to(self.root)}"],
                             self.differences())
            path = cache / f"sa.{tag}"
            path.rename(self.temp / f"moved-{path.is_symlink()}")
        elsewhere = self.skill / "references/__pycache__"
        elsewhere.mkdir()
        self.assertEqual([f"extra: {elsewhere.relative_to(self.root)}"], self.differences())
        elsewhere.rmdir()
        shutil.rmtree(cache)
        cache.symlink_to(self.temp)
        with self.assertRaisesRegex(ValueError, "must be a real folder"):
            self.script.sync(check=True)

    def test_finder_files_are_ignored(self):
        shutil.copy(self.copy, self.skill / "assets/.DS_Store")
        self.assertEqual([], self.script.sync(check=True))

    def assert_refused_unchanged(self, reason):
        """Both modes fail with a clear message, and nothing is changed first."""
        self.copy.write_text("old")
        before = self.snapshot()
        for option in ((), ("--check",)):
            result = run_script("sync-assets", *option, root=self.root)
            self.assertEqual(1, result.returncode, result.stdout)
            self.assertIn(reason, result.stderr)
            self.assertNotIn("Traceback", result.stderr)
            self.assertEqual(1, len(result.stderr.splitlines()))
        self.assertEqual(before, self.snapshot())

    def block(self, folder):
        folder.chmod(0)
        self.addCleanup(folder.chmod, 0o755)

    def test_unreadable_source_folder(self):
        self.block(self.root / "catalog")
        with self.assertRaises(PermissionError):
            self.script.sync(check=False)
        self.assertTrue(self.copy.is_file())
        result = run_script("sync-assets", "--check", root=self.root)
        self.assertEqual(1, result.returncode)
        self.assertIn("Permission denied", result.stderr)

    def test_missing_source_file(self):
        (self.root / "rules/skip.json").unlink()
        self.assert_refused_unchanged("skip.json: file is missing")

    def test_folder_in_place_of_a_source_file(self):
        (self.root / "NOTICE").unlink()
        (self.root / "NOTICE").mkdir()
        self.assert_refused_unchanged("NOTICE: not a regular file")

    def test_unlisted_source_files_are_refused(self):
        for name in ("method/.env", "method/draft.bak", "catalog/private/notes.txt",
                     "plugin/.env", "plugin/skills/strideagent/draft.md"):
            with self.subTest(name):
                path = self.root / name
                path.parent.mkdir(exist_ok=True)
                path.write_text("fake")
                self.assert_refused_unchanged("list it in scripts/common.py")
                path.unlink()
                if path.parent.name == "private":
                    self.assertEqual(["changed: " + COPY, "extra: catalog/private"],
                                     self.differences())
                    path.parent.rmdir()

    def test_hard_linked_source_is_refused(self):
        source = self.root / "catalog/attacks.json"
        os.link(source, self.temp / "elsewhere")
        self.assert_refused_unchanged("hard link")

    def test_pipe_and_link_loop_in_sources(self):
        source = self.root / "catalog/attacks.json"
        source.unlink()
        os.mkfifo(source)
        self.assert_refused_unchanged("not a regular file")
        source.unlink()
        source.symlink_to(source)
        self.assert_refused_unchanged("a link")

    def test_oversized_source(self):
        with (self.root / "NOTICE").open("wb") as stream:
            stream.truncate(8 * 1024 * 1024 + 1)
        self.assert_refused_unchanged("larger than")

    def test_pipe_in_target_is_replaced(self):
        self.copy.unlink()
        os.mkfifo(self.copy)
        self.assertEqual([f"changed: {COPY}"], self.differences())
        self.assert_repaired()
        self.assertTrue(self.copy.is_file())

    def test_hard_linked_copy_is_replaced(self):
        source = self.root / "catalog/attacks.json"
        other = self.temp / "other"
        for content in (source.read_bytes(), b"different"):
            with self.subTest(content[:9]):
                other.write_bytes(content)
                self.copy.unlink()
                os.link(other, self.copy)
                self.assertEqual([f"changed: {COPY}"], self.differences())
                self.assert_repaired()
                self.assertEqual(1, self.copy.stat().st_nlink)
                self.assertEqual(content, other.read_bytes())
                other.unlink()

    def test_names_are_escaped(self):
        name = "bad\x1b[31m\nfake line"
        (self.skill / "references" / name).write_text("x")
        for option in (("--check",), ()):
            result = run_script("sync-assets", *option, root=self.root)
            self.assertNotIn("\x1b", result.stdout)
            self.assertEqual(2, len(result.stdout.splitlines()))
        (self.root / "method" / name).write_text("x")
        self.assert_refused_unchanged("Inspect each extra item")

    def test_busy(self):
        self.copy.write_text("old")
        lock = self.root / "scripts/sync-assets"
        with common.locked(lock):
            for option in ((), ("--check",)):
                result = run_script("sync-assets", *option, root=self.root)
                self.assertEqual(1, result.returncode)
                self.assertIn("busy", result.stderr)
            self.assertEqual("old", self.copy.read_text())
        with common.locked(lock, shared=True):  # checks do not block each other
            self.assertIn("1 difference(s)",
                          run_script("sync-assets", "--check", root=self.root).stdout)
        self.assertEqual(0, run_script("sync-assets", root=self.root).returncode)

    def test_unsafe_lock_is_refused_promptly(self):
        outside = self.temp / "outside"
        outside.write_text("keep")
        for number, make in enumerate((os.mkfifo, os.mkdir, lambda path: path.symlink_to(outside))):
            with self.subTest(number):
                path = self.temp / f"lock-{number}"
                make(path)
                code = (f"import sys; sys.path.insert(0, {str(ROOT / 'scripts')!r})\n"
                        "from common import locked\n"
                        f"with locked({str(path)!r}): print('locked')")
                result = subprocess.run([sys.executable, "-B", "-c", code], timeout=10,
                                        capture_output=True, text=True)
                self.assertEqual("", result.stdout)
                self.assertRegex(result.stderr, "not a regular file|symbolic link")

    def test_script_can_be_started_through_a_link(self):
        link = self.temp / "link"
        link.symlink_to(self.root / "scripts/sync-assets")
        result = subprocess.run([sys.executable, "-B", link, "--check"], capture_output=True,
                                text=True, timeout=30,
                                env={**os.environ, "PYTHONPATH": str(self.root / "scripts")})
        self.assertEqual((0, ""), (result.returncode, result.stderr))

    def test_lock_ends_with_a_killed_process(self):
        code = (f"import sys, time; sys.path.insert(0, {str(self.root / 'scripts')!r})\n"
                "from common import locked\n"
                f"with locked({str(self.root / 'scripts/sync-assets')!r}):\n"
                "    print('ready', flush=True); time.sleep(60)")
        with subprocess.Popen([sys.executable, "-B", "-c", code], stdout=subprocess.PIPE) as holder:
            self.assertEqual(b"ready\n", holder.stdout.readline())
            self.assertIn("busy", run_script("sync-assets", root=self.root).stderr)
            holder.kill()
        self.assertEqual(0, run_script("sync-assets", root=self.root).returncode)

    def test_simultaneous_repairs(self):
        for path in self.skill.rglob("*.json"):
            path.write_text("old")
        command = [sys.executable, "-B", str(self.root / "scripts/sync-assets")]
        runs = run_together(command, timeout=30)
        for status, _, error in runs:
            self.assertTrue(status == 0 or "busy" in error, error)
        self.assertIn(0, [status for status, *_ in runs])
        self.assertEqual([], self.script.sync(check=True))

    def test_terminated_run_reports_its_temporary(self):
        code = f"""
import os, sys, time
sys.path.insert(0, {str(ROOT)!r})
from pathlib import Path
from tests.support import load_script
script = load_script("sync-assets", Path({str(self.root)!r}))
os.replace = lambda *_, **__: (print("ready", flush=True), time.sleep(60))
sys.argv = ["sync-assets"]
script.main()
"""
        self.copy.write_text("old")
        with subprocess.Popen([sys.executable, "-B", "-c", code], stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, text=True) as run:
            self.assertEqual("ready\n", run.stdout.readline())
            run.terminate()
            _, error = run.communicate(timeout=10)
            self.assertEqual(143, run.returncode)
        (left,) = self.skill.rglob(".sync-*")
        self.assertIn(f"{left.relative_to(self.root)} exists, inspect it", error)
        left.unlink()
        self.assert_repaired()


class OtherSystemTest(TempCase):
    """Imitates a system without fcntl, such as Windows."""

    def run_without_fcntl(self, code, *args):
        code = f"import sys; sys.modules['fcntl'] = None; sys.argv = {list(args)!r}; {code}"
        return subprocess.run([sys.executable, "-B", "-c", code], cwd=ROOT, capture_output=True,
                              text=True, timeout=30)

    def test_scripts_work_or_explain(self):
        for name, status, text in (("sync-assets", 1, "needs macOS or Linux"),
                                   ("dev-install", 1, "needs macOS or Linux"),
                                   ("validate-catalog", 0, "Catalog is valid")):
            with self.subTest(name):
                result = self.run_without_fcntl(
                    f"from tests.support import load_script; load_script({name!r}).main()", name)
                self.assertEqual(status, result.returncode, result.stderr)
                self.assertIn(text, result.stdout + result.stderr)
                self.assertNotIn("Traceback", result.stderr)

    def test_portable_cumulative_tests_still_run(self):
        result = self.run_without_fcntl("import unittest; unittest.main(module=None)", "unittest",
                                        "-v", "tests.cumulative.test_repository_base")
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertIn("OK (skipped=5)", result.stderr)
        for name in ("shipped_catalog_is_valid_and_complete", "publication_check_finds_a_reference",
                     "no_r155_and_no_private_columns_in_shipped_files",
                     "no_empty_or_joined_list_items"):
            self.assertRegex(result.stderr, rf"test_{name} .*\.\.\. ok")

    def test_test_modules_can_be_collected(self):
        result = self.run_without_fcntl("import unittest; unittest.main(module=None)", "unittest",
                                        "tests.unit.test_sync_assets.SyncTest",
                                        "tests.unit.test_dev_install")
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertIn("skipped=", result.stderr)
