"""Cycle 1: the shipped data is valid, and the plugin installs and removes cleanly."""
import json
import os
from pathlib import Path

from tests.support import ROOT, TempCase, files_below, load_script, needs_unix, run_script

validator = load_script("validate-catalog")
SKILL = "skills/strideagent"
SHIPPED = {
    ".claude-plugin/plugin.json", ".claude-plugin/icon.png",
    ".cursor-plugin/plugin.json", "plugin.json", f"{SKILL}/SKILL.md",
    f"{SKILL}/references/archetypes.json", f"{SKILL}/assets/LICENSE",
    *(f"{SKILL}/references/{name}.md" for name in (
        "attacks", "questions", "scope", "severity", "system-model")),
    f"{SKILL}/scripts/nextgroup.py", f"{SKILL}/scripts/office.py",
    f"{SKILL}/assets/NOTICE",
    f"{SKILL}/assets/catalog/attacks.json", f"{SKILL}/assets/catalog/questions.json",
    f"{SKILL}/assets/rules/cvss.json", f"{SKILL}/assets/schemas/cvss.schema.json",
    f"{SKILL}/scripts/cvss.py", f"{SKILL}/scripts/render.py",
    f"{SKILL}/assets/report/template.html", f"{SKILL}/assets/rules/prices.json",
    f"{SKILL}/scripts/comments.py",
    f"{SKILL}/assets/rules/secrets.json",
    f"{SKILL}/assets/rules/skip.json", f"{SKILL}/assets/schemas/archetypes.schema.json",
    f"{SKILL}/assets/schemas/attacks.schema.json", f"{SKILL}/assets/schemas/files.schema.json",
    f"{SKILL}/assets/schemas/prices.schema.json",
    f"{SKILL}/assets/schemas/questions.schema.json", f"{SKILL}/assets/schemas/secrets.schema.json",
    f"{SKILL}/assets/schemas/skip.schema.json", f"{SKILL}/scripts/redact.py",
    f"{SKILL}/scripts/sa.py", f"{SKILL}/scripts/safefiles.py", f"{SKILL}/scripts/scan.py",
    f"{SKILL}/assets/schemas/group.schema.json", f"{SKILL}/assets/schemas/target.schema.json",
    f"{SKILL}/assets/schemas/question-list.schema.json", f"{SKILL}/scripts/questions.py",
    f"{SKILL}/scripts/check.py", f"{SKILL}/assets/schemas/findings.schema.json",
    f"{SKILL}/scripts/checklist.py", f"{SKILL}/scripts/target.py", f"{SKILL}/scripts/shipped.py",
    f"{SKILL}/scripts/model.py", f"{SKILL}/scripts/report.py",
    f"{SKILL}/assets/schemas/model.schema.json", f"{SKILL}/assets/schemas/answers.schema.json",
    f"{SKILL}/assets/schemas/results.schema.json",
    *(f"{SKILL}/assets/schemas/{name}.schema.json"
      for name in ("audit", "entries", "review", "usage")),
    *(f"{SKILL}/scripts/{name}.py" for name in (
        "drawing", "entries", "papers", "pdf", "review", "usage")),
    *(f"{SKILL}/references/{name}.md" for name in ("design-only", "entries", "review")),
}


def mentions_r155(path, text):
    """Apply the validator's own guard to a JSON file's texts, or to a whole text file."""
    if path.suffix != ".json":
        return validator.mentions_r155(text)
    return any(rule == "no R155" for _, rule, _ in validator.text_problems(json.loads(text)))


def text_files(root):
    """List the files that will be published, without what Finder and Python leave behind."""
    return [path for folder in ("catalog", "method", "schemas", "plugin", "rules")
            for path in sorted((root / folder).rglob("*"))
            if path.is_file() and path.name != ".DS_Store" and path.suffix != ".pyc"]


class RepositoryBaseTest(TempCase):
    def installed(self):
        env = {**os.environ, "TMPDIR": str(self.temp)}
        result = run_script("dev-install", env=env)
        self.assertEqual(0, result.returncode, result.stderr)
        return Path(result.stdout.splitlines()[-1]), env

    @needs_unix
    def test_exact_files_ship(self):
        folder, _ = self.installed()
        self.assertEqual(SHIPPED, files_below(folder))
        # The build command compiles the scripts in the repository. That is never installed.
        self.assertEqual(SHIPPED, {name for name in files_below(ROOT / "plugin")
                                   if not name.startswith(f"{SKILL}/scripts/__pycache__/")})

    @needs_unix
    def test_health_check_fails_when_installed_data_is_lost(self):
        folder, env = self.installed()
        assets = folder / "skills/strideagent/assets"
        path = assets / "catalog/questions.json"
        original = path.read_text(encoding="utf-8")
        data = json.loads(original)
        data["questions"] = data["questions"][:1]
        path.write_text(json.dumps(data), encoding="utf-8")
        result = run_script("validate-catalog", "--catalog", assets / "catalog")
        self.assertEqual(1, result.returncode)
        self.assertIn("complete list", result.stderr)
        path.write_text(original, encoding="utf-8")
        self.assertEqual(0, run_script("validate-catalog", "--catalog",
                                       assets / "catalog").returncode)
        for name in ("rules/skip.json", "schemas/attacks.schema.json", "LICENSE"):
            (assets / name).rename(assets / "moved")
            result = run_script("validate-catalog", "--catalog", assets / "catalog")
            self.assertEqual(1, result.returncode)
            self.assertIn(f"assets/{name}: file: same as the original", result.stderr)
            (assets / "moved").rename(assets / name)
        self.assertEqual(0, run_script("dev-install", "--remove", folder, env=env).returncode)

    def test_git_never_changes_the_ends_of_lines(self):
        """On Windows it often does. Every shared file would then have another SHA-256."""
        self.assertIn("* -text", (ROOT / ".gitattributes").read_text().splitlines())

    def test_shipped_catalog_is_valid_and_complete(self):
        result = run_script("validate-catalog")
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertIn("281 attacks, 298 questions, 15 vehicle_safety", result.stdout)

    def test_no_r155_and_no_private_columns_in_shipped_files(self):
        root = self.copy_repository()
        (root / "schemas/.DS_Store").write_bytes(b"\xff\x00")  # must be ignored
        files = text_files(root)
        self.assertLessEqual({f"plugin/{name}" for name in SHIPPED},
                             {path.relative_to(root).as_posix() for path in files})
        for path in [*files, root / "LICENSE", root / "NOTICE"]:
            if path.suffix == ".png":  # the icon is a picture, with no text to read
                self.assertTrue(path.read_bytes().startswith(b"\x89PNG\r\n"), path)
                continue
            text = path.read_text(encoding="utf-8")
            self.assertFalse(mentions_r155(path, text), path)
            self.assertNotIn("Your list", text, path)

    def test_publication_check_finds_a_reference(self):
        for name in ("catalog/attacks.json", "schemas/skip.schema.json", "rules/secrets.json"):
            data = json.loads((ROOT / name).read_text(encoding="utf-8"))
            for text in ("UN Regulations 156 as well as 155", "UN R 1 5 5", "\uff11\uff15\uff15",
                         "UN Regulation No. 155\u00b9", "UN R155\u2460"):
                data["title"] = text
                self.assertTrue(mentions_r155(Path(name), json.dumps(data)), (name, text))
        self.assertTrue(mentions_r155(Path("SKILL.md"), "See UN R155."))

    def test_no_empty_or_joined_list_items(self):
        records = []
        for name in ("attacks", "questions"):
            data = json.loads((ROOT / f"catalog/{name}.json").read_text(encoding="utf-8"))
            records += data[name] + data.get("vehicle_safety", [])
        self.assertEqual(281 + 298 + 15, len(records))
        for record in records:
            for value in record.values():
                for item in value if isinstance(value, list) else []:
                    self.assertRegex(item, r"^[^\s,;][^,;]*$", record["id"])
                    self.assertNotEqual("None", item, record["id"])

    @needs_unix
    def test_sync_check_is_clean_and_detects_tampering(self):
        self.assertEqual(0, run_script("sync-assets", "--check").returncode)
        root = self.copy_repository()
        name = "plugin/skills/strideagent/assets/catalog/attacks.json"
        text = (root / name).read_text(encoding="utf-8")
        (root / name).write_text(text.replace("DATA-01", "DATA-99", 1), encoding="utf-8")
        result = run_script("sync-assets", "--check", root=root)
        self.assertEqual(1, result.returncode)
        self.assertIn(f"changed: {name}", result.stdout)
        self.assertEqual(0, run_script("sync-assets", root=root).returncode)
        self.assertEqual(0, run_script("sync-assets", "--check", root=root).returncode)
        self.assertEqual(text, (root / name).read_text(encoding="utf-8"))

    @needs_unix
    def test_install_validate_remove(self):
        env = {**os.environ, "TMPDIR": str(self.temp)}
        result = run_script("dev-install", env=env, cwd=self.temp)
        self.assertEqual(0, result.returncode, result.stderr)
        folder = Path(result.stdout.splitlines()[-1])
        self.assertEqual(self.temp, folder.parent)
        self.assertTrue((folder / "skills/strideagent/SKILL.md").is_file())
        catalog = folder / "skills/strideagent/assets/catalog"
        checked = run_script("validate-catalog", "--catalog", catalog, cwd=self.temp)
        self.assertEqual(0, checked.returncode, checked.stderr)
        self.assertEqual(0, run_script("dev-install", "--remove", folder, env=env).returncode)
        self.assertFalse(folder.exists())
        self.assertEqual(1, run_script("dev-install", "--remove", folder, env=env).returncode)

    @needs_unix
    def test_remove_refuses_foreign_folder(self):
        foreign = self.temp / "strideagent-dev-foreign"
        foreign.mkdir()
        (foreign / "keep.txt").write_text("keep")
        env = {**os.environ, "TMPDIR": str(self.temp)}
        result = run_script("dev-install", "--remove", foreign, env=env)
        self.assertEqual(1, result.returncode)
        self.assertIn("refusing", result.stderr)
        self.assertNotIn("Traceback", result.stderr)
        self.assertTrue((foreign / "keep.txt").exists())
