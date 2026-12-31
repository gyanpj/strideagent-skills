"""The shipping list, and file, lock, and output helpers, shared by the developer scripts."""
import contextlib
import errno
import hashlib
import os
import re
import signal
import stat
import sys
from pathlib import Path

try:
    import fcntl
except ImportError:  # Windows
    fcntl = None

SKILL = "skills/strideagent"
# Every file that ships is listed in WRITTEN or COPIED, so that adding one is a deliberate,
# reviewed edit. Any other file in these folders is reported, because it may be private.
WRITTEN = (".claude-plugin/plugin.json", ".claude-plugin/icon.png",
           ".cursor-plugin/plugin.json", "plugin.json",
           f"{SKILL}/SKILL.md", *(f"{SKILL}/scripts/{name}.py" for name in (
               "check", "checklist", "comments", "cvss", "drawing", "entries", "model", "nextgroup",
               "office", "papers", "pdf", "questions", "redact", "render", "report", "review", "sa",
               "safefiles", "scan", "target", "usage")))
# Each original, and its copy inside the skill. LICENSE and NOTICE travel with the data, because
# MITRE's terms and the license of the CVSS calculator require it in every copy (PB3).
METHOD = ("archetypes.json", "attacks.md", "design-only.md", "entries.md", "questions.md",
          "review.md", "scope.md", "severity.md", "system-model.md")
COPIED = {**{f"method/{name}": f"references/{name}" for name in METHOD}, **{
    name: f"assets/{name}" for name in (
        "LICENSE", "NOTICE", "catalog/attacks.json", "catalog/questions.json",
        "rules/cvss.json", "rules/prices.json", "rules/secrets.json", "rules/skip.json",
        "schemas/archetypes.schema.json", "schemas/attacks.schema.json",
        "schemas/cvss.schema.json", "schemas/files.schema.json", "schemas/findings.schema.json",
        "schemas/group.schema.json", "schemas/model.schema.json", "schemas/answers.schema.json",
        "schemas/results.schema.json", "schemas/entries.schema.json",
        "schemas/audit.schema.json", "schemas/review.schema.json",
        "schemas/prices.schema.json", "schemas/usage.schema.json",
        "schemas/question-list.schema.json", "schemas/questions.schema.json",
        "schemas/secrets.schema.json", "schemas/skip.schema.json", "schemas/target.schema.json",
        "report/template.html")}}
# Tells the shipped scripts the SHA-256 of each copy. scripts/sync-assets writes it.
HASHES = f"{SKILL}/scripts/shipped.py"
FINDER = ".DS_Store"
# Python's compiled copies of listed scripts. Never copied. Anything else in there is extra.
CACHE = f"plugin/{SKILL}/scripts/__pycache__"
COMPILED = re.compile(r"(\w+)\.[a-z]+-[0-9]+(\.opt-[12])?\.pyc")


def shown(value, limit=1000):
    """Make text safe to print: control and non-ASCII characters become escapes."""
    return ascii(str(value))[1:-1][:limit]


def prepare():
    """Refuse a system without the calls used below, and make signals run the cleanup code."""
    if fcntl is None or not {os.open, os.mkdir, os.rename, os.unlink} <= os.supports_dir_fd:
        sys.exit("this script needs macOS or Linux. On Windows, use WSL")
    for number in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
        signal.signal(number, lambda number, _: sys.exit(128 + number))


def mode_of(path):
    """Return the type and mode of the path itself, not of a link's target, or 0 if it is absent."""
    try:
        return os.lstat(path).st_mode
    except (FileNotFoundError, NotADirectoryError):
        return 0


def read_regular(path, limit=8 * 1024 * 1024, hard_links=False, parent=None):
    """Read a file of at most limit bytes. Never follows a final link or waits for a pipe.

    With parent, an open folder, the file is opened in that folder and path only names it.
    """
    flags = [getattr(os, name, 0) for name in ("O_NOFOLLOW", "O_NONBLOCK", "O_BINARY")]
    name = path if parent is None else os.path.basename(path)
    try:
        opened = os.open(name, os.O_RDONLY | sum(flags), dir_fd=parent)
    except OSError as error:
        raise ValueError(f"{path}: file is missing, a link, or unreadable: "
                         f"{error.strerror}") from None
    try:
        info = os.fstat(opened)
        if not stat.S_ISREG(info.st_mode):
            raise ValueError(f"{path}: not a regular file")
        if info.st_nlink > 1 and not hard_links:
            raise ValueError(f"{path}: file is a hard link, so its content may belong elsewhere")
        with os.fdopen(opened, "rb", closefd=False) as handle:
            content = handle.read(limit + 1)
    finally:
        os.close(opened)
    if len(content) > limit:
        raise ValueError(f"{path}: file is larger than {limit} bytes")
    return content


@contextlib.contextmanager
def open_folder(root, name, create=False):
    """Open a folder below root one step at a time, refusing a link at every step.

    Work done through the yielded descriptor stays in that folder, whatever happens to its path.
    """
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    handle = os.open(root, flags)
    try:
        for part in Path(name).parts:
            if create:
                with contextlib.suppress(FileExistsError):
                    os.mkdir(part, 0o755, dir_fd=handle)
            try:
                inner = os.open(part, flags, dir_fd=handle)
            except OSError as error:
                if error.errno not in (errno.ENOENT, errno.ENOTDIR, errno.ELOOP):
                    raise
                raise ValueError(f"{name} must be a real folder, but part of it is missing, "
                                 "a link, or a file") from None
            handle, outer = inner, handle
            os.close(outer)
        yield handle
    finally:
        os.close(handle)


def read_below(root, name):
    with open_folder(root, os.path.dirname(name)) as parent:
        return read_regular(name, parent=parent)


def hashes_file(content):
    """Return shipped.py for these copies: their names in the skill, and their bytes or None."""
    lines = [f'    "{name}": ' + (f'"{hashlib.sha256(data).hexdigest()}",\n' if data is not None
                                  else "None,\n") for name, data in sorted(content.items())]
    return ('"""The SHA-256 of each shared file, or None. Written by scripts/sync-assets."""\n'
            f"# ruff: noqa: E501\nHASHES = {{\n{''.join(lines)}}}\n").encode()


def is_copy(root, name, content):
    try:
        return read_below(root, name) == content
    except ValueError:  # a link, a pipe, a hard link, unreadable, or too large
        return False


def inspect_plugin(root):
    """Read every listed file once and compare the copies with their originals.

    Returns the content that each file in plugin/ must have, and a list of (kind, name) for each
    missing, changed, or extra item. All names are relative to root. Changes nothing.
    """
    copies = {f"plugin/{SKILL}/{copy}": original for original, copy in COPIED.items()}
    written = [f"plugin/{name}" for name in WRITTEN]
    listed = {*written, *copies, *copies.values(), f"plugin/{HASHES}"}
    folders = {parent.as_posix() for name in listed for parent in Path(name).parents} - {"."}
    folders.add(CACHE)
    found, differences = set(), []
    for folder in sorted(folders):  # parents first
        if "/" in folder and folder not in found:
            continue  # its files are reported below
        with open_folder(root, folder) as handle, os.scandir(handle) as entries:
            for entry in entries:
                name, is_folder = f"{folder}/{entry.name}", entry.is_dir(follow_symlinks=False)
                found.add(name)
                compiled = folder == CACHE and COMPILED.fullmatch(entry.name)
                if (compiled and f"{os.path.dirname(CACHE)}/{compiled[1]}.py" in listed
                        and entry.is_file(follow_symlinks=False)):
                    continue
                if name not in (folders if is_folder else listed) and (
                        is_folder or entry.name != FINDER):
                    differences.append(("extra", name))
    content = {name: read_below(root, name) for name in written}
    content.update((name, read_below(root, original)) for name, original in copies.items())
    content[f"plugin/{HASHES}"] = hashes_file({
        copy: content.get(f"plugin/{SKILL}/{copy}") for copy in COPIED.values()})
    for name in [*copies, f"plugin/{HASHES}"]:
        if name not in found:
            differences.append(("missing", name))
        elif not is_copy(root, name, content[name]):
            differences.append(("changed", name))
    return content, sorted(differences)


@contextlib.contextmanager
def locked(path, shared=False, create=False):
    """Lock a regular file without waiting. The system drops the lock if the process dies.

    The file is opened once, without following a final link or waiting for a pipe, and only read.
    """
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | (os.O_CREAT if create else 0)
    handle = os.open(path, flags, 0o600)
    try:
        if not stat.S_ISREG(os.fstat(handle).st_mode):
            raise ValueError(f"{path}: the lock is not a regular file")
        try:
            fcntl.flock(handle, (fcntl.LOCK_SH if shared else fcntl.LOCK_EX) | fcntl.LOCK_NB)
        except BlockingIOError:
            raise ValueError("busy: another run is in progress, so nothing was changed") from None
        yield
    finally:
        os.close(handle)
