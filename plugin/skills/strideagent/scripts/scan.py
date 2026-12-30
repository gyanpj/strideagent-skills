"""The scan command: list the files of the chosen folders, and where they contain secrets."""
import collections
import contextlib
import gc
import hashlib
import json
import os
import re
import signal
import stat
from pathlib import Path

import office
from redact import cause, find_secrets, patterns, redact_path, shown
from safefiles import Changed, Folder, Stop, is_link, is_same, load_rules, name_pattern, warn

NAME, HELP = "scan", "list the files in the code and docs folders, and where they contain secrets"
OUTPUT = "files.json"
MB = 1024 * 1024
MAX_TEXT, MAX_DOCUMENT = MB, 20 * MB  # for one file. Larger ones are skipped
MAX_DEPTH, MAX_PATH = 64, 1024  # a folder nested deeper, or with a longer path, is skipped
# The run stops above any of these. Every opened file counts, and every item of a listed folder.
LIMITS = {"files": 20_000, "bytes of text files": 100 * MB, "bytes of document files": 2048 * MB,
          "bytes unpacked from Office files": 2048 * MB, "folder entries": 200_000}
TEXTS = "text"  # the folder in --out with the text of Office files
MAX_LISTED = 20  # secrets listed for one file, so at most 400,000 in a run. All are counted
DOCUMENTS = set(".doc .docx .docm .odt .ppt .pptx .pptm .odp .xls .xlsx .xlsm .ods .vsdx .pdf .png "
                ".jpg .jpeg .gif .bmp .tif .tiff .webp .heic .ico".split())
LANGUAGES = {ending: language for language, endings in {
    "C": ".c .h", "C#": ".cs", "C++": ".cc .cpp .hpp", "Dockerfile": "dockerfile", "Go": ".go",
    "HTML": ".html .htm", "Java": ".java", "JavaScript": ".js .jsx .mjs .cjs", "JSON": ".json",
    "Kotlin": ".kt .kts", "Markdown": ".md", "PHP": ".php", "PowerShell": ".ps1 .psm1",
    "Python": ".py .pyi", "Ruby": ".rb", "Rust": ".rs", "Shell": ".sh .bash .zsh", "SQL": ".sql",
    "Swift": ".swift", "Terraform": ".tf .tfvars", "TypeScript": ".ts .tsx .mts .cts",
    "XML": ".xml", "YAML": ".yaml .yml"}.items() for ending in endings.split()}
UTF16_MARKS = (b"\xff\xfe", b"\xfe\xff")
# Not in text files. Tabs, form feeds, color codes, and the old end mark \x1a can be.
NOT_TEXT = re.compile(r"[\x00-\x06\x0e-\x19\x1c-\x1f]")


def add_sources(parser):
    for name in ("code", "docs"):
        parser.add_argument(f"--{name}", action="append", default=[], metavar="DIR",
                            help=f"a {name} folder, only read. Can be repeated")


def chosen_folders(options):
    """Return (source ID, kind, path) of each --code and --docs folder, as files.json names them."""
    return [(f"{kind}{number}", kind, path) for kind in ("code", "docs")
            for number, path in enumerate(getattr(options, kind), 1)]


def add_options(parser):
    add_sources(parser)
    parser.add_argument("--out", required=True, metavar="DIR",
                        help="results folder, outside the others. Created if it does not exist")


def decode(content):
    """Return the text of a file, or None if it is binary."""
    wide = content[:2] in UTF16_MARKS
    try:
        text = content.decode("utf-16" if wide else "utf-8")
    except UnicodeDecodeError:
        if wide:
            return None
        text = content.decode("latin-1")  # an older encoding. Line breaks and ASCII stay right
    return None if NOT_TEXT.search(text) else text


def count_breaks(text, start=0, end=None):
    """Count line breaks as editors do: CRLF is one, and so is a lone CR or a lone LF."""
    return sum(text.count(mark, start, end) for mark in "\r\n") - text.count("\r\n", start, end)


class Scan:
    def __init__(self, results, find=True):
        self.find = find  # false to only compare the files: no search for secrets, no texts
        self.results, self.files, self.skipped, self.secrets = results, [], [], 0
        rules = load_rules("skip")
        self.rules = {key: name_pattern(rules[key])
                      for key in ("folders", "files", "secret_files", "always_keep")}
        self.used = {limit: collections.Counter() for limit in LIMITS}

    def count(self, limit, amount, source, path):
        """Add to a total, and stop the run if it is above its limit."""
        used = self.used[limit]
        used["/".join([source, *path.split("/")[:-1][:2]])] += amount
        used[""] += amount  # the total
        if used[""] > LIMITS[limit]:
            largest = ", ".join(f"{shown(name)} ({n:,})" for name, n in used.most_common(4) if name)
            raise Stop(f"stopped: more than {LIMITS[limit]:,} {limit}. No list was written. To "
                       "exclude folders, name only those that matter, with several --code or "
                       "--docs options. Or split the target, and scan each part on its own. "
                       f"Most {limit} so far: {largest}")

    def walk(self, folder, source, base=""):
        if os.path.samestat(folder.info, self.results.info):
            raise Stop("--out is inside a code or docs folder", 2)
        names = []
        for name in folder.names():
            self.count("folder entries", 1, source, base)
            names.append(name)
        for name in sorted(names):
            self.visit(folder, source, base + name, name)

    def visit(self, folder, source, path, name):
        """List one item, and everything below it, as a file or as skipped with a reason."""
        is_folder = False
        try:
            info = folder.stat(name)
            is_folder = stat.S_ISDIR(info.st_mode)
            reason = self.reason_to_skip(path, name, info)
            if not reason and is_folder:
                with Folder(name, folder) as inner:
                    self.walk(inner, source, path + "/")
            elif not reason:
                reason = self.read(folder, source, path, name)
        except (Changed, FileNotFoundError, NotADirectoryError):
            reason = "changed"
        except OSError:  # also if a file became a link, which the system refuses to open
            reason = "unreadable"
        if reason:
            self.skipped.append({**self.entry(source, path, name), "reason": reason,
                                 **({"folder": True} if is_folder else {})})

    def reason_to_skip(self, path, name, info):
        """Apply the rules that need only the name and type. The first one that fits wins."""
        fits = {key: pattern.fullmatch(name) for key, pattern in self.rules.items()}
        if fits["secret_files"]:
            return "secret-file"
        if is_link(info):
            return "link"
        if stat.S_ISDIR(info.st_mode):
            if fits["folders"]:
                return "skipped-folder"
            return "too-deep" if path.count("/") >= MAX_DEPTH or len(path) > MAX_PATH else None
        if not stat.S_ISREG(info.st_mode):
            return "special-file"
        return "skipped-name" if fits["files"] and not fits["always_keep"] else None

    def entry(self, source, path, name):
        """Start a record. A name can hold a secret, or bytes that are not valid text."""
        safe = redact_path(path.encode("utf-8", "backslashreplace").decode("utf-8"))
        return {"source": source, "path": safe,
                **({"path_changed": True} if safe != path else {}),
                **({"dependency_list": True} if self.rules["always_keep"].fullmatch(name) else {})}

    def read(self, folder, source, path, name):
        """Read and list one file, or return the reason to skip it instead."""
        self.count("files", 1, source, path)
        ending = os.path.splitext(name)[1].lower() or name.lower()
        kind, limit = ("document", MAX_DOCUMENT) if ending in DOCUMENTS else ("text", MAX_TEXT)
        with folder.open_file(name) as stream:
            content = stream.read(8192)
            if kind == "text" and b"\0" in content and content[:2] not in UTF16_MARKS:
                return "binary"
            if os.fstat(stream.fileno()).st_size > limit:
                return "too-large"
            content += stream.read(limit + 1 - len(content))
        self.count(f"bytes of {kind} files", len(content), source, path)
        if len(content) > limit:  # it has grown
            return "too-large"
        record = {**self.entry(source, path, name), "type": kind, "size": len(content),
                  "sha256": hashlib.sha256(content).hexdigest()}
        if kind == "document":
            record["text_extracted"] = False
            if self.find:  # else only the SHA-256 is compared
                self.extract(content, record, ending, source, path)
        else:
            text = decode(content)
            if text is None:
                return "binary"
            record["lines"] = count_breaks(text) + (text[-1:] not in ("", "\r", "\n"))
            if ending in LANGUAGES:
                record["language"] = LANGUAGES[ending]
            self.add_secrets(record, text, find_secrets(text, name) if self.find else [])
        self.files.append(record)

    def add_secrets(self, record, text, found):
        """List the lines of the secrets of a text, as find_secrets() gives them."""
        record["secrets"], line, position = [], 1, 0
        for start, _, label in found[:MAX_LISTED]:
            line, position = line + count_breaks(text, position, start), start
            record["secrets"].append({"label": label, "line": line})
        if len(found) > MAX_LISTED:
            record["secrets_found"] = len(found)
        self.secrets += len(found)

    def extract(self, content, record, ending, source, path):
        """Write the text of an Office file to the results folder, or record why it is not read."""
        if ending in office.OTHER_ENDINGS:
            record["text_problem"] = "old format"
        if ending not in office.ENDINGS:
            return
        try:
            sections, found, plain, size, pictures = office.read(content, path.rsplit("/", 1)[-1])
        except office.Unreadable as problem:
            record["text_problem"] = str(problem)
            return
        self.count("bytes unpacked from Office files", size, source, path)
        data = "".join(f"[{label}] {text}\n" for label, text in sections).encode(
            "utf-8", "replace")
        self.count("bytes of text files", len(data), source, path)
        record.update(text=f"{TEXTS}/{record['sha256'][:16]}.txt", text_extracted=True)
        if pictures:
            record["pictures"] = pictures
        self.save_text(record["text"].split("/")[1], data)
        self.add_secrets(record, plain, found)

    def save_text(self, name, data):
        """Write one text, and keep an equal one of an earlier, stopped run."""
        try:
            with contextlib.suppress(FileExistsError):
                os.mkdir(self.results.locate(TEXTS), 0o700, dir_fd=self.results.handle)
            with Folder(TEXTS, self.results) as folder:
                try:
                    save(folder, name, data)
                except FileExistsError:
                    with folder.open_file(name) as stream:
                        if stream.read(len(data) + 1) != data:
                            raise Stop(f"{TEXTS}/{name} in the --out folder has other content. "
                                       "Choose a new folder") from None
        except (OSError, Changed) as error:
            raise Stop(f"the text of an Office file cannot be written to the --out folder: "
                       f"{cause(error)}") from None

    def number_equal_paths(self):
        """Give each item of a source its own path. Only a path that was changed gets a number.

        The items are in the order of the walk, so the same folders get the same numbers.
        """
        records, last = self.files + self.skipped, collections.Counter()
        taken = {(item["source"], item["path"]) for item in records if "path_changed" not in item}
        for item in records:
            if "path_changed" in item:
                source, path = key = item["source"], item["path"]
                while (source, item["path"]) in taken:
                    last[key] += 1
                    item["path"] = f"{path} ({last[key] + 1})"
                taken.add((source, item["path"]))


def open_chosen(option, path):
    try:
        if path:  # an empty text would mean the current folder
            return Folder(os.path.realpath(path))
        why = "no name"
    except (OSError, Changed) as error:
        why = cause(error)
    raise Stop(f"--{option} {shown(path)}: this is not a folder that can be opened: {why}", 2)


def check_out(path, results):
    """Stop unless the path that the user gave leads to the folder that this run has used."""
    try:
        if is_same(os.stat(path), results.info):
            return
        why = "it was moved or replaced"
    except OSError as error:
        why = cause(error)
    raise Stop(f"--out {shown(path)} no longer leads to the folder that this run has used: {why}. "
               "What was written is in that folder, wherever it is now. Run this again")


def is_within(path, folder):
    """Compare what the paths lead to, not how they are written."""
    try:
        parts = filter(os.path.exists, (path, *Path(path).parents))
        return os.path.exists(folder) and any(os.path.samefile(part, folder) for part in parts)
    except OSError as error:
        raise Stop(f"{shown(path)} cannot be compared with the other folders: {cause(error)}"
                   ) from None


def open_results(path, roots):
    try:
        out = os.path.realpath(path)
        if any(is_within(out, root.path) or is_within(root.path, out) for root in roots):
            raise Stop("--out must not be, contain, or be inside a code or docs folder", 2)
        os.makedirs(out, 0o700, exist_ok=True)
    except OSError as error:
        raise Stop(f"--out {shown(path)}: this folder cannot be created: {cause(error)}",
                   2) from None
    return open_chosen("out", out)


def warn_about_overlaps(chosen, roots):
    for index, root in enumerate(roots):
        for (source, *_), other in zip(chosen[:index], roots):
            if is_within(root.path, other.path) or is_within(other.path, root.path):
                warn(f"{source} and {chosen[index][0]} overlap. Items in both are listed for "
                     "each, and count twice toward the limits")


def encode(data):
    return (json.dumps(data, indent=1) + "\n").encode("ascii")


def save(folder, name, content):
    """Create a file in an open folder. Raises FileExistsError if there is one, and else Stop."""
    try:
        folder.publish(name, content)
    except FileExistsError:
        raise
    except (OSError, Changed) as error:
        raise Stop(f"{name} could not be written to the --out folder: {cause(error)}. The folder "
                   "must be on a disk with free space and support for hard links") from None


def run(options):
    """Scan, write files.json, and return the text to print."""
    chosen = chosen_folders(options)
    if not chosen or not options.out:
        raise Stop("name an --out folder, and at least one --code or --docs folder", 2)
    patterns(), load_rules("skip")  # stop here, before any change, if they are not usable
    exists = f"{OUTPUT} is already in the --out folder and is never replaced. Choose a new folder"
    with contextlib.ExitStack() as opened:
        # A scan can create millions of small objects, but none that only the collector can free.
        # Without its searches for such objects, a large scan is about a tenth faster.
        if gc.isenabled():  # else the caller does not want it on afterwards either
            opened.callback(gc.enable)
            gc.disable()
        roots = [opened.enter_context(open_chosen(kind, path)) for _, kind, path in chosen]
        results = opened.enter_context(open_results(options.out, roots))
        with contextlib.suppress(OSError):  # the disk decides which names are equal
            results.stat(OUTPUT)
            raise Stop(exists, 2)
        warn_about_overlaps(chosen, roots)
        scan = Scan(results)
        for (source, kind, path), root in zip(chosen, roots):
            try:
                scan.walk(root, source)
            except (OSError, Changed) as error:  # of the chosen folder. visit() handles the others
                raise Stop(f"--{kind} {shown(path)}: this folder cannot be listed: {cause(error)}"
                           ) from None
        scan.number_equal_paths()
        sources = [source for source, _, _ in chosen]
        for records in (scan.files, scan.skipped):
            records.sort(key=lambda item: (sources.index(item["source"]), item["path"]))
        data = {"format_version": 1, "files": scan.files, "skipped": scan.skipped,
                "sources": [{"id": source, "kind": kind} for source, kind, _ in chosen]}
        # From here on, Ctrl+C is ignored. It could only make a finished list look unfinished.
        signal.signal(signal.SIGINT, signal.SIG_IGN)
        try:
            save(results, OUTPUT, encode(data))
        except FileExistsError:
            raise Stop(exists) from None
        check_out(options.out, results)
    reasons = collections.Counter(item["reason"] for item in scan.skipped)
    documents = sum(item.get("text_extracted") is False for item in scan.files)
    extracted = sum("text" in item for item in scan.files)
    pictures = sum(item.get("pictures", 0) for item in scan.files)
    return (f"Listed {len(scan.files)} file(s) in {OUTPUT}. No threat model was made.\n"
            f"Skipped {len(scan.skipped)} item(s) {json.dumps(reasons, sort_keys=True)}\n"
            f"Found {scan.secrets} secret(s). {OUTPUT} has the lines, not the values.\n"
            f"The text of {documents} document(s) was not extracted or searched for secrets."
            + (f"\nThe text of {extracted} Office file(s) is in {TEXTS}/." if extracted else "")
            + (f"\n{pictures} picture(s), chart(s), diagram(s), or object(s) in them are not read."
               if pictures else ""))
