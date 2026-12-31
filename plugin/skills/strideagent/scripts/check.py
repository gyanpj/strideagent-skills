"""The check command: check what the AI tool wrote in findings/ and model.json, and its evidence.

findings/NN.json, model.json, files.json, the code, and the documents are untrusted. This command
writes nothing, runs nothing, and reads only files that files.json lists and that did not change.
"""
import array
import collections
import contextlib
import functools
import hashlib
import itertools
import os
import re
import types

import checklist
import comments
import cvss
import model
import office
import questions
from redact import cause, redact, shown
from safefiles import (
    Changed,
    Folder,
    Stop,
    is_blank,
    load_schema,
    load_shared,
    parse_json,
    schema_problems,
)
from scan import (
    DOCUMENTS,
    MAX_DOCUMENT,
    MAX_TEXT,
    MB,
    OUTPUT,
    Scan,
    add_sources,
    chosen_folders,
    decode,
    open_chosen,
)
from target import lines_problem, load_target

NAME, HELP = "check", "check the findings of one group, or all, and the evidence that they cite"
FINDINGS = "findings"
# files.json lists at most 20,000 files and 200,000 other entries, so this is more than enough.
MAX_FILES, MAX_FINDINGS = 256 * 1024 * 1024, 1024 * 1024  # bytes
MAX_SHOWN = 20  # problems, and groups that are not done
MAX_PLACES = 5  # quotes that were not compared, named
QUOTE = 5, 200  # fewest characters without spacing, and most characters
NEEDS_REASON = ("mitigated", "not applicable", "not assessed")
CHANGED = ("has changed since the scan, or the --code and --docs folders are not in the order of "
           "the scan. Scan again, with a new results folder")
MAX_SPAN = 100  # lines that one citation can cover. A quote has at most 200 characters
CODE_QUOTE = 5  # fewest characters of a quote, without spacing, that CK6 needs from code
NOT_BLANK = re.compile(f"[^{comments.BLANK}]")
# A file ready to be searched: its text without spacing, the same with comments blanked, where each
# line starts in them, and whether the comments of this file type are known.
Text = collections.namedtuple("Text", "squeezed masked starts known")


def add_options_of_run(parser):
    """Add the options that everything that reads a run needs."""
    add_sources(parser)
    parser.add_argument("--out", required=True, metavar="DIR",
                        help="results folder with the files of the scan and of the AI tool")


def add_options(parser):
    add_options_of_run(parser)
    which = parser.add_mutually_exclusive_group(required=True)
    which.add_argument("--group", type=int, metavar="N", help="check the findings of one group")
    which.add_argument("--all", action="store_true", help="check the findings of all groups")


def prepare(text, path):
    """Return the Text of a file whose secrets are already labels."""
    lines = re.split(r"\r\n|\r|\n", text)
    if comments.INVISIBLE.search(text):  # removed after the split, so that no line numbers change
        lines = [comments.INVISIBLE.sub("", line) for line in lines]
    plain, masked = (["".join(line.split()) for line in version]
                     for version in (lines, comments.mask(lines, path)))
    starts = array.array("L", [0])
    starts.extend(itertools.accumulate(map(len, plain)))
    return Text("".join(plain), "".join(masked), starts, comments.style_of(path) is not None)


def find_quote(text, quote, first, last):
    """Look for a quote in lines first to last - 1. Return (whether it is there, and from code)."""
    low, high, size = text.starts[first], text.starts[last], len(quote)
    at = found = text.squeezed.find(quote, low, high)
    while at >= 0:
        in_comment = text.masked.count(comments.BLANK, at, at + size)
        if size - in_comment >= CODE_QUOTE:
            return True, True
        following = at + 1
        if in_comment == size:  # the next one that can count has to reach code
            code = NOT_BLANK.search(text.masked, at + size, high)
            following = max(following, code.start() - size + 1) if code else high
        at = text.squeezed.find(quote, following, high)
    return found >= 0, False


@contextlib.contextmanager
def open_listed(root, path):
    """Open a file below a chosen folder. Never follow a link or .."""
    parts = path.split("/")
    if any(part in ("", ".", "..") or os.path.basename(part) != part for part in parts):
        raise Changed
    with contextlib.ExitStack() as opened:
        folder = root
        for part in parts[:-1]:
            folder = opened.enter_context(Folder(part, folder))
        with folder.open_file(parts[-1]) as stream:
            yield stream


def read_listed(root, path, size):
    """Return at most size + 1 bytes of a listed file."""
    with open_listed(root, path) as stream:
        return stream.read(size + 1)


def hash_listed(root, path, size):
    """Return (length, SHA-256) of at most size + 1 bytes of a listed file, read in pieces."""
    digest, length = hashlib.sha256(), 0
    with open_listed(root, path) as stream:
        while length <= size:
            piece = stream.read(min(MB, size + 1 - length))
            if not piece:
                break
            digest.update(piece)
            length += len(piece)
    return length, digest.hexdigest()


class Sources:
    """The files that files.json lists, in the chosen folders."""

    def __init__(self, data, roots):
        self.listed = {(item["source"], item["path"]): item for item in data["files"]}
        self.skipped = {(item["source"], item["path"]): item["reason"] for item in data["skipped"]}
        self.roots, self.read, self.documents = roots, {}, {}
        self.uncompared, self.first_uncompared = 0, []  # quotes of PDF, Office, and image files
        # Without code or config, the design is what a threat model can be made from.
        self.design = all(not_code_file(item, item) for item in data["files"])

    def forget(self):
        """Read the files of the next group anew."""
        self.read.clear()

    def text(self, record):
        """Return the Text of a file, or why it cannot be had. Only the last one is kept."""
        key = record["source"], record["path"]
        if key not in self.read:
            self.read.clear()
            self.read[key] = self.load(record)
        return self.read[key]

    def fetch(self, record, limit, read):
        """Return read(root, path, size) for a listed file, or why that cannot be done."""
        if "path_changed" in record:
            return ("has another name on disk than in files.json, so it cannot be checked. Cite "
                    "another file")
        try:
            return read(self.roots[record["source"]], record["path"], min(record["size"], limit))
        except FileNotFoundError:
            return CHANGED
        except (KeyError, OSError, ValueError, Changed) as error:
            return f"cannot be read: {cause(error)}"

    def sections(self, record):
        """Return the text of each section, read from the file itself, or why it cannot be had."""
        content = self.fetch(record, MAX_DOCUMENT, read_listed)
        if isinstance(content, str):
            return content
        if len(content) != record["size"] or hashlib.sha256(
                content).hexdigest() != record["sha256"]:
            return CHANGED
        try:
            found = office.read(content, record["path"].rsplit("/", 1)[-1])[0]
        except office.Unreadable as problem:
            return f"is not read ({problem}), so it cannot be quoted. Leave this evidence out"
        texts = collections.defaultdict(str)
        for label, text in found:
            texts[label] += comments.squeeze(text)
        return texts

    def load(self, record):
        if is_office(record):
            return self.sections(record)
        content = self.fetch(record, MAX_TEXT, read_listed)
        if isinstance(content, str):
            return content
        if len(content) != record["size"] or hashlib.sha256(
                content).hexdigest() != record["sha256"]:
            return CHANGED
        text = decode(content)
        if text is None:
            return "is not a text file"
        path = record["path"]
        return prepare(redact(text, path.rsplit("/", 1)[-1]), path)

    def document(self, record):
        """Return why a PDF, Office, or image file is not as listed, or None. Read it once."""
        key = record["source"], record["path"]
        if key not in self.documents:
            found = self.fetch(record, MAX_DOCUMENT, hash_listed)
            if not isinstance(found, str):
                found = None if found == (record["size"], record["sha256"]) else CHANGED
            self.documents[key] = found
        return self.documents[key]


def is_office(record):
    """Tell whether the text of this file is extracted, so that its quotes are compared."""
    return comments.names_of(record["path"])[1] in office.ENDINGS


def is_compared(record):
    return record["type"] != "document" or is_office(record)


def location_problem(item, record):
    """Return what is wrong with the lines or section of an item, or None."""
    if "section" in item and is_blank(item["section"]):
        return "the section is blank"
    document = record["type"] == "document"
    if "start" in item or "end" in item:
        problem = lines_problem(item)
        if problem:
            return problem
        if document:
            return "this file has no lines. Give only a section, which can name a page"
        if item["end"] > record.get("lines", 0):
            return f"the file has only {int(record.get('lines', 0))} line(s)"
        if item["end"] - item["start"] >= MAX_SPAN:
            return f"cite at most {MAX_SPAN} lines: those that hold the quote"
    elif not document and (item["source"].startswith("code") or "section" not in item):
        other = "" if item["source"].startswith("code") else ", or a section"
        return f"it needs a start and end line{other}"
    elif "section" not in item:
        return "it needs a section, which can name a page"
    return None


def not_code_file(item, record):
    """Return why the file of an item is not code or config, or None."""
    if not item["source"].startswith("code"):
        return "it is in a docs folder, which holds no code or config"
    if record and record["type"] == "document":
        return "a PDF, Office, or image file is never code or config"
    if comments.is_prose(item["path"], record and "dependency_list" in record):
        return "it is prose, not code or config"
    return None


def check_evidence(item, sources):
    """Return (problem as (rule, detail) or None, why it is not code or config) for one item.

    The second is None for code or config, and for an item with a problem.
    """
    key = item["source"], item["path"]
    record = sources.listed.get(key)
    if not record:
        reason = sources.skipped.get(key)  # one of the reasons in files.schema.json
        return ("CK4", f"the scan skipped this file ({reason}), so it cannot be cited. If a threat "
                "rests on it, give the status needs confirmation and name it in searched" if reason
                else "this path is not in files.json for that source"), None
    ending = comments.names_of(item["path"])[1]
    if (record["type"] == "document") != (ending in DOCUMENTS):
        return ("CK4", "files.json gives this file a type that does not fit its name"), None
    problem = location_problem(item, record)
    if problem:
        return ("CK4", problem), None
    quote = comments.squeeze(item["quote"])
    if len(quote) < QUOTE[0] or len(item["quote"]) > QUOTE[1]:
        return ("CK5", f"a quote has at least {QUOTE[0]} characters, not counting spacing, and at "
                f"most {QUOTE[1]} in all"), None
    name = shown("/".join(key), 200)
    text = sources.text(record) if is_compared(record) else sources.document(record)
    if isinstance(text, str):
        return ("CK5", f"{name} {text}"), None
    weak = None if sources.design else not_code_file(item, record)
    if is_office(record):
        section = item["section"].strip().strip("[]")
        if section not in text:
            return ("CK4", f"{name} has no section of this name. Cite what stands in brackets "
                    "before the line in its text, such as paragraph 4"), None
        if quote not in text[section]:
            return ("CK5", f"the quote is not in that section of {name}. Quote it as the text "
                    "shows it, with each secret written as its label"), None
        return None, weak
    if text is None:  # a document whose text is not extracted, so the quote cannot be compared
        return None, weak
    first, last = ((item["start"] - 1, item["end"]) if "start" in item
                   else (0, len(text.starts) - 1))
    there, from_code = find_quote(text, quote, first, last)
    if not there:
        return ("CK5", f"the quote is not in the cited part of {name}. Quote the lines as they "
                "are, with each secret written as its label. For a secret that the scan did not "
                "find, quote only the part of the line before it, and never the secret"), None
    if not weak and not from_code and not sources.design:
        weak = f"fewer than {CODE_QUOTE} characters of the quote are outside comments"
        if not text.known:
            weak += (". The comments of this file type are not known, so a line that begins with "
                     "a comment mark is taken as one: cite another line")
    return None, weak


def check_all(items, sources):
    """Check the items file by file, so that one file at a time is held, and each is read once."""
    verdicts = [None] * len(items)
    for index in sorted(range(len(items)),
                        key=lambda at: (items[at]["source"], items[at]["path"])):
        verdicts[index] = check_evidence(items[index], sources)
    return verdicts


def count_uncompared(item, sources, name):
    """Count a quote of a PDF, Office, or image file, and call name() for the first ones."""
    if not is_compared(sources.listed[item["source"], item["path"]]):
        sources.uncompared += 1
        if len(sources.first_uncompared) < MAX_PLACES:
            name()


def cited_outside_findings(data, answers, entries):
    """Yield (file, record, its evidence) of model.json, entries.json, and answers.json."""
    for field in ("components", "flows"):
        for index, record in enumerate(data[field] if data else []):
            yield model.MODEL, f"{field}[{index}]", record.get("evidence", [])
    for index, entry in enumerate(entries["entries"] if entries else []):
        yield "entries.json", f"entries[{index}] ({entry['id']})", entry.get("evidence", [])
    for index, entry in enumerate(answers["answers"] if answers else []):
        yield model.ANSWERS, f"answers[{index}] ({entry['question']})", entry.get("evidence", [])


TOO_MANY = "the folders now hold more than a scan can list, so they could not be compared"


def listing(files):
    """Return the SHA-256 of each file, and the reason of each skipped item that could matter."""
    found = {(item["source"], item["path"]): item["sha256"] for item in files["files"]}
    found.update(((item["source"], item["path"]), item["reason"]) for item in files["skipped"]
                 if item["reason"] not in ("binary", "skipped-folder", "skipped-name"))
    return found


def changed_files(run):
    """Return what is new, missing, or changed in the chosen folders since the scan."""
    now = Scan(run.results, find=False)
    try:
        for source, root in run.sources.roots.items():
            now.walk(root, source)
    except Stop as stop:
        if stop.code != 1:
            raise
        return [TOO_MANY]  # a limit of the scan. It must not block the commands
    except (OSError, Changed) as error:
        raise Stop(f"a code or docs folder cannot be listed: {cause(error)}") from None
    now.number_equal_paths()
    old, new = listing(run.files), listing({"files": now.files, "skipped": now.skipped})
    return [f"{'new' if key not in old else 'missing' if key not in new else 'changed'}: "
            f"{shown('/'.join(key), 200)}"
            for key in sorted(old.keys() | new.keys()) if old.get(key) != new.get(key)]


def changed_note(changed):
    """Return the lines that tell about changed_files(), if there are any."""
    if not changed:
        return []
    if changed == [TOO_MANY]:
        return [f"Since the scan, {TOO_MANY}. A report is Preliminary."]
    return [f"Since the scan, {len(changed)} file(s) are new, missing, or changed, at most "
            f"{MAX_SHOWN} shown. Nothing about them was checked. Scan again into a new results "
            "folder, or the report is Preliminary:", *(f"  {item}" for item in changed[:MAX_SHOWN])]


def check_outside_findings(run, report):
    """Check CK4 and CK5 for the evidence of model.json, entries.json, and answers.json.

    What is wrong with the evidence of an answer is no problem. It is kept in run.doubts.
    """
    run.doubts.clear()
    cited = [(file, record, f"evidence[{at}]", item)
             for file, record, evidence in cited_outside_findings(run.model, run.answers,
                                                                 run.entries)
             for at, item in enumerate(evidence)]
    verdicts = check_all([item for *_, item in cited], run.sources)
    for (file, record, where, item), (problem, _) in zip(cited, verdicts):
        skipped = run.sources.skipped.get((item["source"], item["path"]))
        if problem and skipped:  # the advice about a threat does not fit here
            problem = "CK4", (f"the scan skipped this file ({skipped}), so it cannot be cited. "
                              "Cite another file, or leave this evidence out")
        if problem and file == model.ANSWERS:  # an answer is accepted, and its audit is told
            question = record.split("(")[1].rstrip(")")
            run.doubts.setdefault(question, []).append(f"{where}: {problem[1]}")
        elif problem:
            report(file, record, problem[0], f"{where}: {problem[1]}")
        else:
            count_uncompared(item, run.sources,
                             functools.partial(report, file, record, None, where))


def explain(rule, reasons):
    """Return the message of CK6, with the reasons why cited evidence did not count."""
    return ". ".join([rule, *reasons[:3]])


def check_result(result, verdicts, sources, report):
    """Check CK3 to CK8 for one result, whose evidence has these verdicts.

    Return whether it cites code or config, and why each other item does not count.
    """
    kind, keys = result["result"], result.get("threat_keys", [])
    evidence, cited, reasons = result.get("evidence", []), False, []
    if kind in NEEDS_REASON and is_blank(result.get("reason", "")):
        report("CK3", f"a result that is {kind} needs a reason")
    if kind == "informational":
        for field in ("owner", "assumption"):
            if is_blank(result.get(field, "")):
                report("CK3", f"an informational result needs an {field}")
    for index, (item, (problem, weak)) in enumerate(zip(evidence, verdicts)):
        if problem:
            report(problem[0], f"evidence[{index}]: {problem[1]}")
        elif weak:
            reasons.append(f"evidence[{index}]: {weak}")
        else:
            cited = True
        if not problem:
            count_uncompared(item, sources,
                             functools.partial(report, None, f"evidence[{index}]"))
    if kind == "mitigated" and not cited:
        report("CK6", "a mitigated result must cite where the design states the control"
               if sources.design else explain(
                   "a mitigated result must cite code or config, not only comments, that passes "
                   "CK4 and CK5", reasons))
    # A file with a problem still says where the AI tool looked, so CK7 does not add to it.
    in_code = sources.design and evidence or any(
        not not_code_file(item, sources.listed.get((item["source"], item["path"])))
        for item in evidence)
    if kind == "threat" and not in_code and all(map(is_blank, result.get("searched", [""]))):
        report("CK7", "a threat without evidence from a code or config file (not prose, a "
                      "document, or a docs folder) must list in searched where you looked")
    if kind == "not applicable" and all(map(is_blank, result.get("searched", [""]))):
        report("CK7", "a result that is not applicable must list in searched what you looked for, "
                      "and where")
    if kind == "threat" and not keys:
        report("CK8", "a threat result needs a threat key")
    if kind != "threat" and keys:
        report("CK8", "only a threat result can have threat keys")
    return cited, reasons


def vector_problem(vector):
    """Return what is wrong with a base vector, or None."""
    try:
        metrics = cvss.parse(vector)
    except ValueError as error:
        return str(error)
    if cvss.join(metrics) != vector or any(cvss.tables()[0][name]["group"] != "base"
                                           for name in metrics):
        return "give only the base metrics"
    if all(metrics[name] == "N" for name in cvss.IMPACTS):
        return "it has no impact at all, so this is no threat or the vector is wrong"
    return None


def harmful_attacks(attacks, target):
    """Return the IDs of these attacks that can harm people.

    The vehicle safety list counts only for a target with a part of the archetype vehicle-os.
    """
    vehicle = any("vehicle-os" in part["archetypes"] for part in target["parts"])
    listed = {name for item in load_shared("attacks")[0]["vehicle_safety"]
              for name in item["attacks"] if vehicle}
    return {item["id"] for item in attacks if item["id"] in listed or checklist.harms(item)}


def gap_problems(threat):
    """Yield why a threat cannot be about a gap that it lists (B6). The gaps are gaps of the model.

    One threat can be about the same kind of gap of several components, such as one missing SIEM.
    """
    keys = list(map(model.gap_key, threat["gaps"]))
    shared = collections.Counter(kind for field, _, kind in keys if field == "component")
    own = {threat["component"]} | {which for field, which, kind in keys
                                  if field == "component" and shared[kind] >= 2}
    for at, (field, which, _) in enumerate(keys):
        if field == "flow" and which not in threat["flows"]:
            yield (f"gaps[{at}] is a gap of flow {which}, which is not in flows. List it in the "
                   "threat that is about this flow")
        elif field == "component" and which not in own:
            yield (f"gaps[{at}] is about another component than this threat. List it in the threat "
                   "of that component")


def threats_of(run, number):
    """Return {key: whether it repeats another finding}, or None for an unusable group."""
    if not 1 <= number <= len(run.groups) or not run.model:
        return None
    data = read_group(run, number)
    return data and {threat["key"]: "same_weakness_as" in threat
                     for threat in data["threats"]}


def read_group(run, number):
    """Return the findings of a group, or None if there are none that match the schema."""
    try:
        with checklist.opened(run.results, FINDINGS) as folder:
            with folder.open_file(f"{number:02}.json") as stream:
                raw = stream.read(MAX_FINDINGS + 1)
        data = parse_json(raw)
        if len(raw) > MAX_FINDINGS or next(schema_problems(data, load_schema("findings")), None):
            return None
    except (AttributeError, OSError, Changed, Stop, ValueError, RecursionError):
        return None
    return data


def repeat_problem(threat, number, known):
    """Return why same_weakness_as does not name a main threat, or None."""
    main = threat["same_weakness_as"]
    if (main["group"], main["key"]) == (number, threat["key"]):
        return "same_weakness_as names this threat itself"
    there = known["threats_of"](main["group"]) or {}
    if main["key"] not in there:
        return (f"same_weakness_as names no threat: the findings of group {main['group']} do not "
                "have this key, or are missing or not usable")
    if there[main["key"]]:
        return "same_weakness_as names a threat that is a repeat itself. Name the main threat"
    return None


def entry_problems(result, own):
    """Yield why a result does not cover the entries of its part. own are their IDs (CL-3)."""
    affected, clear = (set(result.get(name, [])) for name in ("entries_affected", "entries_clear"))
    if affected & clear:
        yield f"{sorted(affected & clear)[0]} is in entries_affected and in entries_clear"
    if (affected | clear) - own:
        yield f"{sorted((affected | clear) - own)[0]} is no entry of this part"
    left = sorted(own - affected - clear, key=lambda name: int(name[1:]))
    if left:
        more = f" and {len(left) - 20} more" if len(left) > 20 else ""
        yield ("look at every entry of the part, not only at the first hit, and put each in "
               f"entries_affected or entries_clear. Missing: {', '.join(left[:20])}{more}")


def affected_problems(result, threats):
    """Yield why the affected entries of a result do not fit its threats."""
    affected = set(result.get("entries_affected", []))
    if result["result"] == "mitigated":
        if affected:
            yield "a mitigated result has entries_affected. Make it a threat for these entries"
        return
    named = {name for key in result.get("threat_keys", []) if key in threats
             for name in threats[key][1].get("entries", [])}
    if affected - named:
        yield f"{sorted(affected - named)[0]} is affected, but no threat of it names it in entries"
    if not affected:
        yield "a threat result needs at least one entry in entries_affected"


def check_findings(data, number, parts, attacks, known, sources, report):
    """Check the findings of one group that match the schema. report(record, rule, detail)."""
    part, ids = "+".join(parts), [attack["id"] for attack in attacks]
    if data["group"] != number:
        report("top level", "CK2", f"group must be {number}, as in the name of the file")
    threats = {}
    for index, threat in enumerate(data["threats"]):
        if threat["key"] in threats:
            report(f"threats[{index}]", "CK8", "this key is used by another threat")
        threats.setdefault(threat["key"], (index, threat))
    done, users = collections.Counter(), {}  # for each key, the threat results that use it
    for where, problem in model.unsafe_texts(data):
        report(where, "CK12", problem)
    used, with_code, weak = set(), set(), collections.defaultdict(list)
    verdicts = iter(check_all([item for record in data["results"] + data["threats"]
                               for item in record.get("evidence", [])], sources))
    whole = {attack["id"] for attack in attacks if attack.get("per_entry") and len(parts) == 1}
    entries = {name for name, part_id in known.get("entries", {}).items() if part_id in parts}
    affected = collections.defaultdict(set)  # by key: the entries of its results
    cited_keys, other = set(), set()  # keys with evidence, and those of other attacks
    for index, result in enumerate(data["results"]):
        name = result["attack_id"]
        where = f"results[{index}] ({shown(name, 20)})"
        if name not in ids:
            report(where, "CK2", "this attack is not in this group")
        elif result["part"] != part:
            report(where, "CK2", f"unknown part for this group. Its part is {part}")
        else:
            done[name] += 1
        own = list(itertools.islice(verdicts, len(result.get("evidence", []))))
        cited, reasons = check_result(result, own, sources, functools.partial(report, where))
        if name in whole and entries and result["result"] in ("threat", "mitigated"):
            for problem in entry_problems(result, entries):
                report(where, "CK16", problem)
            for problem in affected_problems(result, threats):
                report(where, "CK16", problem)
        keys = result.get("threat_keys", [])
        for key in keys:
            cited_keys.update([key] if result.get("evidence") else [])
            other.update([key] if name not in whole else [])
            used.add(key)
            affected[key].update(result.get("entries_affected", []))
            if len(keys) > 1 and not threats.get(key, (0, {"evidence": True}))[1].get("evidence"):
                report(where, "CK8", f"several threats share this evidence. Give {shown(key, 60)} "
                                     "evidence of its own, in the threat")
            with_code.update([key] if cited else [])
            weak[key] += [f"{shown(name, 20)} {reason}" for reason in reasons]
            if result["result"] == "threat" and name in ids:
                users.setdefault(key, set()).add(name)
            if key not in threats:
                report(where, "CK8", f"no threat has the key {shown(key, 60)}")
    for name in ids:
        if not done[name]:
            report("results", "CK2", f"no result for {name} and part {part}")
        elif done[name] > 1:
            report("results", "CK2", f"more than one result for {name}")
    for key, (index, threat) in threats.items():
        where = f"threats[{index}] ({shown(key, 60)})"
        if key not in used:
            report(where, "CK8", "no result uses this threat")
        if not set(threat["attack_ids"]) <= set(ids):
            report(where, "CK2", "attack_ids names an attack that is not in this group")
        elif key in users and set(threat["attack_ids"]) != users[key]:
            report(where, "CK2", "attack_ids must name exactly the attacks whose threat results "
                                 f"have this key: {', '.join(sorted(users[key]))}")
        own = list(itertools.islice(verdicts, len(threat.get("evidence", []))))
        for at, (problem, _) in enumerate(own):
            if problem:
                report(where, problem[0], f"evidence[{at}]: {problem[1]}")
            else:
                count_uncompared(threat["evidence"][at], sources,
                                 functools.partial(report, where, None, f"evidence[{at}]"))
        if own:  # only the evidence of the threat itself counts for it
            with_code.discard(key)
            with_code.update([key] if any(not problem and not reason for problem, reason in own)
                             else [])
            weak[key] = [f"evidence[{at}]: {reason}"
                         for at, (_, reason) in enumerate(own) if reason]
        if "entries" in known and not set(threat.get("entries", [])) <= set(known["entries"]):
            report(where, "CK8", "entries names what entries.json does not have")
        elif entries and key in affected and key not in other:
            extra = sorted(entries.intersection(threat.get("entries", [])) - affected[key])
            if extra:
                report(where, "CK16", f"entries names {extra[0]}, but its results do not have it "
                                      "in entries_affected")
        if sources.design:
            if threat["status"] == "confirmed":
                report(where, "CK6", "without code, a threat is design-level or needs confirmation")
            if threat["status"] == "design-level" and not own and key not in cited_keys:
                report(where, "CK19", "cite the part of the design that shows it, or make it needs "
                                      "confirmation")
            if is_blank(threat.get("requirement", "")):
                report(where, "CK19", "without code, write in requirement what the design must "
                                      "demand to prevent this threat")
        elif threat["status"] == "confirmed" and key not in with_code:
            report(where, "CK6", explain("a confirmed threat must have a result that cites code "
                                         "or config, not only comments, and passes CK4 and CK5",
                                         weak[key]))
        for field, value in threat.items():
            if field != "base_vector" and isinstance(value, str) and is_blank(value):
                report(where, "CK11", f"{field} is blank")
        if "flows" in known:
            wrong = [at for at, entry in enumerate(threat["gaps"])
                     if model.gap_key(entry) not in known["gaps"]]
            if wrong:
                report(where, "CK8", f"gaps[{wrong[0]}] lists what is not a gap of {model.MODEL}")
            else:
                for problem in gap_problems(threat):
                    report(where, "CK8", problem)
            if "same_weakness_as" in threat:
                problem = repeat_problem(threat, number, known)
                if problem:
                    report(where, "CK8", problem)
            for field in ("flows", "boundaries", "data_types"):
                if not set(threat[field]) <= known[field]:
                    report(where, "CK8", f"{field} names what model or target.json does not have")
            if threat["component"] not in known["components"]:
                report(where, "CK8", f"component is not the id of a component in {model.MODEL}")
        harmful = known["harmful"].intersection(threat["attack_ids"])
        if harmful and not threat.get("needs_safety_review"):
            report(where, "CK14", "needs_safety_review must be true: an attack of this threat can "
                                  "harm people, or is on the vehicle safety list")
        if threat.get("hardening") and not threat["base_vector"]:
            continue  # no direct case to score
        problem = vector_problem(threat["base_vector"])
        if problem:
            report(where, "CK11", f"base_vector: {problem}")


def check_file(folder, name, number, group, known, run, report):
    """Read findings/NN.json and check it. Return its data, unless it breaks CK1."""
    try:
        with folder.open_file(name) as stream:
            raw = stream.read(MAX_FINDINGS + 1)
    except (OSError, Changed) as error:
        report("file", "CK1", f"it cannot be read: {cause(error)}")
        return
    try:
        if len(raw) > MAX_FINDINGS:
            raise ValueError(f"it is larger than {MAX_FINDINGS:,} bytes")
        run.digest.update(f"{name}:{hashlib.sha256(raw).hexdigest()};".encode())
        data, broken = parse_json(raw), False
        for where, rule, detail in schema_problems(data, load_schema("findings")):
            broken = True
            report(where, "CK1", f"{rule}: {detail}")
    except (ValueError, RecursionError) as error:
        report("file", "CK1", f"not usable: {shown(error)}")
        return
    if not broken:
        check_findings(data, number, *group, known, run.sources, report)
    return None if broken else data


def load_files(results):
    """Return the data of files.json in the results folder."""
    try:
        with results.open_file(OUTPUT) as stream:
            raw = stream.read(MAX_FILES + 1)
    except (OSError, Changed) as error:
        raise Stop(f"{OUTPUT} in the --out folder cannot be read: {cause(error)}. It is written "
                   "by the scan command") from None
    try:
        if len(raw) > MAX_FILES:
            raise ValueError(f"it is larger than {MAX_FILES:,} bytes")
        data = parse_json(raw)
        problem = next(schema_problems(data, load_schema("files")), None)
        if problem:
            raise ValueError(": ".join(problem))
    except (ValueError, RecursionError) as error:
        raise Stop(f"{OUTPUT} is not usable: {shown(error)}") from None
    return data


def known_of(run):
    """Return what check_findings() compares the findings of any group with."""
    known = {"harmful": harmful_attacks((item for _, same in run.groups for item in same),
                                        run.target)}
    if run.model:
        ids = model.known_ids(run.model, run.target)
        if run.entries:
            known["entries"] = {entry["id"]: ids["components"].get(entry["component"])
                                for entry in run.entries["entries"]}
        known.update(ids,
                     gaps={gap[:3] for gap in model.gaps(run.model, run.target)},
                     threats_of=functools.lru_cache(maxsize=None)(
                         functools.partial(threats_of, run)))
    return known


def check_groups(run, numbers, keep):
    """Check model.json and the findings of the chosen groups.

    Return (problem count, first ones, groups not done). keep(number, parts, attacks, data) gets
    each group while nothing is wrong, and data is None if it is not done.
    """
    import entries  # not above, because these import this module
    import review
    results, groups, sources = run.results, run.groups, run.sources
    contents = checklist.build_contents(groups, run.start)
    problems, count, waiting, unread, linked, covered = [], 0, [], 0, set(), set()
    known = known_of(run)

    def report(file, record, rule, detail):
        nonlocal count
        if not rule:  # not a problem: a quote that was not compared
            sources.first_uncompared.append(f"{file}: {record}: {detail}")
            return
        count += 1
        if len(problems) < MAX_SHOWN:
            problems.append(f"{file}: {record}: {rule}: {detail}")

    for where, problem in model.unsafe_texts(run.target):  # load_target() checked the rest
        report("target.json", where, "CK12", problem)
    for problem in run.problems:
        report(*problem)
    for problem in [*model.model_problems(run.model, run.target),
                    *model.artifact_problems(run)] if run.model else []:
        report(model.MODEL, *problem)
    # Without answers.json, the questions that must be answered are still open. A file that cannot
    # be used is reported above, and may well have the answers.
    if not any(problem[0] == model.ANSWERS for problem in run.problems):
        answers = run.answers or {"answers": []}
        for problem in model.answer_problems(answers, run.questions):
            report(model.ANSWERS, *problem)
    check_outside_findings(run, report)
    for problem in entries.problems(run) if run.entries and run.model else []:
        report(entries.ENTRIES, *problem)
    for problem in review.problems(run):
        report(*problem)

    move = f"{checklist.GROUPS}, findings, and results"
    with checklist.opened(results, checklist.GROUPS) as folder, checklist.opened(
            results, FINDINGS) as findings:
        names = checklist.names_in(folder) if folder else set()
        written = checklist.names_in(findings) if findings else set()
        for number in numbers:
            name = f"{number:02}.json"
            if name not in names:
                raise Stop(f"{checklist.GROUPS}/{name} is not there. Run the checklist command")
            checklist.check_other(folder, name, contents[name](), move)
            data = None
            if name not in written:
                waiting.append(number)
            else:
                sources.forget()
                data = check_file(findings, name, number, groups[number - 1], known, run,
                                  functools.partial(report, f"{FINDINGS}/{name}"))
            unread += data is None
            dropped = {key for key, item in review.reviewed(run, number, data).items()
                       if item["verdict"] == "drop"} if data else ()
            for threat in data["threats"] if data else []:
                if threat["key"] not in dropped:  # else the model has to be corrected
                    linked.update(map(model.gap_key, threat["gaps"]))
                    covered.update(threat.get("entries", []))
            if not count:
                keep(number, *groups[number - 1], data)
        extra = checklist.stray(names, contents, "Nothing was written")
        if extra:
            raise Stop(extra)
        if len(numbers) == len(groups):
            for name in sorted(written - set(contents)):
                report(f"{FINDINGS}/{shown(name, 100)}", "file", "CK2", "no group has this name")
        # A gap can only be judged when the findings of every group could be read.
        if run.model and len(numbers) == len(groups) and not unread:
            for problem in model.unlinked_gaps(run.model, run.target, linked):
                report(model.MODEL, *problem)
            for name, field, value in entries.weaknesses(run):
                if name not in covered:
                    report(entries.ENTRIES, name, "CK16", (
                        f"{field} is {value}, but no threat names this entry in entries. Write the "
                        "threat, or correct the entry"))
    return count, problems, waiting


@contextlib.contextmanager
def opened_run(options):
    """Open and read everything that a check needs."""
    chosen = chosen_folders(options)
    with contextlib.ExitStack() as opened, open_chosen("out", options.out) as results:
        target, target_hash = load_target(results)
        start = checklist.origin(target, target_hash)
        files = load_files(results)
        scanned = [item["id"] for item in files["sources"]]
        if sorted(source for source, _, _ in chosen) != sorted(scanned):
            kinds = [item["kind"] for item in files["sources"]]
            raise Stop("give the same --code and --docs folders as for the scan, in the same "
                       f"order. It had {kinds.count('code')} --code and {kinds.count('docs')} "
                       "--docs", 2)
        roots = {source: opened.enter_context(open_chosen(kind, path))
                 for source, kind, path in chosen}
        data, model_hash, problems = model.load(results, model.MODEL, [(
            "CK8", "it is not there, so CK8 to CK14 cannot be checked. Write it first")])
        answers, answers_hash, more = model.load(results, model.ANSWERS, [])
        bank = questions.build_list(target, start)
        scoring = [item for item in load_shared("questions")[0]["questions"]
                   if item["id"] in bank["scoring_questions"]]
        given = {item["question"] for item in (answers or {}).get("answers", [])}
        extra = {}
        for name in ("entries", "audit", "review", "usage"):
            extra[name], _, found = model.load(results, f"{name}.json", [])
            more = more + found
        yield types.SimpleNamespace(
            results=results, target=target, target_hash=target_hash, start=start, files=files,
            groups=checklist.build_groups(target), sources=Sources(files, roots), model=data,
            model_hash=model_hash, answers=answers, answers_hash=answers_hash,
            problems=problems + more, scoring=scoring,  # kept for later, but they can be answered
            questions=bank["questions"] + [item for item in scoring if item["id"] in given],
            question_bank=bank["question_bank"], digest=hashlib.sha256(), doubts={}, **extra)


def run(options):
    """Check the findings, and return the text to print, or stop with the problems."""
    with opened_run(options) as opened:
        groups, sources = opened.groups, opened.sources
        if options.group is not None and not 1 <= options.group <= len(groups):
            raise Stop(f"there is no group {options.group}: the checklist has {len(groups)}", 2)
        numbers = range(1, len(groups) + 1) if options.all else [options.group]
        count, problems, waiting = check_groups(opened, numbers, lambda *_: None)
        changed = changed_note(changed_files(opened)) if options.all else []
        checklist.check_unchanged(opened.results, opened.target_hash, options.out,
                                  "this check is of the earlier one")
    lines = [f"{count} problem(s) found. At most {MAX_SHOWN} are shown:", *problems]
    lines = lines if count else []
    if waiting:
        listed = ", ".join(map(str, waiting[:MAX_SHOWN]))
        more = f" and {len(waiting) - MAX_SHOWN} more" if len(waiting) > MAX_SHOWN else ""
        lines.append(f"Not done yet, with no {FINDINGS}/NN.json: {len(waiting)} of {len(numbers)} "
                     f"group(s): {listed}{more}")
        done, lost = ({attack["domain"] for number in some for attack in groups[number - 1][1]}
                      for some in (set(numbers) - set(waiting), waiting))
        lost = sorted(lost - done)
        if options.all and lost:
            lines.append(f"CK13: no result yet for the domain(s) {', '.join(lost)}")
    if lines:
        raise Stop("\n  ".join(["the check did not pass.", *lines, *changed]))
    which = "CK1 to CK19" if options.all else "CK1 to CK9, CK11, CK12, CK14, CK15, and CK17 to CK19"
    passed = (f"Passed: {which}, for {len(numbers)} group(s). CK6 knows comments and prose only "
              "by simple rules, so a comment that it does not see, such as some docstrings, can "
              "pass as code. Nothing was written.")
    if sources.uncompared:
        passed += (f"\n{sources.uncompared} quote(s) were not compared, because the text of PDF "
                   "and image files, and of old formats, is not extracted. Check them yourself. "
                   "The first:\n  "
                   + "\n  ".join(sources.first_uncompared))
    return "\n".join([passed, *changed])
