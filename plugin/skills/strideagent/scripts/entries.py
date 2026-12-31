"""The entries command, and the checks of entries.json: every way in, one by one.

The search for routes knows common frameworks only. It can miss some, so the AI tool reads the code
too. What it finds is a place in a file. No text of the file is printed.
"""
import collections
import re

import check
import comments
import model
from redact import shown
from safefiles import Stop, is_blank

NAME, HELP = "entries", "find ways into the system in the code that entries.json lacks"
ENTRIES = "entries.json"
MAX_SHOWN = 100
WEAK = (("login", "none"), ("owner_check", "none"), ("input_check", "not enforced"))
TESTS = re.compile(r"(?:^|/)(?:tests?|__tests__|spec|e2e|testdata|fixtures|node_modules)/|"
                   r"(?:^|/)test_[^/]*$|[._-](?:test|spec)s?\.[a-z]+$|(?:Tests?|IT)\.(?:java|kt|cs)$",
                   re.IGNORECASE)
VERBS = "get|post|put|delete|patch"
# (kind, endings of the file names, pattern). Each is matched line by line.
PATTERNS = [(kind, endings.split(), re.compile(pattern)) for kind, endings, pattern in (
    ("route", "java kt", r"@(?:Get|Post|Put|Delete|Patch|Message|Query|Mutation)Mapping\b"),
    ("route", "java kt", r"@RequestMapping\b"),
    ("route", "java kt", r"@(?:GET|POST|PUT|DELETE|PATCH)\b"),
    ("route", "py", rf"^\s*@[\w.]+\.(?:{VERBS}|route|api_route|websocket)\("),
    ("route", "py", r"^\s*(?:re_)?path\(\s*(?!.*\binclude\()|^\s*url\(\s*r?['\"](?!.*\binclude\()"),
    ("route", "py", r"\.add_(?:api_|url_)?(?:route|rule)\("),
    ("route", "go", r"\.(?:HandleFunc|Handle)\(\s*[\"`]"),
    ("route", "go", r"\.(?:GET|POST|PUT|DELETE|PATCH|Get|Post|Put|Delete|Patch)\(\s*[\"`]/?"),
    ("route", "js ts mjs cjs jsx tsx",
     rf"\b(?:app|server|fastify|\w*[Rr]oute\w*)\.(?:{VERBS}|all)\(\s*['\"`]"),
    ("route", "ts", r"^\s*@(?:Get|Post|Put|Delete|Patch|All)\("),
    ("route", "php", rf"\bRoute::(?:{VERBS}|any|match|resource|apiResource)\("),
    ("route", "rb", rf"^\s*(?:{VERBS}|resources?)\s+[:'\"]"),
    ("route", "cs", r"\[Http(?:Get|Post|Put|Delete|Patch)\b|\.Map(?:Get|Post|Put|Delete|Patch)\("),
    ("route", "rs", rf"#\[(?:{VERBS})\(|\.route\(\s*\""),
    ("route", "proto", r"^\s*rpc\s+\w+"),
    ("tool", "py", r"^\s*@(?:[\w.]+\.)?(?:tool|resource|prompt)(?:\(|\s*$)"),
    ("tool", "js ts mjs cjs", r"\b(?:server|mcp)\.(?:registerTool|tool)\("),
    ("consumer", "java kt", r"@(?:Kafka|Rabbit|Sqs|Jms|Stream|PubSub)Listener\b"),
    ("consumer", "py js ts go", r"\bKafkaConsumer\(|\.basic_consume\(|\.subscribe\(\s*['\"\[]"),
    ("job", "java kt", r"@Scheduled\b"),
    ("job", "py", r"^\s*@(?:shared_task|(?:\w+\.)*(?:task|scheduled_job))\b"),
    ("job", "yaml yml", r"^\s*kind:\s*CronJob\b"),
    ("admin page", "py", r"\badmin\.site\.urls\b|\bdebug_toolbar\.urls\b"),
    ("admin page", "properties yaml yml",
     r"management\.endpoints?\.web|spring\.h2\.console\.enabled\s*[=:]\s*true"),
    ("admin page", "go", r"net/http/pprof"),
    ("admin page", "yaml yml", r"image:\s*\S*(?:mailhog|mailpit|phpmyadmin|adminer|pgadmin)"))]
CLASS = re.compile(r"\b(?:class|interface)\s+\w")

add_options = check.add_options_of_run


def is_design(run):
    """Tell whether there is no code or config, so that the threats come from the design."""
    return all(check.not_code_file(item, item) for item in run.files["files"])


def find_hits(run):
    """Return (source, path, line, kind) of each place in the code that looks like a way in.

    Lines that are only a comment do not count, nor do files that look like tests.
    """
    found = []
    for item in run.files["files"]:
        ending = item["path"].rsplit(".", 1)[-1].lower()
        fitting = [(kind, pattern) for kind, endings, pattern in PATTERNS if ending in endings]
        if (not fitting or not item["source"].startswith("code") or item["type"] == "document"
                or TESTS.search(item["path"])):
            continue
        content = run.sources.fetch(item, check.MAX_TEXT, check.read_listed)
        text = None if isinstance(content, str) else check.decode(content)
        if text is None:  # changed or unreadable: check --all says so
            continue
        lines = re.split(r"\r\n|\r|\n", text)
        lines = [line.replace(comments.BLANK, "") for line in comments.mask(lines, item["path"])]
        for at, line in enumerate(lines):
            for kind, pattern in fitting:
                if pattern.search(line) and not ("RequestMapping" in line and on_class(lines, at)):
                    found.append((item["source"], item["path"], at + 1, kind))
                    break
    return found


def on_class(lines, at):
    """Tell whether an annotation belongs to a class: then it is only the start of its paths."""
    for line in lines[at + 1:at + 12]:
        if CLASS.search(line):
            return True
        if "(" in line and not line.strip().startswith(("@", '"', "value", "path")):
            return False
    return False


def unlisted(data, hits):
    """Return the hits that no entry cites, and that are not said to be no way in.

    An entry counts for one hit in each file, so that several routes cannot hide in one entry.
    """
    places = collections.defaultdict(list)
    for source, path, line, _ in hits:
        places[source, path].append(line)
    listed = {(item["source"], item["path"], item["line"]) for item in data.get("not_entries", [])}
    for entry in data["entries"]:
        taken = set()
        for item in entry.get("evidence", []):
            key = item["source"], item["path"]
            first, last = item.get("start", 0), item.get("end", 0)
            own = [line for line in places[key] if first <= line <= last]
            if own and key not in taken:
                # The first that is not listed yet, so that two entries can cite the same lines.
                listed.add((*key, next((line for line in own if (*key, line) not in listed),
                                       own[0])))
                taken.add(key)
    return [hit for hit in hits if hit[:3] not in listed]


def problems(run):
    """Yield (record, rule, detail) for CK15: IDs, components, reasons, and missing evidence."""
    components, seen, names = model.known_ids(run.model, run.target)["components"], set(), {}
    design = is_design(run)
    if not run.entries["entries"] and is_blank(run.entries.get("none_because", "")):
        yield "entries", "CK15", "it is empty. Say in none_because why there is no way in"
    for index, entry in enumerate(run.entries["entries"]):
        where = f"entries[{index}] ({entry['id']})"
        if entry["id"] in seen:
            yield where, "CK15", "this id is used before"
        seen.add(entry["id"])
        name = entry["component"], " ".join(entry["name"].split()).casefold()
        if name in names:
            yield where, "CK15", f"it has the same name and component as {names[name]}"
        names.setdefault(name, entry["id"])
        if entry["component"] not in components:
            yield where, "CK15", f"component is not the id of a component in {model.MODEL}"
        if "not needed" in (entry["login"], entry["owner_check"]) and is_blank(
                entry.get("note", "")):
            yield where, "CK15", "say in note why no login or owner check is needed"
        if not entry.get("evidence"):
            yield where, "CK15", ("cite the section of the design" if design else
                                  "cite the line that declares it")
    for where, value, *_ in model.texts(run.entries):
        if is_blank(value):
            yield where, "CK15", "the text has no visible character"
    for where, problem in model.unsafe_texts(run.entries):
        yield where, "CK12", problem


def of_parts(run, parts):
    """Return {id: entry} of these parts."""
    owner = model.known_ids(run.model, run.target)["components"] if run.model else {}
    return {entry["id"]: entry for entry in (run.entries or {"entries": []})["entries"]
            if owner.get(entry["component"]) in parts}


def weaknesses(run):
    """Yield (id, field, value) for each check that an entry lacks and needs."""
    for entry in (run.entries or {"entries": []})["entries"]:
        for field, value in WEAK:
            if entry[field] == value:
                yield entry["id"], field, value


def lines_of(hits):
    """Return the hits as lines to print."""
    lines = [f"  {shown('/'.join((source, path)), 200)}, line {line}: {kind}"
             for source, path, line, kind in hits[:MAX_SHOWN]]
    return lines + ([f"  and {len(hits) - MAX_SHOWN} more. List these first, then run entries "
                     "again"] if len(hits) > MAX_SHOWN else [])


def run(options):
    """Return the places that entries.json does not have yet. Writes nothing."""
    with check.opened_run(options) as opened:
        hits = find_hits(opened)
        broken = [": ".join(problem[1:]) for problem in opened.problems if problem[0] == ENTRIES]
        if broken:
            raise Stop("\n  ".join([f"{ENTRIES} is not usable:", *broken[:check.MAX_SHOWN]]))
        left = unlisted(opened.entries or {"entries": []}, hits)
        found = list(problems(opened)) if opened.entries and opened.model else []
    lines = [f"{len(hits)} place(s) in the code look like a way in. {len(left)} of them are not in "
             f"{ENTRIES}."]
    if left:
        lines += ["Write one entry for each, which cites this line, or name it in not_entries with "
                  "the reason:", *lines_of(left)]
    if found:
        lines += [f"{len(found)} problem(s) in {ENTRIES}, at most {check.MAX_SHOWN} shown:",
                  *("  " + ": ".join(problem) for problem in found[:check.MAX_SHOWN])]
    lines.append("This search knows common frameworks only. Read the code for other ways in, such "
                 "as routes made by a loop, admin pages of a framework, and tools of agents.")
    return "\n".join(lines)
