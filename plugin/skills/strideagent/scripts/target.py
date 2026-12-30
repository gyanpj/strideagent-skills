"""Read target.json, which the AI tool writes and the user confirms, and check all of it."""
import hashlib
import itertools
import os
import re

from redact import cause, find_secrets, shown
from safefiles import (
    Changed,
    Stop,
    is_blank,
    load_schema,
    load_shared,
    parse_json,
    schema_problems,
)
from scan import DOCUMENTS

# Enough for 100 parts that are all connected, with evidence for each of the 4,950 pairs.
TARGET, MAX_BYTES = "target.json", 5 * 1024 * 1024
MAX_PROBLEMS = 20  # shown at once
SERVICES = {2: (1, 5), 3: (6, 50), 4: (20, 100)}  # fewest and most for each scope level
MAX_PART = 5  # services in one part
# Control characters, invisible ones, those that change the direction of text, and half characters.
# Written out, so that every language and version agrees on them.
HIDDEN = re.compile("[\0-\x1f\x7f-\x9f\xad\u061c\u180e\u200b-\u200f\u2028-\u202e\u2060-\u206f"
                    "\ud800-\udfff\ufeff\ufff9-\ufffb\U000e0000-\U000e007f]")
LINK = re.compile(r"://|\bwww\.|\bmailto:|\bjavascript:|\]\(", re.IGNORECASE)


def text_problems(value, where):
    """Yield problems of every text. No message repeats the text, because it may hold a secret."""
    if isinstance(value, (dict, list)):
        for key, item in value.items() if isinstance(value, dict) else enumerate(value):
            yield from text_problems(item, f"{where}.{key}")
    elif isinstance(value, str):
        if is_blank(value):
            yield where, "not blank", "the text has no visible character"
        if HIDDEN.search(value):
            yield where, "no control characters", "a line break, tab, or invisible character"
        if find_secrets(value):
            yield where, "no secrets", "the text looks like it holds a secret. Remove it"


def scope_problems(target):
    """Yield problems with the number of parts and services."""
    level, parts = target["level"], target["parts"]
    count, (fewest, most) = sum(len(part["services"]) for part in parts), SERVICES[level]
    if count > 100:
        yield "parts", "services", f"{count} services. Split a target above 100 services first"
    elif not fewest <= count <= most:
        yield "parts", "services", f"{count} services, but level {level} has {fewest} to {most}"
    whole = "cannot_break_down" in target
    if whole and level != 4:
        yield "cannot_break_down", "level 4", "only a level 4 target can have this"
    if (whole or level == 2) and len(parts) > 1:
        what = "level 2 target" if level == 2 else "target that cannot be broken down"
        yield "parts", "one part", f"a {what} is one part"
    for index, part in enumerate(parts):
        if len(part["services"]) > MAX_PART and not whole:
            yield f"parts.{index}", "services", f"a part has at most {MAX_PART} services"


def lines_problem(item):
    """Return what is wrong with the start and end line of an item that has one of them, or None."""
    if "start" not in item or not item["start"] <= item.get("end", 0):
        return "lines need a start, and an end that is not before it"
    return None


def evidence_problems(fact):
    """Yield (where, problem) for the evidence of a fact, besides what the schema says."""
    if fact["basis"] in ("documented", "inferred") and not fact["evidence"]:
        yield "", "a documented or inferred fact needs evidence"
    for index, item in enumerate(fact["evidence"]):
        if "start" in item or "end" in item:
            problem = lines_problem(item)
            if problem:
                yield f".evidence.{index}", problem
        elif "section" not in item or (item["source"].startswith("code") and os.path.splitext(
                item["path"])[1].lower() not in DOCUMENTS):
            yield f".evidence.{index}", ("it needs a start and end line, or for a document a "
                                         "section, which can name a page")


def record_problems(target):
    """Yield problems with IDs, references, pairs, and facts, which a schema cannot describe."""
    known = {"archetypes": [item["id"] for item in load_shared("archetypes")[0]["archetypes"]]}
    known["platforms"] = sorted({attack["platform"] for attack in load_shared("attacks")[0][
        "attacks"]} - {"Any"})
    parts, seen = {part["id"] for part in target["parts"]}, set()
    facts = [(name, target[name]) for name in ("level_reason", "cannot_break_down")
             if name in target]
    for field in ("parts", "data_types", "users", "connections"):
        for index, record in enumerate(target[field]):
            where = f"{field}.{index}"
            facts.append((where, record))
            ends = frozenset((record["from"], record["to"])) if field == "connections" else None
            if ends and (len(ends) < 2 or not ends <= parts):
                yield where, "two known parts", "it must connect two different parts"
            for key in [("pair of parts", ends) if ends else (f"ID in {field}", record["id"]),
                        *(("service", service) for service in record.get("services", []))]:
                if key in seen:
                    yield where, "no repeats", f"this {key[0]} is listed before"
                seen.add(key)
            for name, allowed in known.items():
                if not set(record.get(name, ())) <= set(allowed):
                    yield f"{where}.{name}", "allowed values", f"use only {', '.join(allowed)}"
    for where, fact in facts:
        for place, problem in evidence_problems(fact):
            yield where + place, "evidence", problem


def read_target(results):
    """Return the bytes of target.json in an open results folder."""
    try:
        with results.open_file(TARGET) as stream:
            return stream.read(MAX_BYTES + 1)
    except (OSError, Changed) as error:
        raise Stop(f"{TARGET} in the --out folder cannot be read: {cause(error)}") from None


def load_target(results):
    """Return the confirmed target in an open results folder, and the SHA-256 of its file."""
    raw = read_target(results)
    try:
        if len(raw) > MAX_BYTES:
            raise ValueError(f"it is larger than {MAX_BYTES:,} bytes")
        target = parse_json(raw)
    except (ValueError, RecursionError) as error:
        raise Stop(f"{TARGET} is not usable: {shown(error)}") from None
    for check in (schema_problems(target, load_schema("target")), itertools.chain(
            text_problems(target, "top level"), scope_problems(target), record_problems(target))):
        problems = list(itertools.islice(check, MAX_PROBLEMS))
        if problems:
            raise Stop("\n  ".join([f"{TARGET} breaks rules. At most {MAX_PROBLEMS} are shown:",
                                    *map(": ".join, problems)]))
    if not target.get("cannot_break_down", {"confirmed_by_user": True})["confirmed_by_user"]:
        raise Stop(f"{TARGET} is not confirmed. Show the user why the target cannot be broken "
                   "down, and that its threat model will only be high-level. Set confirmed_by_user "
                   "in cannot_break_down to true only after the user agrees")
    if not target["confirmed_by_user"]:
        raise Stop(f"{TARGET} is not confirmed. Show the user the scope, archetypes, data types "
                   "and their kinds, and users. Set confirmed_by_user to true only after the user "
                   "agrees")
    return target, hashlib.sha256(raw).hexdigest()
