"""The review command: which answers and threats still need a second look, in small batches.

audit.json holds the second look at the answers, and review.json that at the threats. Each record
names a code that stands for what was looked at, so that a change afterwards asks for a new look.
"""
import collections
import hashlib
import json

import check
import cvss
import model
import render
from redact import shown
from safefiles import Stop, is_blank

NAME, HELP = "review", "show the next answers or threats that need a second look"
AUDIT, REVIEW = "audit.json", "review.json"
BATCH = {"answers": 15, "threats": 10}  # small, so that the context of the AI tool stays small
MAX_ALIKE, MAX_REPEATS = 5, 20


def add_options(parser):
    check.add_options_of_run(parser)
    which = parser.add_mutually_exclusive_group(required=True)
    which.add_argument("--answers", action="store_true", help="audit the answers of answers.json")
    which.add_argument("--threats", action="store_true", help="try to disprove the threats")


def code_of(*values):
    """Return the code that stands for what was looked at."""
    return hashlib.sha256(json.dumps(values, sort_keys=True).encode()).hexdigest()[:12]


def context(run, items, everything=False):
    """Return the SHA-256 of the files that these citations name, or of the whole scan.

    So a look counts only for the code that it was made on, also where the quote is the same.
    """
    listed = run.sources.listed
    names = {(item["source"], item["path"]) for item in items}
    if everything or not names:
        if not hasattr(run, "scan_code"):
            run.scan_code = code_of(sorted((*name, record.get("sha256", ""))
                                           for name, record in listed.items()))
        return run.scan_code
    return sorted((*name, listed.get(name, {}).get("sha256", "")) for name in names)


def answer_code(run, entry):
    """Return the code of an answer. Without evidence, it stands for all that was scanned."""
    return code_of(entry, context(run, entry.get("evidence", [])))


def given_answers(run):
    return [entry for entry in (run.answers or {"answers": []})["answers"] if "answer" in entry]


def audited(run):
    """Return {question: record of audit.json} for the answers that did not change since."""
    codes = {entry["question"]: answer_code(run, entry) for entry in given_answers(run)}
    return {item["question"]: item for item in (run.audit or {"answers": []})["answers"]
            if codes.get(item["question"]) == item["code"]}


def open_answers(run):
    """Return the answers without a valid audit: those that change a score first."""
    done, places = audited(run), {item["id"]: at for at, item in enumerate(run.questions)}
    scoring = {item["id"] for item in run.scoring} | {"CORE-11"}
    return sorted((entry for entry in given_answers(run) if entry["question"] not in done),
                  key=lambda entry: (entry["question"] not in scoring,
                                     places.get(entry["question"], len(places))))


def threat_code(run, data, threat):
    """Return the code of a threat, with its results, cited files, component, and entries."""
    results = [result for result in data["results"]
               if threat["key"] in result.get("threat_keys", [])]
    cited = [item for record in (threat, *results) for item in record.get("evidence", [])]
    about = [item for item in (run.model or {}).get("components", [])
             if item["id"] == threat["component"]]
    about += [item for item in (run.entries or {"entries": []})["entries"]
              if item["id"] in threat.get("entries", [])]
    return code_of(threat, results, context(run, cited) if cited else [], about)


def drop_code(run, code):
    """Return the code to drop a threat. It stands for the whole scan: any change can revive it."""
    return code_of(code, context(run, [], everything=True))


def reviewed(run, number, data):
    """Return {key: record of review.json} for the threats of a group that did not change since.

    A repeat can also be in the covers of its main threat. Then it has the same verdict, unless
    that is drop: what disproves one place may not disprove another.
    """
    codes = {threat["key"]: threat_code(run, data, threat) for threat in data["threats"]}
    mains = {threat["key"]: main_of(threat, None) for threat in data["threats"]}
    found, covered = {}, {}
    for item in (run.review or {"threats": []})["threats"]:
        drop, code = item["verdict"] == "drop", codes.get(item["key"])
        if item["group"] == number and code and item["code"] == (
                drop_code(run, code) if drop else code):
            found[item["key"]] = item
        if drop or item["verdict"] == "lower" or not any(
                one["group"] == number for one in item.get("covers", [])):
            continue
        if item["group"] == number:
            main_code = code
        else:
            other = check.read_group(run, item["group"])
            main_code = next((threat_code(run, other, threat) for threat in (other or {}).get(
                "threats", []) if threat["key"] == item["key"]), None)
        if item["code"] != main_code:
            continue
        for one in item["covers"]:
            if one["group"] == number and codes.get(one["key"]) == one["code"] and (
                    mains[one["key"]] == (item["group"], item["key"])):
                covered[one["key"]] = {"verdict": item["verdict"], "reason": item["reason"],
                                       "covered": True}
    return {**covered, **found}


def base_score(threat):
    try:
        return cvss.score(cvss.parse(threat["base_vector"]))[0]
    except ValueError:
        return 0


def effective_score(base, affected):
    metrics, *_ = cvss.with_requirement(cvss.parse(base), affected)
    return cvss.score(metrics)[0]


def main_of(threat, record):
    """Return (group, key) of the main threat that this one repeats, or None."""
    main = (record or {}).get("same_fix_as") or threat.get("same_weakness_as")
    return (main["group"], main["key"]) if main else None


def all_threats(run):
    """Return {(group, key): (threat, code, valid record or None)} of all usable findings."""
    found = {}
    for number in range(1, len(run.groups) + 1):
        data = check.read_group(run, number)
        if data:
            records = reviewed(run, number, data)
            for threat in data["threats"]:
                found[number, threat["key"]] = (threat, threat_code(run, data, threat),
                                                records.get(threat["key"]))
    return found


def says_more(found, place):
    """Return whether a threat needs a record of its own, and not only that of its main threat."""
    threat, _, record = found[place]
    main = found.get(main_of(threat, record))
    return not main or (main[2] or {}).get("verdict") in ("drop", "lower") or (
        base_score(threat) > base_score(main[0])) or (
            threat["status"] == "confirmed" != main[0]["status"])


STATUSES = ("design-level", "needs confirmation", "confirmed")
TEMPORARY = ("Informational", "Low")


def kind_of(threat):
    """Return the kind of one finding: the second look counts first, then its status."""
    if threat.get("hardening"):
        return "hardening gap"
    return {"hardening": "hardening gap", "question": "to confirm"}.get(threat["verdict"], (
        "to confirm" if threat["status"] == "needs confirmation" else "threat"))


def assessment(threats, attacks, kinds):
    """Choose the representative and effective severity once for report and review."""
    names = {name for threat in threats for name in threat["data_types"]}
    affected = [kinds.get(name, "unknown") for name in names]
    if any(not threat["data_types"] for threat in threats):
        affected.append("unknown")  # so that merging never lowers a score

    def scored(threat):
        if kind_of(threat) == "hardening gap":
            return 0, {}, False
        metrics, assumed, _ = cvss.with_requirement(cvss.parse(threat["base_vector"]), affected)
        return cvss.score(metrics)[0], metrics, assumed

    best = max(range(len(threats)), key=lambda at: (
        -render.KINDS.index(kind_of(threats[at])), scored(threats[at])[0],
        STATUSES.index(threats[at]["status"])))

    def level_of(named, value):
        severities = [attack.get("severity", {}) for attack in named]
        if all("level" in severity for severity in severities):
            return max((item["level"] for item in severities), key=TEMPORARY.index), True
        return cvss.rating(value), False

    value, metrics, assumed = scored(threats[best])
    level, temporary = level_of(attacks, value)
    if kind_of(threats[best]) == "hardening gap":
        level, temporary = "Informational", False
    return best, value, metrics, assumed, level, temporary


def open_threats(run, found):
    """Group before scoring. Keep every outstanding location of a qualifying threat."""
    groups = collections.defaultdict(list)
    kinds = {item["id"]: item["kind"] for item in run.target["data_types"]}
    catalog = {item["id"]: item for _, attacks in run.groups for item in attacks}
    for place, (threat, _, record) in found.items():
        if (record or {}).get("verdict") == "drop":
            continue
        main = main_of(threat, record) or place
        if main in found and (found[main][2] or {}).get("verdict") == "drop":
            main = place  # a dropped record cannot stand for a surviving repeat
        groups[main].append(place)
    left = []
    for members in groups.values():
        views, ids, pending = [], set(), []
        for place in members:
            threat, _, record = found[place]
            if not record or record.get("covered") and says_more(found, place):
                pending.append(place)
            record = record or {}
            views.append({**threat, "verdict": record.get("verdict"),
                           "base_vector": record.get("base_vector", threat["base_vector"])})
            ids.update(threat["attack_ids"])
        if not pending:
            continue
        try:
            attacks = [catalog.get(name, {}) for name in ids]
            best, score, _, _, level, _ = assessment(views, attacks, kinds)
        except ValueError:
            continue  # CK11 reports invalid vectors before a report can be written
        if level in ("Critical", "High") and kind_of(views[best]) == "threat":
            left.append((-score, pending))
    return [pending for _, pending in sorted(left)]


def alike(found, place):
    """Return the threats that the same fix may close: on the same entry, gap, or with its words."""
    def words(threat):
        text = f"{threat['title']} {threat['mitigation']}".casefold().split()
        return {word.strip(".,;:()") for word in text if len(word) > 4}

    threat, result = found[place][0], []
    own, entries = words(threat), set(threat.get("entries", []))
    gaps = {model.gap_key(gap) for gap in threat["gaps"]}
    for other, (item, _, record) in found.items():
        if other == place or main_of(item, record) or item.get("hardening"):
            continue
        if (record or {}).get("verdict") in ("hardening", "drop"):
            continue
        theirs = words(item)
        same = len(own & theirs) / max(1, len(own | theirs))
        if same >= 0.4 or entries & set(item.get("entries", [])) and (
                same >= 0.15) or gaps & {model.gap_key(gap) for gap in item["gaps"]}:
            result.append((-same, other))
    return [other for _, other in sorted(result)[:MAX_ALIKE]]


def problems(run):
    """Yield (file, record, rule, detail) for CK17 and CK18."""
    seen = set()
    known = {entry["question"] for entry in given_answers(run)}
    for index, item in enumerate((run.audit or {"answers": []})["answers"]):
        if (item["question"], item["code"]) in seen:
            yield AUDIT, f"answers[{index}]", "CK17", "this question is audited before"
        seen.add((item["question"], item["code"]))  # with another code, it is of an old answer
        if item["question"] not in known:
            yield AUDIT, f"answers[{index}]", "CK17", f"{model.ANSWERS} has no such answer"
    for name, data in ((AUDIT, run.audit), (REVIEW, run.review)):
        for where, value, *_ in model.texts(data or {}):
            if is_blank(value):
                yield name, where, "CK17" if name == AUDIT else "CK18", "the text is blank"
        for where, problem in model.unsafe_texts(data or {}):
            yield name, where, "CK12", problem
    if not run.review:
        return
    found, seen = all_threats(run), set()
    records = run.review["threats"]
    verdicts = iter(check.check_all([item for record in records
                                     for item in record.get("evidence", [])], run.sources))
    for index, record in enumerate(records):
        where, place = f"threats[{index}]", (record["group"], record["key"])
        own = [next(verdicts) for _ in record.get("evidence", [])]
        if (place, record["code"]) in seen:
            yield REVIEW, where, "CK18", "this threat is in the list before"
        seen.add((place, record["code"]))
        if place in found and record["code"] == (
                found[place][1] if record["verdict"] == "drop" else
                drop_code(run, found[place][1])):
            yield REVIEW, where, "CK18", ("a dropped threat needs the code that review prints for "
                                          "a drop, and any other verdict needs the first one")
        if place not in found or found[place][2] is not record:
            continue  # of an earlier version of the threat: it needs a new look, and counts as open
        for at, (problem, _) in enumerate(own):
            if problem:
                yield REVIEW, where, problem[0], f"evidence[{at}]: {problem[1]}"
        if record["verdict"] == "drop" and all(problem or weak for problem, weak in own):
            yield REVIEW, where, "CK18", ("a dropped threat needs evidence that disproves it, from "
                                          + ("the design" if run.sources.design else
                                             "code or config, not only comments"))
        if record["verdict"] == "lower":
            if record.get("covers"):
                yield REVIEW, where, "CK18", "lower needs a corrected vector at each place"
            vector = record.get("base_vector", "")
            threat = found[place][0]
            kinds = {item["id"]: item["kind"] for item in run.target["data_types"]}
            affected = [kinds.get(name, "unknown") for name in threat["data_types"]]

            if check.vector_problem(vector) or check.vector_problem(threat["base_vector"]) or (
                    effective_score(vector, affected) >= effective_score(
                        threat["base_vector"], affected)):
                yield REVIEW, where, "CK18", "lower needs a valid base_vector with a lower score"
        elif "base_vector" in record:
            yield REVIEW, where, "CK18", "only lower can change the base_vector"
        main = record.get("same_fix_as")
        if main:
            target = main["group"], main["key"]
            if target == place or target not in found:
                yield REVIEW, where, "CK18", "same_fix_as names no other threat"
            elif main_of(found[target][0], found[target][2]):
                yield REVIEW, where, "CK18", "same_fix_as names a repeat. Name the main threat"
            elif record["verdict"] == "drop":
                yield REVIEW, where, "CK18", "a dropped threat cannot have same_fix_as"
    # A main threat that turned into a repeat would leave its own repeats without one.
    for place, (threat, _, record) in found.items():
        main = main_of(threat, record)
        if main in found and main_of(found[main][0], found[main][2]):
            yield REVIEW, f"group {place[0]}, key {place[1]}", "CK18", (
                "its main threat is a repeat itself. Name in same_fix_as the last main threat")


def show_answers(run):
    left = open_answers(run)
    if not left:
        return (f"Every answer has an audit in {AUDIT}. "
                + "Go on with next.")
    now = left[:BATCH["answers"]]
    lines = [f"{len(left)} answer(s) need an audit. These are the next {len(now)}. Read only them "
             f"in {model.ANSWERS}, and the lines that they cite, and add one record for each to "
             f"{AUDIT}:"]
    for entry in now:
        doubts = run.doubts.get(entry["question"], [])
        places = ", ".join(shown(f"{item['source']}/{item['path']}", 200)
                           for item in entry.get("evidence", [])) or "no evidence"
        lines.append(f"  {entry['question']}, code {answer_code(run, entry)}: {entry['basis']}, "
                     f"{places}"
                     + "".join(f". The script says: {doubt}" for doubt in doubts[:3]))
    return "\n".join([*lines, "Then run this again, until none is left. Any session can go on."])


def show_threats(run):
    found = all_threats(run)
    groups = open_threats(run, found)
    left = [place for group in groups for place in group]
    if not left:
        return (f"Every Critical or High threat has a second look in {REVIEW}. "
                "Run check --all, then report.")
    # A repeat is shown with its main threat, so that one look can cover both.
    repeats = collections.defaultdict(list)
    for place in left:
        if not says_more(found, place):
            repeats[main_of(*found[place][::2])].append(place)
    waiting = set(left)
    now = [place for group in groups[:BATCH["threats"]] for place in group
           if says_more(found, place)][:BATCH["threats"]]
    done = [] if now else [main for main in repeats if main not in waiting][:BATCH["threats"]]
    lines = [f"{len(groups)} threat(s) need a second look. These are the next {len(now or done)}. "
             "Search for a control that stops each case. Record where you looked. Add "
             f"one record for each to {REVIEW}:"]
    for place in now or done:
        threat, code, _ = found[place]
        lines.append(f"  group {place[0]}, key {place[1]}, code {code}, to drop it "
                     f"{drop_code(run, code)}: {shown(threat['title'], 120)}"
                     + ("" if now else ". It has a record already: only add to its covers"))
        more = repeats[place]
        lines += [f"    look also at this repeat, and add it to covers if the same holds there: "
                  f"group {number}, key {key}, code {found[number, key][1]}, component "
                  f"{found[number, key][0]['component']}" for number, key in more[:MAX_REPEATS]]
        if len(more) > MAX_REPEATS:
            lines.append(f"    and {len(more) - MAX_REPEATS} more repeats, in a later batch")
        lines += [f"    may need the same fix as group {number}, key {key}"
                  for number, key in alike(found, place)]
    return "\n".join([*lines, "Then run this again, until none is left. Any session can go on."])


def run(options):
    """Return the next batch. Writes nothing."""
    with check.opened_run(options) as opened:
        broken = [": ".join(problem) for problem in opened.problems
                  if problem[0] in (AUDIT, REVIEW, model.MODEL, model.ANSWERS)]
        if not broken:
            check.check_outside_findings(opened, lambda *_: None)
            broken = [": ".join(problem) for problem in problems(opened)]
        if broken:
            raise Stop("\n  ".join([f"First fix these {len(broken)} problem(s), at most "
                                    f"{check.MAX_SHOWN} shown:", *broken[:check.MAX_SHOWN]]))
        return show_answers(opened) if options.answers else show_threats(opened)


def counts(run, found=None):
    """Return how many answers and threats still need a second look."""
    return collections.Counter(answers=len(open_answers(run)),
                               threats=len(open_threats(run, found or all_threats(run))))
