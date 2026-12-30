"""The report command: check everything, then write results.json, report.html, and threats.csv."""
import collections
import contextlib
import json
import os
import re

import check
import checklist
import cvss
import model
import render
from redact import shown
from safefiles import (
    Stop,
    is_blank,
    load_schema,
    load_shared,
    parse_json,
    schema_problems,
)
from scan import add_sources, encode

NAME, HELP = "report", ("run all checks, and write results.json with scores, IDs, and labels, "
                        "report.html, and threats.csv")
VERSION = "0.1.0"  # as in plugin.json
MAX_SKIPPED = 200  # skipped files that are listed. All are counted
OUTPUT, MAX_RESULTS = "results.json", 64 * 1024 * 1024
DRAFT = "model.html"  # the diagrams before any attack is checked
TEXTS = ("attacker", "title", "description", "impact", "mitigation", "stride", "status",
         "confidence", "affected", "fix_owner")
STATUSES = ("design-level", "needs confirmation", "confirmed")  # the weakest first
LEVELS = render.LEVELS
TEMPORARY = ("Informational", "Low")  # the lowest first
TOO_LARGE = f"{OUTPUT} would be larger than {MAX_RESULTS:,} bytes, so it was not written"


def add_options(parser):
    add_sources(parser)
    parser.add_argument("--out", required=True, metavar="DIR", help="results folder")
    parser.add_argument("--diagrams", action="store_true",
                        help=f"only check model.json, and draw it in {DRAFT} for the user to check")


def compared(items, sources):
    """Return checked evidence, each with whether its quote was compared."""
    return [{**item, "compared": check.is_compared(sources.listed[item["source"], item["path"]])}
            for item in items]


def proof(results, sources):
    """Return the evidence of these attack results, without repeats."""
    found = {}
    for result in results:
        for item in compared(result.get("evidence", []), sources):
            entry = {"attack_id": result["attack_id"], **item}
            found[json.dumps(entry, sort_keys=True)] = entry
    return list(found.values())


class Findings:
    """What is kept of each group, so that the groups are not all in memory."""

    def __init__(self, run):
        self.sources, self.parts = run.sources, model.known_ids(run.model, run.target)["components"]
        # By (part, first attack in checklist order, component, key): threats with other keys are
        # never one, because the AI tool has said that they are two.
        self.threats, self.size = {}, 0
        self.places, self.repeats = {}, []  # (group, key) of each main threat, and the repeats
        self.counts = collections.defaultdict(collections.Counter)  # by domain, then result
        self.why = collections.defaultdict(set)  # by domain: why its attacks do not apply
        self.informational, self.others = [], {}  # others: results that are equal are one record

    def grow(self, item):
        self.size += len(json.dumps(item))  # so that memory stays bounded
        if self.size > MAX_RESULTS:
            raise Stop(TOO_LARGE)

    def other(self, part, attack_ids, record):
        """Keep results that are no threats and not informational."""
        key = json.dumps([part, record], sort_keys=True)
        entry = self.others.get(key)
        if not entry:
            entry = self.others[key] = {"part": part, **record, "attack_ids": []}
            self.grow(entry)
        entry["attack_ids"] += attack_ids
        self.grow(attack_ids)

    def keep(self, number, names, attacks, data):
        part, domain = "+".join(names), attacks[0]["domain"]
        counts, places = self.counts[domain], {item["id"]: at for at, item in enumerate(attacks)}
        if data is None:
            counts["not assessed"] += len(attacks)
            self.other(part, list(places), {"result": "not assessed",
                                            "reason": "This group has no findings yet"})
            return
        results = sorted(data["results"], key=lambda result: places[result["attack_id"]])
        for result in results:
            kind, name = result["result"], result["attack_id"]
            counts[kind] += 1
            if kind == "not applicable":
                self.why[domain].add(result["reason"])
            record = {field: result[field] for field in ("conditions", "searched", "reason")
                      if field in result}
            if "evidence" in result:
                record["evidence"] = proof([result], self.sources)
            if kind == "informational":
                item = {"part": part, "attack_id": name, "title": attacks[places[name]]["attack"],
                        "owner": result["owner"], "assumption": result["assumption"], **record}
                self.grow(item)
                self.informational.append(item)
            elif kind != "threat":
                self.other(part, [name], {"result": kind, **record})
        for threat in data["threats"]:
            own = [result for result in results if threat["key"] in result.get("threat_keys", [])]
            ids = sorted(threat["attack_ids"], key=places.get)
            view = {**{field: threat[field] for field in TEXTS}, "vector": threat["base_vector"],
                    **{name: threat[name] for name in ("other_party_action",) if name in threat},
                    "reasons": sorted({result["reason"] for result in own
                                       if not is_blank(result.get("reason", ""))}),
                    "attack_ids": ids, "evidence": proof(own, self.sources),
                    **{field: sorted({text for result in own for text in result.get(field, [])})
                       for field in ("searched", "conditions")}}
            self.grow(view)
            one = threat, view, {name: attacks[places[name]] for name in ids}
            if "same_weakness_as" in threat:
                self.repeats.append(one)
                continue
            match = (self.parts[threat["component"]], ids[0], threat["component"], threat["key"])
            self.places[number, threat["key"]] = match
            entry = self.threats.setdefault(match, {
                "order": (number, places[ids[0]], *match[2:]), "found": []})
            entry["found"].append(one)

    def add_repeats(self):
        """Put each repeat into its main threat. The check has seen that the main one is there."""
        for one in self.repeats:
            main = one[0]["same_weakness_as"]
            match = self.places.get((main["group"], main["key"]))
            if not match:  # never leave a threat out
                raise Stop("a findings file changed during this run. Run this again")
            self.threats[match]["found"].append(one)


def merged(match, entry, kinds, harmful):
    """Return the one threat of all findings that are the same, without its ID.

    Its texts, status, confidence, and vector are those of one finding, so that nothing is stronger
    than its own evidence. The others are in also_found.
    """
    part, _, component, key = match
    found = [(threat, view) for threat, view, _ in entry["found"]]
    own = [list(named.values()) for *_, named in entry["found"]]
    listed = {name: attack for *_, own in entry["found"] for name, attack in own.items()}
    attacks = sorted(listed.values(), key=checklist.order)
    joined = {field: sorted({value for threat, _ in found for value in threat[field]})
              for field in ("flows", "boundaries", "data_types")}
    affected = [kinds[name] for name in joined["data_types"]]
    if any(not threat["data_types"] for threat, _ in found):
        affected.append("unknown")  # so that merging never lowers a score

    def scored(threat):
        metrics, assumed, _ = cvss.with_requirement(cvss.parse(threat["base_vector"]), affected)
        return cvss.score(metrics)[0], metrics, assumed

    best = max(range(len(found)), key=lambda at: (scored(found[at][0])[0],
                                                  STATUSES.index(found[at][0]["status"])))
    def level_of(named, value):
        severities = [attack.get("severity", {}) for attack in named]
        if all("level" in severity for severity in severities):
            return max((item["level"] for item in severities), key=TEMPORARY.index), True
        return cvss.rating(value), False

    value, metrics, assumed = scored(found[best][0])
    level, temporary = level_of(attacks, value)
    rating = cvss.rating(value)
    others = [{**view, "component": threat["component"], "score": scored(threat)[0],
               "level": level_of(own[at], scored(threat)[0])[0]}
              for at, (threat, view) in enumerate(found) if at != best]
    return {
        "key": key, "first_attack": match[1], "part": part, "main_component": component,
        "component": found[best][0]["component"], **found[best][1],
        "attack_ids": [attack["id"] for attack in attacks], **joined,
        "gaps": [{field: which, "gap": kind}
                 for field, which, kind in sorted({model.gap_key(gap) for threat, _ in found
                                                   for gap in threat["gaps"]}, key=str)],
        "level": level, "temporary_level": temporary, "score": value, "rating": rating,
        "vector": cvss.join(metrics), "metric_groups": cvss.groups(metrics), "cr_assumed": assumed,
        "people_can_be_harmed": bool(harmful.intersection(listed)),
        "needs_safety_review": any(threat.get("needs_safety_review", False) for threat, _ in found),
        "also_found": others}


def load_previous(raw, code):
    """Return (earlier data, the threats of earlier runs as dicts, last number used)."""
    if raw is None:
        return None, [], 0
    try:
        if len(raw) > MAX_RESULTS:
            raise ValueError("it is too large")
        data, known = parse_json(raw), []
        problem = next(schema_problems(data, load_schema("results")), None)
        if problem:
            raise ValueError(": ".join(problem))
        last = data["last_threat_number"]
        for item, active in [*((item, True) for item in data["threats"]),
                             *((item, False) for item in data["retired"])]:
            number = re.fullmatch(f"{code}-([1-9][0-9]{{0,8}})", item["id"])
            if not number or int(number[1]) > last:
                raise ValueError("a threat has a wrong id, or one of another target code")
            # Without first_attack, as in an earlier version, any attack can be it.
            attacks = item["attack_ids"] if active else [item["attack_id"]]
            if "first_attack" in item and attacks:
                attacks = [item["first_attack"]]
            known.append({"id": item["id"], "part": item["part"], "key": item.get("key"),
                          "component": item.get("main_component", item["component"]),
                          "attacks": attacks,
                          "attack_id": attacks[0], "active": active})
        if last >= 10**8 or len({item["id"] for item in known}) < len(known):
            raise ValueError("its threat IDs or last number are wrong")
    except (ValueError, LookupError, RecursionError) as error:
        raise Stop(f"the earlier {OUTPUT} is not usable: {shown(error)}. It was kept, so that no "
                   "threat ID is used again. Repair it, or move it away") from None
    return data, known, last


def number_threats(found, known, last, code):
    """Return the ID of each threat of found, and the last number used.

    found lists (part, first attack, component, key), in the order of new numbers, and known is as
    load_previous() returns it. A threat keeps its ID, also a retired one, if all four are as
    before. With another key it is the same threat only if exactly one new threat and one threat of
    the last run are left with the other three. No ID is given to two threats.
    """
    names, places = {}, collections.defaultdict(list)
    for item in known:  # those of the last run come first
        places[item["part"], item["component"]].append(item)

    def take(match, keyed):  # those whose first attack it is come first
        part, attack, component, key = match
        used = set(names.values())
        return [item for item in sorted(places[part, component],
                                        key=lambda item: item["attacks"][0] != attack)
                if item["id"] not in used and attack in item["attacks"]
                and (item["key"] == key if keyed else item["active"])]

    for match in found:
        same = take(match, True)
        if same:
            names[match] = same[0]["id"]
    left = {match: take(match, False) for match in found if match not in names}
    new = collections.Counter(match[:3] for match in left)
    for match in found:
        if match in names:
            continue
        if new[match[:3]] == 1 and len(left[match]) == 1 and take(match, False):
            names[match] = left[match][0]["id"]
        else:
            last += 1
            names[match] = f"{code}-{last}"
    return names, last


def domain_records(findings, threats, attacks):
    """Return the result of each of the 16 domains."""
    names = load_schema("attacks")["properties"]["attacks"]["items"]["properties"]["domain"]["enum"]
    for name in names:
        counts, reason = findings.counts.get(name, {}), ""
        if counts.get("threat"):
            result = "finding"
        elif counts.get("not assessed"):
            result = "not assessed"
        elif counts.get("mitigated"):
            result = "mitigated"
        elif counts.get("informational"):
            result = "not assessed"
            reason = "Nobody has verified the control of the other party"
        else:
            result = "not applicable"
            reasons = sorted(findings.why.get(name, ()))
            if len(reasons) > 1:
                reason = (f"None of its {counts['not applicable']} attacks applies. The reason "
                          "for each is in the other results")
            else:
                reason = reasons[0] if reasons else ("No attack of the catalog fits the "
                                                     "archetypes and platforms of this target")
        yield {"domain": name, "result": result, "reason": reason,
               "attacks": {kind: counts.get(kind, 0) for kind in (
                   "threat", "mitigated", "informational", "not applicable", "not assessed")},
               "threats": [threat["id"] for threat in threats
                           if any(attacks[one]["domain"] == name for one in threat["attack_ids"])]}


def counted(number, word):
    return f"{number} {word}" + ("" if number == 1 else "s")


def label_reasons(run, findings, waiting, changed):
    """Yield why the report is Partial or Preliminary, as (label, reason)."""
    missed = sum(counts["not assessed"] for counts in findings.counts.values())
    if missed:
        yield "Partial", f"Not checked: {counted(missed, 'attack')}"
    if waiting:  # a reader does not know what a group is, so name the domain and the part
        names = list(dict.fromkeys(
            f"{attacks[0]['domain'].split('. ', 1)[1]} for part {' and '.join(parts)}"
            for parts, attacks in (run.groups[number - 1] for number in waiting)))
        more = f"; and {len(names) - 10} more" if len(names) > 10 else ""
        yield "Partial", f"No results yet for: {'; '.join(names[:10])}{more}"
    files = run.files["files"]
    if all(check.not_code_file(item, item) for item in files):
        yield "Preliminary", "there is no code"
    if not any(item["source"].startswith("docs") for item in files):
        yield "Preliminary", "there are no documents"
    for name in run.model.get("missing_artifacts", []):
        yield "Preliminary", f"missing: {name}"
    if run.model.get("diagrams_approved") != model.approval(run.model):
        yield "Preliminary", "the user has not approved the diagrams of this system model"
    unread = [item["pictures"] for item in files if "pictures" in item
              and f"{item['source']}/{item['path']}" not in run.model.get("pictures_checked", [])]
    if unread:
        yield "Preliminary", (f"{sum(unread)} picture(s) in {len(unread)} document(s) were not "
                              "read, or not recorded as looked at")
    if changed == [check.TOO_MANY]:
        yield "Preliminary", check.TOO_MANY
    elif changed:  # the names are printed by check --all and next
        files = counted(len(changed), "file")
        yield "Preliminary", f"{files} new, missing, or changed since the scan, and not looked at"


def question_records(run, scored):
    """Return each question of the target with its answer, or what is assumed without one.

    The questions about severity apply as soon as there is a threat, asked or not.
    """
    given = {entry["question"]: entry for entry in (run.answers or {}).get("answers", [])}
    asked = run.questions
    if scored:
        for item in run.scoring:
            if "dropped" in given.get(item["id"], {}):
                del given[item["id"]]
        asked = asked + [item for item in run.scoring if item not in asked]
    for item in asked:
        entry = given.get(item["id"], {})
        if "answer" in entry and model.says(entry, model.NOBODY_KNOWS):
            entry = {}  # the question is open, and the worse case is assumed
        state = ("answered" if "answer" in entry else "dropped" if "dropped" in entry
                 else "unanswered")
        text = entry.get("answer") or entry.get("dropped") or item["if_nobody_knows"]
        yield {"id": item["id"], "question": item["question"], "state": state, "text": text,
               "must_be_answered": item.get("must_be_answered", False),
               **({"basis": entry["basis"]} if "basis" in entry else {}),
               **({"evidence": compared(entry["evidence"], run.sources)}
                  if entry.get("evidence") else {})}


def assumptions(target, threats, questions):
    """Return all that is assumed or not known, and how many of them, the first, matter most."""
    facts = [("the scope level", target["level_reason"])]
    if "cannot_break_down" in target:
        facts.append(("that the target cannot be broken down", target["cannot_break_down"]))
    facts += [(f"{what} {item.get('id') or item['from'] + ' to ' + item['to']}", item)
              for field, what in (("parts", "part"), ("data_types", "data type"),
                                  ("users", "user"), ("connections", "connection"))
              for item in target[field]]
    main = [f"{name} is assumed" for name, item in facts if item["basis"] == "assumed"]
    main += [f"the kind of data type {item['id']} is unknown, so it counts as the most sensitive"
             for item in target["data_types"] if item["kind"] == "unknown"]
    rest = [f"{item['id']}: not all data affected is known, so it is scored as if keeping it "
            "secret matters most" for item in threats if item["cr_assumed"]]
    early = {item["id"] for item in load_shared("questions")[0]["questions"]
             if item["needed_before_start"]}
    for item in questions:
        question = f"{item['id']}: {item['question']}"
        if item["state"] == "unanswered":
            (main if item["id"] in early else rest).append(
                f"{question} If nobody knows: {item['text']}")
        elif item.get("basis") == "assumed":
            main.append(f"{question} Assumed answer: {item['text']}")
    return main + rest, len(main)


def model_evidence(run):
    """Return the checked evidence of the components and flows of the model."""
    for field, name, key in (("components", "component", "id"), ("flows", "flow", "number")):
        for record in run.model[field]:
            for item in compared(record.get("evidence", []), run.sources):
                yield {name: record[key], **item}


def scope_of(run):
    """Return what the threat model is about, with the basis of each fact of target.json."""
    target = run.target
    fields = {"parts": ("id", "name", "archetypes", "platforms", "services", "basis"),
              "data_types": ("id", "name", "kind", "basis"), "users": ("id", "name", "basis"),
              "connections": ("from", "to", "basis")}
    return {**{name: target[name] for name in ("name", "code", "level", "point_of_view")},
            **{name: {field: target[name][field] for field in ("text", "basis")}
               for name in ("level_reason", "cannot_break_down") if name in target},
            "high_level": "cannot_break_down" in target, "sources": run.files["sources"],
            **{field: [{name: item[name] for name in names} for item in target[field]]
               for field, names in fields.items()}}


def skipped_files(files):
    """Return the skipped files with their reasons, the most telling ones first."""
    last = {"binary": 1, "skipped-folder": 2, "skipped-name": 2}
    ordered = sorted(files["skipped"], key=lambda item: (
        last.get(item["reason"], 0), item["source"], item["path"]))
    reasons = collections.Counter(item["reason"] for item in ordered)
    return {"total": len(ordered),
            "reasons": [{"reason": name, "count": reasons[name]} for name in sorted(reasons)],
            "listed": [{name: item[name] for name in (
                "source", "path", "reason", "folder", "path_changed") if name in item}
                for item in ordered[:MAX_SKIPPED]]}


def plain_model(data):
    """Return the system model without its evidence, which is listed on its own."""
    return {**data, **{field: [{name: value for name, value in item.items() if name != "evidence"}
                               for item in data[field]] for field in ("components", "flows")}}


def build(run, findings, waiting, known, last, changed):
    """Return the data of results.json."""
    target = run.target
    attacks = {item["id"]: item for _, group in run.groups for item in group}
    kinds = {item["id"]: item["kind"] for item in target["data_types"]}
    harmful = check.harmful_attacks(attacks.values(), target)
    findings.add_repeats()
    ordered = sorted(findings.threats.items(), key=lambda item: item[1]["order"])
    names, last = number_threats([match for match, _ in ordered], known, last, target["code"])
    threats = [{"id": names[match], **merged(match, entry, kinds, harmful)}
               for match, entry in ordered]

    def number(item):
        return int(item["id"].rsplit("-", 1)[1])

    threats.sort(key=number)
    # IDs of threats that are gone are remembered, so that one that returns gets its old number.
    used = set(names.values())
    retired = sorted(({name: item[name] for name in ("id", "part", "attack_id", "component", "key")
                       if item[name] is not None}
                      for item in known if item["id"] not in used), key=number)
    gaps = [{field: which, "gap": kind, "problem": problem,
             "threats": [threat["id"] for threat in threats
                         if {field: which, "gap": kind} in threat["gaps"]]}
            for field, which, kind, problem in model.gaps(run.model, target)]
    reasons = list(label_reasons(run, findings, waiting, changed))
    listed = sorted(attacks.values(), key=checklist.order)
    questions = list(question_records(run, bool(threats)))
    assumed, main = assumptions(target, threats, questions)
    levels = collections.Counter(threat["level"] for threat in threats)
    return {
        "format_version": 1, "program_version": VERSION, "target_sha256": run.target_hash,
        "model_sha256": run.model_hash,
        "findings_sha256": run.digest.hexdigest(),
        **({"answers_sha256": run.answers_hash} if run.answers_hash else {}),
        "catalog": run.start["catalog"], "question_bank": run.question_bank,
        "labels": sorted({label for label, _ in reasons}) or ["Complete"],
        "reasons": [{"label": label, "reason": reason} for label, reason in reasons],
        "scope": scope_of(run),
        # Its evidence is checked, and is in model_evidence.
        "model": plain_model(run.model),
        "model_evidence": list(model_evidence(run)),
        "attacks": [{"id": item["id"], "title": item["attack"]} for item in listed],
        "skipped": skipped_files(run.files), "retired": retired,
        "gaps": gaps, "threats": threats,
        "informational": findings.informational, "other_results": list(findings.others.values()),
        "questions": questions, "assumptions": assumed, "main_assumptions": main,
        "domains": list(domain_records(findings, threats, attacks)),
        "draft": {
            "archetypes": run.start["draft_archetypes"],
            "attacks": [item["id"] for item in listed if checklist.unreviewed([item])],
            "severity_ratings": [item["id"] for item in listed
                                 if checklist.unreviewed_severity([item])],
            "temporary_levels": [item["id"] for item in listed
                                 if "level" in item.get("severity", {})]},
        "counts": {**{level: levels[level] for level in LEVELS},
                   "temporary_levels": sum(threat["temporary_level"] for threat in threats),
                   "repeats": len(findings.repeats),
                   "informational_items": len(findings.informational),
                   "quotes_not_compared": run.sources.uncompared,
                   "skipped_files": len(run.files["skipped"])},
        "last_threat_number": last}


def summary(data, uncompared):
    """Return the text to print. It repeats no text of the findings."""
    counts = ", ".join(f"{data['counts'][level]} {level}" for level in LEVELS
                       if level != "None" or data["counts"][level])
    harm = [threat["id"] for threat in data["threats"] if threat["temporary_level"]
            and (threat["people_can_be_harmed"] or threat["needs_safety_review"])]
    unanswered = sum(item["state"] == "unanswered" for item in data["questions"])
    lines = [
        f"{OUTPUT}, {render.REPORT}, and {render.SHEET} are written. Label: "
        f"{' and '.join(data['labels'])}. Open questions: {unanswered}.",
        *(f"  {item['label']}: {item['reason']}" for item in data["reasons"]
          if not item["reason"].startswith("missing: "))]
    missing = len(data["model"].get("missing_artifacts", []))
    if missing:  # their names are text of the AI tool, so the report shows them, not this
        lines.append(f"  Preliminary: missing required artifacts: {missing}.")
    if data["scope"]["high_level"]:
        lines.append("High-level only, because this target cannot be broken down.")
    lines.append(f"{counted(len(data['threats']), 'threat')}: {counts}. "
                 f"{counted(data['counts']['informational_items'], 'informational item')}.")
    if data["counts"]["repeats"]:
        lines.append(f"{counted(data['counts']['repeats'], 'repeat')} of these threats are listed "
                     "inside them, and not counted.")
    if harm:
        more = f" and {len(harm) - 20} more" if len(harm) > 20 else ""
        lines.append(f"Check these first, because people may be harmed and the level is only "
                     f"temporary: {', '.join(harm[:20])}{more}.")
    lines.append("The attacks, severity ratings, and archetypes are drafts. Quotes of PDF, Office, "
                 f"or image files that were not compared: {uncompared}. Do not commit these files "
                 "to a public repository.")
    return "\n".join(lines)


def draw_model(opened, out):
    """Write model.html, unless model.json fails its checks, and return the text to print."""
    problems = []

    def report(file, record, rule, detail):
        if rule:  # else a quote that was not compared
            problems.append(f"{file}: {record}: {rule}: {detail}")

    for problem in opened.problems:
        report(*problem)
    for problem in model.model_problems(opened.model, opened.target) if opened.model else []:
        report(model.MODEL, *problem)
    for problem in model.answer_problems(
            opened.answers, opened.questions) if opened.answers else []:
        report(model.ANSWERS, *problem)
    check.check_outside_findings(opened, report)
    if problems:
        raise Stop("\n  ".join([f"{DRAFT} was not written: {len(problems)} problem(s), at most "
                                f"{check.MAX_SHOWN} shown:", *problems[:check.MAX_SHOWN]]))
    gaps = [{field: which, "gap": kind, "problem": problem, "threats": []}
            for field, which, kind, problem in model.gaps(opened.model, opened.target)]
    page = render.page({"draft_model": True, "scope": scope_of(opened),
                        "model": plain_model(opened.model), "gaps": gaps}, b"")
    checklist.check_unchanged(opened.results, opened.target_hash, out, f"{DRAFT} was not written")
    old = render.read_old(opened.results, DRAFT)
    if old is not None and render.signature(old) is None:
        raise Stop(f"{DRAFT} in the --out folder was not written by this program, or was changed "
                   "since. It was kept. Move it away, or use another --out folder")
    render.replace_all(opened.results, {DRAFT: page}, {DRAFT: old})
    return (f"{DRAFT} is written: the diagrams and tables of model.json, without threats. No "
            f"attack was checked. {len(gaps)} gap(s) are marked. Ask the user to open it and to "
            "approve both diagrams before the attacks are checked. Only after their yes, set "
            f'"diagrams_approved": "{model.approval(opened.model)}" in model.json.')


def remove_draft(results):
    """Remove model.html if this program wrote it: the report has the diagrams with threats."""
    with contextlib.suppress(OSError, Stop):
        if render.signature(render.read_old(results, DRAFT) or b""):
            os.unlink(results.locate(DRAFT), dir_fd=results.handle)


def run(options):
    """Write the three output files, and return the text to print."""
    with check.opened_run(options) as opened:
        if options.diagrams:
            return draw_model(opened, options.out)
        raw = render.read_old(opened.results, OUTPUT, MAX_RESULTS)
        previous, known, last = load_previous(raw, opened.target["code"])
        findings = Findings(opened) if opened.model else None
        count, problems, waiting = check.check_groups(
            opened, range(1, len(opened.groups) + 1), findings.keep if findings else None)
        if count:
            old = (f" The earlier {OUTPUT} was kept, and is out of date, as are any "
                   f"{render.REPORT} and {render.SHEET}." if raw is not None else "")
            raise Stop("\n  ".join([f"{OUTPUT} was not written: the check did not pass, with "
                                    f"{count} problem(s).{old}", *problems]))
        data = build(opened, findings, waiting, known, last,
                     check.changed_files(opened))
        content = encode(data)
        if len(content) > MAX_RESULTS:
            raise Stop(TOO_LARGE)
        table = render.sheet(data)
        # results.json first: it remembers the threat IDs, so no file can show one that it lacks.
        new = {OUTPUT: content, render.SHEET: table, render.REPORT: render.page(data, table)}
        checklist.check_unchanged(opened.results, opened.target_hash, options.out,
                                  f"{OUTPUT} was not written")
        old = {name: render.read_old(opened.results, name) for name in new if name != OUTPUT}
        render.refuse_others(old, new, previous)
        old[OUTPUT] = render.read_old(opened.results, OUTPUT, MAX_RESULTS)
        if old[OUTPUT] != raw:
            raise Stop(f"{OUTPUT} changed during this run, so it was not replaced. Run this again")
        render.replace_all(opened.results, new, old)
        remove_draft(opened.results)
    return summary(data, opened.sources.uncompared)
