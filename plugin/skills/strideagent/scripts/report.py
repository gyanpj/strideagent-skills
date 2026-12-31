"""The report command: check everything, then write results.json, report.html, and threats.csv."""
import collections
import contextlib
import hashlib
import json
import os
import re

import check
import checklist
import cvss
import drawing
import entries
import model
import papers
import pdf
import render
import review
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

NAME, HELP = "report", ("run all checks, and write results.json, threats.csv, the executive "
                        "report, and the detailed report")
VERSION = "0.1.0"  # as in plugin.json
MAX_SKIPPED = 200  # skipped files that are listed. All are counted
OUTPUT, MAX_RESULTS = "results.json", 64 * 1024 * 1024
DRAFT = "model.html"  # the diagrams before any attack is checked
TEXTS = ("attacker", "title", "description", "impact", "mitigation", "stride", "status",
         "confidence", "affected", "fix_owner")
LEVELS = render.LEVELS
TOO_LARGE = f"{OUTPUT} would be larger than {MAX_RESULTS:,} bytes, so it was not written"


def add_options(parser):
    add_sources(parser)
    parser.add_argument("--out", required=True, metavar="DIR", help="results folder")
    parser.add_argument("--diagrams", action="store_true",
                        help=f"only check model.json, and draw it in {DRAFT} for the user to check")
    parser.add_argument("--details", action="store_true",
                        help=f"also write {render.REPORT}, with everything that was recorded")
    parser.add_argument("--no-pdf", action="store_true",
                        help="write no PDF files. They need an installed Chrome, Edge, or Chromium")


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
        self.gone = set()  # (group, key) of the dropped ones
        self.count = 0  # how many repeats became a threat of their own, below zero
        self.places, self.repeats = {}, []  # (group, key) of each main threat, and the repeats
        self.counts = collections.defaultdict(collections.Counter)  # by domain, then result
        self.why = collections.defaultdict(set)  # by domain: why its attacks do not apply
        self.run, self.dropped = run, []  # the threats that the second look disproved
        self.kinds = collections.defaultdict(set)  # by (part, attack): its results
        self.used = []  # (domain, {(group, key)}) of each threat result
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
        part, places = "+".join(names), {item["id"]: at for at, item in enumerate(attacks)}
        if data is None:
            for attack in attacks:
                self.counts[attack["domain"]]["not assessed"] += 1
            self.other(part, list(places), {"result": "not assessed",
                                            "reason": "This group has no findings yet"})
            return
        results = sorted(data["results"], key=lambda result: places[result["attack_id"]])
        for result in results:
            kind, name = result["result"], result["attack_id"]
            domain = attacks[places[name]]["domain"]
            self.counts[domain][kind] += 1
            self.kinds[part, name].add(kind)
            if kind == "threat":
                self.used.append((domain, {(number, key) for key in result["threat_keys"]}))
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
        records = review.reviewed(self.run, number, data)
        for threat in data["threats"]:
            record = records.get(threat["key"], {})
            if record.get("verdict") == "drop":
                self.dropped.append({"title": threat["title"], "component": threat["component"],
                                     "reason": record["reason"],
                                     "evidence": compared(record["evidence"], self.sources)})
                self.grow(self.dropped[-1])
                self.gone.add((number, threat["key"]))
                continue
            own = [result for result in results if threat["key"] in result.get("threat_keys", [])]
            ids = sorted(threat["attack_ids"], key=places.get)
            verdict = record.get("verdict", "")
            if verdict == "lower":
                threat = {**threat, "base_vector": record["base_vector"]}
            view = {**{field: threat[field] for field in TEXTS}, "vector": threat["base_vector"],
                    **{name: threat[name] for name in ("other_party_action", "requirement", "notes")
                       if name in threat},
                    "reasons": sorted({result["reason"] for result in own
                                       if not is_blank(result.get("reason", ""))}),
                    "attack_ids": ids,
                    # Its own evidence, if it has any: results can be about several threats.
                    "evidence": compared(threat["evidence"], self.sources)
                    if threat.get("evidence") else proof(own, self.sources),
                    **{field: sorted({text for result in own for text in result.get(field, [])})
                       for field in ("searched", "conditions")}}
            self.grow(view)
            if threat.get("hardening") or verdict == "hardening":
                view["vector"] = ""
            one = {**threat, "part": self.parts[threat["component"]], "verdict": verdict,
                   "review_note": record.get("reason") or threat.get("hardening", "")}, view, {
                       name: attacks[places[name]] for name in ids}
            match = (self.parts[threat["component"]], ids[0], threat["component"], threat["key"])
            main = review.main_of(threat, record)
            if main:
                self.repeats.append((main, one, (number, threat["key"]), match,
                                     (number, places[ids[0]], *match[2:])))
                continue
            self.places[number, threat["key"]] = match
            entry = self.threats.setdefault(match, {
                "order": (number, places[ids[0]], *match[2:]), "found": []})
            entry["found"].append(one)

    def add_repeats(self):
        """Put each repeat into its main threat. The check has seen that the main one is there.

        What disproves the main threat says nothing about another place. So the first repeat of a
        dropped one takes its place, and the others stay with it.
        """
        for main, one, place, match, order in self.repeats:
            if main in self.gone and main not in self.places:
                self.places[main] = match
                self.threats.setdefault(match, {"order": order, "found": []})
                self.count -= 1
            if main not in self.places:  # never leave a threat out
                raise Stop("a findings file changed during this run. Run this again")
            self.places[place] = self.places[main]
            self.threats[self.places[main]]["found"].append(one)

    def outcomes(self, kinds):
        """Count each threat result by what became of its threats: {domain: Counter}.

        kinds has the kind of each threat of the report by its match.
        """
        order, found = (*render.KINDS, "mitigated"), collections.defaultdict(collections.Counter)
        for domain, places in self.used:
            each = [kinds[self.places[place]] if place in self.places else "mitigated"
                    for place in places]
            found[domain][min(each, key=order.index)] += 1
        return found


def merged(match, entry, kinds, harmful):
    """Return the one threat of all findings that are the same, without its ID.

    Its texts, status, confidence, and vector are those of one finding, so that nothing is stronger
    than its own evidence. A proven one that the second look kept goes before a more severe one that
    is not. The others are in also_found.
    """
    part, _, component, key = match
    found = [(threat, view) for threat, view, _ in entry["found"]]
    own = [list(named.values()) for *_, named in entry["found"]]
    listed = {name: attack for *_, own in entry["found"] for name, attack in own.items()}
    attacks = sorted(listed.values(), key=checklist.order)
    joined = {field: sorted({value for threat, _ in found for value in threat[field]})
              for field in ("flows", "boundaries", "data_types")}
    best, value, metrics, assumed, level, temporary = review.assessment(
        [threat for threat, _ in found], attacks, kinds)
    others = []
    for at, (threat, view) in enumerate(found):
        if at != best:
            _, score, _, _, severity, _ = review.assessment([threat], own[at], kinds)
            others.append({**view, "component": threat["component"], "part": threat["part"],
                           "score": score, "kind": review.kind_of(threat), "level": severity,
                           **({"review_note": threat["review_note"]}
                              if threat["review_note"] else {})})
    chosen = found[best][0]
    kind = review.kind_of(chosen)
    rating = level if kind == "hardening gap" else cvss.rating(value)
    worse = max((view["score"] for view in others if view["kind"] == "to confirm"), default=0)
    notes = [found[best][1].get("notes") or chosen.get("other_party_action", "")]
    if worse > value and kind == "threat":
        notes.append(f"It may be more severe, up to {worse}, if what is not proven is confirmed.")
    if chosen["verdict"] in ("question", "lower") or kind == "hardening gap":
        notes.append(chosen["review_note"])
    asked = [threat for at, (threat, _) in enumerate(found)
             if at != best and threat["verdict"] == "question"]
    if kind == "threat":  # what is open in another place stays visible
        notes += [f"To confirm for {threat['component']}: {threat['review_note']}"
                  for threat in asked[:2]]
    notes = " ".join(filter(None, notes))
    places = {name for threat, _ in found for name in threat.get("entries", [])}
    return {
        "key": key, "first_attack": match[1], "part": part, "main_component": component,
        "parts": sorted({threat["part"] for threat, _ in found}),
        "components": sorted({threat["component"] for threat, _ in found}),
        "component": found[best][0]["component"], **found[best][1],
        # What the second look calls a question is not proven, whatever the first one said.
        "status": "needs confirmation" if kind == "to confirm" else chosen["status"],
        "attack_ids": [attack["id"] for attack in attacks], **joined,
        "gaps": [{field: which, "gap": kind}
                 for field, which, kind in sorted({model.gap_key(gap) for threat, _ in found
                                                   for gap in threat["gaps"]}, key=str)],
        "level": level, "temporary_level": temporary, "score": value, "rating": rating,
        "vector": cvss.join(metrics) if metrics else "",
        "metric_groups": cvss.groups(metrics) if metrics else "", "cr_assumed": assumed,
        "people_can_be_harmed": bool(harmful.intersection(listed)),
        "needs_safety_review": any(threat.get("needs_safety_review", False) for threat, _ in found),
        "kind": kind, "entries": sorted(places, key=lambda name: int(name[1:])),
        **({"notes": notes} if notes else {}),
        **({"review_note": chosen["review_note"]} if chosen["review_note"] else {}),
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
                          "requirement": item.get("requirement"),
                          "attack_ids": item.get("attack_ids") or [item["attack_id"]],
                          "words": words_of(item) if active else set(),
                          "attacks": attacks,
                          "attack_id": attacks[0], "active": active})
        if last >= 10**8 or len({item["id"] for item in known}) < len(known):
            raise ValueError("its threat IDs or last number are wrong")
    except (ValueError, LookupError, RecursionError) as error:
        raise Stop(f"the earlier {OUTPUT} is not usable: {shown(error)}. It was kept, so that no "
                   "threat ID is used again. Repair it, or move it away") from None
    return data, known, last


def words_of(threat):
    """Return the words of a threat that say what is wrong and how to fix it."""
    text = f"{threat.get('title', '')} {threat.get('mitigation', '')}".casefold().split()
    return {word.strip(".,;:()") for word in text if len(word) > 3}


def number_threats(found, known, last, code, threats=None):
    """Return the ID of each threat of found, and the last number used.

    found lists (part, first attack, component, key), in the order of new numbers, and known is as
    load_previous() returns it. threats has the data of each. A threat keeps its ID, also a retired
    one, if all four are as before, or if only its first attack is another and it shares an attack.
    With another key it is the same threat only if exactly one new threat and one threat of the
    last run are left with the other three, and if at least half of the words of title and fix are
    the same. No ID is given to two threats.
    """
    threats = threats or {}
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
    for match in found:  # the same key and place, but the list of its attacks has changed
        used, ids = set(names.values()), set(threats.get(match, {}).get("attack_ids", []))
        same = [item for item in places[match[0], match[2]] if item["key"] == match[3]
                and item["id"] not in used and ids.intersection(item["attack_ids"])]
        rivals = [one for one in found if one not in names and one[0] == match[0]
                  and one[2:] == match[2:]]
        if match not in names and len(same) == 1 == len(rivals):
            names[match] = same[0]["id"]

    def alike(match, item):  # another problem at the same place is a new threat
        own = words_of(threats.get(match, {}))
        return len(own & item["words"]) * 2 >= max(len(own), len(item["words"]))

    left = {match: [item for item in take(match, False) if alike(match, item)]
            for match in found if match not in names}
    new = collections.Counter(match[:3] for match in left)
    for match in found:
        if match in names:
            continue
        if new[match[:3]] == 1 and len(left[match]) == 1 and (
                left[match][0]["id"] not in names.values()):
            names[match] = left[match][0]["id"]
        else:
            last += 1
            names[match] = f"{code}-{last}"
    return names, last


def domain_records(findings, threats, attacks, kinds):
    """Return the result of each of the 16 domains, after the second look."""
    outcomes = findings.outcomes(kinds)
    names = load_schema("attacks")["properties"]["attacks"]["items"]["properties"]["domain"]["enum"]
    for name in names:
        counts, reason = dict(findings.counts.get(name, {})), ""
        after = outcomes.get(name, {})
        counts["threat"] = after.get("threat", 0)
        counts["mitigated"] = counts.get("mitigated", 0) + after.get("mitigated", 0)
        counts["to confirm"] = after.get("to confirm", 0)
        counts["hardening gap"] = after.get("hardening gap", 0)
        if counts["threat"]:
            result = "finding"
        elif counts["to confirm"] or counts["hardening gap"]:
            result = "open items"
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
                   "threat", "to confirm", "hardening gap", "mitigated", "informational",
                   "not applicable", "not assessed")},
               "threats": [threat["id"] for threat in threats
                           if any(attacks[one]["domain"] == name for one in threat["attack_ids"])]}


def counted(number, word):
    return f"{number} {word}" + ("" if number == 1 else "s")


def label_reasons(run, findings, waiting, changed):
    """Yield why the report is Partial, Preliminary, or Design-based, as (label, reason)."""
    missed = sum(counts["not assessed"] for counts in findings.counts.values())
    if missed:
        yield "Partial", f"Not checked: {counted(missed, 'attack')}"
    if waiting:  # a reader does not know what a group is, so name the domain and the part
        names = list(dict.fromkeys(
            f"{checklist.domain_of(parts, attacks).split('. ', 1)[-1]} for part "
            f"{' and '.join(parts)}"
            for parts, attacks in (run.groups[number - 1] for number in waiting)))
        more = f"; and {len(names) - 10} more" if len(names) > 10 else ""
        yield "Partial", f"No results yet for: {'; '.join(names[:10])}{more}"
    files = run.files["files"]
    if not run.entries:
        yield "Partial", ("There is no list of the entry points, so nothing shows that each "
                          "was checked")
    else:
        left = entries.unlisted(run.entries, entries.find_hits(run))
        if left:
            yield "Partial", (f"{counted(len(left), 'place')} in the code that look like an entry "
                              "point are not in the list of entry points")
        unsure = sum("unknown" in (item["login"], item["owner_check"], item["input_check"])
                     for item in run.entries["entries"])
        if unsure:
            yield "Partial", f"{counted(unsure, 'entry point')} with a check that is not known"
    open_ones = review.counts(run)
    if open_ones["threats"]:
        yield "Partial", (f"{counted(open_ones['threats'], 'threat')} rated Critical or High "
                          "still need a second look")
    if open_ones["answers"]:
        yield "Partial", f"{counted(open_ones['answers'], 'answer')} without an audit"
    if run.sources.design:
        yield "Design-based", ("There is no code yet, so the threats come from the requirements "
                               "and the design")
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
    audits = review.audited(run)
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
        doubts = run.doubts.get(item["id"], [])
        bad = {int(re.match(r"evidence\[(\d+)\]", doubt)[1]) for doubt in doubts}
        evidence = [one for at, one in enumerate(entry.get("evidence", [])) if at not in bad]
        audit = audits.get(item["id"], {}) if state == "answered" else {}
        yield {"id": item["id"], "question": item["question"], "state": state, "text": text,
               "must_be_answered": item.get("must_be_answered", False),
               **({"basis": entry["basis"]} if "basis" in entry else {}),
               **({"audit": audit["verdict"], "audit_note": audit["note"]} if audit else {}),
               **({"quotes_not_found": len(bad)} if bad else {}),
               **({"evidence": compared(evidence, run.sources)} if evidence else {})}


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
        elif item.get("audit") == "contradicted":
            main.append(f"{question} The answer was: {item['text']} The code says otherwise, and "
                        f"counts: {item['audit_note']}")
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


def product_of(run):
    """Return what the product is: from target.json, or else from the answers and the flows."""
    target, users = run.target, {item["id"] for item in run.model["components"]
                                 if item["kind"] == "user"}
    answers = {item["question"]: item.get("answer") for item in review.given_answers(run)}
    cases = target.get("use_cases") or list(dict.fromkeys(
        flow["use_case"] for flow in run.model["flows"] if flow["from"] in users))[:6]
    return {"description": target.get("description") or answers.get("CORE-01") or target["name"],
            **({"version": target["version"]} if "version" in target else {}), "use_cases": cases}


def artifacts(run):
    """Return what was reviewed, with paths that begin at the chosen folders.

    A document that the AI tool did not describe is listed too, so that none is hidden.
    """
    def path_of(source, path):
        folder = run.sources.roots[source].path
        name = os.path.basename(os.path.realpath(folder))
        if os.path.realpath(folder) == os.path.realpath(os.path.expanduser("~")):
            name = source  # never the account name
        return f"{name}/{path}".rstrip("/")

    given = {(item["source"], item["path"].rstrip("/")): item
             for item in run.model.get("artifacts", [])}
    found = [{"kind": "code" if source.startswith("code") else "document", "name": item["name"],
              "path": path_of(source, path), "summary": item["summary"]}
             for (source, path), item in given.items()]
    for source in run.sources.roots:
        if source.startswith("code") and not any(one == source for one, _ in given):
            found.append({"kind": "code", "name": path_of(source, ""), "path": path_of(source, ""),
                          "summary": "Source code and configuration"})
    for item in run.files["files"]:
        if item["source"].startswith("docs") and (item["source"], item["path"]) not in given:
            found.append({"kind": "document", "name": item["path"].rsplit("/", 1)[-1],
                          "path": path_of(item["source"], item["path"]),
                          "summary": "Not described"})
    return sorted(found, key=lambda item: item["kind"] == "code")


def requirements(run, findings, threats, retired):
    """Return each requirement once, with its threats and whether it is met.

    Only code can say so: not met needs a confirmed threat, and met needs a control for each of its
    attacks. All else is not checked.
    """
    found = {}

    states = ("not met", "not checked", "met", "new")

    def add(item, name, state):
        text = item.get("requirement")
        if text:
            entry = found.setdefault(" ".join(text.split()).casefold(), {
                "text": text, "threats": [], "state": state})
            if name not in entry["threats"]:
                entry["threats"].append(name)
            # One place where it is not met, or not checked, counts more than others where it is.
            entry["state"] = min(entry["state"], state, key=states.index)

    for threat in threats:
        for view in (threat, *threat["also_found"]):
            proven = view["kind"] == "threat" and view["status"] == "confirmed"
            add(view, threat["id"], "new" if run.sources.design else
                "not met" if proven else "not checked")
    for item in retired if not run.sources.design else ():
        kinds = [findings.kinds.get((item["part"], name)) for name in item["attack_ids"]]
        add(item, item["id"], "met" if all(kind == {"mitigated"} for kind in kinds)
            else "not checked")
    return list(found.values())


def build(run, findings, waiting, known, last, changed):
    """Return the data of results.json."""
    target = run.target
    attacks = {item["id"]: item for _, group in run.groups for item in group}
    kinds = {item["id"]: item["kind"] for item in target["data_types"]}
    harmful = check.harmful_attacks(attacks.values(), target)
    findings.add_repeats()
    ordered = [(match, merged(match, entry, kinds, harmful)) for match, entry in sorted(
        findings.threats.items(), key=lambda item: item[1]["order"])]
    # New numbers follow the reports: threats, what is to confirm, gaps, each the most severe first.
    ordered.sort(key=lambda item: (render.KINDS.index(item[1]["kind"]),
                                   LEVELS.index(item[1]["level"]), -item[1]["score"]))
    names, last = number_threats([match for match, _ in ordered], known, last, target["code"],
                                 dict(ordered))
    # A requirement of an earlier run stays, also if the findings no longer repeat it.
    asked = {item["id"]: item["requirement"] for item in known if item["requirement"]}
    threats = [{"id": names[match], **({"requirement": asked[names[match]]}
                                       if names[match] in asked else {}), **threat}
               for match, threat in ordered]

    def number(item):
        return int(item["id"].rsplit("-", 1)[1])

    threats.sort(key=number)
    # IDs of threats that are gone are remembered, so that one that returns gets its old number.
    used = set(names.values())
    retired = sorted(({name: item[name] for name in ("id", "part", "attack_id", "attack_ids",
                                                     "component", "key", "requirement")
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
    levels = collections.Counter(item["level"] for item in threats if item["kind"] == "threat")
    sorts = collections.Counter(threat["kind"] for threat in threats)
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
        "domains": list(domain_records(findings, threats, attacks,
                                       {match: item["kind"] for match, item in ordered})),
        "draft": {
            "archetypes": run.start["draft_archetypes"],
            "attacks": [item["id"] for item in listed if checklist.unreviewed([item])],
            "severity_ratings": [item["id"] for item in listed
                                 if checklist.unreviewed_severity([item])],
            "temporary_levels": [item["id"] for item in listed
                                 if "level" in item.get("severity", {})]},
        "counts": {**{level: levels[level] for level in LEVELS}, "threats": sorts["threat"],
                   "temporary_levels": sum(threat["temporary_level"] for threat in threats
                                           if threat["kind"] == "threat"),
                   "repeats": len(findings.repeats) + findings.count,
                   "informational_items": len(findings.informational),
                   "quotes_not_compared": run.sources.uncompared,
                   "skipped_files": len(run.files["skipped"]),
                   "to_confirm": sorts["to confirm"], "hardening_gaps": sorts["hardening gap"],
                   "dropped": len(findings.dropped)},
        **({"usage": run.usage} if run.usage else {}),
        "design_only": run.sources.design, "product": product_of(run), "artifacts": artifacts(run),
        "entries": [{name: item[name] for name in ("id", "name", "kind", "component", "login",
                                                   "owner_check", "input_check")}
                    for item in (run.entries or {"entries": []})["entries"]],
        "requirements": requirements(run, findings, threats, retired),
        "dropped": findings.dropped,
        "last_threat_number": last}


def summary(data, uncompared, files, printed):
    """Return the text to print. It repeats no text of the findings."""
    counts = ", ".join(f"{data['counts'][level]} {level}" for level in LEVELS
                       if level != "None" or data["counts"][level])
    harm = [threat["id"] for threat in data["threats"] if threat["temporary_level"]
            and (threat["people_can_be_harmed"] or threat["needs_safety_review"])]
    unanswered = sum(item["state"] == "unanswered" for item in data["questions"])
    lines = [
        f"Written: {', '.join(files)}. Label: "
        f"{' and '.join(data['labels'])}. Open questions: {unanswered}.",
        *(f"  {item['label']}: {item['reason']}" for item in data["reasons"]
          if not item["reason"].startswith("missing: "))]
    missing = len(data["model"].get("missing_artifacts", []))
    if missing:  # their names are text of the AI tool, so the report shows them, not this
        lines.append(f"  Preliminary: missing required artifacts: {missing}.")
    if data["scope"]["high_level"]:
        lines.append("High-level only, because this target cannot be broken down.")
    lines.append(f"{counted(data['counts']['threats'], 'threat')}: {counts}. "
                 f"{counted(data['counts']['informational_items'], 'informational item')}.")
    if data["counts"]["repeats"]:
        lines.append(f"{counted(data['counts']['repeats'], 'repeat')} of these threats are listed "
                     "inside them, and not counted.")
    counts = data["counts"]
    lines.append(f"To confirm: {counts['to_confirm']}. Hardening gaps: {counts['hardening_gaps']}. "
                 f"Disproved and left out: {counts['dropped']}.")
    if not printed:
        lines.append("No PDF was made, because no installed Chrome, Edge, or Chromium could do it. "
                     "Open each HTML file in a browser and print it to PDF.")
    if harm:
        more = f" and {len(harm) - 20} more" if len(harm) > 20 else ""
        lines.append(f"Check these first, because people may be harmed and the level is only "
                     f"temporary: {', '.join(harm[:20])}{more}.")
    lines.append("The attacks, severity ratings, and archetypes are drafts. Quotes of PDF, Office, "
                 f"or image files that were not compared: {uncompared}. Do not commit these files "
                 "to a public repository.")
    return "\n".join(lines)


def simple_pictures(data):
    """Return the two pictures of the detailed report as HTML, for the page that the user checks."""
    drawn = drawing.pictures(data)
    keys = "".join(f"<li>{drawing.clean(text)}</li>" for text in drawn["arrows"])
    return ("<h2>Architecture</h2><div class=\"wide\">" + drawn["architecture"]
            + "</div><h2>Main data flows</h2><div class=\"wide\">" + drawn["flows"]
            + f"</div><ol>{keys}</ol><p>The report shows these two pictures. All flows are "
            "below.</p>").encode("utf-8", "replace")


def draw_model(opened, out):
    """Write model.html, unless model.json fails its checks, and return the text to print."""
    problems = []

    def report(file, record, rule, detail):
        if rule:  # else a quote that was not compared
            problems.append(f"{file}: {record}: {rule}: {detail}")

    for problem in opened.problems:
        report(*problem)
    for problem in [*model.model_problems(opened.model, opened.target),
                    *model.artifact_problems(opened)] if opened.model else []:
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
    data = {"draft_model": True, "scope": scope_of(opened), "model": plain_model(opened.model),
            "gaps": gaps}
    page = render.page(data, b"", simple_pictures(data))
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
    remove_ours(results, DRAFT)


def remove_ours(results, name):
    """Remove a page that this program wrote and nobody changed. Keep anything else."""
    with contextlib.suppress(OSError, Stop):
        if render.signature(render.read_old(results, name) or b""):
            os.unlink(results.locate(name), dir_fd=results.handle)


def sealed(data):
    """Return the data with its own SHA-256, to see later whether somebody changed the file."""
    return {**data, "content_sha256": hashlib.sha256(encode(data)).hexdigest()}


def edited_copy(results, raw, previous):
    """Return {name: content} of a copy to keep if somebody changed results.json, else {}."""
    if previous is None:
        return {}
    data = dict(previous)
    if data.pop("content_sha256", None) == hashlib.sha256(encode(data)).hexdigest():
        return {}
    name = f"results-changed-{hashlib.sha256(raw).hexdigest()[:12]}.json"
    return {} if render.read_old(results, name, MAX_RESULTS) == raw else {name: raw}


def make_papers(data, with_pdf):
    """Return ({file name: content} of the two reports, whether PDF files could be made).

    The executive report must fit on three pages, but never leaves out a Critical threat. Only the
    PDF tells how many pages it has, so it gets shorter until it fits. Without one, it is a guess.
    """
    short, long = papers.names(data)
    limit, files = papers.first_guess(data), {}
    must = papers.plan(data)[1]
    page = papers.executive(data, limit)
    printed = pdf.make(page) if with_pdf else None
    while printed and pdf.pages(printed) > papers.MAX_PAGES and limit > must:
        limit = max(must, limit - max(1, limit // 6))
        page = papers.executive(data, limit)
        printed = pdf.make(page)
    full = papers.detailed(data)
    for name, content, paper in ((short, page, printed),
                                 (long, full, pdf.make(full) if printed else None)):
        files[f"{name}.html"] = render.signed(content, paper or b"")
        if paper:
            files[f"{name}.pdf"] = paper
    return files, len(files) == 4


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
                   f"report and {render.SHEET}." if raw is not None else "")
            raise Stop("\n  ".join([f"{OUTPUT} was not written: the check did not pass, with "
                                    f"{count} problem(s).{old}", *problems]))
        data = sealed(build(opened, findings, waiting, known, last,
                            check.changed_files(opened)))
        content = encode(data)
        if len(content) > MAX_RESULTS:
            raise Stop(TOO_LARGE)
        table = render.sheet(data)
        # results.json first: it remembers the threat IDs, so no file can show one that it lacks.
        written, printed = make_papers(data, not options.no_pdf)
        kept = edited_copy(opened.results, raw, previous)  # before anything is replaced
        new = {**kept, OUTPUT: content, render.SHEET: table, **written}
        if options.details:
            new[render.REPORT] = render.page(data, table)
        checklist.check_unchanged(opened.results, opened.target_hash, options.out,
                                  f"{OUTPUT} was not written")
        # Also a PDF of an earlier run on the same day, which this run may not be able to replace.
        paper = [f"{name[:-5]}.pdf" for name in written if name.endswith(".html")]
        old = {name: render.read_old(opened.results, name)
               for name in {*new, *paper, render.REPORT} - {OUTPUT}}
        render.refuse_others({name: text for name, text in old.items()
                              if name in new or name in paper}, new, previous,
                             old[render.REPORT])
        old[OUTPUT] = render.read_old(opened.results, OUTPUT, MAX_RESULTS)
        if old[OUTPUT] != raw:
            raise Stop(f"{OUTPUT} changed during this run, so it was not replaced. Run this again")
        render.replace_all(opened.results, new, {name: old[name] for name in new})
        remove_draft(opened.results)
        if render.REPORT not in new:  # nobody asked for it now, and an earlier one is out of date
            remove_ours(opened.results, render.REPORT)
        for name in paper:
            if name not in new and old[name] is not None:  # refuse_others() has seen it is ours
                with contextlib.suppress(OSError, Stop):
                    if render.read_old(opened.results, name) == old[name]:  # and it still is
                        os.unlink(opened.results.locate(name), dir_fd=opened.results.handle)
    text = summary(data, opened.sources.uncompared, [*new], printed or options.no_pdf)
    if kept:
        text += (f"\nThe earlier {OUTPUT} was changed after it was made, or is of an "
                 f"older version. It is kept as {next(iter(kept))}. "
                 "Put your own notes into another file.")
    return text
