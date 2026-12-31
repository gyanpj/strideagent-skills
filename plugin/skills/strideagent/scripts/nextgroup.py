"""The next command: say which group of attacks to work on next, so that any session can go on.

It writes nothing. A group is done when its findings file passes the check of that file.
"""
import collections
import functools

import check
import checklist
import entries
import model
import review
from redact import shown
from safefiles import Stop

NAME, HELP = "next", "show the next group of attacks to check, or what is still wrong with it"
MAX_SHOWN, MAX_THREATS = 20, 200  # problems, and earlier threats
# For when groups belong to an earlier target or catalog. results.json keeps the threat IDs.
REDO = ("To go on after a change of target.json: Set confirmed_by_user to false, show the user what"
        " changed, and set it to true only after they agree. Then: 1. Move questions.json, "
        "answers.json, groups, and findings into a new folder inside --out, such as old-1. Keep "
        "results.json, which keeps the threat IDs. 2. Run questions, and write answers.json again, "
        "with the old answers that still fit. 3. Correct model.json for the new target. 4. Run "
        "checklist, then next. An old findings file can be used again for a new group with the same"
        " part and attacks: copy it to the new number, set its group to it, and check it")


add_options = check.add_options_of_run


def find(run):
    """Return (number, problems) of the first group that is not done, how many are not done, and
    the gaps of model.json that no threat lists yet.

    number is None if all are done. problems is empty if the group has no findings file. Also
    return how many attacks are not assessed, and the threats of the groups that pass.
    """
    contents = checklist.build_contents(run.groups, run.start)
    known, first, left, linked = check.known_of(run), None, 0, set()
    skipped, written_threats = 0, []
    move = f"{checklist.GROUPS} and {check.FINDINGS}"
    with checklist.opened(run.results, checklist.GROUPS) as folder, checklist.opened(
            run.results, check.FINDINGS) as findings:
        names = checklist.names_in(folder) if folder else set()
        written = checklist.names_in(findings) if findings else set()
        if not names:
            raise Stop("there is no checklist yet. Run the checklist command")
        for number, name in enumerate(contents, 1):
            if name not in names:
                raise Stop(f"{checklist.GROUPS}/{name} is not there. Run the checklist command")
            try:
                checklist.check_other(folder, name, contents[name](), move)
            except Stop as problem:
                raise Stop(f"{problem}. {REDO}") from None
            problems = []

            def report(into, record, rule, detail):
                if rule:  # else it is a quote that was not compared, which is no problem
                    into.append(f"{record}: {rule}: {detail}")

            if name in written:
                run.sources.forget()
                data = check.check_file(findings, name, number, run.groups[number - 1], known,
                                        run, functools.partial(report, problems))
                for threat in data["threats"] if data else []:
                    linked.update(map(model.gap_key, threat["gaps"]))
                skipped += sum(result["result"] == "not assessed"
                               for result in (data["results"] if data else []))
                if not problems:
                    written_threats += [(number, threat) for threat in data["threats"]
                                        if "same_weakness_as" not in threat]
                    continue
            left += 1
            first = first or (number, problems)
    open_gaps = collections.defaultdict(list)
    for field, which, kind, problem in model.gaps(run.model, run.target):
        if (field, which, kind) not in linked and not problem.endswith("unknown"):
            open_gaps[f"{field} {which}"].append(kind)
    return first or (None, []), left, open_gaps, skipped, written_threats


def earlier(run, parts, threats):
    """Show earlier causes across parts, with local ones first."""
    own = model.known_ids(run.model, run.target)["components"]
    ordered = sorted(threats, key=lambda pair: own.get(pair[1]["component"]) not in parts)
    found = [f"  group {number}, key {threat['key']}: "
             f"{shown(threat['title'], 120)} ({threat['component']})" for number, threat in ordered]
    if not found:
        return []
    more = [f"  and {len(found) - MAX_THREATS} more"] if len(found) > MAX_THREATS else []
    return ["Earlier threats across all parts. Same cause and same fix? Would one change by one "
            "team close both? If so, give yours same_weakness_as:", *found[:MAX_THREATS], *more]


def to_cover(run, parts, attacks):
    """Return the lines about the entries that each result of these attacks must cover."""
    own = entries.of_parts(run, parts)
    names = [attack["id"] for attack in attacks if attack.get("per_entry")]
    if len(parts) > 1 or not own or not names:
        return []
    return [f"For {', '.join(names)}: look at every one of these {len(own)} entries, also after "
            "the first hit. A result threat or mitigated puts each in entries_affected or "
            "entries_clear:",
            *(f"  {name}: {shown(entry['name'], 100)}" for name, entry in own.items())]


def first_entries(run):
    """Return what to do about entries.json before the attacks, or None."""
    left = entries.unlisted(run.entries or {"entries": []}, entries.find_hits(run))
    if not run.entries:
        return (f"First write {entries.ENTRIES}, with every way into the system, as step 4 says. "
                f"Run entries: it names {len(left)} place(s) in the code to start with.")
    if left:
        return "\n".join([f"First add to {entries.ENTRIES} what these {len(left)} place(s) in the "
                          "code open, or name them in not_entries with the reason:",
                          *entries.lines_of(left)])
    return None


def describe(run, number, problems, left, gaps, threats):
    """Return the text for a group that is not done."""
    parts, attacks = run.groups[number - 1]
    name = f"{number:02}.json"
    lines = [f"Group {number} of {len(run.groups)}. {left} group(s) not done, with this one.",
             f"Domain: {checklist.domain_of(parts, attacks)}",
             f"Part, for every result: {'+'.join(parts)}"
             + (". Check only the flows between these two parts" if len(parts) > 1 else ""),
             f"Read all of {checklist.GROUPS}/{name} in the --out folder: it says for each attack "
             "what to check and which control to expect.",
             f"Write {check.FINDINGS}/{name} there, with \"group\": {number} and one result for "
             f"each of these {len(attacks)} attack(s):",
             *(f"  {attack['id']}: {attack['attack']}" for attack in attacks)]
    lines += to_cover(run, parts, attacks)
    lines += earlier(run, parts, threats)
    if gaps:
        listed = "; ".join(f"{where}: {', '.join(kinds)}" for where, kinds in gaps.items())
        lines.append(f"Gaps of model.json that no threat lists yet: {listed}. List one in a threat "
                     "of this group only if that threat is about it.")
    if problems:
        lines.append(f"Its findings file is there, but does not pass. {len(problems)} problem(s), "
                     f"at most {MAX_SHOWN} shown. Fix the cause, then run check --group {number}:")
        lines += [f"  {problem}" for problem in problems[:MAX_SHOWN]]
    return "\n".join(lines)


def run(options):
    """Return the text about the next group. Writes nothing."""
    with check.opened_run(options) as opened:
        if not opened.model:
            found = "\n  ".join(": ".join(problem) for problem in opened.problems[:MAX_SHOWN])
            raise Stop(f"write a usable model.json first:\n  {found}")
        (number, problems), left, gaps, skipped, threats = find(opened)
        changed = check.changed_note(check.changed_files(opened))
        if opened.model.get("diagrams_approved") != model.approval(opened.model):
            changed.insert(0, f"Not approved: {model.NOT_APPROVED}.")
        count, wrong, _ = check.check_groups(opened, [], None)  # no group: the other files only
        if count:
            return "\n  ".join([f"First fix these {count} problem(s), at most {check.MAX_SHOWN} "
                                "shown, then run next again:", *wrong, *changed])
        missing = first_entries(opened)
        if missing:
            return "\n".join([*changed, missing])
        waiting = review.counts(opened)
        if waiting["answers"]:
            changed.append(f"{waiting['answers']} answer(s) have no audit yet: run review "
                           "--answers.")
        if number:
            return "\n".join([*changed, describe(opened, number, problems, left, gaps, threats)])
        # Each file passes on its own. What only all of them together show is left for check.
        count, problems, _ = check.check_groups(opened, range(1, len(opened.groups) + 1),
                                                lambda *_: None)
    if count:
        return "\n  ".join([f"Every group has findings that pass on their own, but the check of "
                            f"all of them shows {count} problem(s). At most {check.MAX_SHOWN} are "
                            "shown. Fix the cause, then run next again:", *problems, *changed])
    if waiting["answers"]:  # also those that were added for the scores
        return "\n".join([f"All {len(opened.groups)} group(s) are done. First run review --answers "
                          f"until no answer is left: {waiting['answers']} have no audit yet. Then "
                          "look again at the results that relied on a contradicted one, and run "
                          "next.", *changed[:-1]])
    if waiting["threats"]:
        return "\n".join([*changed, f"All {len(opened.groups)} group(s) are done and the check "
                          f"passes. {waiting['threats']} threat(s) need a second look before the "
                          "report: run review --threats."])
    partial = (f" {skipped} attack(s) are not assessed, so the report will be Partial."
               if skipped else "")
    return "\n".join([*changed, f"All {len(opened.groups)} group(s) are done and the check passes."
                      f"{partial} Run the report command with the same folders."])
