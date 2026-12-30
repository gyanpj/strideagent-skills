"""The questions command: list the questions for the confirmed target, the most useful first."""
import collections
import signal

import checklist
from redact import cause
from safefiles import Stop, load_shared
from scan import encode, open_chosen
from target import load_target

NAME, HELP = "questions", "list the questions for the confirmed target, the most useful first"
OUTPUT, ANSWERS = checklist.QUESTIONS, "answers.json"
CORE, SCORING = "Core (every target)", "Severity scoring"  # sets that belong to no archetype
MAX_ASKED = 10  # open questions, once the AI tool has dropped and answered what it can
KEPT = f"Nothing was replaced. Use a new --out folder, or move {OUTPUT} and {ANSWERS} away"
OTHER = (f"{OUTPUT} in the --out folder has other content, such as the questions for an earlier "
         f"target or question bank. {KEPT}")
NO_QUESTIONS = (f"{ANSWERS} is in the --out folder without the {OUTPUT} that it belongs to, so it "
                f"may be for another target or question bank. {KEPT}")
add_options = checklist.add_options


def choose(target):
    """Return the part of the output that depends on the archetypes and the question bank.

    Questions that must be answered come first, then those needed before the start, then those that
    inform the most attacks of the checklist. An attack counts once, however many parts have it.
    Equal ones stay in the order of the question bank. No rank depends on other questions, so the
    order holds for any subset.
    """
    used = {name for part in target["parts"] for name in part["archetypes"]}
    sets = {item["id"]: item["question_set"] for item in load_shared("archetypes")[0]["archetypes"]
            if item["id"] in used}
    listed = {attack["id"] for attack in load_shared("attacks")[0]["attacks"]
              if any(checklist.fits(attack, part) for part in target["parts"])}
    bank = load_shared("questions")[0]["questions"]
    chosen = [("must_be_answered" not in item, not item["needed_before_start"],
               -len(listed.intersection(item["attacks"])), place)
              for place, item in enumerate(bank) if item["question_set"] in (CORE, *sets.values())]
    return {"ask_at_most": MAX_ASKED,
            "archetypes_without_questions": [name for name in sets if sets[name] is None],
            "scoring_questions": [item["id"] for item in bank if item["question_set"] == SCORING],
            "unreviewed": checklist.unreviewed([bank[place] for *_, place in chosen]),
            "questions": [{"rank": rank, "checklist_attacks": -informs, **bank[place]}
                          for rank, (*_, informs, place) in enumerate(sorted(chosen), 1)]}


def build_list(target, start):
    """Return the data of questions.json. start is what checklist.origin() returns."""
    bank, bank_hash = load_shared("questions")
    return {**start, "question_bank": {"version": bank["question_bank_version"],
                                       "sha256": bank_hash}, **choose(target)}


def check_groups(results, target, start):
    """Stop if anything in groups is not from the checklist for this target. Some may be missing"""
    move = f"{checklist.GROUPS}, findings, and results"
    with checklist.opened(results, checklist.GROUPS) as folder:
        names = checklist.names_in(folder) if folder else set()
        if not names:
            return
        contents = checklist.build_contents(checklist.build_groups(target), start)
        for name in contents:
            if name in names:
                checklist.check_other(folder, name, contents[name](), move)
        extra = checklist.stray(names, contents, "Nothing was written")
        if extra:
            raise Stop(extra)


def has_answers(results):
    try:
        return bool(results.stat(ANSWERS))
    except FileNotFoundError:
        return False
    except OSError as error:
        raise Stop(f"{ANSWERS} in the --out folder cannot be looked up: {cause(error)}. Run this "
                   "again") from None


def refuse_answers(results):
    if has_answers(results):
        raise Stop(NO_QUESTIONS)


def write_questions(results, content, target_hash, out):
    """Create questions.json unless it is there. Return whether this run did. Never replace or mix.

    What this reports is what it finds at the end, as for the checklist.
    """
    new = False
    if checklist.is_same(results, OUTPUT, content) is None:
        # From here on, Ctrl+C is ignored. It could only make a finished list look unfinished.
        signal.signal(signal.SIGINT, signal.SIG_IGN)
        new = checklist.add_file(results, OUTPUT, content, OTHER,
                                 lambda: refuse_answers(results), ANSWERS)
    there = checklist.is_same(results, OUTPUT, content)
    if not there:
        raise Stop(OTHER if there is False else f"{OUTPUT} was moved or deleted during this run. "
                   "Run this again")
    checklist.check_unchanged(results, target_hash, out, f"{OUTPUT} is for the earlier one. {KEPT}")
    return new


def run(options):
    """Write questions.json, and return the text to print.

    The text says what the list is and how to use it, but repeats no question. The AI tool needs
    the whole record of each one, and the first ones are not yet those to ask.
    """
    with open_chosen("out", options.out) as results:
        target, target_hash = load_target(results)
        start = checklist.origin(target, target_hash)
        check_groups(results, target, start)
        data = build_list(target, start)
        content, chosen = encode(data), data["questions"]
        new = write_questions(results, content, target_hash, options.out)
        answered = has_answers(results)
    attacks, waiting = load_shared("attacks")[0]["attacks"], data["unreviewed"]
    reviewed = f"{len(chosen) - waiting} of these" if waiting else "all"
    inferred = collections.Counter(item["can_be_inferred"] for item in chosen)
    size, how = content.count(b"\n"), "written by this run" if new else "which was there already"
    lines = [
        f"{len(chosen)} question(s) are in {OUTPUT} ({size:,} lines), {how}. This command "
        "asked and answered none.",
        f"  {sum(item['needed_before_start'] for item in chosen)} are needed before the start. "
        f"{sum(item['ask_when'] != 'Always' for item in chosen)} have a condition in ask_when.",
        f"  The answer can be inferred for {inferred['Yes']}, partly for {inferred['Partly']}, and "
        f"not for {inferred['No']}.",
        "First finish looking in the code and documents. For each question, in this order:",
        "  1. Judge ask_when. Drop the question only if the condition is not met, and say why.",
        "  2. Look for the answer where where_to_look says. Infer it only if can_be_inferred "
        "allows that, and say from what.",
        f"Only then send the user ONE list, ordered by rank, of at most the first {MAX_ASKED} that "
        "are still open and whose answer could change a result or a score. The order by rank holds "
        "for any subset.",
        "After that, every question that still applies and has no answer becomes an assumption "
        "with its if_nobody_knows text, except where that text says to stop. This includes those "
        f"that the user skipped among the {MAX_ASKED}."]
    lines += [f"{item['id']} must have an answer (must_be_answered): without one, do not start the "
              f"threat model. If you ask it, it counts as one of the {MAX_ASKED}."
              for item in chosen if "must_be_answered" in item]
    lines += [f"No question set exists for {name}. Only the core questions and those of other "
              "archetypes were chosen, so nothing asks about what is special to it. Tell the user."
              for name in data["archetypes_without_questions"]]
    if answered:
        lines.append(f"{ANSWERS} is there already. This command has not read or checked it.")
    if "high_level" in data:
        lines.append("High-level only, because this target cannot be broken down. Its threat "
                     "model must be labeled high-level.")
    return "\n".join([
        *lines, f"Kept for scoring, not for now: {', '.join(data['scoring_questions'])}.",
        f"Draft: {reviewed} {len(chosen)} questions were reviewed. "
        f"{checklist.unreviewed(attacks)} of the {len(attacks)} attacks in the catalog and the "
        f"archetypes {', '.join(data['draft_archetypes']) or '(none)'} were not. Question bank "
        f"version {data['question_bank']['version']}, catalog version "
        f"{data['catalog']['version']}."])
