"""The checklist command: put every attack that fits the confirmed target into groups to check."""
import contextlib
import functools
import hashlib
import itertools
import os
import re
import signal

from redact import cause, shown
from safefiles import (
    Changed,
    Folder,
    Stop,
    load_shared,
    warn,
)
from scan import check_out, encode, open_chosen, save
from target import TARGET, load_target, read_target

NAME, HELP = "checklist", "create the groups of attacks to check for the confirmed target"
GROUPS, QUESTIONS = "groups", "questions.json"
MAX_GROUP = 8  # attacks
MAX_SHOWN = 100  # parts and pairs in the printed text, so always all parts
# The SHA-256 of target.json, the attack catalog, and in a list also of the question bank.
SOURCES = re.compile(rb'"(?:target_)?sha256": "([0-9a-f]{64})"')
BETWEEN = "Between two parts"  # instead of a domain, for a group about the flows between them
KEPT = "Nothing was replaced. Use a new --out folder, or move groups, findings, and results away"
OTHER = (f"{GROUPS} in the --out folder has other content, such as groups for an earlier target or "
         f"catalog. {KEPT}")
NO_GROUP = f"there are findings, but no groups that they belong to. {KEPT}"


class NotTakenBack(Stop):
    """A file is newer than the one that should follow it, and could not be deleted."""


def add_options(parser):
    parser.add_argument("--out", required=True, metavar="DIR",
                        help="results folder that holds target.json")


def domain_number(attack):
    return int(attack["domain"].split(".")[0])


def order(attack):
    """Domain 2 comes before 10, and attack X-99 before X-100."""
    prefix, number = attack["id"].split("-")
    return domain_number(attack), prefix, int(number)


def fits(attack, part):
    return (attack["platform"] in ("Any", *part["platforms"])
            and not set(part["archetypes"]).isdisjoint(attack["archetypes"]))


def build_groups(target):
    """Return (IDs of one or two parts, attacks) for each group, in order.

    First each part on its own. Then one short group for each connected pair, with the few attacks
    on the way between two parts that fit either of them: login, rights, and transport. All else
    was asked for each part. No group has more than MAX_GROUP attacks.
    """
    parts = {part["id"]: part for part in target["parts"]}
    attacks, groups = sorted(load_shared("attacks")[0]["attacks"], key=order), []
    fitting = {name: {attack["id"] for attack in attacks if fits(attack, part)}
               for name, part in parts.items()}
    pairs = [[name for name in parts if name in (pair["from"], pair["to"])]
             for pair in target["connections"]]
    pairs.sort(key=lambda pair: [list(parts).index(name) for name in pair])
    for names in [[name] for name in parts] + pairs:
        ids = set().union(*(fitting[name] for name in names))
        pair = len(names) > 1
        chosen = [attack for attack in attacks if attack["id"] in ids
                  and (not pair or attack.get("between_parts"))]
        alike = [chosen] if pair else [
            list(same) for _, same in itertools.groupby(chosen, domain_number)]
        for same in alike:
            groups += [(names, same[start:start + MAX_GROUP])
                       for start in range(0, len(same), MAX_GROUP)]
    return groups


def domain_of(parts, attacks):
    """Return the domain of a group, in words."""
    return attacks[0]["domain"] if len(parts) == 1 else BETWEEN


def unreviewed(attacks):
    return sum(attack["review"] == "To review" for attack in attacks)


def unreviewed_severity(attacks):
    return sum(attack.get("severity", {}).get("review") != "Reviewed" for attack in attacks)


def harms(attack):
    """Tell whether the catalog says that people can be harmed."""
    return bool({"MSI:S", "MSA:S"} & set(attack.get("severity", {}).get("vector", "").split("/")))


def harm_hidden(attacks):
    """Return the IDs of attacks with a temporary level although people can be harmed."""
    return list(dict.fromkeys(
        attack["id"] for attack in attacks
        if "level" in attack.get("severity", {}) and harms(attack)))


def origin(target, target_hash):
    """Return what each output starts with, so that a later check can see a change."""
    catalog, catalog_hash = load_shared("attacks")
    used = {name for part in target["parts"] for name in part["archetypes"]}
    return {"format_version": 1, "target_sha256": target_hash,
            "draft_archetypes": [item["id"] for item in load_shared("archetypes")[0]["archetypes"]
                                 if item["id"] in used and item["status"] != "supported"],
            "catalog": {"version": catalog["catalog_version"], "sha256": catalog_hash},
            **({"high_level": True} if "cannot_break_down" in target else {})}


def check_other(folder, name, content, move):
    """Stop if a file of the other command is there, but is not exactly what it must be.

    content is that for the current target and shared files, and move names what the user can move
    away. The SHA-256 values at the start of each output can tell why a file is different.
    """
    where = f"{path_of(folder, name)} in the --out folder"
    advice = f"Nothing was written. Use a new --out folder, or move {move} away"
    try:
        with folder.open_file(name) as stream:
            found = stream.read(len(content) + 1)
    except FileNotFoundError:
        return
    except (OSError, Changed) as error:
        raise Stop(f"{where} is not usable: {cause(error)}. {advice}") from None
    if found == content:
        return
    now, then = SOURCES.findall(content), SOURCES.findall(found)
    other = [source for source, one, two in zip((TARGET, "attack catalog", "question bank"),
                                                now, then) if one != two]
    if len(now) == len(then) and set(now) != set(then):  # else only their order was changed
        raise Stop(f"{where} is for another {' and '.join(other)}, such as an earlier one. "
                   f"{advice}")
    raise Stop(f"{where} is not usable: it was changed or damaged, or made by another version of "
               f"StrideAgent. {advice}")


def build_contents(groups, start):
    """Return a function for each file name, so that only one group at a time is in memory."""
    def content(number, parts, attacks):
        return encode({**start, "group": number, "groups": len(groups), "parts": parts,
                       "domain": domain_of(parts, attacks), "unreviewed": unreviewed(attacks),
                       "attacks": attacks})

    return {f"{number:02}.json": functools.partial(content, number, *group)
            for number, group in enumerate(groups, 1)}


def path_of(folder, name):
    """Return where a file is in the results folder."""
    return f"{os.path.basename(folder.path)}/{name}" if folder.outer else name


def is_same(folder, name, content):
    """Compare a file with what it must be. Return None if there is no such file."""
    try:
        with folder.open_file(name) as stream:
            return stream.read(len(content) + 1) == content
    except FileNotFoundError:
        return None
    except Changed:
        return False
    except OSError as error:
        raise Stop(f"{path_of(folder, name)} cannot be read: {cause(error)}. Nothing was "
                   "replaced. Run this again") from None


def names_in(folder):
    return {name for name in folder.names() if not name.startswith(".")}  # .DS_Store, for example


@contextlib.contextmanager
def opened(results, name):
    """Open a folder in the results folder. Give None if there is none.

    A system error while the folder is used, such as while it is listed, also becomes a Stop.
    """
    try:
        try:
            folder = Folder(name, results)
        except FileNotFoundError:
            folder = None
        with folder or contextlib.nullcontext():
            yield folder
    except (OSError, Changed) as error:
        raise Stop(f"{name} in the --out folder is not a folder that can be read: {cause(error)}"
                   ) from None


def stray(names, contents, kept):
    """Return the message for names in groups that the checklist does not have, or None.

    Only for when all groups that are there are right: then moving these is all it takes.
    """
    extra = sorted(names - set(contents))
    if not extra:
        return None
    first, one = f"{GROUPS}/{shown(extra[0])}", len(extra) == 1
    what = first if one else f"{first} and {len(extra) - 1} more in {GROUPS}"
    return (f"{what} in the --out folder {'does' if one else 'do'} not belong to the checklist for "
            f"this {TARGET}. {kept}. Removing or moving "
            f"{'that one file' if one else f'these {len(extra)} files'} is enough for that")


def groups_there(results, contents):
    """Return the names of the groups that are there now.

    Stop if there is anything else, or a finding without its group. The findings are listed first,
    because a finding can only be made after its group.
    """
    with opened(results, "findings") as folder:
        findings = names_in(folder) if folder else set()
    with opened(results, GROUPS) as folder:
        there = names_in(folder) if folder else set()
        same = {name: is_same(folder, name, contents[name]()) for name in contents if name in there}
    if False in same.values():
        raise Stop(OTHER)
    present = {name for name in same if same[name]}
    extra = stray(there, contents, "Nothing was replaced")
    if extra:
        raise Stop(f"{extra}. Also, {NO_GROUP}" if findings - present else extra)
    if findings - present:
        raise Stop(NO_GROUP)
    return present


def refuse_finding(results, name):
    with opened(results, "findings") as folder, contextlib.suppress(FileNotFoundError):
        if folder and folder.stat(name):
            raise Stop(NO_GROUP)


def add_file(folder, name, content, other, refuse, later):
    """Create a file unless it is there. Return whether this run did.

    refuse() must stop if what is made from this file, such as the finding for a group, is there. A
    file is never added to that, because the next run could not tell that they do not belong
    together. If it arrives while the file is written, that is seen just afterwards. Then the file
    is taken back. other is the message for a file with other content, and later names what may be
    older than the file.
    """
    refuse()
    try:
        save(folder, name, content)
    except FileExistsError:  # another run was faster
        if is_same(folder, name, content) is False:
            raise Stop(other) from None
        return False
    try:
        refuse()
    except BaseException as problem:
        try:
            if is_same(folder, name, content):
                os.unlink(folder.locate(name), dir_fd=folder.handle)
        except (OSError, Stop) as error:
            warn(f"{path_of(folder, name)} may be newer than {later}, but could not be deleted: "
                 f"{cause(error)}. Delete it yourself")
            if isinstance(problem, Stop):
                raise NotTakenBack(str(problem)) from None
        raise
    return True


def check_unchanged(results, target_hash, out, made):
    """Stop unless target.json and the path of the results folder are still what this run used."""
    if hashlib.sha256(read_target(results)).hexdigest() != target_hash:
        raise Stop(f"{TARGET} has changed during this run, so {made}")
    check_out(out, results)


def write_groups(results, contents, target_hash, out):
    """Add the groups that are missing, and return their number. Never replace or mix.

    contents is what build_contents() returns. A run can stop halfway. Each group says how many
    there are, so the set does not look complete, and the next run adds the rest. What this reports
    is what it finds at the end: other programs can add, change, or move files in the meantime.
    """
    present, stopped, failure, new = groups_there(results, contents), [], "", 0
    unsafe = False
    try:
        with contextlib.suppress(FileExistsError):
            os.mkdir(results.locate(GROUPS), 0o700, dir_fd=results.handle)
    except OSError as error:
        raise Stop(f"{GROUPS} cannot be created in the --out folder: {cause(error)}") from None

    def stop(*_):  # takes effect between two groups. A second Ctrl+C does so at once
        stopped.append(True)
        signal.signal(signal.SIGINT, signal.default_int_handler)

    signal.signal(signal.SIGINT, stop)
    with opened(results, GROUPS) as folder:
        for name in contents:
            if name in present or not folder:  # not even a folder: it was moved just now
                continue
            if stopped:
                failure = "interrupted. "
                break
            try:
                new += add_file(folder, name, contents[name](), OTHER,
                                functools.partial(refuse_finding, results, name), "its finding")
            except Stop as problem:
                failure, unsafe = f"{problem}. ", isinstance(problem, NotTakenBack)
                break
    try:
        there = groups_there(results, contents)
        check_unchanged(results, target_hash, out, f"{GROUPS} is for the earlier one, with "
                        f"{len(there)} of its {len(contents)} groups. {KEPT}")
    except Stop as problem:  # keep the first cause, but do not say the same twice
        raise Stop(problem if str(problem) in failure else f"{failure}{problem}") from None
    if unsafe:  # even if the set is complete, one of its groups is newer than its finding
        raise Stop(f"{failure}Do not use the checklist: a group in it is newer than its finding")
    if len(there) < len(contents):
        raise Stop(f"{failure or 'Groups were moved or deleted during this run. '}The checklist is "
                   f"not complete: {len(there)} of {len(contents)} groups are there, and this run "
                   f"wrote {new}. Run this again to add the others")
    return new


def run(options):
    """Write groups/NN.json, and return the text to print."""
    import questions  # not above, because questions imports this module
    with open_chosen("out", options.out) as results:
        target, target_hash = load_target(results)
        groups = build_groups(target)
        start = origin(target, target_hash)
        check_other(results, QUESTIONS, encode(questions.build_list(target, start)),
                    f"{QUESTIONS} and answers.json")
        new = write_groups(results, build_contents(groups, start), target_hash, options.out)
    lines = [f"The checklist is complete: {len(groups)} group(s) in {GROUPS}, {new} of them new. "
             "No attack was checked yet."]
    for names, same in itertools.groupby(groups, lambda group: group[0]):
        sizes = [len(attacks) for _, attacks in same]
        lines.append(f"  {' with '.join(names)}: {sum(sizes)} attacks in {len(sizes)} group(s)")
    if len(lines) > MAX_SHOWN + 1:
        lines[MAX_SHOWN + 1:] = [f"  and {len(lines) - MAX_SHOWN - 1} more connected pairs"]
    if "high_level" in start:
        lines.append("  High-level only, because this target cannot be broken down. Its threat "
                     "model must be labeled high-level.")
    elif target["level"] > 2 and not target["connections"]:
        lines.append("  No connected parts are recorded, so no flow between parts is covered.")
    waiting = sum(unreviewed_severity(attacks) for _, attacks in groups)
    temporary = sum("level" in attack.get("severity", {})
                    for _, attacks in groups for attack in attacks)
    severity = (f"Severity ratings are drafts: {waiting} are not reviewed, and {temporary} of them "
                "have a temporary level. ") if waiting else ""
    lines.append(f"Draft: {sum(unreviewed(attacks) for _, attacks in groups)} of these "
                 f"{sum(len(attacks) for _, attacks in groups)} attacks and the archetypes "
                 f"{', '.join(start['draft_archetypes']) or '(none)'} have no expert review yet. "
                 f"{severity}Catalog version {start['catalog']['version']}.")
    harm = harm_hidden(attack for _, attacks in groups for attack in attacks)
    if harm:
        more = f" and {len(harm) - MAX_SHOWN} more" if len(harm) > MAX_SHOWN else ""
        lines.append("People can be harmed (MSI:S or MSA:S in the vector), but the temporary level "
                     f"counts for: {', '.join(harm[:MAX_SHOWN])}{more}. Check these with care.")
    return "\n".join(lines)
