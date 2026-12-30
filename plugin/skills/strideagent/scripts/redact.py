"""Find the secrets that rules/secrets.json describes, and replace each one with a label."""
import bisect
import functools
import re

from safefiles import load_rules, name_pattern, rule_patterns

ORDINARY = re.compile(r"[A-Za-z0-9_.+-]+")
# From the start of a line up to a value, if no other = or : is before it in the line, and the line
# above does not go on in this one. Then the value up to the end of the line, or its first quote.
BEFORE = r"(?:^|(?<!\\)(?<!\\\r)(?:\r\n|\r|\n))[^=:\r\n]*(?::?=|:)[ \t]*"
TO_LINE_END = re.compile(BEFORE + r"([^\"' \t\r\n][^\r\n]*)(?<!\\)(?![^\r\n])")
TO_QUOTE = re.compile(BEFORE + r"[\"']")
MASK = "~"  # hides labels from the rules, because it has no special meaning in any of them


@functools.cache
def patterns():
    """Return (ID, pattern, group, pattern of file names or None, texts) for each rule."""
    rules = load_rules("secrets")
    return [(rule["id"], pattern, rule["group"],
             name_pattern(rule["files"]) if "files" in rule else None, rule.get("contains", [""]))
            for rule, pattern in zip(rules["patterns"], rule_patterns(rules, "secrets.json")[0])]


@functools.cache
def not_secret():
    return rule_patterns(load_rules("secrets"), "secrets.json")[1]


@functools.cache
def label_pattern():
    return re.compile(r"\[SECRET:(?:" + "|".join(name for name, *_ in patterns()) + r")\]")


def search(text, file):
    """Return (start, end, rule ID) for each secret, in order and without overlaps.

    file is the name of the file that the text is from, because some rules are only for some files.
    If it is None, all rules apply. Each search goes on one character after the start of the last
    match, so no match hides another. The rules for some files go on after the last value instead: a
    match inside it cannot end later, and a long line of assignments would take too long.
    Overlapping matches become one, named after the rule that comes first in the file. A label
    from an earlier run is not a secret, and no rule sees what is written in it.
    """
    original, text = text, label_pattern().sub(lambda label: MASK * len(label[0]), text)
    has_labels, size = text != original, len(text)
    found, harmless = {}, not_secret().fullmatch  # found has the longest span for each start
    for rank, (name, pattern, group, files, contained) in enumerate(patterns()):
        if files and file is not None and not files.fullmatch(file) or not any(
                part in text for part in contained):
            continue
        find = pattern.search  # looked up once, because there can be millions of searches
        match = find(text)
        while match:
            start, end = match.span(group)
            known = found.get(start)
            if not known or end > known[1]:  # else an earlier rule has found all of it
                value = text[start:end]
                if has_labels:
                    value = value.strip(MASK) and value.replace(MASK, "x")
                if value and not (files and harmless(value)):
                    found[start] = (start, end, *(known[2:] if known else (rank, name)))
            # Always at least one character on, also if a wrong rule captures nothing. Python would
            # search from beyond the end of the text as if from the end, again and again.
            position = end if files and end > start else match.start() + 1
            match = find(text, position) if position <= size else None
    return joined(found.values())


def joined(spans):
    """Join (start, end, rank, name) that overlap, not those that touch. The lowest rank names."""
    result, last, first = [], 0, None
    for start, end, rank, name in sorted(spans):
        rule = rank, name
        if start < last:
            start, end, rule = result.pop()[0], max(end, last), min(rule, first)
        result.append((start, end, rule[1]))
        last, first = end, rule
    return result


def render(text, found):
    """Put a label in place of each secret. Return the text, and where each label ends in it."""
    parts, ends, position, length = [], [], 0, 0
    for start, end, name in found:
        parts += [text[position:start], f"[SECRET:{name}]{breaks_inside(text, start, end)}"]
        length, position = length + len(parts[-2]) + len(parts[-1]), end
        ends.append(length)
    return "".join(parts) + text[position:], ends


def stand_alone(text, found):
    """Tell whether labels for these secrets cannot reveal another one. Saves most second searches.

    That is so for ordinary characters between two separators, or in a pair of quotes. It is also
    so for any value that is the first one in its line, up to the end of the line or in
    quotes: no rule can match from before the value into it, or from it into the next line.
    """
    whole = first = None  # places of such values, only looked up when they are needed
    for start, end, _ in found:
        if whole and (start, end) in whole:
            continue
        before, after = text[start - 1:start], text[end:end + 1]  # both can be empty
        quoted = before == after and before in "\"'"
        if (quoted or before in " \t\r\n=:|,;" and after in " \t\r\n|,;&}") and ORDINARY.fullmatch(
                text, start, end):
            continue
        if quoted:
            first = first or {match.end() for match in TO_QUOTE.finditer(text)}
            if start not in first or re.search(r"[\r\n]", text[start:end]):
                return False
            continue
        if whole is None:
            whole = {match.span(1) for match in TO_LINE_END.finditer(text)}
        if (start, end) not in whole:
            return False
    return True


def original(position, side, found, ends):
    """Undo what render() did to a position. Inside a label, return that side of its secret."""
    index = (bisect.bisect_left if side else bisect.bisect_right)(ends, position)
    position += found[index - 1][1] - ends[index - 1] if index else 0
    inside = index < len(found) and position > found[index][0]
    return found[index][side] if inside else position


def find_secrets(text, file=None):
    """Return (start, end, rule ID) for each secret that redact() replaces, as search() does.

    A label can reveal the start of another secret beside it, so a text with labels is searched
    again, until there is nothing new. All positions are those in the original text.
    """
    found = search(text, file)
    while not stand_alone(text, found):
        rendered, ends = render(text, found)
        more = search(rendered, file)
        if not more:
            break
        both = [(original(start, 0, found, ends), original(end, 1, found, ends), 0, name)
                for start, end, name in more]
        both = joined(both + [(start, end, 1, name) for start, end, name in found])
        if [span[:2] for span in both] == [span[:2] for span in found]:
            break
        found = both
    return found


def breaks_inside(text, start, end):
    """Return the line breaks of a part to remove, so that the text keeps as many as it has.

    A CRLF that is only half inside belongs to the text around the part. A CR becomes a LF where
    it would otherwise form one CRLF with a LF that was not beside it.
    """
    if text.find("\n", start, end) < 0 and text.find("\r", start, end) < 0:
        return ""
    following, kept = text[end:end + 1], []
    start += text[start - 1:start + 1] == "\r\n"
    end -= text[end - 1:end + 1] == "\r\n"
    for this in reversed(re.findall(r"\r\n|\r|\n", text[start:end])):
        following = "\n" if this == "\r" and following == "\n" else this
        kept.append(following)
    return "".join(reversed(kept))


def redact(text, file=None):
    """Replace each secret with a label such as [SECRET:aws-key]. Line breaks inside it stay."""
    return render(text, find_secrets(text, file))[0]


def redact_path(path):
    """Replace secrets in a relative path. An assigned value ends with its folder or file name."""
    return "/".join(map(redact, redact(path, "").split("/")))


def cause(error):
    """Say why a file or folder could not be used: the system's words, or that it has changed."""
    return shown(getattr(error, "strerror", None) or "it changed, or is not of the right kind")


def shown(value, limit=1000):
    """Make text safe to print: no secrets, and control and non-ASCII characters as escapes."""
    return ascii(redact(str(value)))[1:-1][:limit]
