"""Make additional-details.html and threats.csv, and replace files together with results.json.

results.json holds text from an AI that read untrusted code. The page takes it as data only, and
the spreadsheet must not run it.
"""
import contextlib
import csv
import hashlib
import io
import json
import os
import re
import secrets
import signal

from redact import cause
from safefiles import BLANK, SHARED, Changed, Stop, installed
from scan import save

REPORT, SHEET = "additional-details.html", "threats.csv"
KINDS = ("threat", "to confirm", "hardening gap")  # in the order of the reports
MAX_OLD = 512 * 1024 * 1024  # bytes read of an earlier output. The page escapes some characters
LEVELS = ("Critical", "High", "Medium", "Low", "None", "Informational")
# The last line of report.html: the SHA-256 of threats.csv, and of all before it with that one.
SIGNED = re.compile(rb"<!-- StrideAgent ([0-9a-f]{64}) ([0-9a-f]{64}) -->\n\Z")
FORMULA_STARTS = "=+-@\uff1d\uff0b\uff0d\uff20"  # also the wide forms
# Some spreadsheets split at semicolons, so what follows one can start a cell too.
AFTER_SEMICOLON = re.compile(f'(;(?:"|{BLANK.pattern[:-1]})*)(?=[{re.escape(FORMULA_STARTS)}])')
COLUMNS = (  # heading, field of a threat. The same words as in the reports, without attack codes
    ("ID", "id"), ("Kind", "kind"), ("Severity", "level"), ("CVSS score", "score"),
    ("CVSS vector", "vector"), ("Attacker", "attacker"), ("Title", "title"),
    ("Description", "description"), ("Impact", "impact"),
    ("Mitigation/Resolution", "mitigation"), ("New requirement", "requirement"),
    ("Threat Type", "stride"), ("Component", "component_name"),
    ("All affected components", "locations"), ("Entry points", "places"),
    ("Status", "status"), ("Additional notes", "notes"),
    ("A customer or third party must also", "other_party_action"),
    ("Users or records affected", "affected"), ("Fix owner", "fix_owner"),
    ("People can be harmed", "people_can_be_harmed"),
    ("Needs safety review", "needs_safety_review"),
    ("Temporary level", "temporary_level"), ("Report label", "label"))


def digest(content):
    return hashlib.sha256(content).hexdigest().encode()


def severity_order(threat):
    """Sort by kind, as in the reports, then level, score, and ID."""
    return (KINDS.index(threat.get("kind", "threat")), LEVELS.index(threat["level"]),
            -threat["score"],
            int(threat["id"].rsplit("-", 1)[1]))


def cell(value):
    """Return the text of a cell. A spreadsheet must not take it as a formula."""
    if isinstance(value, bool):
        return "yes" if value else "no"
    text = ", ".join(map(str, value)) if isinstance(value, list) else str(value)
    text = AFTER_SEMICOLON.sub(r"\1'", text)
    shown = text[BLANK.match(text).end():]
    if text.startswith(("\t", "\r", "\n")) or shown and shown[0] in FORMULA_STARTS:
        return "'" + text
    return text


def locations(threat, components):
    """List each component once, identifying the part when a fix spans parts."""
    names = threat.get("components") or [threat.get("component", "")]
    parts = threat.get("parts", [])
    places = ", ".join(components.get(name, name) for name in names)
    return f"{places} ({', '.join(parts)})" if len(parts) > 1 else places


def sheet(data):
    """Return threats.csv: one row for each threat, the most severe first."""
    text = io.StringIO()
    # Someone who gets only this file must not take a partial or draft result for a complete one.
    label = " and ".join(data["labels"]) + (" (draft)" if any(data["draft"].values()) else "")
    rows = csv.writer(text, quoting=csv.QUOTE_ALL, lineterminator="\r\n")
    rows.writerow(name for name, _ in COLUMNS)
    components = {item["id"]: item["name"] for item in data.get("model", {}).get("components", [])}
    entries = {item["id"]: item["name"] for item in data.get("entries", [])}
    for threat in sorted(data["threats"], key=severity_order):
        views = [threat, *threat.get("also_found", [])]  # also what only a merged finding asks
        actions = " | ".join(dict.fromkeys(view["other_party_action"] for view in views
                                           if "other_party_action" in view))
        row = {**threat, "label": label, "other_party_action": actions,
               "kind": threat.get("kind", "threat"),
               "component_name": components.get(threat.get("component"),
                                                threat.get("component", "")),
               "locations": locations(threat, components),
               "places": [entries.get(name, name) for name in threat.get("entries", [])]}
        if row["kind"] == "hardening gap":
            row.update(score="", vector="")
        rows.writerow(cell(row.get(field, "")) for _, field in COLUMNS)
    # The mark tells spreadsheets that it is UTF-8. An edited results.json can have half characters.
    return text.getvalue().encode("utf-8-sig", "replace")


def page(data, table, pictures=b""):
    """Return the installed template with the data, and a line that signs it.

    pictures is HTML that this program made. It stands before all else, and has no script.
    """
    before, _, after = installed()[SHARED["template"]].partition(b"__RESULTS__")
    before = before.replace(b"<main>", b"<main>" + pictures, 1)
    # With every < escaped, no text can end the script block. All else is ASCII already.
    text = json.dumps(data, separators=(",", ":")).replace("<", "\\u003c").encode("ascii")
    return signed(before + text + after, table)


def signed(content, companion):
    """Return a page with a last line that signs it, and the file that belongs to it."""
    return content + b"<!-- StrideAgent %s %s -->\n" % (digest(companion),
                                                        digest(content + digest(companion)))


def signature(content):
    """Return the SHA-256 of the file that an unchanged page of this program names, or None."""
    found = SIGNED.search(content[-200:])
    if found and digest(content[:len(content) - len(found[0])] + found[1]) == found[2]:
        return found[1]
    return None


def read_old(results, name, limit=MAX_OLD):
    """Return the bytes of an earlier output file, or None if there is none."""
    try:
        with results.open_file(name) as stream:
            return stream.read(limit + 1)
    except FileNotFoundError:
        return None
    except (OSError, Changed) as error:
        raise Stop(f"the earlier {name} cannot be read: {cause(error)}. It was kept") from None


def refuse_others(old, new, previous, details=None):
    """Stop if a file would be replaced that this program did not write.

    It did if the file has the new content, if a page signs itself, if a PDF is the one that its
    page names, or if the spreadsheet is the one that the earlier page names or that the earlier
    results.json gives. details is the earlier page that names a spreadsheet.
    """
    named = {name: signature(content or b"") for name, content in old.items()
             if name.endswith(".html")}
    for name, content in old.items():
        if content is None or content == new.get(name):
            continue
        if name == SHEET:
            known = digest(content) == signature(details or b"") or bool(previous) and (
                content == sheet(previous))
        elif name.endswith(".pdf"):
            known = digest(content) == named.get(f"{name[:-4]}.html")
        else:
            known = named[name] is not None
        if not known:
            raise Stop(f"{name} in the --out folder was not written by this program, or was "
                       "changed since. It was kept, and nothing was written. Move it away, or "
                       "use another --out folder")


@contextlib.contextmanager
def uninterrupted():
    """Ignore Ctrl+C for a short step that must not stop halfway."""
    before = signal.signal(signal.SIGINT, signal.SIG_IGN)
    try:
        yield
    finally:
        signal.signal(signal.SIGINT, before)


def check_same(results, name, old, done):
    """Stop if a file that is to be replaced is not the one that was read before."""
    if old[name] is not None and read_old(results, name) != old[name]:
        raise Stop(f"{name} was changed during this run. It was kept, and "
                   + (f"only {' and '.join(done)} were replaced" if done else
                      "nothing was replaced") + ". Move it away, then run this again")


def replace_all(results, new, old):
    """Write all of the new files first, then put each in place, in the order of new."""
    staged = {name: f".{name}.{secrets.token_hex(16)}.tmp" for name in new}
    done, name = [], ""
    try:
        for name, content in new.items():
            save(results, staged[name], content)
        for name in new:  # before the first swap, so that all files stay as they are
            check_same(results, name, old, done)
        with uninterrupted():
            for name, temporary in staged.items():
                # A link never replaces a file that appeared during this run.
                move = os.link if old[name] is None else os.replace
                check_same(results, name, old, done)
                move(results.locate(temporary), results.locate(name), src_dir_fd=results.handle,
                     dst_dir_fd=results.handle)
                done.append(name)
    except OSError as error:
        what = (f"only {' and '.join(done)} were replaced. Run this again" if done
                else "nothing was replaced")
        raise Stop(f"{name} could not be written, and {what}: {cause(error)}") from None
    finally:
        for temporary in staged.values():  # gone after a swap
            with contextlib.suppress(OSError):
                os.unlink(results.locate(temporary), dir_fd=results.handle)
