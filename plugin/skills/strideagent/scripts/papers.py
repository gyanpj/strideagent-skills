"""The two reports for people: a short executive report, and a detailed one.

They are made only from the data of results.json. Its texts come from an AI that read untrusted
code, so each is escaped, and the pages have no script and load nothing. No internal code or ID is
shown.
"""
import collections
import datetime
import re

import drawing
import render
from drawing import clean
from safefiles import load_shared

EXECUTIVE, DETAILED = "Executive_Summary_Threat_Model_Report", "Detailed_Threat_Model_Report"
MAX_PAGES = 3  # of the executive report
MAX_ARTIFACTS = 10  # rows in the executive report. The detailed one lists all
LEVELS = ("Critical", "High", "Medium", "Low", "None", "Informational")
FULL = ("Critical", "High")  # levels whose threats get a table of their own
STRIDE = ("Spoofing", "Tampering", "Repudiation", "Information disclosure", "Denial of service",
          "Elevation of privilege")
AREAS = (  # name, domains of the catalog
    ("User authentication", (3,)), ("Authorization", (4, 5)), ("Data in transit", (7,)),
    ("Data at rest", (6, 8)), ("Network security", (9, 2)), ("SIEM and logging", (11,)),
    ("Operating system and system security", (15, 13)), ("Web API", (10,)))
UNKNOWN = {"transport": "whether these connections are encrypted",
           "authentication": "whether a login is checked",
           "authorization": "whether access is checked",
           "encryption": "whether stored data is encrypted",
           "key_location": "where the key is kept",
           "siem": "whether security events reach monitoring"}
RESULTS = {"finding": "Threats found", "open items": "Only items to confirm or gaps",
           "mitigated": "Controls seen, no threat found",
           "not applicable": "Does not apply", "not assessed": "Not fully checked"}
STYLE = """
@page { size: A4; margin: 14mm 13mm; }
@page wide { size: A4 landscape; margin: 10mm; }
body { font: 10pt/1.4 Helvetica, Arial, sans-serif; color: #1a1a1a; background: #fff;
  max-width: 62rem; margin: 0 auto; padding: 1rem; overflow-wrap: anywhere; }
h1 { font-size: 19pt; margin: 0 0 2pt; } h2 { font-size: 14pt; margin: 16pt 0 5pt;
  border-bottom: 1.5pt solid #24405f; } h3 { font-size: 11pt; margin: 11pt 0 3pt; }
p { margin: 4pt 0; } ul { margin: 3pt 0; padding-left: 15pt; }
.meta { color: #444; margin-bottom: 8pt; }
.note { border-left: 3pt solid #8a5a00; background: #fbf6ea; padding: 4pt 8pt; margin: 6pt 0; }
table { border-collapse: collapse; width: 100%; margin: 5pt 0 9pt; table-layout: fixed; }
th, td { border: .75pt solid #8b95a1; padding: 3pt 5pt; text-align: left; vertical-align: top; }
th { background: #e8edf3; } thead { display: table-header-group; } tr { break-inside: avoid; }
h1, h2, h3 { break-after: avoid; } .whole { break-inside: avoid; }
.Critical { background: #8f0f0f; color: #fff; } .High { background: #f3c1ad; }
.Medium { background: #fbe6ae; } .Low { background: #dcebd5; } .level { font-weight: bold; }
.drawing { page: wide; break-inside: avoid; } .drawing svg { max-width: 100%; height: auto;
  max-height: 150mm; display: block; }
.key { columns: 2; font-size: 8.5pt; } .key li { break-inside: avoid; }
.vector { font-size: 8pt; }
@media print { body { max-width: none; padding: 0; margin: 0; } }
@media screen { .drawing { overflow-x: auto; } }
"""


def names(data, day=None):
    """Return the two file names, without their ending."""
    scope, version = data["scope"], data.get("product", {}).get("version")
    project = re.sub(r"[^\w.]+", "-", scope["name"]).strip("-_.") or "project"
    date = (day or datetime.date.today()).strftime("%m-%d-%Y")
    rest = "_".join(filter(None, (project, version, date)))
    return f"{EXECUTIVE}_{rest}", f"{DETAILED}_{rest}"


def number(threat):
    return int(threat["id"].rsplit("-", 1)[1])


def ordered(threats):
    return sorted(threats, key=lambda item: (LEVELS.index(item["level"]), -item["score"],
                                             number(item)))


def of_kind(data, kind):
    return ordered(item for item in data["threats"] if item.get("kind", "threat") == kind)


def brief(text, limit):
    """Return the first sentence of a text, or as many whole words as fit."""
    text = " ".join(text.split())
    first = re.split(r"(?<=[.!?])\s+(?=[A-Z])", text, maxsplit=1)[0]
    if len(first) <= limit:
        return first
    return first[:limit].rsplit(" ", 1)[0].rstrip(",;:") + "…"


def table(headings, rows, widths=()):
    """Return a table. A cell is a text, or (class, text), or [texts] for one line each."""
    def cell(value):
        style = ""
        if isinstance(value, tuple):
            style, value = f' class="level {value[0]}"', value[1]
        text = ("<br>".join(map(clean, value)) if isinstance(value, list) else clean(value))
        return f"<td{style}>{text}</td>"

    columns = "".join(f'<col style="width:{width}%">' for width in widths)
    return ("<table>" + (f"<colgroup>{columns}</colgroup>" if columns else "") + "<thead><tr>"
            + "".join(f'<th scope="col">{clean(name)}</th>' for name in headings)
            + "</tr></thead><tbody>"
            + "".join(f"<tr>{''.join(map(cell, row))}</tr>" for row in rows) + "</tbody></table>")


def bullets(items):
    return "<ul>" + "".join(f"<li>{clean(item)}</li>" for item in items) + "</ul>"


def page(title, body):
    """Return a whole HTML page. Its policy allows only the styles that are in it."""
    # Widths of columns are styles in the page, so inline styles are allowed. Nothing else is.
    policy = "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'"
    text = (f'<!DOCTYPE html>\n<html lang="en"><head><meta charset="utf-8">'
            f'<meta http-equiv="Content-Security-Policy" content="{policy}">'
            '<meta name="viewport" content="width=device-width, initial-scale=1">'
            f"<title>{clean(title)}</title><style>{STYLE}</style></head><body>{body}</body></html>\n")
    return text.encode("utf-8", "replace")


def header(data, title, day):
    product = data.get("product", {})
    version = f"Version {product['version']}" if "version" in product else "Version not given"
    date = (day or datetime.date.today()).strftime("%B %d, %Y")
    return (f"<h1>{clean(title)}: {clean(data['scope']['name'])}</h1>"
            f'<p class="meta">{clean(version)} · Reviewed on {clean(date)}</p>')


def state(data):
    """Return one or two lines about how far the result can be trusted (BR6)."""
    lines = ["Only Critical and High threats require a second look.",
             "Medium and Low were not rechecked."]
    if data.get("design_only"):
        lines.append("This threat model is based on requirements and design only. No code exists "
                     "yet.")
    if "Partial" in data["labels"]:
        lines.append("It is partial: some checks are not finished, so threats may be missing.")
    if "Preliminary" in data["labels"]:
        lines.append("It is preliminary: some input is missing, so results can change.")
    return (f'<p class="note">{clean(" ".join(lines))} The attack list and ratings are drafts. A '
            "security expert must review this report.</p>")


def levels_table(data):
    counts = data["counts"]
    shown = [level for level in LEVELS if level in LEVELS[:4] or counts[level]]
    return table([*shown, "To confirm"], [[*((level, counts[level]) for level in shown),
                                           counts.get("to_confirm", 0)]])


def plan(data):
    """Return the threats of the executive report in their order, and how many must be there."""
    proven, open_ones = of_kind(data, "threat"), of_kind(data, "to confirm")
    rows = sorted([*proven, *open_ones], key=lambda item: (
        LEVELS.index(item["level"]), item.get("kind") == "to confirm", -item["score"],
        number(item)))
    return rows, sum(item["level"] == "Critical" for item in rows)


def first_guess(data):
    """Return how many threats should fit on the pages of the executive report."""
    rows, must = plan(data)
    product = data.get("product", {"description": "", "use_cases": []})
    left = 58 * MAX_PAGES - 26 - len(product["description"]) / 95 - 1.5 * len(product["use_cases"])
    left -= 2.4 * min(len(data.get("artifacts", [])), MAX_ARTIFACTS)
    count = 0
    for item in rows:
        left -= 1 + max(len(item["title"]) / 38, len(brief(item["mitigation"], 180)) / 42,
                        len(brief(item.get("requirement", ""), 160)) / 30)
        if left < 0:
            break
        count += 1
    return max(count, must)


def executive(data, limit, day=None):
    """Return the executive report with at most limit threats, and all Critical ones."""
    rows, must = plan(data)
    shown = rows[:max(limit, must)]
    product = data.get("product", {"description": data["scope"]["name"], "use_cases": []})
    artifacts = data.get("artifacts", [])
    body = [header(data, "Threat model, executive summary", day), state(data),
            "<h2>Product</h2>", f"<p>{clean(brief_text(product['description'], 600))}</p>"]
    if product["use_cases"]:
        body += ["<h3>Critical use cases</h3>", bullets(product["use_cases"][:6])]
    body += ["<h2>Artifacts reviewed</h2>", table(
        ["Artifact", "Summary", "Name", "Path"],
        [[item["kind"].capitalize(), brief(item["summary"], 130), item["name"], item["path"]]
         for item in artifacts[:MAX_ARTIFACTS]], (12, 42, 22, 24))]
    if len(artifacts) > MAX_ARTIFACTS:
        body.append(f"<p>{len(artifacts) - MAX_ARTIFACTS} more are in the detailed report.</p>")
    body += ["<h2>Summary of threats</h2>", levels_table(data)]
    wanted = any("requirement" in item for item in shown)
    if shown:
        body.append(table(
            ["Threat", "Severity", "Proposed mitigation", *(["New requirement"] if wanted else [])],
            [[item["title"], (item["level"], item["level"] + (
                ", if confirmed" if item.get("kind") == "to confirm" else "")),
              brief(item["mitigation"], 180),
              *([brief(item.get("requirement", ""), 160)] if wanted else [])] for item in shown],
            (33, 12, 29, 26) if wanted else (42, 13, 45)))
    else:
        body.append("<p>No threats were found. This is no proof that the system is safe.</p>")
    rest = len(rows) - len(shown)
    gaps = data["counts"].get("hardening_gaps", 0)
    more = [f"{rest} more threats, none of them Critical" if rest else "",
            f"{gaps} hardening gap{'s' * (gaps != 1)} (missing good practice)" if gaps else ""]
    if any(more):
        body.append(f"<p>The detailed report also has {' and '.join(filter(None, more))}.</p>")
    return page(f"Executive summary: {data['scope']['name']}", "".join(body))


def brief_text(text, limit):
    return text if len(text) <= limit else text[:limit].rsplit(" ", 1)[0] + "…"


def attacks_by_domain():
    return {item["id"]: int(item["domain"].split(".")[0])
            for item in load_shared("attacks")[0]["attacks"]}


def security_rows(data):
    """Return a row for each area of security: what is done well, and the gaps (DR7, DR8)."""
    domain, seen = attacks_by_domain(), "design" if data.get("design_only") else "code"
    status = {int(item["domain"].split(".")[0]): item["result"] for item in data["domains"]}
    parts = {part["id"] for part in data["scope"]["parts"]}
    for name, domains in AREAS:
        good = list(dict.fromkeys(
            brief(item["reason"], 170) for item in data["other_results"]
            if item["result"] == "mitigated" and item["part"] in parts and item.get("reason")
            and any(domain.get(one) in domains for one in item["attack_ids"])))

        def own(kind, domains=domains):
            fitting = [item for item in of_kind(data, kind)
                       if any(domain.get(one) in domains for one in item["attack_ids"])]
            # First those that are mainly about this area, so that areas do not repeat each other.
            return sorted(fitting, key=lambda item: (
                domain.get(item["attack_ids"][0]) not in domains))

        found, unsure, weak = own("threat"), own("to confirm"), own("hardening gap")
        gaps = [f"{item['title']} ({item['id']})" for item in found[:2]]
        if len(found) > 2:
            gaps.append(f"And {len(found) - 2} more.")
        if not found:
            gaps = [f"To confirm: {item['title']} ({item['id']})" for item in unsure[:2]]
        if not gaps:
            gaps = [f"{item['title']} ({item['id']})" for item in weak[:2]]
        empty = ("Does not apply" if all(status[one] == "not applicable" for one in domains)
                 else "Not known")
        yield [name, [f"{text} (seen in {seen})" for text in good[:2]] or empty,
               gaps or ("None found" if good else empty)]


def threat_table(item, components, beside):
    """Return the table of one threat (TT1 to TT10)."""
    notes = [item.get("notes", "")]
    if beside:
        notes.append(f"See also {', '.join(beside)}, on the same entry point.")
    rows = [("Title", item["title"]), ("Description", item["description"]),
            ("Impact", item["impact"]), ("Mitigation/Resolution", item["mitigation"]),
            ("New requirement", item.get("requirement", "")), ("Threat Type", item["stride"]),
            ("Component", render.locations(item, components)),
            ("CVSS score", f"{item['score']} (CVSS v4.0) {item['vector']}"),
            ("Status", {"confirmed": "Confirmed", "design-level": "From the design",
                        "needs confirmation": "Needs confirmation"}[item["status"]]),
            ("Additional notes", brief_text(" ".join(filter(None, notes)), 380))]
    return ('<table class="whole"><colgroup><col style="width:22%"><col style="width:53%">'
            f'<col style="width:25%"></colgroup><tr><th scope="row">{clean(item["id"])}</th>'
            f'<td>Attacker: {clean(item["attacker"])}</td>'
            f'<td class="level {clean(item["level"])}">Severity: {clean(item["level"])}</td></tr>'
            + "".join(f'<tr><th scope="row">{clean(name)}</th>'
                      f'<td colspan="2">{clean(text)}</td></tr>'
                      for name, text in rows if text) + "</table>")


def neighbors(threats):
    """Return {id: IDs of other threats on the same entry point} for those not shown beside it."""
    found = {}
    for at, item in enumerate(threats):
        own = set(item.get("entries", []))
        found[item["id"]] = [other["id"] for spot, other in enumerate(threats)
                             if abs(spot - at) > 1 and own & set(other.get("entries", []))][:4]
    return found


def to_confirm(data, components):
    """Return what the team should confirm: possible threats, then facts that are not known."""
    items = of_kind(data, "to confirm")
    parts = []
    if items:
        parts += ["<p>These may be threats. A fact is missing that code or design does not show. "
                  "The severity counts if they are confirmed.</p>", table(
                      ["ID", "Possible threat", "Severity", "What to check", "Mitigation"],
                      [[item["id"], [item["title"], render.locations(item, components)],
                        (item["level"], item["level"]),
                        brief_text(item.get("notes") or item["description"], 260),
                        brief(item["mitigation"], 180)] for item in items], (9, 26, 11, 29, 25))]
    unknown, flows = collections.defaultdict(list), {
        item["number"]: item for item in data["model"]["flows"]}
    for gap in data["gaps"]:
        if gap["problem"].endswith("unknown") and not gap["threats"]:
            flow = flows.get(gap.get("flow"))
            unknown[gap["gap"]].append(
                f"{components[flow['from']]} to {components[flow['to']]}" if flow
                else components[gap["component"]])
    facts = [f"Not known: {UNKNOWN[kind]}: {listed(places)}." for kind, places in unknown.items()]
    unsure = [item["name"] for item in data.get("entries", [])
              if "unknown" in (item["login"], item["owner_check"], item["input_check"])]
    if unsure:
        facts.append(f"Not known: whether these entry points check login, owner, or input: "
                     f"{listed(unsure)}.")
    main = [re.sub(r"^[A-Z]{2,10}-[0-9]{2,3}: ", "", text)
            for text in data["assumptions"][:data["main_assumptions"]]]
    facts += [brief_text(text, 300) for text in main[:10]]
    if len(main) > 10:
        facts.append(f"{len(main) - 10} more assumptions are in the additional details, on "
                     "request.")
    if facts:
        parts += ["<h3>Facts to confirm</h3>", bullets(facts)]
    return "".join(parts)


def listed(items, most=8):
    items = list(dict.fromkeys(items))
    more = f", and {len(items) - most} more" if len(items) > most else ""
    return ", ".join(items[:most]) + more


def coverage(data):
    """Return what was checked: the domains, and the entry points."""
    rows = [[item["domain"].split(". ", 1)[1], RESULTS[item["result"]], len(item["threats"])]
            for item in data["domains"]]
    entries = data.get("entries", [])
    text = (f"<p>{len(entries)} entry points (routes, tools, jobs, and consumers) were checked one "
            "by one.</p>" if entries else "")
    return "<h3>Coverage</h3>" + text + table(["Security area", "Result", "Findings"], rows,
                                              (50, 35, 15))


def method(data):
    return ("<p>Each threat is rated with the Common Vulnerability Scoring System, CVSS v4.0. The "
            "score goes from 0 to 10.</p>" + table(
                ["Severity", "Score"], [["Critical", "9.0 to 10"], ["High", "7.0 to 8.9"],
                                        ["Medium", "4.0 to 6.9"], ["Low", "0.1 to 3.9"]], (30, 70))
            + bullets([
                "How easy the attack is: where the attacker must be, what must be true, which "
                "login is needed, and whether another person must act.",
                "What the attack does: how much can be read, changed, or stopped, in the component "
                "and in other systems.",
                "How sensitive the data is: a leak of health, card, or login data counts more than "
                "one of public data. If this is not known, the data counts as sensitive.",
                "A threat that is not proven is listed under items to confirm, and is not counted "
                "as Critical, High, Medium, or Low.",
                *(["Some ratings are temporary, because the experts have not agreed on them yet."]
                  if data["counts"]["temporary_levels"] else [])]))


def requirement_rows(data):
    names = {"new": "New", "not met": "Not met", "met": "Met", "not checked": "Not checked"}
    return [[f"R{at}", item["text"], ", ".join(item["threats"]), names[item["state"]]]
            for at, item in enumerate(data.get("requirements", []), 1)]


def detailed(data, day=None):
    """Return the detailed report, with every finding (DR1 to DR10)."""
    scope, drawn = data["scope"], drawing.pictures(data)
    components = {item["id"]: item["name"] for item in data["model"]["components"]}
    zones = {item["id"]: item["name"] for item in data["model"]["zones"]}
    product = data.get("product", {"description": scope["name"], "use_cases": []})
    threats, weak = of_kind(data, "threat"), of_kind(data, "hardening gap")
    body = [header(data, "Threat model", day), state(data), "<h2>Scope</h2>",
            f"<p>{clean(product['description'])}</p>", bullets(product["use_cases"])
            if product["use_cases"] else "", table(["What", "In this review"], [
                ["Parts", [item["name"] for item in scope["parts"]]],
                ["Users", listed([item["name"] for item in scope["users"]], 20) or "None"],
                ["Sensitive data", listed([item["name"] for item in scope["data_types"]
                                           if item["kind"] != "public"], 20) or "None"],
                ["Not reviewed", listed(data["model"].get("missing_artifacts", []), 10)
                 or "Nothing that is known to be missing"]], (22, 78)),
            "<h3>Artifacts reviewed</h3>", table(
                ["Artifact", "Name", "Path", "Summary"],
                [[item["kind"].capitalize(), item["name"], item["path"], item["summary"]]
                 for item in data.get("artifacts", [])], (12, 22, 26, 40)),
            "<h2>Summary of threats</h2>", levels_table(data)]
    kinds = collections.Counter(item["stride"] for item in threats)
    body += [table(["Threat type", "Threats"], [[name, kinds[name]] for name in STRIDE], (70, 30)),
             coverage(data)]
    body += ['<section class="drawing"><h2>Architecture</h2>', drawn["architecture"],
             "<p>A red frame marks a component with a Critical threat.</p></section>", table(
                 ["Component", "Kind", "Zone"], [[item["name"], item["kind"], zones[item["zone"]]]
                                                 for item in data["model"]["components"]],
                 (50, 20, 30)),
             '<section class="drawing"><h2>Data flow</h2>', drawn["flows"], '<div class="key"><ol>',
             *(f"<li>{clean(text)}</li>" for text in drawn["arrows"]), "</ol>",
             *(f"<p>B{at}: {clean(text)}</p>" for at, text in enumerate(drawn["boundaries"], 1)),
             f"<p>{drawn['left']} smaller connections are in the additional details, on "
             "request.</p>"
             if drawn["left"] else "", "</div></section>",
             "<h3>Security at a glance</h3>", table(
                 ["Area", "Done well", "Gaps"], security_rows(data), (18, 41, 41))]
    beside = neighbors([item for item in threats if item["level"] in FULL])
    body.append("<h2>Threats</h2>")
    if not threats:
        body.append("<p>No threats were found. This is no proof that the system is safe.</p>")
    body += [threat_table(item, components, beside[item["id"]])
             for item in threats if item["level"] in FULL]
    small = [item for item in threats if item["level"] not in FULL]
    if small:
        body += ["<h3>Medium and Low</h3>", table(
            ["ID", "Threat", "Severity", "Component", "Mitigation"],
            [[item["id"], [item["title"], brief(item["description"], 220)],
              (item["level"], f"{item['level']}, {item['score']}"),
              render.locations(item, components), brief_text(
                  item["mitigation"], 260)] for item in small], (9, 34, 12, 15, 30))]
    if weak:
        body += ["<h2>Hardening gaps</h2><p>Good practice that is missing. No direct attack was "
                 "found for these.</p>", table(["ID", "Gap", "Component", "Mitigation"], [
                     [item["id"], [item["title"], item.get("review_note", "")],
                      render.locations(item, components),
                      brief(item["mitigation"], 200)] for item in weak], (9, 38, 18, 35))]
    confirm = to_confirm(data, components)
    if confirm:
        body += ["<h2>Items to confirm</h2>", confirm]
    if data.get("requirements"):
        body += ["<h2>New requirements</h2><p>What the threats ask for. Add these to the "
                 "requirements of the product.</p>", table(
                     ["No.", "Requirement", "Threats", "State"], requirement_rows(data),
                     (7, 60, 20, 13))]
    body += ["<h2>How risk was rated</h2>", method(data), "<h2>Limits</h2>", limits(data),
             usage_part(data)]
    return page(f"Threat model: {scope['name']}", "".join(body))


def usage_part(data):
    """Return the tokens and cost of the run, if usage.json has them."""
    used = data.get("usage")
    if not used:
        return ""
    models = used["models"]
    priced = [item["cost_usd"] for item in models if "cost_usd" in item]
    rows = [[item["model"], f"{item['calls']:,}",
             f"{item['input'] + item['cache_write_5m'] + item['cache_write_1h']:,}",
             f"{item['cache_read']:,}", f"{item['output']:,}",
             f"${item['cost_usd']:,.2f}" if "cost_usd" in item else "Not known"]
            for item in models]
    total = f"About ${sum(priced):,.2f}" if priced else "Not known"
    if priced and len(priced) < len(models):
        total += ", without the models that have no known price"
    return "<h2>Tokens and cost of this review</h2>" + table(
        ["Model", "AI calls", "New input", "Input from cache", "Output", "Cost"], rows,
        (28, 11, 16, 18, 14, 13)) + bullets([
            f"Total cost: {total}. Time from first to last call: {used['minutes']} minutes.",
            f"The cost uses the public list prices of {used['price_date']}, in US dollars. With a "
            "subscription, you do not pay by token, so it only shows the size of the work.",
            "It counts the session logs that were given, up to the moment they were read."])


def limits(data):
    lines = [item["reason"].rstrip(".") + "." for item in data["reasons"]]
    left = len(lines) - 4
    more = [f"{left} more reasons are in the additional details, on request."] if left > 0 else []
    lines = [brief_text(line[:1].upper() + line[1:], 260) for line in lines[:4]]
    return bullets([*lines, *more, "The attack list and the ratings are drafts. A security expert "
                    "must review this report. It is no proof that the system is safe.",
                    "Proof of each threat, all flows, answers, and other results are available on "
                    "request."])

