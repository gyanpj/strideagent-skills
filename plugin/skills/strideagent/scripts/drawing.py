"""Two simple pictures of the system model, as SVG: the architecture, and the main data flows.

Zones are columns, from the internet to the data. Similar things share a box, and flows between the
same two boxes share an arrow, so that a reader understands a picture within a minute. All names
come from the AI tool, so each is escaped. The SVG has no script, style, or link.
"""
import collections
import html
import math
import re
import unicodedata

MAX_BOXES, MAX_ARROWS, MAX_LINKS, MAX_ZONES = 15, 12, 18, 6
ZONES = ("internet", "edge", "application", "data", "third-party", "support")
KINDS = {"user": "Users", "store": "Data stores", "queue": "Queues", "external": "Outside services"}
WIDTH, LINE, PORT, TRACK, EDGE, SLOT = 176, 15, 18, 10, 26, 30  # pixels
CELLS = 25  # characters in a line of a box
HIDDEN = re.compile("[\0-\x1f\x7f-\x9f\u061c\u200b-\u200f\u2028-\u202e\u2060-\u2069\ufeff"
                    "\ud800-\udfff]")
TEXT, BACK, SOFT, EDGES, ALERT, DASH = ("#1a1a1a", "#ffffff", "#f1f4f8", "#5f6b7a", "#a40000",
                                        "#8a5a00")


def clean(text):
    """Return a text without characters that hide or reorder others, ready for HTML and SVG."""
    return html.escape(HIDDEN.sub(" ", str(text)))


def cells(text):
    return sum(2 if unicodedata.east_asian_width(char) in "WF" else 1 for char in text)


def cut(text, limit):
    """Return a text of at most limit cells. What does not fit ends with an ellipsis."""
    if cells(text) <= limit:
        return text
    while text and cells(text) >= limit:
        text = text[:-1]
    return text.rstrip() + "…"


def wrap(text, most):
    lines = [""]
    for word in str(text).split():
        if lines[-1] and cells(f"{lines[-1]} {word}") > CELLS:
            lines.append("")
        lines[-1] = cut(f"{lines[-1]} {word}".strip(), CELLS)
    if len(lines) > most:
        lines[most - 1] = cut(f"{lines[most - 1]} {lines[most]}", CELLS)
        if not lines[most - 1].endswith("…"):
            lines[most - 1] = cut(lines[most - 1], CELLS - 1) + "…"
    return lines[:most]


def zones_of(model):
    """Return {zone id: column key} and [(column key, name)], in the order of the columns."""
    ordered = sorted((zone for zone in model["zones"]
                      if any(item["zone"] == zone["id"] for item in model["components"])),
                     key=lambda zone: ZONES.index(zone["type"]))
    by_type = len(ordered) > MAX_ZONES
    column = {zone["id"]: zone["type"] if by_type else zone["id"] for zone in ordered}
    names = {}
    for zone in ordered:
        names.setdefault(column[zone["id"]], zone["type"].capitalize() if by_type else zone["name"])
    return column, list(names.items())


def boxes_of(model, column, parts, critical):
    """Return {component id: box key} and {box key: box}, with at most MAX_BOXES boxes.

    First users with the same way in share a box, then stores, queues, and outside services of a
    zone, then all services of a part in a zone, and last all of a zone.
    """
    targets = collections.defaultdict(set)
    for flow in model["flows"]:
        targets[flow["from"]].add(flow["to"])
    steps = [
        lambda item: item["id"],
        lambda item: ("user", column[item["zone"]], *sorted(targets[item["id"]]))
        if item["kind"] == "user" else item["id"],
        lambda item: (item["kind"], column[item["zone"]]) if item["kind"] in KINDS else item["id"],
        lambda item: (item["kind"], column[item["zone"]]) if item["kind"] in KINDS
        else ("part", item["part"], column[item["zone"]]),
        lambda item: ("zone", column[item["zone"]])]
    for step in steps:
        keys = {item["id"]: step(item) for item in model["components"]}
        if len(set(keys.values())) <= MAX_BOXES:
            break
    boxes = {}
    for item in model["components"]:
        box = boxes.setdefault(keys[item["id"]], {"zone": column[item["zone"]], "members": [],
                                                  "critical": 0})
        box["members"].append(item)
        box["critical"] += critical[item["id"]]
    for key, box in boxes.items():
        members = box["members"]
        if len(members) == 1:
            box["title"], box["note"] = members[0]["name"], members[0]["kind"]
        else:
            names = ", ".join(item["name"] for item in members)
            box["title"] = (parts.get(key[1], key[1]) if key[0] == "part" else
                            KINDS.get(key[0], "Services"))
            box["note"] = f"{len(members)}: {names}"
    return keys, boxes


def arrows_of(model, keys, critical_flows, directed):
    """Return the arrows between two boxes, the most telling ones first, and how many are left out.

    An arrow with a Critical threat goes before one that crosses a boundary, and that before others.
    But first each box gets one, so that none stands alone that has a flow. Without directed, both
    ways between two boxes are one link.
    """
    crossing = {number for item in model["boundaries"] for number in item["flows"]}
    found = collections.defaultdict(list)
    for flow in model["flows"]:
        one, two = keys[flow["from"]], keys[flow["to"]]
        if one != two:
            back = not directed and (two, one) in found
            found[(two, one) if back else (one, two)].append(flow)
    ordered = sorted(found.items(), key=lambda item: (
        not critical_flows.intersection(flow["number"] for flow in item[1]),
        not crossing.intersection(flow["number"] for flow in item[1]),
        -len(item[1]), item[1][0]["number"]))
    linked = set()
    for item in ordered[:]:
        if not linked.issuperset(item[0]):
            linked.update(item[0])
        else:  # after all that link a new box. The order is otherwise the same
            ordered.remove(item)
            ordered.append(item)
    chosen = sorted(ordered[:MAX_ARROWS if directed else MAX_LINKS],
                    key=lambda item: item[1][0]["number"])
    return ([{"from": one, "to": two, "flows": flows} for (one, two), flows in chosen],
            len(ordered) - len(chosen))


def label(flows):
    """Return the main use and the protocol of an arrow, in a few words."""
    words = flows[0]["use_case"].split()
    use = " ".join(words[:5]).rstrip(",;:.") + ("…" if len(words) > 5 else "")
    protocols = list(dict.fromkeys(flow["protocol"].split()[0] for flow in flows))
    more = f" and {len(flows) - 1} more" if len(flows) > 1 else ""
    return f"{use}{more}, {' or '.join(protocols[:2])}"


def arrange(boxes, arrows, columns, boundaries):
    """Set where each box and arrow goes. Return (left of each column, gaps, width, height)."""
    order = [key for key, _ in columns]
    filled = collections.Counter()
    for box in boxes.values():
        box["column"] = order.index(box["zone"])
        box["row"] = filled[box["column"]]
        filled[box["column"]] += 1
        box["ports"] = [0, 0]
        box["lines"] = wrap(box["title"], 2)
        box["notes"] = wrap(box["note"], 2 if len(box["members"]) > 1 else 1)
    gaps = [{"left": 0, "right": 0, "lines": []} for _ in range(len(order) + 1)]
    for number, (_, one, two) in enumerate(boundaries, 1):
        if one in order and two in order:
            gaps[max(order.index(one), order.index(two))]["lines"].append(number)
    lanes = collections.Counter()
    for arrow in arrows:
        one, two = boxes[arrow["from"]], boxes[arrow["to"]]
        sides = ((1, 0) if one["column"] < two["column"] else
                 (0, 1) if one["column"] > two["column"] else (1, 1))
        arrow["ends"] = []
        for box, side in zip((one, two), sides):
            gap = gaps[box["column"] + side]
            name = "left" if side else "right"
            arrow["ends"].append((box, side, box["column"] + side, gap[name], box["ports"][side]))
            gap[name] += 1
            box["ports"][side] += 1
        arrow["row"] = min(one["row"], two["row"])
        arrow["far"] = arrow["ends"][0][2] != arrow["ends"][1][2]
        if arrow["far"]:
            arrow["lane"] = lanes[arrow["row"]]
            lanes[arrow["row"]] += 1
    width, lefts = 0, []
    for at, gap in enumerate(gaps):
        gap["start"] = width
        outer = at in (0, len(order))
        width += max(8 if outer else 60, 2 * EDGE * bool(gap["left"] + gap["right"]) + TRACK * (
            gap["left"] + gap["right"]) + SLOT * len(gap["lines"]))
        gap["end"] = width
        if at < len(order):
            lefts.append(width)
            width += WIDTH
    y = 46
    for row in range(max(filled.values(), default=0)):
        tall = 0
        for box in (item for item in boxes.values() if item["row"] == row):
            size = LINE * (len(box["lines"]) + len(box["notes"]) + bool(box["critical"])) + 14
            box["y"], box["height"] = y, max(size, PORT * max(box["ports"]) + 16)
            tall = max(tall, box["height"])
        for arrow in (item for item in arrows if item["far"] and item["row"] == row):
            arrow["lane_y"] = y + tall + 12 + 12 * arrow["lane"]
        y += tall + 22 + 12 * lanes[row]
    return lefts, gaps, width, y


def tag(name, content=None, **values):
    listed = "".join(f' {key.rstrip("_").replace("_", "-")}="{clean(value)}"'
                     for key, value in values.items())
    return f"<{name}{listed}/>" if content is None else f"<{name}{listed}>{content}</{name}>"


def words(text, x, y, **values):
    return tag("text", clean(text), x=x, y=y, **{"fill": TEXT, "font_size": 12, **values})


def picture(title, boxes, arrows, columns, boundaries, numbered):
    """Return the SVG of one picture."""
    lefts, gaps, width, height = arrange(boxes, arrows, columns, boundaries)
    found = [tag("title", clean(title)), tag("rect", x=0, y=0, width=width, height=height,
                                             fill=BACK)]
    for left, (_, name) in zip(lefts, columns):
        found += [tag("rect", x=left - 6, y=4, width=WIDTH + 12, height=height - 8, rx=6,
                      fill=SOFT),
                  words(cut(name, CELLS), left, 26, font_weight="bold")]
    for gap in gaps:
        middle = (gap["start"] + EDGE * bool(gap["left"]) + TRACK * gap["left"]
                  + gap["end"] - EDGE * bool(gap["right"]) - TRACK * gap["right"]) / 2
        for at, number in enumerate(gap["lines"]):
            x = middle + SLOT * (at - (len(gap["lines"]) - 1) / 2)
            found += [tag("line", x1=x, y1=26, x2=x, y2=height - 6, stroke=DASH, stroke_width=2,
                          stroke_dasharray="6 4"),
                      words(f"B{number}", x, 18, fill=DASH, font_weight="bold",
                            text_anchor="middle")]
    marks = []
    for number, arrow in enumerate(arrows, 1):
        points = []
        for at, (box, side, gap, track, port) in enumerate(arrow["ends"]):
            # Half a step lower on the left side of a box, so that no two lines share a place.
            y = box["y"] + 14 + PORT * port + (0 if side else PORT / 2)
            x = lefts[box["column"]] + WIDTH * side
            step = EDGE + TRACK * track
            points.append((x, y, gaps[gap]["start"] + step if side else gaps[gap]["end"] - step,
                           1 if side else -1, at))
        (x1, y1, t1, out, _), (x2, y2, t2, into, _) = points
        path = (f"M {x1} {y1} H {t1} V {arrow['lane_y']} H {t2} V {y2} H {x2}" if arrow["far"]
                else f"M {x1} {y1} H {t1} V {y2} H {x2}")
        found.append(tag("path", d=path, fill="none", stroke=TEXT, stroke_width=1.3))
        if numbered:
            found.append(tag("path", fill=TEXT, d=f"M {x2} {y2} l {8 * into} -4 v 8 z"))
            marks += [tag("circle", cx=x1 + 12 * out, cy=y1, r=8, fill=BACK, stroke=TEXT),
                      words(number, x1 + 12 * out, y1 + 4, font_size=11, text_anchor="middle")]
    for box in boxes.values():
        x, y = lefts[box["column"]], box["y"]
        found.append(tag("rect", x=x, y=y, width=WIDTH, height=box["height"], rx=4, fill=BACK,
                         stroke=ALERT if box["critical"] else EDGES,
                         stroke_width=2.5 if box["critical"] else 1.2))
        lines = [*((line, {"font_weight": "bold"}) for line in box["lines"]),
                 *((line, {"font_size": 11}) for line in box["notes"])]
        if box["critical"]:
            lines.append((f"{box['critical']} Critical", {"fill": ALERT, "font_weight": "bold"}))
        for at, (line, style) in enumerate(lines):
            found.append(words(line, x + 8, y + 18 + LINE * at, **style))
    return tag("svg", "".join(found + marks), xmlns="http://www.w3.org/2000/svg",
               viewBox=f"0 0 {math.ceil(width)} {math.ceil(height)}", width=math.ceil(width),
               height=math.ceil(height), role="img", aria_label=title,
               font_family="Helvetica, Arial, sans-serif")


def pictures(data):
    """Return the two pictures and what stands below them, from the data of results.json.

    The second is {"architecture", "flows": SVG, "arrows": [text], "boundaries": [text], "left"}.
    """
    model, threats = data["model"], data.get("threats", [])
    parts = {item["id"]: item["name"] for item in data["scope"]["parts"]}
    severe = [item for item in threats if item["level"] == "Critical"
              and item.get("kind", "threat") == "threat"]
    critical = collections.Counter(name for item in severe
                                   for name in item.get("components", [item["component"]]))
    critical_flows = {number for item in severe for number in item["flows"]}
    column, columns = zones_of(model)
    names = {zone["id"]: zone["name"] for zone in model["zones"]}
    boundaries = [(item, *(column.get(zone) for zone in item["zones"]))
                  for item in model["boundaries"]]
    boundaries = [item for item in boundaries if None not in item and item[1] != item[2]]
    # Several boundaries between the same two columns are one line.
    shared = {}
    for item, *pair in boundaries:
        shared.setdefault(frozenset(pair), (item, *pair))
    boundaries = list(shared.values())
    result = {}
    for name, title in (("architecture", "Architecture"), ("flows", "Main data flows")):
        keys, boxes = boxes_of(model, column, parts, critical)
        arrows, left = arrows_of(model, keys, critical_flows, name == "flows")
        result[name] = picture(title, boxes, arrows, columns,
                               boundaries if name == "flows" else [], name == "flows")
    ends = {key: box["title"] for key, box in boxes.items()}
    return {**result, "left": left,
            "arrows": [f"{ends[arrow['from']]} to {ends[arrow['to']]}: {label(arrow['flows'])}"
                       for arrow in arrows],
            "boundaries": [f"{item['name']}: between " + " and ".join(
                names[zone] for zone in item["zones"]) for item, *_ in boundaries]}
