"""CVSS v4.0 scores, exactly as the official calculator gives them.

The method is ported from https://github.com/FIRSTdotorg/cvss-v4-calculator (BSD-2-Clause, see
assets/NOTICE), and rules/cvss.json holds its tables. Keep each calculation and its order as they
are: another order can round differently. shared-tests/cvss has 40,000 vectors to check that.
"""
import functools
import math
import operator

from redact import shown
from safefiles import load_shared

PREFIX = "CVSS:4.0/"
WORST = {"E": "A", "CR": "H", "IR": "H", "AR": "H"}  # what these count as if they are not defined
IMPACTS = ("VC", "VI", "VA", "SC", "SI", "SA")
RATINGS = ((9, "Critical"), (7, "High"), (4, "Medium"), (0.1, "Low"), (0, "None"))
# The confidentiality requirement for each kind of data, from "Risk and severity" in the
# requirements. credentials includes keys, and pii-contact is for basic contact details.
REQUIREMENTS = {"phi": "H", "phr": "H", "cardholder": "H", "credentials": "H", "pii": "H",
                "pii-contact": "M", "internal": "M", "public": "L"}


@functools.cache
def tables():
    """Return the metrics, severities, levels, and scores of rules/cvss.json, each by its key."""
    data = load_shared("cvss")[0]
    return ({item["name"]: item for item in data["metrics"]},
            {item["metric"]: dict(zip(item["values"], item["severity"]))
             for item in data["severity"]},
            {(item["part"], item["level"]): item for item in data["levels"]},
            {item["cell"]: item["score"] for item in data["scores"]})


def parse(vector):
    """Return the metrics of a vector and their values, or raise ValueError.

    X means "not defined". It is accepted where CVSS allows it, and left out of the result.
    """
    if not isinstance(vector, str) or not vector.startswith(PREFIX):
        raise ValueError(f"a vector must start with {PREFIX}")
    metrics, found = tables()[0], {}
    for name, _, value in (item.partition(":") for item in vector[len(PREFIX):].split("/")):
        if name not in metrics:
            raise ValueError(f"'{shown(name, 20)}' is not a CVSS v4.0 metric")
        if name in found:
            raise ValueError(f"{name} is there more than once")
        if value not in metrics[name]["values"]:
            raise ValueError(f"{name} must be one of {', '.join(metrics[name]['values'])}")
        found[name] = value
    missing = [name for name in metrics if metrics[name]["group"] == "base" and name not in found]
    if missing:
        raise ValueError(f"the vector has no {', '.join(missing)}")
    for name, right in zip(found, (name for name in metrics if name in found)):
        if name != right:
            raise ValueError(f"{right} must come before {name}")
    return {name: value for name, value in found.items() if value != "X"}


def join(metrics):
    """Return the vector for what parse() returned, in the official order and without any X."""
    return PREFIX + "/".join(f"{name}:{metrics[name]}" for name in tables()[0] if name in metrics)


def groups(metrics):
    """Name the metric groups that were used: CVSS-B, CVSS-BT, CVSS-BE, or CVSS-BTE."""
    used = {tables()[0][name]["group"] for name in metrics}
    return "CVSS-B" + "T" * ("threat" in used) + "E" * ("environmental" in used)


def effective(metrics):
    """Return the value that counts for each metric: a modified one replaces that of the base."""
    return {name: metrics.get(f"M{name}") or metrics.get(name) or WORST[name]
            for name in tables()[1]}


def cell_of(values):
    """Return the cell of the score table, which the official code calls the MacroVector."""
    easy = [values[name] == "N" for name in ("AV", "PR", "UI")]
    high = [values[name] == "H" for name in ("VC", "VI", "VA")]
    needed = [values[name] == "H" for name in ("CR", "IR", "AR")]
    later = [values[name] for name in ("SC", "SI", "SA")]
    return "".join(map(str, (
        0 if all(easy) else 1 if any(easy) and values["AV"] != "P" else 2,
        0 if values["AC"] == "L" and values["AT"] == "N" else 1,
        0 if high[0] and high[1] else 1 if any(high) else 2,
        0 if "S" in later else 1 if "H" in later else 2,
        "APU".index(values["E"]),
        0 if any(both == (True, True) for both in zip(high, needed)) else 1)))


def lower_scores(cell):
    """Return the score of the next lower cell for each part of a cell, or None without one."""
    def score_at(*raised):
        digits = (int(digit) + (place in raised) for place, digit in enumerate(cell))
        return tables()[3].get("".join(map(str, digits)))

    if cell[2] == "0" and cell[5] == "0":  # two ways down: the higher score counts
        both = max(score_at(5), score_at(2))
    elif cell[2] == "1" and cell[5] == "0":
        both = score_at(5)
    else:
        both = score_at(2)  # None for the lowest one
    return {"eq1": score_at(0), "eq2": score_at(1), "eq3eq6": both, "eq4": score_at(3),
            "eq5": score_at(4)}


def distance(values, highest):
    """Return how far the values are from the first of the most severe vectors above them.

    The official code looks for one vector for all parts at once. The result is the same, because
    the parts share no metric, and each has such a vector for any of its values.
    """
    for vector in highest:
        pairs = [item.split(":") for item in vector.split("/")]
        steps = [tables()[1][name][values[name]] - tables()[1][name][most] for name, most in pairs]
        if min(steps) >= 0:
            # Not sum(): from Python 3.12 on, it corrects rounding errors, unlike the official code.
            return functools.reduce(operator.add, steps)
    raise ValueError("rules/cvss.json has no vector above these values")


def score(metrics):
    """Return (score, cell of the score table) for what parse() returned."""
    values = effective(metrics)
    cell, (_, _, levels, scores) = cell_of(values), tables()
    if all(values[name] == "N" for name in IMPACTS):
        return 0.0, cell
    total, count = 0, 0
    for part, lower in lower_scores(cell).items():
        if lower is None:
            continue
        count += 1
        if part != "eq5":  # its distance is always 0, but it counts for the mean
            level = cell[2] + cell[5] if part == "eq3eq6" else cell[int(part[2]) - 1]
            record = levels[part, level]
            total += (scores[cell] - lower) * (
                distance(values, record["highest"]) / (record["depth"] * 0.1))
    result = scores[cell] - (total / count if count else 0)
    tenths = min(max(result, 0.0), 10.0) * 10
    # Math.round() of JavaScript: a half goes up. Python's round() takes the even number.
    whole = math.floor(tenths)
    return (whole + (tenths - whole >= 0.5)) / 10, cell


def rating(value):
    """Return the severity in words for a score."""
    return next(name for least, name in RATINGS if value >= least)


def level_of(severity):
    """Return the level that counts for the severity of a catalog attack.

    A draft may have a temporary level, which replaces the one calculated from its vector. Use this
    function, not the vector alone, so that it is not forgotten.
    """
    return severity.get("level") or rating(score(parse(severity["vector"]))[0])


def requirement(kinds):
    """Return (CR, whether it is only assumed, unknown kinds) for the data that a threat affects.

    The most sensitive kind counts. If a kind is unknown, or none is given, CR is H: what nobody
    knows never lowers a score. That is no assumption if a known kind needs H anyway, but the
    unknown kinds are returned even then, so that they can be reported.
    """
    levels = [(kind, REQUIREMENTS.get(kind)) for kind in kinds]
    known = {level for _, level in levels if level}
    unknown = [kind for kind, level in levels if not level]
    if "H" in known or unknown or not known:
        return "H", "H" not in known, unknown
    return "M" if "M" in known else "L", False, unknown


def with_requirement(metrics, kinds):
    """Return (metrics with CR for these kinds, whether it is only assumed, unknown kinds).

    A vector that already has another CR is an error. Either it or the kinds of data are wrong, and
    replacing one of them could hide that, and lower the score.
    """
    level, assumed, unknown = requirement(kinds)
    if metrics.get("CR", level) != level:
        raise ValueError(f"the vector has CR:{metrics['CR']}, but the data affected needs "
                         f"CR:{level}. Remove CR from the vector, or correct the data affected")
    return {**metrics, "CR": level}, assumed, unknown
