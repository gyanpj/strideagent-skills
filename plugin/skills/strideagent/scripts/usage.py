"""The usage command: count the tokens of a run from session logs, and what they would cost.

It knows the logs of Claude Code: one JSON object per line. It reads only the token counts, the
model, and the time of each call. No text of a session is kept or printed.
"""
import collections
import datetime
import json
import os
import re

import model
import render
from redact import cause, shown
from safefiles import Stop, load_shared
from scan import encode, open_chosen

NAME, HELP = "usage", "count the tokens of this run from session logs, for the detailed report"
USAGE = "usage.json"
KINDS = ("input", "cache_write_5m", "cache_write_1h", "cache_read", "output")
MODEL = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:/@-]{0,79}")
MAX_COUNT = 10**12  # of one call. More is no real count


def add_options(parser):
    parser.add_argument("--out", required=True, metavar="DIR", help="results folder")
    parser.add_argument("--log", required=True, action="append", metavar="FILE",
                        help="a session log of Claude Code, a .jsonl file. Can be repeated")


def number(value):
    return value if type(value) is int and 0 <= value <= MAX_COUNT else 0


def counts_of(usage):
    """Return the tokens of one call, by kind."""
    split = usage.get("cache_creation")
    split = split if isinstance(split, dict) else {}
    hour = number(split.get("ephemeral_1h_input_tokens"))
    written = number(usage.get("cache_creation_input_tokens"))
    return {"input": number(usage.get("input_tokens")), "cache_write_5m": max(0, written - hour),
            "cache_write_1h": hour, "cache_read": number(usage.get("cache_read_input_tokens")),
            "output": number(usage.get("output_tokens"))}


def read_calls(path, calls, times):
    """Add the calls of a log. One call can be on several lines: the highest counts are right."""
    try:
        with open(path, encoding="utf-8", errors="replace") as stream:
            for line in stream:
                try:
                    record = json.loads(line)
                    message = record["message"]
                    usage, name, call = message["usage"], message["model"], message["id"]
                    if not (isinstance(usage, dict) and MODEL.fullmatch(name)
                            and isinstance(call, str)):
                        continue
                except (ValueError, LookupError, TypeError, RecursionError):
                    continue  # another kind of line, or one that is still being written
                if usage.get("speed") == "fast":  # it has other prices
                    name += ":fast"
                old = calls.setdefault(call, (name, collections.Counter()))[1]
                for kind, count in counts_of(usage).items():
                    old[kind] = max(old[kind], count)
                times.append(str(record.get("timestamp", "")))
    except OSError as error:
        raise Stop(f"a --log file cannot be read: {cause(error)}") from None


def cost_of(tokens, price):
    """Return the cost in US dollars, or None if a price that it needs is not known."""
    if not price or any(tokens[kind] and f"{kind}_price" not in price for kind in KINDS):
        return None
    return round(sum(tokens[kind] * price.get(f"{kind}_price", 0) for kind in KINDS) / 10**6, 4)


def minutes(times):
    """Return the minutes between the first and the last call."""
    found = []
    for text in times:
        try:
            found.append(datetime.datetime.fromisoformat(text.replace("Z", "+00:00")))
        except ValueError:
            continue
    try:
        return round((max(found) - min(found)).total_seconds() / 60) if found else 0
    except TypeError:  # some with a time zone, some without
        return 0


def count(paths):
    """Return the data of usage.json."""
    calls, times = {}, []
    for path in dict.fromkeys(os.path.realpath(path) for path in paths):
        read_calls(path, calls, times)
    if not calls:
        raise Stop("the --log files have no token counts that this program knows. Give the .jsonl "
                   "log of a Claude Code session")
    prices = load_shared("prices")[0]
    known = {item["model"]: item for item in prices["models"]}
    models = {}
    for name, tokens in calls.values():
        total = models.setdefault(name, collections.Counter())
        total.update(tokens)
        total["calls"] += 1
    listed = []
    for name, tokens in sorted(models.items()):
        cost = cost_of(tokens, known.get(name))
        listed.append({"model": name, "calls": tokens["calls"],
                       **{kind: tokens[kind] for kind in KINDS},
                       **({} if cost is None else {"cost_usd": cost})})
    return {"format_version": 1, "minutes": minutes(times), "price_date": prices["date"],
            "models": listed}


def run(options):
    """Write usage.json, and return the text to print."""
    data = count(options.log)
    with open_chosen("out", options.out) as results:
        old = render.read_old(results, USAGE, model.MAX_BYTES)
        if old is not None and model.load(results, USAGE, [])[2]:
            raise Stop(f"{USAGE} in the --out folder is not of this program. It was kept. Move it "
                       "away first")
        render.replace_all(results, {USAGE: encode(data)}, {USAGE: old})
    lines = [f"{USAGE} is written. The next report shows it."]
    for item in data["models"]:
        lines.append(f"  {shown(item['model'])}: {item['calls']:,} calls, " + ", ".join(
            f"{item[kind]:,} {kind.replace('_', ' ')}" for kind in KINDS) + (
                f", about ${item['cost_usd']:,.2f}" if "cost_usd" in item else
                ", no price is known"))
    return "\n".join(lines)
