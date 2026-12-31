"""model.json and answers.json: their checks, the gaps on the diagrams, and CK12 for any file."""
import hashlib
import json

from redact import cause, find_secrets, shown
from safefiles import (
    BLANK,
    Changed,
    is_blank,
    load_schema,
    load_shared,
    parse_json,
    schema_problems,
)
from target import HIDDEN, LINK

MODEL, ANSWERS, MAX_BYTES = "model.json", "answers.json", 4 * 1024 * 1024
UNKNOWN = ("none", "unknown")  # an encryption of a store that is a gap
# Answers that say nothing, without case, spaces, and end punctuation. Other words cannot be told
# from a real answer by a program. The second set can be a real answer to an ordinary question.
NOBODY_KNOWS = {"unknown", "", "nobodyknows", "nooneknows", "notknown", "idontknow", "don'tknow",
                "donotknow", "idon'tknow", "noidea", "notsure", "unsure", "tbd",
                "idonotknow", "wedonotknow", "wedon'tknow", "wedontknow"}
NO_ANSWER = NOBODY_KNOWS | {"none", "n/a", "na", "notapplicable"}


# What the user approves: all that the diagrams and their tables show.
DRAWN = "zones components stores flows boundaries encryption_at_rest public_key_use".split()
NOT_APPROVED = ("the user has not approved the diagrams of this model.json. Run report --diagrams, "
                "ask the user, and only after their yes set diagrams_approved to the code that it "
                "prints")


def approval(data):
    """Return the code that stands for the diagrams of a model. Any change of them changes it."""
    drawn = {field: [{name: value for name, value in item.items() if name != "evidence"}
                     for item in data[field]] for field in DRAWN}
    return hashlib.sha256(json.dumps(drawn, sort_keys=True).encode()).hexdigest()[:12]


def texts(value, where="", record=None, field=None):
    """Yield (where it is, text, the object that holds it, its field) for every text."""
    if isinstance(value, (dict, list)):
        for key, item in value.items() if isinstance(value, dict) else enumerate(value):
            inside = (value, key) if isinstance(value, dict) else (record, field)
            yield from texts(item, f"{where}.{key}" if where else str(key), *inside)
    elif isinstance(value, str):
        yield where, value, record, field


def unsafe_texts(data, links=False):
    """Yield (where, problem) for CK12: web links, control characters, and secrets.

    A quote copies a file, so it can have tabs, line breaks, and with lines a link. So can a path.
    With links, any text can have one.
    """
    for where, value, record, field in texts(data):
        quoted = field == "quote"
        name = record.get("path", "").rsplit("/", 1)[-1] or None if quoted else None
        if HIDDEN.search(value.translate({9: 32, 10: 32, 13: 32}) if quoted else value):
            yield where, "the text has a control or invisible character, a line break, or a tab"
        if find_secrets(value, name):
            yield where, "the text looks like it holds a secret. Remove it"
        if (not links and field != "path" and not (quoted and "section" not in record)
                and LINK.search(value)):
            yield where, ("the text has a web link. Quote a part without the link" if quoted else
                          "the text has a web link. Write HTTP or HTTPS without ://")


def load(results, name, missing):
    """Return (data or None, SHA-256, problems) of model.json or answers.json.

    A problem is (file, record, rule, detail). missing is what to return if the file is not there.
    """
    try:
        with results.open_file(name) as stream:
            raw = stream.read(MAX_BYTES + 1)
    except FileNotFoundError:
        return None, None, [(name, "file", *problem) for problem in missing]
    except (OSError, Changed) as error:
        return None, None, [(name, "file", "CK1", f"it cannot be read: {cause(error)}")]
    try:
        if len(raw) > MAX_BYTES:
            raise ValueError(f"it is larger than {MAX_BYTES:,} bytes")
        data = parse_json(raw)
        problems = [(name, where, "CK1", f"{rule}: {detail}") for where, rule, detail
                    in schema_problems(data, load_schema(name.split(".")[0]))]
    except (ValueError, RecursionError) as error:
        return None, None, [(name, "file", "CK1", f"not usable: {shown(error)}")]
    return None if problems else data, hashlib.sha256(raw).hexdigest(), problems


def says(entry, words):
    """Tell whether the answer of an entry of answers.json is one of these words."""
    answer = BLANK.sub("", entry.get("answer", "")).replace("\u2019", "'").casefold()
    return answer.strip(".!?,;:-") in words


def answer_problems(answers, questions):
    """Yield (record, rule, detail) for CK3, CK8, and CK12. questions are those of the target.

    What an answer says is never a problem here, nor how it is known: the audit judges that.
    """
    known, seen = {item["id"] for item in questions}, {}
    for index, entry in enumerate(answers["answers"]):
        name = entry["question"]  # its schema limits it to the form of an ID
        where = f"answers[{index}] ({name})"
        if name not in known or name in seen:
            yield where, "CK8", "this is no question for this target, or it is answered before"
        seen.setdefault(name, entry)
        if "answer" in entry and ("basis" not in entry or "dropped" in entry):
            yield where, "CK3", "an answer needs a basis, and cannot be dropped too"
        if any(is_blank(entry[field]) for field in ("answer", "dropped") if field in entry):
            yield where, "CK3", "an answer, or a reason to drop a question, cannot be blank"
    for item in questions:
        entry = seen.get(item["id"], {})
        if item.get("must_be_answered") and says(entry, NO_ANSWER):
            yield item["id"], "CK3", (f"it must have a real answer in {ANSWERS}. Ask the user this "
                                      f"question: {item['question']}")
    for where, problem in unsafe_texts(answers, links=True):
        yield where, "CK12", problem


def known_ids(model, target):
    """Return what the threats of the findings can refer to."""
    return {"flows": {flow["number"] for flow in model["flows"]},
            "boundaries": {item["id"] for item in model["boundaries"]},
            "data_types": {item["id"] for item in target["data_types"]},
            "components": {item["id"]: item["part"] for item in model["components"]}}


def sensitive_types(target):
    return {item["id"] for item in target["data_types"] if item["kind"] != "public"}


def reference_problems(model, target):
    """Yield (record, rule, detail) for CK8: repeated IDs, and references to what is not there."""
    known = known_ids(model, target)
    zones = {zone["id"] for zone in model["zones"]}
    parts = {part["id"] for part in target["parts"]}
    archetypes = {item["id"] for item in load_shared("archetypes")[0]["archetypes"]}
    stores = {store["component"] for store in model["stores"]}
    for field, key in (("zones", "id"), ("components", "id"), ("flows", "number"),
                       ("boundaries", "id"), ("stores", "component")):
        seen = set()
        for index, record in enumerate(model[field]):
            if record[key] in seen:
                yield f"{field}[{index}]", "CK8", f"this {key} is used before"
            seen.add(record[key])
    references = (  # list, field, what it can name
        ("components", "zone", zones), ("components", "part", parts),
        ("components", "archetypes", archetypes), ("stores", "component", known["components"]),
        ("stores", "data_types", known["data_types"]), ("flows", "from", known["components"]),
        ("flows", "to", known["components"]), ("flows", "data_types", known["data_types"]),
        ("boundaries", "zones", zones), ("boundaries", "flows", known["flows"]),
        ("encryption_at_rest", "component", stores), ("public_key_use", "flows", known["flows"]))
    for field, name, allowed in references:
        for index, record in enumerate(model[field]):
            value = record[name]
            if not set(value if isinstance(value, list) else [value]) <= set(allowed):
                yield f"{field}[{index}]", "CK8", f"{name} names something that is not there"


def model_problems(model, target):
    """Yield (record, rule, detail) for CK8, C4, C5, CK9, and CK12."""
    yield from reference_problems(model, target)
    entered = {store["component"] for store in model["stores"]}
    for index, component in enumerate(model["components"]):
        if component["kind"] == "store" and component["id"] not in entered:
            yield f"components[{index}]", "C4", "a component of the kind store needs one in stores"
    sensitive, listed = sensitive_types(target), {
        item["component"] for item in model["encryption_at_rest"]}
    for index, store in enumerate(model["stores"]):
        if bool(store["data_types"]) == store.get("holds_no_data", False):
            yield (f"stores[{index}]", "C4",
                   "name its data_types, or set holds_no_data to true if it holds none")
        if sensitive.intersection(store["data_types"]) and store["component"] not in listed:
            yield f"stores[{index}]", "C4", "a store with sensitive data needs an entry in " \
                "encryption_at_rest"
    keyed = {number for use in model["public_key_use"] for number in use["flows"]}
    zones = {item["id"]: item["zone"] for item in model["components"]}
    between = [(set(item["zones"]), set(item["flows"])) for item in model["boundaries"]]
    for index, flow in enumerate(model["flows"]):
        where, number = f"flows[{index}]", flow["number"]
        if flow["transport"] in ("tls", "mtls") and number not in keyed:
            yield where, "C5", "a TLS or mTLS flow needs an entry in public_key_use"
        ends = {zones.get(flow["from"]), zones.get(flow["to"])}
        if len(ends) == 2 and None not in ends and not any(
                pair == ends and number in flows for pair, flows in between):
            yield where, "CK9", "it crosses two zones, but no boundary of these zones lists it"
        for kind in ("authentication", "authorization"):
            if flow[f"{kind}_check"] == "yes" and flow[kind].strip().lower() in UNKNOWN:
                yield where, "C5", f"{kind} says there is none or it is unknown, so " \
                    f"{kind}_check cannot be yes"
    ends_of = {flow["number"]: {zones.get(flow["from"]), zones.get(flow["to"])}
               for flow in model["flows"]}
    for index, boundary in enumerate(model["boundaries"]):
        if any(ends_of[number] != set(boundary["zones"]) for number in boundary["flows"]
               if number in ends_of):
            yield f"boundaries[{index}]", "CK9", "it lists a flow that does not cross between " \
                "its two zones"
    for where, value, *_ in texts(model):
        if is_blank(value) and not where.startswith("artifacts"):  # a whole folder has no path
            yield where, "CK1", "the text has no visible character"
    for where, problem in unsafe_texts(model):
        yield where, "CK12", problem


def artifact_problems(run):
    """Yield (record, rule, detail) for each artifact that names nothing of the scan."""
    files = run.files["files"] + run.files["skipped"]
    known = {(item["source"], item["path"].rstrip("/")) for item in files}
    for source, path in list(known):  # and each folder above a file
        while "/" in path:
            path = path.rpartition("/")[0]
            known.add((source, path))
    known.update((item["id"], "") for item in run.files["sources"])
    for index, item in enumerate(run.model.get("artifacts", [])):
        if (item["source"], item["path"].rstrip("/")) not in known:
            yield (f"artifacts[{index}]", "CK4", "files.json has no such file or folder. Write the "
                   "path as there, or leave it empty for the whole folder")
        if is_blank(item["name"]) or is_blank(item["summary"]):
            yield f"artifacts[{index}]", "CK1", "name or summary has no visible character"


def gaps(model, target):
    """Yield (flow or component, its number or id, kind of gap, what is wrong) for each gap.

    As in the table of the data flow diagram in the requirements.
    """
    sensitive = sensitive_types(target)
    for flow in model["flows"]:
        number = flow["number"]
        if flow["transport"] in ("clear", "unknown"):
            yield "flow", number, "transport", f"transport is {flow['transport']}"
        for kind in ("authentication", "authorization"):
            value = flow[f"{kind}_check"]
            if value != "yes":
                yield "flow", number, kind, f"{kind}_check is {value}"
    for store in model["stores"]:
        if sensitive.intersection(store["data_types"]):
            name, encryption, key = (store[field] for field in (
                "component", "encryption", "key_location"))
            if encryption in UNKNOWN:
                yield "component", name, "encryption", f"encryption is {encryption}"
            # "none" cannot be right for a store that is encrypted.
            if key in ("elsewhere", "unknown") or key == "none" and encryption != "none":
                yield "component", name, "key_location", f"key_location is {key}"
    for component in model["components"]:
        if component["kind"] not in ("user", "external") and component["siem"] != "yes":
            yield ("component", component["id"], "siem",
                   f"security logs to a SIEM: {component['siem']}")


def gap_key(entry):
    """Return (flow or component, which, kind) for a gap that a threat lists, or None."""
    named = [field for field in ("flow", "component") if field in entry]
    return (named[0], entry[named[0]], entry["gap"]) if len(named) == 1 else None


def unlinked_gaps(model, target, listed):
    """Yield (record, rule, detail) for CK10. listed are the gap_key() of all that threats list.

    What is only unknown is a question for the team, which the report lists, and no threat (FQ5).
    """
    for field, value, kind, problem in gaps(model, target):
        if (field, value, kind) not in listed and not problem.endswith("unknown"):
            entry = json.dumps({field: value, "gap": kind})
            yield (f"{field} {value}", "CK10", f"{problem}. No threat lists the gap {kind} in "
                   f"gaps. Add {entry} to the gaps of the threat that is about it, or write that "
                   "threat: it needs an attack with the result threat. If the model is wrong, "
                   "correct it")
