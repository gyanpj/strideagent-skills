"""Helpers shared by the unit and cumulative tests."""
import contextlib
import faulthandler
import importlib
import importlib.util
import shutil
import subprocess
import sys
import tempfile
import unittest
from importlib.machinery import SourceFileLoader
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
# The scripts import scripts/common.py, as they do when they are run directly.
sys.path.insert(0, str(ROOT / "scripts"))
common = importlib.import_module("common")
# The shipped scripts import each other in the same way.
SHIPPED_SCRIPTS = ROOT / "plugin/skills/strideagent/scripts"
sys.path.insert(0, str(SHIPPED_SCRIPTS))
# sync-assets and dev-install need calls that Windows does not have, and say so when run there.
needs_unix = unittest.skipUnless(importlib.util.find_spec("fcntl"), "needs macOS or Linux")
SHARED = ("catalog", "rules", "schemas", "method", "report", "scripts", "plugin")


def load_script(name, root=ROOT):
    """Import an extensionless script without writing __pycache__ beside it."""
    previous, sys.dont_write_bytecode = sys.dont_write_bytecode, True
    try:
        loader = SourceFileLoader(name.replace("-", "_"), str(root / "scripts" / name))
        module = importlib.util.module_from_spec(
            importlib.util.spec_from_loader(loader.name, loader))
        loader.exec_module(module)
        return module
    finally:
        sys.dont_write_bytecode = previous


def run_script(name, *args, root=ROOT, cwd=None, env=None):
    return subprocess.run([sys.executable, "-B", str(root / "scripts" / name), *map(str, args)],
                          cwd=cwd or root, env=env, capture_output=True, text=True, timeout=30)


def run_sa(*args, script=SHIPPED_SCRIPTS / "sa.py", cwd=None):
    """Run sa.py as an AI tool would, and return the finished process."""
    return subprocess.run([sys.executable, str(script), *map(str, args)], cwd=cwd,
                          capture_output=True, text=True, timeout=60)


def run_scan(*args, **options):
    return run_sa("scan", *args, **options)


def end_all(runs):
    """End and close every program, whatever goes wrong with one of them. Return the errors."""
    errors = []

    def attempt(action, **options):
        try:
            action(**options)
        except BaseException as error:  # also Ctrl+C, which must not leave the others running
            errors.append(error)

    for run in runs:
        attempt(run.kill)  # does nothing if it has ended
    for run in runs:
        attempt(run.wait, timeout=10)
        attempt(run.stdout.close)
        attempt(run.stderr.close)
    return errors


def run_together(command, count=8, timeout=60):
    """Run equal commands at the same time. Return (exit code, stdout, stderr) of each.

    Whatever goes wrong, also while they are being started, none is left running or unclosed. The
    first error is the one that is raised. All later ones are printed, if that is possible.
    """
    runs, errors = [], []
    try:
        for _ in range(count):
            runs.append(subprocess.Popen(list(map(str, command)), stdout=subprocess.PIPE,
                                         stderr=subprocess.PIPE, text=True))
        texts = [run.communicate(timeout=timeout) for run in runs]
    except BaseException as error:
        errors.append(error)
    errors += end_all(runs)
    for error in errors[1:]:
        with contextlib.suppress(Exception):
            print(f"run_together: a program was not ended cleanly: {error!r}", file=sys.stderr)
    if errors:
        raise errors[0]
    return [(run.returncode, *text) for run, text in zip(runs, texts)]


def run_changed_scan(change, *args, **options):
    return run_changed(change, "scan", *args, **options)


def run_changed(change, *args, script=SHIPPED_SCRIPTS / "sa.py", **options):
    """Run sa.py as run_sa does, after code that changes a system call."""
    # A run started in the background can inherit that Ctrl+C is ignored, so the handler is set.
    code = (f"import os, signal, sys; sys.path.insert(0, {str(Path(script).parent)!r})\n"
            "signal.signal(signal.SIGINT, signal.default_int_handler)\n"
            f"import sa\n{change}\nsys.argv = {['sa.py', *map(str, args)]!r}\n"
            "sys.exit(sa.main())")
    return subprocess.run([sys.executable, "-B", "-c", code], **{
        "stdout": subprocess.PIPE, "stderr": subprocess.PIPE, "text": True, "timeout": 60,
        **options})


# Ctrl+C at a system call of a scan: just before it, or as soon as it has finished.
INTERRUPTED = """
def interrupted(*args, real=os.{call}, **options):
    if {before}:
        os.kill(os.getpid(), signal.SIGINT)
    result = real(*args, **options)
    os.kill(os.getpid(), signal.SIGINT)
    return result
os.{call} = interrupted
"""


def clear_rules():
    """Make the shipped scripts read their rules again."""
    redact, safefiles = map(importlib.import_module, ("redact", "safefiles"))
    for cached in (safefiles.installed, safefiles.load_shared, safefiles.load_schema,
                   redact.patterns, redact.not_secret, redact.label_pattern):
        cached.cache_clear()


def files_below(root):
    """List all below a folder except real folders and, as sync-assets does, Finder's files."""
    return {path.relative_to(root).as_posix() for path in root.rglob("*")
            if (path.is_symlink() or not path.is_dir()) and path.name != ".DS_Store"}


# Fake secrets, joined at run time so that no secret scanner mistakes this repository for a leak.
FAKE_AWS_KEY = "AKIA" + "FAKE" * 4
FAKE_PASSWORD = "not-a-real" + "-password"
FAKE_PRIVATE_KEY = "\n".join(("-----BEGIN PRIVATE" + " KEY-----", "RkFLRS1GQUtF", "RkFLRQ==",
                              "-----END PRIVATE" + " KEY-----"))
TOKENS = {"aws-key": FAKE_AWS_KEY, "github-token": "ghp_" + "Fake" * 9,
          "slack-token": "xoxb-" + "1234567890", "google-api-key": "AIza" + "Fake1" * 7,
          "jwt": "eyJ" + "hbGciOiJub25l.eyJ" + "hIjoxfQ.fakefakefake"}


def swap_for_link(folder, moved, target):
    """Do what a hostile or unlucky other process could: put a link where a real folder was."""
    folder.rename(moved)
    folder.symlink_to(target)


class TempCase(unittest.TestCase):
    """Gives each test its own resolved temporary folder, and ends a test that hangs."""

    longest = 120  # seconds. Then all threads are printed, and the whole run stops with status 1

    def setUp(self):
        faulthandler.dump_traceback_later(self.longest, exit=True)
        self.addCleanup(faulthandler.cancel_dump_traceback_later)
        holder = tempfile.TemporaryDirectory(prefix="strideagent-test-")
        self.addCleanup(holder.cleanup)
        self.temp = Path(holder.name).resolve()

    def copy_repository(self):
        root = self.temp / "repo"
        root.mkdir()
        for name in SHARED:
            shutil.copytree(ROOT / name, root / name,
                            ignore=shutil.ignore_patterns("__pycache__"))
        for name in ("LICENSE", "NOTICE"):
            shutil.copy(ROOT / name, root / name)
        return root


def fact(basis="documented"):
    """Return the fields that each fact in target.json has."""
    return {"basis": basis, "evidence": [
        {"source": "code1", "path": "app.py", "start": 1, "end": 2, "quote": "import db"}]}


def part(name, archetypes=("web-api",), platforms=(), services=2):
    return {"id": name, "name": f"The {name} part", "archetypes": list(archetypes),
            "platforms": list(platforms),
            "services": [f"{name} service {number}" for number in range(services)], **fact()}


def make_target(*parts, level=2, connections=(), **changes):
    """Return a confirmed target of an invented order system."""
    return {"format_version": 1, "name": "Order system", "code": "ORD",
            "point_of_view": "provider", "level": level,
            "level_reason": {"text": "Counted in the deployment files", **fact("inferred")},
            "parts": list(parts) or [part("orders")],
            "connections": [{"from": one, "to": two, **fact()} for one, two in connections],
            "data_types": [{"id": "pii", "name": "Customer contact details", "kind": "pii-contact",
                            **fact()}],
            "users": [{"id": "customer", "name": "Customer", **fact("confirmed")}],
            "confirmed_by_user": True, **changes}


def component(name, kind="service", zone="app", part_id="orders", **changes):
    return {"id": name, "name": f"The {name}", "kind": kind, "zone": zone, "part": part_id,
            "archetypes": ["web-api"], "siem": "yes", **changes}


def flow(number=1, one="customer", two="api", **changes):
    return {"number": number, "from": one, "to": two, "use_case": "Read an order",
            "data_types": ["pii"], "protocol": "HTTPS", "port": "443", "transport": "tls",
            "authentication": "OAuth token", "authentication_check": "yes",
            "authorization": "Owner check", "authorization_check": "yes", "found_in": "both",
            **changes}


def make_model(part_id="orders", **changes):
    """Return a model of the invented order system that has no gap, approved by the user."""
    data = {"format_version": 1, "ai_model": "An invented model",
            "zones": [{"id": "net", "name": "Internet", "type": "internet"},
                      {"id": "app", "name": "Application", "type": "application"}],
            "components": [component("customer", "user", "net", part_id),
                           component("api", part_id=part_id)],
            "stores": [], "flows": [flow()],
            "boundaries": [{"id": "TB1", "name": "App entry", "zones": ["net", "app"],
                            "flows": [1], "controls": ["TLS"]}],
            "encryption_at_rest": [],
            "public_key_use": [{"use": "TLS", "algorithm": "ECDHE", "quantum_vulnerable": True,
                                "flows": [1]}], **changes}
    model = importlib.import_module("model")
    with contextlib.suppress(Exception):  # some tests make a model that is broken
        data.setdefault("diagrams_approved", model.approval(data))
    return data


def entry(number=1, component_id="api", **changes):
    """Return an entry that needs no threat."""
    return {"id": f"E{number}", "name": f"GET /orders/{number}", "kind": "route",
            "component": component_id, "login": "yes", "owner_check": "yes", "input_check": "yes",
            "accepts": ["id"], "returns": ["order"], "unusual_values": "None changes anything",
            "evidence": [{"source": "docs1", "path": "design.md", "section": "Design",
                          "quote": "Orders are stored"}], **changes}


def make_entries(*entries):
    return {"format_version": 1, "entries": list(entries) or [entry()]}


# Every project needs this answer before its threat model.
CORE_ANSWER = {"question": "CORE-01", "answer": "An invented order system", "basis": "confirmed"}


def make_answers(*answers):
    return {"format_version": 1, "answers": [CORE_ANSWER, *answers]}


def expected_questions(target, questions, attacks, archetypes):
    """Work out the questions from the rules in the spec, without any of the production code.

    Returns (question ID, number of attacks in the checklist) for each, in order.
    """
    listed = {name for *_, ids in expected_groups(target, attacks) for name in ids}
    sets = ["Core (every target)"]
    for item in archetypes:
        if any(item["id"] in part["archetypes"] for part in target["parts"]):
            sets.append(item["question_set"])
    result = []
    # The text decides here, not the field that the production code uses.
    urgent = [question["id"] for question in questions
              if question["if_nobody_knows"].startswith("Stop and ask")]
    for first, early in ((True, True), (True, False), (False, True), (False, False)):
        for count in range(len(attacks), -1, -1):
            for question in questions:  # in the order of the bank
                if question["question_set"] in sets and question["needed_before_start"] is early:
                    if (question["id"] in urgent) is first and count == len(
                            [name for name in question["attacks"] if name in listed]):
                        result.append((question["id"], count))
    return result


def expected_groups(target, attacks):
    """Work out a checklist from the rules in the spec, without any of the production code.

    Returns (part IDs, domain or None for a pair, attack IDs) for each group.
    """
    parts, result = {item["id"]: item for item in target["parts"]}, []
    units = [([name], [(domain,) for domain in range(1, 17)]) for name in parts]
    connected = {frozenset((pair["from"], pair["to"])) for pair in target["connections"]}
    for first in parts:
        for second in parts:
            if list(parts).index(first) < list(parts).index(second) and {
                    first, second} in connected:
                units.append(([first, second], [tuple(range(1, 17))]))
    for names, domains in units:
        for domain in domains:
            ids = []
            for attack in attacks:
                if int(attack["domain"].split(".")[0]) not in domain or (
                        len(names) > 1 and not attack.get("between_parts")):
                    continue
                for name in names:
                    if attack["platform"] == "Any" or attack["platform"] in parts[name][
                            "platforms"]:
                        if [kind for kind in attack["archetypes"]
                                if kind in parts[name]["archetypes"]]:
                            ids.append(attack["id"])
                            break
            places = {attack["id"]: int(attack["domain"].split(".")[0]) for attack in attacks}
            ids.sort(key=lambda name: (places[name], name[:name.index("-")],
                                       int(name[name.index("-") + 1:])))
            while ids:
                result.append((names, domain[0] if len(names) == 1 else None, ids[:8]))
                ids = ids[8:]
    return result
