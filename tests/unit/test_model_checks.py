"""CK8 to CK14, and the lists of model.json: each with a passing and a failing case."""
import contextlib
import io
import json
from types import SimpleNamespace

from tests.support import FAKE_AWS_KEY, component, flow, make_model, make_target, part
from tests.unit.test_check import CheckCase, cite, threat

import check  # isort: skip
import checklist  # isort: skip
import model  # isort: skip
import scan  # isort: skip


class ModelCase(CheckCase):
    def rescan(self):
        """Scan again after a change of the code, into the same folder."""
        (self.out / "files.json").unlink()
        with contextlib.redirect_stderr(io.StringIO()):
            scan.run(SimpleNamespace(code=[str(self.code)], docs=[str(self.docs)],
                                     out=str(self.out)))

    def model(self, **changes):
        (self.out / "model.json").write_text(json.dumps(make_model(**changes)))

    def complete(self):
        """Write right findings for every group."""
        for number in range(1, self.group()["groups"] + 1):
            self.write(self.findings(number), number)

    def broken_model(self, rule, text, **changes):
        """Assert that this model fails the check of group 1 with this rule."""
        self.model(**changes)
        message = self.fails(self.findings())
        self.assertRegex(message, f"model.json: [^\n]*: {rule}: [^\n]*{text}")
        return message

    def all_fails(self):
        return self.fails(number=None)


class ModelFileTest(ModelCase):
    def test_right_model_passes(self):
        self.passes(self.findings())

    def test_missing_model(self):
        (self.out / "model.json").unlink()
        self.assertIn("model.json: file: CK8: it is not there", self.fails(self.findings()))

    def test_hostile_model_files(self):
        cases = {b"": "not usable", b"[" * 100000: "not usable", b"{}": "is missing",
                 b" " * (model.MAX_BYTES + 1): "larger than", b'{"a": 1, "a": 2}': "same key"}
        for content, message in cases.items():
            with self.subTest(message):
                (self.out / "model.json").write_bytes(content)
                found = self.fails(self.findings())
                self.assertRegex(found, f"model.json: [^\n]*: CK1: [^\n]*{message}")
        (self.out / "model.json").unlink()
        (self.out / "model.json").symlink_to(self.out / "target.json")
        self.assertIn("model.json: file: CK1: it cannot be read", self.fails())


class ReferenceTest(ModelCase):
    """CK8."""

    def test_model_references(self):
        parts = [component("customer", "user", "net"), component("api")]
        store = {"component": "api", "data_types": ["pii"], "encryption": "disk",
                 "key_location": "kms"}
        rest = [{"component": "api", "stops": [], "does_not_stop": []}]
        boundary = make_model()["boundaries"][0]
        cases = {
            "zone names": {"components": [parts[0], component("api", zone="gone")]},
            "part names": {"components": [parts[0], component("api", part_id="gone")]},
            "archetypes names": {"components": [parts[0], component("api", archetypes=["gone"])]},
            "id is used before": {"components": [*parts, component("api")]},
            "number is used before": {"flows": [flow(), flow()]},
            "from names": {"flows": [flow(one="gone")]},
            "to names": {"flows": [flow(two="gone")]},
            "data_types names": {"flows": [flow(data_types=["gone"])]},
            "component names": {"encryption_at_rest": rest},
            "flows names": {"boundaries": [{**boundary, "flows": [1, 7]}]},
            "zones names": {"boundaries": [{**boundary, "zones": ["net", "gone"]}]},
        }
        for text, changes in cases.items():
            with self.subTest(text):
                self.broken_model("CK8", text, **changes)
        self.model(stores=[store], encryption_at_rest=rest)
        self.passes(self.findings())

    def test_threat_references(self):
        self.passes(self.threatened())
        for field, value in (("flows", [2]), ("boundaries", ["TB2"]), ("data_types", ["gone"]),
                             ("component", "gone")):
            with self.subTest(field):
                self.assert_problem(self.threatened(**{field: value}), ("CK8", field))

    def test_component_is_required(self):
        data = self.threatened()
        del data["threats"][0]["component"]
        self.assertIn("CK1: required: 'component' is missing", self.fails(data))


class MethodTest(ModelCase):
    """C4, C5, and CK9."""

    def test_every_store_is_listed(self):
        """R17-5."""
        parts = [component("customer", "user", "net"), component("api", "store")]
        self.broken_model("C4", "kind store needs one in stores", components=parts)
        store = {"component": "api", "data_types": [], "encryption": "none",
                 "key_location": "none"}
        self.broken_model("C4", "holds_no_data", components=parts, stores=[store])
        self.broken_model("C4", "holds_no_data", stores=[
            {**store, "data_types": ["pii"], "holds_no_data": True}],
            encryption_at_rest=[{"component": "api", "stops": [], "does_not_stop": []}])
        self.broken_model("CK8", "component is used before", components=parts,
                          stores=[{**store, "holds_no_data": True}] * 2)

    def test_public_data_needs_no_entry(self):
        data = json.loads((self.out / "target.json").read_text())
        data["data_types"].append({**data["data_types"][0], "id": "web", "kind": "public"})
        store = {"component": "api", "data_types": ["web"], "encryption": "none",
                 "key_location": "none"}
        self.assertEqual([], list(model.model_problems(make_model(stores=[store]), data)))
        self.assertEqual([], list(model.gaps(make_model(stores=[store]), data)))

    def test_boundary_lists_only_flows_that_cross_it(self):
        """R17-11."""
        zones = [*make_model()["zones"], {"id": "data", "name": "Data", "type": "data"}]
        first = make_model()["boundaries"][0]
        second = {**first, "id": "TB2", "zones": ["app", "data"]}
        self.broken_model("CK9", "does not cross", zones=zones, boundaries=[first, second])

    def test_sensitive_store_needs_an_entry(self):
        store = {"component": "api", "data_types": ["pii"], "encryption": "disk",
                 "key_location": "kms"}
        self.broken_model("C4", "encryption_at_rest", stores=[store])

    def test_tls_flow_needs_an_entry(self):
        for transport in ("tls", "mtls"):
            with self.subTest(transport):
                self.broken_model("C5", "public_key_use", flows=[flow(transport=transport)],
                                  public_key_use=[])
        self.model(flows=[flow(transport="clear")], public_key_use=[])
        self.assertNotIn("C5", self.all_fails())

    def test_crossing_flow_needs_a_boundary(self):
        self.broken_model("CK9", "two zones", boundaries=[])
        zones = [*make_model()["zones"], {"id": "data", "name": "Data", "type": "data"}]
        boundary = {**make_model()["boundaries"][0], "zones": ["app", "data"]}
        self.broken_model("CK9", "two zones", zones=zones, boundaries=[boundary])
        self.model(flows=[flow(one="api", two="api")], boundaries=[])
        data = self.threatened(boundaries=[])
        self.passes(data)


class ContradictionTest(ModelCase):
    """R18-8."""

    def test_check_yes_needs_a_login_and_an_access_check(self):
        for field in ("authentication", "authorization"):
            for text in ("none", " Unknown "):
                with self.subTest(field, text=text):
                    self.broken_model("C5", f"{field}_check cannot be yes",
                                      flows=[flow(**{field: text})])
        self.model(flows=[flow(authentication="none", authentication_check="none")])
        self.assertNotIn("C5", self.all_fails())

    def test_blank_texts(self):
        self.broken_model("CK1", "no visible character", missing_artifacts=[" "])
        self.broken_model("CK1", "no visible character", ai_model="\u00a0")
        self.model(missing_artifacts=["design document"])
        self.passes(self.findings())

    def test_the_ai_model_is_named(self):
        data = make_model()
        del data["ai_model"]
        (self.out / "model.json").write_text(json.dumps(data))
        self.assertIn("'ai_model' is missing", self.fails(self.findings()))


class GapMessageTest(ModelCase):
    """R18-5."""

    def test_messages_name_the_wrong_entry_and_show_the_form(self):
        self.model(flows=[flow(transport="clear")])
        self.complete()
        self.assertIn('Add {"flow": 1, "gap": "transport"} to the gaps of the threat that is about '
                      'it', self.all_fails())
        entries = [{"flow": 1, "gap": "transport"}, {"flow": 9, "gap": "transport"}]
        self.assertIn("gaps[1] lists what is not a gap",
                      self.fails(self.threatened(gaps=entries)))


class GapTest(ModelCase):
    """CK10."""

    store = {"component": "api", "data_types": ["pii"], "encryption": "none",
             "key_location": "none"}
    rest = [{"component": "api", "stops": [], "does_not_stop": ["Anyone with the disk"]}]

    def gap_cases(self):
        """Yield changes of the model, and each gap that they make, as (record, kind, text)."""
        users, api = component("customer", "user", "net"), component("api", "store")
        flows = {"transport": [("clear", "transport is clear"), ("unknown", "transport is unkn")],
                 "authentication_check": [("none", "authentication_check is none"),
                                          ("unknown", "authentication_check is unknown")],
                 "authorization_check": [("none", "authorization_check is none"),
                                         ("unknown", "authorization_check is unknown")]}
        for field, values in flows.items():
            for value, text in values:
                yield {"flows": [flow(**{field: value})]}, {"flow": 1}, field.split("_")[0], text
        for changes, kind, text in (
                ({"encryption": "none"}, "encryption", "encryption is none"),
                ({"encryption": "unknown", "key_location": "kms"}, "encryption",
                 "encryption is unknown"),
                ({"encryption": "disk", "key_location": "elsewhere"}, "key_location",
                 "key_location is elsewhere"),
                ({"encryption": "disk", "key_location": "unknown"}, "key_location",
                 "key_location is unknown"),
                ({"encryption": "disk", "key_location": "none"}, "key_location",
                 "key_location is none")):
            yield ({"components": [users, api], "stores": [{**self.store, **changes}],
                    "encryption_at_rest": self.rest}, {"component": "api"}, kind, text)
        for value in ("no", "unknown"):
            yield ({"components": [users, component("api", siem=value)]}, {"component": "api"},
                   "siem", f"security logs to a SIEM: {value}")

    def test_gap_without_a_threat(self):
        self.complete()
        self.assertIn("Passed: CK1 to CK19", self.check(None))
        for changes, record, kind, text in self.gap_cases():
            with self.subTest(text):
                self.model(**changes)
                (field, value), = record.items()
                if text.endswith(("unknown", "unkn")):  # a question for the team, and no threat
                    self.assertIn("Passed", self.check(None))
                    self.write(self.threatened(gaps=[{**record, "gap": kind}]))
                    self.assertIn("Passed", self.check(None))
                    self.write(self.findings())
                    continue
                message = self.all_fails()
                self.assertIn(f"model.json: {field} {value}: CK10: {text}", message)
                self.assertIn(f"lists the gap {kind}", message)
                self.passes(number=1)  # one group cannot judge it
                self.write(self.threatened(status="needs confirmation"))
                self.assertIn("CK10", self.all_fails())  # a threat that only names the flow
                other = "siem" if kind != "siem" else "transport"
                self.write(self.threatened(gaps=[{**record, "gap": other}]))
                self.assertIn("CK8: gaps[0] lists what is not a gap", self.all_fails())
                self.write(self.threatened(gaps=[{**record, "gap": kind}]))
                self.assertIn("Passed", self.check(None))
                self.write(self.findings())

    def test_one_threat_for_many_components(self):
        names = [f"c{number}" for number in range(20)]
        parts = [component("customer", "user", "net"), component("api")]
        self.model(components=[*parts, *(component(name, siem="no") for name in names)])
        self.complete()
        gaps = [{"component": name, "gap": "siem"} for name in names]
        self.write(self.threatened(gaps=gaps))
        self.assertIn("Passed", self.check(None))
        self.write(self.threatened(gaps=gaps[1:]))
        self.assertIn("component c0: CK10", self.all_fails())

    def test_each_gap_of_a_flow_needs_its_own_entry(self):
        """R17-3: a threat about one gap does not cover the others of the same flow."""
        self.model(flows=[flow(transport="clear", authentication_check="none")])
        self.complete()
        self.write(self.threatened(gaps=[{"flow": 1, "gap": "transport"}]))
        message = self.all_fails()
        self.assertIn("lists the gap authentication", message)
        self.assertNotIn("lists the gap transport", message)

    def test_a_gap_entry_names_one_thing(self):
        self.model(flows=[flow(transport="clear")])
        for entry in ({"gap": "transport"}, {"flow": 1, "component": "api", "gap": "transport"},
                      {"flow": 2, "gap": "transport"}):
            with self.subTest(entry):
                self.assert_problem(self.threatened(gaps=[entry]), ("CK8", "not a gap"))

    def test_words_do_not_decide(self):
        """R17-2: only the fixed value says whether there is a check."""
        self.complete()
        self.model(flows=[flow(authentication="None (public endpoint)",
                               authentication_check="none")])
        self.assertIn("authentication_check is none", self.all_fails())
        self.model(flows=[flow(authentication="No passwords, a signed token")])
        self.assertIn("Passed", self.check(None))
        data = make_model()
        del data["flows"][0]["authentication_check"]
        (self.out / "model.json").write_text(json.dumps(data))
        self.assertIn("'authentication_check' is missing", self.all_fails())

    def test_not_a_gap(self):
        users = component("customer", "user", "net")
        other = component("partner", "external", "net", siem="no")
        public = {**self.store, "data_types": [], "holds_no_data": True}
        self.model(components=[users, other, component("api", "store")], stores=[public])
        self.complete()
        self.assertIn("Passed", self.check(None))

    def test_not_judged_while_findings_are_missing(self):
        self.model(flows=[flow(transport="clear")])
        self.write(self.findings())
        self.assertNotIn("CK10", self.all_fails())

    def test_gaps_still_count_after_another_problem(self):
        """A problem in an early group must not turn threats of later groups into gaps."""
        self.model(flows=[flow(transport="clear")])
        self.complete()
        data = self.findings(2)
        data["results"][0].update(result="threat", threat_keys=["shared-login"], evidence=[cite()],
                                  searched=["app.py"])
        data["threats"] = [threat(attack_ids=[data["results"][0]["attack_id"]],
                                  gaps=[{"flow": 1, "gap": "transport"}])]
        self.write(data, 2)
        first = self.findings()
        first["results"][0]["reason"] = ""
        self.write(first)
        message = self.all_fails()
        self.assertIn("CK3", message)
        self.assertNotIn("CK10", message)


class TextTest(ModelCase):
    """CK12."""

    def test_findings_text(self):
        cases = {"web link": ["see https://example.invalid/x", "[x](y)", "www.example.invalid"],
                 "control or invisible": ["a\x1b[31mb", "a\u202eb", "one\ntwo"],
                 "secret": [f"key {FAKE_AWS_KEY}"]}
        for message, texts in cases.items():
            for text in texts:
                with self.subTest(message, text=text):
                    found = self.fails(self.threatened(description=text))
                    self.assertIn("threats.0.description: CK12", found)
                    self.assertIn(message, found)
                    self.assertNotIn(text, found)
        self.passes(self.threatened(description="Plain text: 2 < 3"))

    def test_quotes(self):
        (self.code / "app.py").write_text("\turl = 'http://orders'\n\treturn url\n")
        self.rescan()
        quote = cite(start=1, end=2, quote="url = 'http://orders'\n\treturn url")
        self.passes(self.one(evidence=[quote]))
        section = {"source": "docs1", "path": "design.md", "section": "Design",
                   "quote": "see http://x.invalid"}
        self.assertIn("web link", self.fails(self.one(evidence=[section])))

    def test_model_and_target_text(self):
        self.broken_model("CK12", "web link", ai_model="http://x.invalid")
        self.model()
        data = json.loads((self.out / "target.json").read_text())
        data["name"] = "www.example"
        ((where, problem),) = model.unsafe_texts(data)
        self.assertEqual("name", where)
        self.assertIn("web link. Write HTTP or HTTPS without ://", problem)
        ((_, problem),) = model.unsafe_texts({"title": "one\ntwo"})
        self.assertIn("a line break", problem)
        self.assertEqual([], list(model.unsafe_texts({"path": "www.example/app.py"})))

    def test_target_link_is_reported(self):
        self.out.joinpath("groups").rename(self.temp / "old")
        data = json.loads((self.out / "target.json").read_text())
        data["users"][0]["name"] = "Customer of www.example"
        (self.out / "target.json").write_text(json.dumps(data))
        checklist.run(SimpleNamespace(out=str(self.out)))
        self.assertIn("target.json: users.0.name: CK12", self.fails(self.findings()))


class DomainTest(ModelCase):
    """CK13."""

    def test_domain_without_result(self):
        self.write(self.findings())
        message = self.all_fails()
        self.assertIn("CK13: no result yet for the domain(s) 10. Input", message)
        self.assertNotIn("1. Data classification", message)
        self.complete()
        self.assertIn("Passed: CK1 to CK19", self.check(None))


class SafetyTest(ModelCase):
    """CK14."""

    def threat_on(self, number, attack, **changes):
        data = self.findings(number)
        result = next(item for item in data["results"] if item["attack_id"] == attack)
        result.update(result="threat", threat_keys=["shared-login"], evidence=[cite()])
        data["threats"] = [threat(attack_ids=[attack], **changes)]
        return data

    def test_the_list_counts_only_for_vehicles(self):
        """R17-1: EXPO-07 is on the vehicle safety list, and fits every target."""
        self.passes(self.threat_on(2, "EXPO-07"), number=2)
        listed = [{"id": "DATA-09"}, {"id": "EXPO-07"}]
        self.assertEqual(set(), check.harmful_attacks(listed, make_target()))
        car = make_target(part("orders", ["vehicle-os"]))
        self.assertEqual({"EXPO-07"}, check.harmful_attacks(listed, car))

    def test_the_vector_counts_for_every_target(self):
        attack = {"id": "DATA-09", "severity": {"vector": "CVSS:4.0/AV:N/MSA:S"}}
        self.assertEqual({"DATA-09"}, check.harmful_attacks([attack], make_target()))

    def test_harm_needs_the_mark(self):
        self.out.joinpath("groups").rename(self.temp / "old")
        car = make_target(part("orders", ["web-api", "vehicle-os"]))
        (self.out / "target.json").write_text(json.dumps(car))
        checklist.run(SimpleNamespace(out=str(self.out)))
        found = self.fails(self.threat_on(2, "EXPO-07"), number=2)
        self.assertIn("CK14: needs_safety_review must be true", found)
        self.fails(self.threat_on(2, "EXPO-07", needs_safety_review=False), number=2)
        self.passes(self.threat_on(2, "EXPO-07", needs_safety_review=True), number=2)
        self.passes(self.threat_on(2, "EXPO-01"), number=2)


class BlankAndImpactTest(ModelCase):
    """R17-9 and R17-12."""

    def test_blank_texts(self):
        for field in ("title", "attacker", "description", "impact", "mitigation", "affected"):
            with self.subTest(field):
                self.assert_problem(self.threatened(**{field: " "}), ("CK11", f"{field} is blank"))

    def test_a_vector_without_impact(self):
        vector = "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:N/VI:N/VA:N/SC:N/SI:N/SA:N"
        self.assert_problem(self.threatened(base_vector=vector), ("CK11", "no impact"))
