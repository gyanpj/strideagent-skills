"""Rules, archetypes, and plugin files."""
import json
import re
import time
import unittest

from tests.support import ROOT, load_script

import redact  # isort: skip


def read(name):
    return json.loads((ROOT / name).read_text(encoding="utf-8"))


class SecretRulesTest(unittest.TestCase):
    # Fake samples, joined at run time so that no secret scanner mistakes this file for a leak.
    SAMPLES = {
        "private-key": ["-----BEGIN RSA PRIVATE" + " KEY-----\nProc-Type: 4,ENCRYPTED\nMIIB+/=\n"
                        "-----END RSA PRIVATE" + " KEY-----"],
        "aws-key": ["AKIA" + "A1" * 8],
        "github-token": ["ghp_" + "a1" * 18, "github_pat_" + "a1" * 20],
        "slack-token": ["xoxb-" + "1234567890-abc"],
        "google-api-key": ["AIza" + "a1b2c" * 7],
        "jwt": ["eyJ" + "a" * 10 + ".eyJ" + "b" * 10 + "." + "c" * 10],
        "url-password": ["postgres://user:" + "hunter22@db.test/x"],
        "assigned-secret": ['password = "' + 'correct-horse"', "api_key: '" + "abcdefgh1'"],
    }
    SAMPLES["assigned-secret-single"] = SAMPLES["assigned-secret"][1:]
    SAMPLES["assigned-secret"] = SAMPLES["assigned-secret"][:1]
    SAMPLES["assigned-secret-escaped"] = ['\\"token\\": \\"' + 'abcdefgh1\\"']
    SAMPLES["assigned-secret-line"] = ["db.password = " + "correct horse"]
    SAMPLES["assigned-secret-plain"] = ["password: " + "correct-horse"]
    SAMPLES["assigned-secret-flow"] = ["{user: a, password: " + "correct-horse, b: c}"]
    SAMPLES["assigned-secret-inline"] = ["DB_PASSWORD=" + "correct-horse"]

    def setUp(self):
        self.patterns = {item["id"]: item for item in read("rules/secrets.json")["patterns"]}

    # How each rule for assigned values can be met. @ is the name.
    ASSIGNED = {"assigned-secret": '"@": "', "assigned-secret-single": "'@': '",
                "assigned-secret-escaped": '\\"@\\": \\"', "assigned-secret-line": "@=",
                "assigned-secret-plain": "@: ", "assigned-secret-flow": "{@: ",
                "assigned-secret-inline": "x --@="}

    def test_all_assignment_rules_accept_the_same_names(self):
        rules = {name: item["regex"] for name, item in self.patterns.items() if "assigned" in name}
        self.assertEqual(set(self.ASSIGNED), set(rules))
        begin, end = "(?:p(?i:", "[0-9]{1,4}))?"
        names = {regex[regex.index(begin):regex.index(end) + len(end)] for regex in rules.values()}
        self.assertEqual(1, len(names), "the part for the names must be the same text in each rule")
        words = ["password", "passwd", "secret", "token"] + [
            f"{word}{dash}key" for word in ("api", "access") for dash in ("", "-", "_")]
        words += [f"{word}{dash}{more}" for word in words for dash in ("", "-", "_")
                  for more in ("key", "value", "1", "2024")]
        words += [change(word) for word in words for change in (str.upper, str.title)]
        words += ["apiKey", "accessKey", "secretKey", "x-api-key", "db_password"]
        for name, start in self.ASSIGNED.items():
            quote = {'"': '"', "'": "'"}.get(start[-1], "")
            quote = '\\"' if name.endswith("escaped") else quote or ("}" if "{" in start else "")
            for accepted, tried in ((True, words), (False, ["pass", "key", "api", "api--key",
                                                            "api.key", "tokens", "passwords"])):
                for word in tried:
                    text = start.replace("@", word) + "abcdefgh1" + quote
                    match = re.search(rules[name], text, re.ASCII)
                    self.assertEqual(accepted, bool(match), (name, text))
                    self.assertTrue(not match or match[1] == "abcdefgh1", (name, text))

    def test_schema_and_unique_ids(self):
        validator = load_script("validate-catalog")
        rules = read("rules/secrets.json")
        problems = validator.schema_problems(rules, read("schemas/secrets.schema.json"))
        self.assertEqual([], list(problems))
        self.assertEqual(len(rules["patterns"]), len(self.patterns))

    def test_patterns_match_samples(self):
        self.assertEqual(set(self.SAMPLES), set(self.patterns))
        for name, samples in self.SAMPLES.items():
            for sample in samples:
                with self.subTest(name):
                    match = re.search(self.patterns[name]["regex"], sample, re.ASCII)
                    self.assertTrue(match.group(self.patterns[name]["group"]))
        block = self.SAMPLES["private-key"][0]
        self.assertEqual("", re.sub(self.patterns["private-key"]["regex"], "", block))

    def hidden(self, text):
        """Apply every rule that is for all files, and return what is left."""
        for item in self.patterns.values():
            if "files" in item:
                continue
            def mask(match, group=item["group"]):
                start, end = (part - match.start() for part in match.span(group))
                return match.group()[:start] + "#" + match.group()[end:]
            text = re.sub(item["regex"], mask, text, flags=re.ASCII)
        return text

    def test_exact_spans(self):
        begin, end = "-----BEGIN PRIVATE" + " KEY-----", "-----END PRIVATE" + " KEY-----"
        pem = f"{begin}\nMIIB+/ab\nMIIC==\n{end}"
        header, short = "eyJ" + "hbGciOiJub25l", "eyJ" + "hIjoxfQ"
        cases = {
            f"key: {pem}\nnext": "key: #\nnext",
            json.dumps({"key": pem, "next": "kept"}): '{"key": "#", "next": "kept"}',
            json.dumps(json.dumps({"key": pem, "next": 1})): r'"{\"key\": \"#\", \"next\": 1}"',
            pem.replace("\n", "\r\n"): "#",
            '"' + pem.replace("\n", '\\n" +\n  "') + '" kept': '"#" kept',
            json.dumps({"key": f"{begin}\nMIIB+/ab", "next": 1}): '{"key": "#", "next": 1}',
            '"password": "it\'s-fake-1"': '"password": "#"',
            "password = 'say \"fake\" 12'": "password = '#'",
            r'password = "fake\"with\\quote" # kept "x"': 'password = "#" # kept "x"',
            r"password = 'it\'s fake'; b = 'kept'": "password = '#'; b = 'kept'",
            r'{\"token\":\"fake\\\"value\",\"b\":\"kept\"}':
                r'{\"token\":\"#\",\"b\":\"kept\"}',
            'secret = "' + "x" * 5000 + '"': 'secret = "#"',
            'token: "fake12"': 'token: "#"',
            f"Bearer {header}.{short}.abcdefghij, kept": "Bearer #, kept",
            f"Bearer {header}.e30.abcdefghij. Kept": "Bearer #. Kept",
            f"{header}.{short}.": "#",
            f"{header}.abcd.efgh.ijkl.mnop kept": "# kept",
            f"-{header}.{short}.abc": "-#",
            r"log\n" + f"{header}.{short}.abcdefghij" + r"\nkept": r"log\n#\nkept",
            r"log\nAKIA" + "A1" * 8 + r"\nkept": r"log\n#\nkept",
            r"log\nghp_" + "a1" * 18 + r"\nkept": r"log\n#\nkept",
            r"log\txoxb-" + "1234567890-abc kept": r"log\t# kept",
            "postgres://user:" + "fake@pw1@db.test/x": "postgres://user:#@db.test/x",
            r"postgres:\/\/user:" + r"fakepw1@db.test\/x": r"postgres:\/\/user:#@db.test\/x",
            "redis://:" + "pw@db.test": "redis://:#@db.test",
        }
        for text, expected in cases.items():
            with self.subTest(text[:80]):
                self.assertEqual(expected, self.hidden(text))

    def test_private_key_split_in_source_code(self):
        begin, end = "-----BEGIN PRIVATE" + " KEY-----", "-----END PRIVATE" + " KEY-----"
        for split in ('" + "', '"\n  + "', '" +\n  "', '"\r\n  +\r\n  "', '"+"', "' + '", '" . "',
                      '" & "', '",\n  "', '"\n  "', '" \\\n  "'):
            for newline in ("\\n", "\n", ""):
                body = (newline + split).join((begin, "MIIB+/ab", "MIIC==", end))
                text = f'a = "kept"; key = "{body}"; b = "kept"'
                with self.subTest(split=split, newline=newline):
                    self.assertEqual('a = "kept"; key = "#"; b = "kept"', self.hidden(text))
                    self.assertEqual(json.dumps('a = "kept"; key = "#"; b = "kept"'),
                                     self.hidden(json.dumps(text)))

    def test_private_key_split_on_one_line(self):
        begin, end = "-----BEGIN PRIVATE" + " KEY-----", "-----END PRIVATE" + " KEY-----"
        for split in ('""', "\'\'", '" "', "' '", '"  \t "', '"' + " " * 11 + '"',
                      '"' + "\t" * 40 + '"', "'" + " \t" * 3000 + "b'", '" b"', '"b"', "' r'"):
            split = split.replace("\\", "")
            quote = split[0]
            for newline in ("\\n", ""):
                body = (newline + split).join((begin, "MIIB+/ab", "SYNTHETIC12345==", end))
                text = f"a = 'kept'; key = {quote}{body}{quote}; b = 'kept' 'too'"
                expected = f"a = 'kept'; key = {quote}#{quote}; b = 'kept' 'too'"
                with self.subTest(split=split, newline=newline):
                    self.assertEqual(expected, self.hidden(text))
                    self.assertEqual(json.dumps(expected), self.hidden(json.dumps(text)))
        self.assertEqual('["#", "kept"]', self.hidden(f'["{begin}MIIB", "kept"]'))
        self.assertEqual('"#","kept"', self.hidden(f'"{begin}MIIB","kept"'))

    def test_encrypted_token_with_empty_parts(self):
        header = "eyJ" + "hbGciOiJkaXIi"
        for text, expected in {f"a {header}..iv1..tag1, kept": "a #, kept",
                               f"a {header}..iv1..tag1. Kept": "a #. Kept",
                               f"a {header}.key1.iv1..tag1 kept": "a # kept",
                               f"{header}.abcd.sig... kept": "#... kept",
                               f"{header}..iv1.. kept": "#.. kept"}.items():
            with self.subTest(text):
                self.assertEqual(expected, self.hidden(text))

    def test_encrypted_token_without_a_key_part(self):
        header = "eyJ" + "hbGciOiJkaXIi"
        for text, expected in {f"a {header}..iv1.text1.tag1, kept": "a #, kept",
                               f'"{header}..iv1.text1." kept': '"#." kept',
                               f"{header}..signature kept": "# kept",
                               f"{header}... kept": f"{header}... kept"}.items():
            with self.subTest(text):
                self.assertEqual(expected, self.hidden(text))

    def test_harmless_text_is_kept(self):
        for text in ("http://test.local:8080?user=a@b.test",
                     "http://test.local:8080/?user=a@b.test",
                     "http://test.local:8080#a@b.test", "https://a.test/x:y@z", "eyJ is a prefix",
                     "password: see the vault", 'token = get("name")', 'secret: ""',
                     "mail a@b.test at 10:30", "-----BEGIN CERTIFICATE-----\nMIIB\n"):
            with self.subTest(text):
                self.assertEqual(text, self.hidden(text))

    def test_hostile_text_is_searched_in_time(self):
        parts = ["password=", "\npassword: a b", ",password:", "password=a \\\n", "- ", "#",
                 '"        ', "-eyJaaaaaaaa", ".eyJaaaaaaaa.", "eyJ", "password='", 'password="\\',
                 'token\\":\\"\\\\',
                 "-----BEGIN PRIVATE" + " KEY-----", '" + "', '" + ', "\\n",
                 "eyJaaaaaaaa..", ".eyJaaaaaaaa..a..a", '"\n"', '""', '" "', '" b',
                 "a://b:", "a://", "a://b:c@", "xoxb-1",
                 "ghp_a", "AKIA", "A", "\\", " "]
        for part in parts:
            text = part * (100_000 // len(part))
            for prefix in ("", "-----BEGIN PRIVATE" + " KEY-----",
                           "-----BEGIN PRIVATE" + ' KEY-----"', 'password="'):
                for name, item in self.patterns.items():
                    start = time.monotonic()
                    re.search(item["regex"], prefix + text, re.ASCII)
                    with self.subTest(pattern=name, part=part):
                        self.assertLess(time.monotonic() - start, 0.25)

    def test_plain_text_does_not_match(self):
        text = 'password = os.environ["DB_PASSWORD"]\nsee https://a.test/x:y\ntoken: str\nAKIA\n'
        self.assertEqual(text, redact.redact(text))
        for name, item in self.patterns.items():
            if "files" in item:
                continue  # these also need not_secret, so the line above checks them
            with self.subTest(name):
                self.assertIsNone(re.search(item["regex"], text, re.ASCII))

    def test_patterns_avoid_syntax_missing_from_re2(self):
        for name, item in self.patterns.items():
            with self.subTest(name):
                self.assertNotRegex(item["regex"], r"\(\?[=!<>#P(]|\\[1-9ZzAkg]|[*+?}]\+")


class OtherDataTest(unittest.TestCase):
    def problems(self, name, data):
        validator = load_script("validate-catalog")
        return [problem[1] for problem in
                validator.schema_problems(data, validator.load_schema(name))]

    def test_schemas_accept_and_refuse(self):
        model = {"provider": "Example", "model": "m-1", "input_price": 1, "output_price": 2.5}
        valid = {"prices": read("rules/prices.json"), "skip": read("rules/skip.json"),
                 "archetypes": read("method/archetypes.json")}
        for name, data in valid.items():
            self.assertEqual([], self.problems(name, data), name)
        self.assertEqual([], self.problems("prices", {**valid["prices"], "models": [model]}))
        first = valid["archetypes"]["archetypes"][0]
        cases = [("prices", {"models": [{**model, "input_price": "1"}]}, "type"),
                 ("prices", {"models": [{"provider": "Example"}]}, "required"),
                 ("prices", {"date": "2026-13-01"}, "pattern"),
                 ("skip", {"files": ["a/b"]}, "pattern"),
                 ("skip", {"files": ["a", "a"]}, "uniqueItems"),
                 ("skip", {"secret_files": []}, "minItems"),
                 ("skip", {"extra": 1}, "unknown field"),
                 ("archetypes", {"archetypes": [{**first, "status": "done"}]}, "allowed values"),
                 ("archetypes", {"archetypes": [{**first, "question_set": ""}]}, "allowed values"),
                 ("archetypes", {"archetypes": [{**first, "signals": []}]}, "minItems")]
        reordered = dict(reversed(list(model.items())))
        cases += [("prices", {"models": [model, other]}, "uniqueItems")
                  for other in (model, reordered, {**model, "input_price": 1.0})]
        cases.append(("archetypes", {"archetypes": [first, dict(reversed(list(first.items())))]},
                      "uniqueItems"))
        for name in valid:
            cases.append((name, {"format_version": 2}, "const"))
        for name, change, rule in cases:
            with self.subTest(name=name, change=change):
                self.assertIn(rule, self.problems(name, {**valid[name], **change}))

    def test_only_the_questions_are_reviewed(self):
        self.assertEqual({"Reviewed"}, {item["review"] for item in
                                        read("catalog/questions.json")["questions"]})
        self.assertEqual(["To review"] * 281, [item["review"] for item in
                                               read("catalog/attacks.json")["attacks"]])
        self.assertEqual({"draft"}, {item["status"] for item in
                                     read("method/archetypes.json")["archetypes"]})

    def test_only_the_draft_vehicle_archetype_has_no_question_set(self):
        empty = [item for item in read("method/archetypes.json")["archetypes"]
                 if item["question_set"] is None]
        self.assertEqual([("vehicle-os", "draft")],
                         [(item["id"], item["status"]) for item in empty])

    def test_each_price_has_a_source_and_fits_the_others(self):
        prices = read("rules/prices.json")
        self.assertEqual(1, prices["format_version"])
        self.assertIn("the page Pricing of the Claude API", prices["note"])
        for item in prices["models"]:  # the rules of that page
            base = item["input_price"]
            self.assertEqual((base * 1.25, base * 2, base * 5), (
                item["cache_write_5m_price"], item["cache_write_1h_price"], item["output_price"]))
            self.assertLessEqual(item["cache_read_price"], base * 0.1)
        self.assertRegex(prices["date"], r"^\d{4}-\d\d-\d\d$")

    def test_skip_rules(self):
        skip = read("rules/skip.json")
        self.assertEqual(1, skip["format_version"])
        for key in ("folders", "files", "secret_files", "always_keep"):
            self.assertEqual(len(skip[key]), len(set(skip[key])))
            self.assertTrue(all(name and "/" not in name for name in skip[key]))
        self.assertIn(".env", skip["secret_files"])
        self.assertFalse(set(skip["always_keep"]) & set(skip["files"] + skip["secret_files"]))

    def test_archetypes_match_catalog(self):
        archetypes = read("method/archetypes.json")["archetypes"]
        used = {name for attack in read("catalog/attacks.json")["attacks"]
                for name in attack["archetypes"]}
        self.assertEqual(7, len(archetypes))
        self.assertEqual(used, {item["id"] for item in archetypes})
        self.assertTrue(all(item["status"] == "draft" and item["signals"] for item in archetypes))
        questions = read("catalog/questions.json")["questions"]
        sets = {question["question_set"] for question in questions}
        self.assertEqual(sets - {"Core (every target)", "Severity scoring"},
                         {item["question_set"] for item in archetypes} - {None})

    def test_plugin_files_agree(self):
        manifests = [read(f"plugin/{name}") for name in
                     (".claude-plugin/plugin.json", ".cursor-plugin/plugin.json", "plugin.json")]
        manifests[2].pop("$schema")
        self.assertEqual(manifests[0], manifests[1])
        self.assertEqual(manifests[0], manifests[2])
        for name in (".claude-plugin", ".cursor-plugin", ".agents/plugins"):
            (entry,) = read(f"{name}/marketplace.json")["plugins"]
            source = entry["source"]
            path = source["path"] if isinstance(source, dict) else source
            self.assertEqual("strideagent", entry["name"])
            self.assertTrue((ROOT / path / "plugin.json").is_file())
