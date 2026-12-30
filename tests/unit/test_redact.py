"""Secret removal: the shipped redact module."""
import itertools
import json
import random
import re
import shutil
import time
from unittest import mock

from tests.support import (
    FAKE_AWS_KEY,
    FAKE_PASSWORD,
    FAKE_PRIVATE_KEY,
    ROOT,
    SHIPPED_SCRIPTS,
    TOKENS,
    TempCase,
    clear_rules,
    load_script,
)

import redact  # isort: skip
import safefiles  # isort: skip

validator = load_script("validate-catalog")
BEGIN = FAKE_PRIVATE_KEY.splitlines()[0]
MB = 1024 * 1024


def simple_search(text, file):
    """Find what search() finds, without any of its ways to save time."""
    names = "|".join(name for name, *_ in redact.patterns())
    hidden = re.sub(rf"\[SECRET:({names})\]", lambda label: "~" * len(label[0]), text)
    spans = []
    for rank, (name, pattern, group, files, _) in enumerate(redact.patterns()):
        position = 0
        while files is None or file is None or files.fullmatch(file):
            match = pattern.search(hidden, position) if position <= len(hidden) else None
            if not match:
                break
            start, end = match.span(group)
            value = hidden[start:end]
            if hidden != text:
                value = value.strip("~") and value.replace("~", "x")
            if value and not (files and redact.not_secret().fullmatch(value)):
                spans.append((start, end, rank, name))
            position = max(end if files else 0, match.start() + 1)
    return spans


def simple_join(spans):
    result = []
    for start, end, *rule in sorted(spans):
        if result and start < result[-1][1]:
            last = result.pop()
            start, end, rule = last[0], max(end, last[1]), min(rule, last[2])
        result.append((start, end, rule))
    return [(start, end, rule[1]) for start, end, rule in result]


def simple_find(text, file):
    """Search the whole text again after each step, until there is nothing new."""
    found = simple_join(simple_search(text, file))
    while True:
        written, places, position = "", [], 0  # and where each written character is from
        for start, end, name in [*found, (len(text), len(text), None)]:
            written += text[position:start]
            places += [(at, at + 1) for at in range(position, start)]
            if name:
                label = f"[SECRET:{name}]{redact.breaks_inside(text, start, end)}"
                written, places = written + label, places + [(start, end)] * len(label)
            position = end
        new = [(places[start][0], places[end - 1][1], 0, name)
               for start, end, name in simple_join(simple_search(written, file))]
        both = simple_join(new + [(start, end, 1, name) for start, end, name in found])
        if [span[:2] for span in both] == [span[:2] for span in found]:
            return found
        found = both


class RedactTest(TempCase):
    def test_every_rule_has_a_label(self):
        header, short = "eyJ" + "hbGciOiJub25l", "eyJ" + "hIjoxfQ"
        samples = {
            "private-key": FAKE_PRIVATE_KEY, "aws-key": FAKE_AWS_KEY,
            "github-token": "ghp_" + "Fake" * 9, "slack-token": "xoxb-" + "fake-fake-fake",
            "google-api-key": "AIza" + "Fake1" * 7, "jwt": f"{header}.{short}.fakefakefake"}
        for name, secret in samples.items():
            with self.subTest(name):
                breaks = "\n" * secret.count("\n")
                self.assertEqual(f"a [SECRET:{name}]{breaks} b", redact.redact(f"a {secret} b"))
        for name, before, after in (("url-password", "db://user:", "@db.test/x"),
                                    ("assigned-secret", 'password = "', '"'),
                                    ("assigned-secret-single", "password = '", "'"),
                                    ("assigned-secret-escaped", r"\"token\": \"", r"\""),
                                    ("assigned-secret-line", "db.password = ", " # x"),
                                    ("assigned-secret-plain", "password: ", "  # x"),
                                    ("assigned-secret-flow", "{password: ", ", a: b}"),
                                    ("assigned-secret-inline", "run --password=", " x")):
            with self.subTest(name):
                samples[name] = FAKE_PASSWORD
                self.assertEqual(f"{before}[SECRET:{name}]{after}",
                                 redact.redact(before + FAKE_PASSWORD + after))
        rules = json.loads((ROOT / "rules/secrets.json").read_text(encoding="utf-8"))["patterns"]
        self.assertEqual({rule["id"] for rule in rules}, set(samples))

    def test_tokens_are_found_beside_other_characters(self):
        joined = {"github-token": "_-0aZ", "slack-token": "_-0aZ", "google-api-key": "_-0aZ",
                  "aws-key": "_-a", "jwt": "_-0"}
        escapes = ("%22", "%3D", "%3d", r"\u0022", r"\u003d", r"\x3D", r"\n", "\x1b[31m")
        for name, token in TOKENS.items():
            label = f"[SECRET:{name}]"
            for before in (*joined[name], "a_", "a-", "1_", "__", *escapes):
                with self.subTest(name, before=before):
                    self.assertEqual(f"{before}{label} b", redact.redact(f"{before}{token} b"))
            for after in ("_b", "-b", ".", "%22", r"\n", "b"):
                with self.subTest(name, after=after):
                    result = redact.redact(f"a_{token}{after} kept")
                    # Characters that a token of this kind can contain may be hidden with it.
                    self.assertIn(result, (f"a_{label}{after} kept", f"a_{label} kept"))
                    if name in ("aws-key", "google-api-key") or after == "%22":
                        self.assertEqual(f"a_{label}{after} kept", result)
        self.assertEqual("a_[SECRET:github-token]_b",
                         redact.redact(f"a_{TOKENS['github-token']}_b"))
        self.assertEqual("[SECRET:github-token] b", redact.redact("ghp_" + "a1" * 400 + " b"))

    def test_header_that_contains_the_start_of_a_token(self):
        header = TOKENS["jwt"].split(".")[0]
        for middle in ("eyJ", "_eyJ", "eeyeyJa", "eyJaeyJ", "ey", "eyey-eyJ-eyJ-e"):
            with self.subTest(middle):
                self.assertEqual("a_[SECRET:jwt], b",
                                 redact.redact(f"a_{header}{middle}.e30.fakefakefake, b"))

    def test_other_rules_beside_other_characters(self):
        for scheme in ("my_db", "1db", "_db", "a", "a-scheme-with-a-rather-long-name"):
            with self.subTest(scheme):
                self.assertEqual(f"x_{scheme}://user:[SECRET:url-password]@db.test",
                                 redact.redact(f"x_{scheme}://user:{FAKE_PASSWORD}@db.test"))
        for name in ("SECRET_KEY", "db_password_1", "password2", "token-value", "x_api_key_2024"):
            for quote, label in (('"', "assigned-secret"), ("'", "assigned-secret-single"),
                                 (r'\"', "assigned-secret-escaped")):
                with self.subTest(name, quote=quote):
                    self.assertEqual(f"{name} = {quote}[SECRET:{label}]{quote}",
                                     redact.redact(f"{name} = {quote}{FAKE_PASSWORD}{quote}"))
        self.assertEqual("a_[SECRET:private-key]\n\n\n_b", redact.redact(f"a_{FAKE_PRIVATE_KEY}_b"))

    def test_ordinary_text_that_resembles_tokens_is_kept(self):
        aws, github, slack = (TOKENS[name] for name in ("aws-key", "github-token", "slack-token"))
        for text in ("MFRGG2" + aws, aws + "MFRGG", "7" + aws,  # a part of base32 text
                     "x_" + aws[:-1] + "_b", "x_" + aws.lower(), "x_" + github[:-1] + "_b",
                     "x_" + slack[:14] + "_b", "x_" + TOKENS["google-api-key"][:-1],
                     "KeyJoinColumn.name.value", "my_keyJsonDocument.root.value",
                     "MapKeyJsonSerializer.write.call", "_eyJournal", "_eyJournalist.name",
                     "highs_and_lows", "xoxo_hugs", 'token_type = "bearer-token"',
                     'password_hint = "your first pet"', "secret_name: 'orders-db'",
                     "http://test_a.local:8080/x_y@z", "da39a3ee5e6b4b0d3255bfef95601890afd80709",
                     "QUtJQSBub3QgYSBrZXk_LWV5Si0tZ2hwXw=="):
            with self.subTest(text):
                self.assertEqual(text, redact.redact(text))

    def test_line_count_and_line_breaks_stay(self):
        for newline in ("\n", "\r\n", "\r"):
            key = FAKE_PRIVATE_KEY.replace("\n", newline)
            text = f"one{newline}{key}; two{newline}{FAKE_AWS_KEY}{newline}three"
            self.assertEqual(f"one{newline}[SECRET:private-key]{newline * 3}; two{newline}"
                             f"[SECRET:aws-key]{newline}three", redact.redact(text))
        cut_off = f"{BEGIN}\r\nRkFL\r\n\r\n# kept\r\n"
        self.assertEqual("[SECRET:private-key]\r\n\r\n\r\n# kept\r\n", redact.redact(cut_off))

    def test_overlapping_matches_leave_nothing(self):
        cases = {
            # One rule's match starts inside another's and ends after it, or the reverse.
            f'password = "first {FAKE_AWS_KEY} last"': 'password = "[SECRET:aws-key]"',
            f"db://user:{FAKE_AWS_KEY}-rest@db.test": "db://user:[SECRET:aws-key]@db.test",
            f'password="{FAKE_PRIVATE_KEY}"': 'password="[SECRET:private-key]\n\n\n"',
            # The first match of a rule hides a second match of the same rule.
            'password="token="' + 'fakefake1"': 'password="[SECRET:assigned-secret]"'
                                                '[SECRET:assigned-secret]"',
            f'"password": "x@{FAKE_AWS_KEY}@db.test"': '"password": "[SECRET:aws-key]"',
        }
        for text, expected in cases.items():
            with self.subTest(expected):
                self.assertEqual(expected, redact.redact(text))
                self.assertEqual(expected, redact.redact(expected))  # stable when repeated

    def test_line_breaks_are_never_joined_or_split(self):
        """Every mix of line breaks inside a removed part, and at both of its edges."""
        def breaks(text):
            return len(re.findall(r"\r\n|\r|\n", text))

        marks = ("", "\r", "\n", "\r\n")
        begin, body, *_, end = FAKE_PRIVATE_KEY.splitlines()
        for mix in itertools.product(marks, repeat=5):
            before, one, two, three, after = mix
            for secret, file in ((f"{begin}{one}{body}{two}{body}{three}{end}", "a.txt"),
                                 (f"{begin}{one}{body}{two}{body}{three}", "a.txt"),
                                 (f"password=abcdefg\\{one or 'x'}  b\\{two or 'x'}c\\"
                                  f"{three or 'x'}  d", "a.properties")):
                text = f"keep{before}{secret}{after}keep = 1"
                if file == "a.properties":
                    text = f"keep{before or chr(10)}{secret}{after}"
                result = redact.redact(text, file)
                if "[SECRET:" not in result or breaks(text) != breaks(result):
                    self.fail(f"{text!r} became {result!r}")
                self.assertEqual(result, redact.redact(result, file))
        generator = random.Random(7)
        for _ in range(5000):  # any part of any text, whatever the rules are
            text = "".join(generator.choices("\r\nx", k=generator.randrange(1, 12)))
            start = generator.randrange(len(text))
            stop = generator.randrange(start + 1, len(text) + 1)
            with mock.patch.object(redact, "find_secrets",
                                   side_effect=[[(start, stop, "aws-key")], []]):
                result = redact.redact(text)
            before = breaks(text[:start]) - (text[start - 1:start + 1] == "\r\n")
            shown = breaks(result[:result.index("[")])
            if breaks(text) != breaks(result) or shown - before not in (0, 1):
                self.fail(f"{text!r}, {start} to {stop}, became {result!r}")

    def test_redacting_again_changes_nothing(self):
        generator = random.Random(11)
        pieces = [*TOKENS.values(), FAKE_PASSWORD, FAKE_PRIVATE_KEY, BEGIN, "password", "api-key",
                  "secret", "token", "=", ": ", ":", '"', "'", '\\"', "\\", "@", "://", "db://u:",
                  "@db.test", "\n", "\r", "\r\n", " ", "/", ".", ",", "{", "}", "(", ")", "config.",
                  "%22", "a", "_", "~", "#", "- ", "[SECRET:aws-key]", "[SECRET:", "]", "\ufeff"]
        files = ("a.yaml", "a.properties", "a.sh", "a.py", None)
        texts = [f"https://{TOKENS['github-token']}@h.test/x", f"db://{FAKE_AWS_KEY}:pw12@h.test",
                 f"password=config.{FAKE_AWS_KEY}", FAKE_AWS_KEY + TOKENS["jwt"]]
        texts += ["".join(generator.choices(pieces, k=generator.randrange(2, 14)))
                  for _ in range(6000)]
        for number, text in enumerate(texts):
            for file in files if number < 4 else files[number % 5:][:1]:
                once = redact.redact(text, file)
                if once != redact.redact(once, file) or redact.find_secrets(once, file):
                    self.fail(f"{once!r} is not stable")
        self.assertEqual("https://[SECRET:github-token]@h.test/x", redact.redact(texts[0]))
        self.assertEqual("db://[SECRET:aws-key]:[SECRET:url-password]@h.test",
                         redact.redact(texts[1]))
        self.assertEqual("[SECRET:aws-key][SECRET:jwt]", redact.redact(texts[3]))

    def test_all_touching_secrets_are_found_where_they_are(self):
        """The scan lists what find_secrets() returns, so it must be all that redact() replaces."""
        aws, jwt = FAKE_AWS_KEY, TOKENS["jwt"]
        key = FAKE_PRIVATE_KEY.replace("\n", "\r\n")
        for text, expected in {
                f"a {aws}{jwt} b": [("aws-key", aws), ("jwt", jwt)],
                f"\r\n{key}{aws}{jwt}\n": [("private-key", key), ("aws-key", aws), ("jwt", jwt)],
                f"[SECRET:jwt]{aws}{jwt}": [("aws-key", aws), ("jwt", jwt)],
                f"{aws}{jwt} {aws}{jwt}": [("aws-key", aws), ("jwt", jwt)] * 2,
                # The second search finds a value around a secret that was found before.
                f"db://{aws}:pw12@h.test": [("aws-key", aws), ("url-password", "pw12")]}.items():
            with self.subTest(text):
                found = redact.find_secrets(text)
                self.assertEqual(expected, [(name, text[start:end]) for start, end, name in found])
                written = ["jwt"] if text.startswith("[SECRET:jwt]") else []
                self.assertEqual(written + [name for name, _ in expected],
                                 re.findall(r"\[SECRET:([a-z-]+)\]", redact.redact(text)))

    def test_scan_and_redaction_agree_on_any_text(self):
        generator = random.Random(17)
        pieces = [*TOKENS.values(), FAKE_PASSWORD, FAKE_PRIVATE_KEY, "password", "token", "=", ": ",
                  '"', "'", "@", "db://u:", "@db.test", "\n", "\r\n", " ", ".", "{", "}", "a", "_",
                  ",", ";", "&"]
        labels, several = re.compile(r"\[SECRET:([a-z-]+)\]"), 0
        for number in range(8000):
            text = "".join(generator.choices(pieces, k=generator.randrange(2, 14)))
            file = ("a.yaml", "a.properties", "a.py", None)[number % 4]
            found = redact.find_secrets(text, file)
            several += len(found) > 1
            if [name for *_, name in found] != labels.findall(redact.redact(text, file)):
                self.fail(f"{text!r}: {found}")
            if any(first[1] > second[0] for first, second in zip(found, found[1:])):
                self.fail(f"{text!r}: {found} overlap")
        self.assertGreater(several, 1000)

    def test_saved_searches_lose_nothing(self):
        """Compared with a simple version. In the first cases, a label for a value reveals more."""
        cases = [('db://u:token="ab/cdefgh"y@h.test', "a.py", ["url-password"]),
                 ("password={{ token=abcdefgh}}", "a.properties", ["assigned-secret-line"]),
                 ("password={{ \\\rtoken=abcdefgh}}", "a.properties", ["assigned-secret-line"])]
        for mark in ("\n", "\r\n", "\r"):  # a value that goes on in the next line
            cases += [("password=${A?\\" + mark + "token=abcdefgh}", "a.properties",
                       ["assigned-secret-line"]),
                      ("password: x|token=${A?\\" + mark + "+password=abcdefgh}", "a.yaml",
                       ["assigned-secret-plain", "assigned-secret-inline"])]
        for text, file, names in cases:
            with self.subTest(text):
                self.assertEqual(names, [name for *_, name in simple_find(text, file)])
                self.assertEqual(simple_find(text, file), redact.find_secrets(text, file))
        generator, once = random.Random(23), 0
        starts = ("", "", "export ", "- ", "{", '"', ", ", "x=", "a: ", "`", "{{ ")
        names = ("password", "token", '"secret"', "API_KEY", "db.password", "://u")
        signs = ("=", ": ", ":", " = ", '="', "='", '": "', "':", ":=", "+=")
        parts = [*TOKENS.values(), FAKE_PASSWORD, FAKE_PRIVATE_KEY, BEGIN, "password", "token=",
                 "abcdef", "tri|al", "a/bcdefg", "${", "$(", "{{", "}}", "://", "db://u:",
                 "@db.test", "[SECRET:aws-key]", "\r\n", "\\\n", ": ", "='", '="',
                 *"=:\"'\\ \t\n\r|!#;,&{}[]()<>`@/?.+-*$%~a0Z_"]
        ends = ("\n", "\n", "\r\n", "\r", "\\\n", "\\\r", "", ";", " ", ",")
        for number in range(8000):
            text = "".join(
                "".join(map(generator.choice, (starts, names, signs)))
                + "".join(generator.choices(parts, k=generator.randrange(1, 7)))
                + generator.choice(("", '"', "'", "}}")) + generator.choice(ends)
                for _ in range(generator.randrange(1, 5)))
            file = ("a.yaml", "a.properties", "a.sh", "a.json", "a.py", None)[number % 6]
            with mock.patch.object(redact, "search", side_effect=redact.search) as search:
                found = redact.find_secrets(text, file)
            once += bool(found) and search.call_count == 1
            if found != simple_find(text, file):
                self.fail(f"{text!r} in {file}: {found}, not {simple_find(text, file)}")
        self.assertGreater(once, 500)

    def test_one_search_is_enough_for_a_value_that_ends_its_line(self):
        """So a file full of values with other characters does not take twice as long or more."""
        for row, file in (("password=@@|\n", "a.properties"),
                          ("export DB_TOKEN=@@{!#}\r\n", "a.env"),
                          ('  - token: "@@ {!w}"\n', "a.yaml"), ("x.secret : @@(&)\r", "a.ini"),
                          (' "password": "@@/=:",\n', "a.json"),
                          ("password=@@1\n", "a.properties"),
                          (FAKE_AWS_KEY + "|", "a.txt"), (f"a;{FAKE_AWS_KEY},", "a.csv")):
            with self.subTest(row), \
                    mock.patch.object(redact, "search", side_effect=redact.search) as search:
                text = row.replace("@@", FAKE_PASSWORD) * 50
                found = redact.find_secrets(text, file)
                self.assertEqual(1, search.call_count)
                self.assertEqual(simple_find(text, file), found)
                self.assertEqual(50, len(found))

    def test_rule_that_captures_nothing_does_not_stop_the_search(self):
        """The search double ends the test instead of looping, if it is asked too often."""
        for files in (None, safefiles.name_pattern(["*.yaml"])):
            for regex, group in (("(c*)", 1), ("", 0), ("(z)?b", 1), ("()", 1), ("(?:^|a)(c*)", 1)):
                positions, real = [], re.compile(regex)

                def search(text, position=0, real=real, positions=positions):
                    positions.append(position)
                    if len(positions) > 20:
                        raise AssertionError(f"no progress: {positions}")
                    return real.search(text, position)

                rule = ("jwt", mock.Mock(search=search), group, files, [""])
                with self.subTest(regex, files=files), \
                        mock.patch.object(redact, "patterns", return_value=[rule]):
                    found = redact.search("abccccccab", "a.yaml")
                    self.assertEqual([(2, 8, "jwt")] if regex == "(c*)" else [], found)
                    self.assertEqual(sorted(set(positions)), positions)

    def test_skipping_a_rule_by_its_texts_loses_nothing(self):
        """contains saves time only. A wrong one would turn a rule off for some texts."""
        generator = random.Random(13)
        pieces = [*TOKENS.values(), "ASIA" + "FAKE" * 4, "password", "token", "=", ": ", ":\t", '"',
                  "'", '\\"', "abcdef", " ", "\n", "{", "}", "x"]
        rules = redact.patterns()
        self.assertEqual(8, sum(rule[-1] != [""] for rule in rules))
        for rule in rules:
            for _ in range(3000 if rule[-1] != [""] else 0):
                text = "".join(generator.choices(pieces, k=generator.randrange(1, 9)))
                if rule[1].search(text) and not any(part in text for part in rule[-1]):
                    self.fail(f"{rule[0]} matches {text!r}")

    def test_characters_that_nobody_sees_do_not_hide_a_line(self):
        for mark in ("\ufeff", "\ufeff\ufeff", "\u200b", "\u2060", "\u00a0", "\u00ad", "\u202e",
                     "\0", "\x1b", "\x7f", "\f", " \ufeff\t"):
            for file, line, label in (("a.yaml", "password: @@", "plain"),
                                      ("a.yaml", "# password: @@", "plain"),
                                      ("a.ini", "Password = @@", "line"),
                                      ("a.env", "export PASSWORD = @@", "line")):
                for before in ("", "a\n", "a\r"):
                    with self.subTest(file, mark=mark, line=line, before=before):
                        text = f"{before}{mark}{line}\nb"
                        self.assertEqual(
                            text.replace("@@", f"[SECRET:assigned-secret-{label}]"),
                            redact.redact(text.replace("@@", FAKE_PASSWORD), file))

    def test_label_does_not_protect_a_secret_beside_it(self):
        text = f'password = "[SECRET:aws-key]{FAKE_PASSWORD}"'
        self.assertEqual('password = "[SECRET:assigned-secret]"', redact.redact(text))
        self.assertEqual('password = "[SECRET:assigned-secret]"',
                         redact.redact('password = "[SECRET:not-a-rule]"'))

    def test_ordinary_text_is_kept(self):
        for text in ("", "\n", "password: ask the owner", "\u00e4\u4e2d\r\n\ttoken: str\n\0"):
            self.assertEqual(text, redact.redact(text))
        self.assertEqual([], redact.find_secrets("x = 1\n"))

    def test_shown_is_safe_to_print(self):
        self.assertEqual(r"a\x1b[31m\nb \u202e [SECRET:aws-key]",
                         redact.shown(f"a\x1b[31m\nb \u202e {FAKE_AWS_KEY}"))
        self.assertEqual("[SECRET:aws", redact.shown(FAKE_AWS_KEY, 11))

    def test_values_without_quotes_in_configuration(self):
        """@@ stands for the fake value, and the rest of each line must stay."""
        hide = {
            "app.properties": ["password=@@", "db.password = @@", "spring.password: @@",
                               "password:@@", "password = @@  # why", "password = @@ ; why",
                               "#password=@@", "x.api-key=@@", "url=jdbc:x://h/db?user=a&password=@@&b=1"],
            "app.INI": ["Password=@@", "aws_secret_access_key = @@"],
            "prod.env": ["DB_PASSWORD=@@", "export DB_PASSWORD=@@", "DB_PASSWORD_2=@@"],
            "app.yaml": ["password: @@", "  db_password: @@  # why", "  - DB_PASSWORD=@@",
                         "# token: @@", '"token": @@', "{user: a, password: @@, b: c}",
                         "run: x --password=@@ --b"],
            "run.sh": ["export DB_PASSWORD=@@", "DB_PASSWORD=@@ run a; b", "a --token=@@|b"],
            "Dockerfile.dev": ["ENV DB_PASSWORD=@@ B=1"], ".npmrc": ["//r.test/:_authToken=@@"],
            "app.json": ['"db": "Server=x;Password=@@;Db=1"', r'{\"db\":\"Password=@@\",\"x\":1}'],
            "README.md": ["Run DB_PASSWORD=@@ app"]}
        label = r"\[SECRET:assigned-secret-(line|plain|flow|inline)\]"
        for file, lines in hide.items():
            for newline in ("\n", "\r\n", "\r"):
                for line in lines:
                    text = f"a{newline}{line}{newline}b"
                    with self.subTest(file, line=line, newline=newline):
                        result = redact.redact(text.replace("@@", FAKE_PASSWORD), file)
                        self.assertRegex(result, "^" + re.escape(text).replace("@@", label) + "$")
                        self.assertEqual(result, redact.redact(result, file))
        for value in ("two words " + FAKE_PASSWORD, "${DB_PASSWORD:" + FAKE_PASSWORD + "}"):
            self.assertEqual("password=[SECRET:assigned-secret-line]",
                             redact.redact(f"password={value}", "a.properties"))

    def test_value_without_quotes_that_goes_on_in_the_next_line(self):
        text = f"password={FAKE_PASSWORD}\\\n   {FAKE_PASSWORD}\nkept=1\n"
        self.assertEqual("password=[SECRET:assigned-secret-line]\n\nkept=1\n",
                         redact.redact(text, "a.properties"))

    def test_ordinary_values_without_quotes_are_kept(self):
        keep = {
            "a.yaml": ["password: ${X}", "password: $DB_PASSWORD", "token: string", "token: null",
                       "token: ${{ secrets.TOKEN }}", "token: {{ .Values.token }}", "password:",
                       "password: true", "password: ''", "token: <your-token>", "token: integer",
                       "password: changeme", "token: your-token-here", "password: ask the owner",
                       "id-token: write", "password: !vault |", "password: *shared",
                       "secret_name: orders-database", "args: --password=$DB_PASSWORD",
                       "{token: string, b: c}", "token: https://a.test/token", "password: xxxxxxxx",
                       "password: ${DB_PASSWORD:-}", "password: ${A:?set the password}",
                       "password: \n  secretKeyRef:\n    key: password"],
            "a.properties": ["password=${DB_PASSWORD}", "password=", "password=@db.password@",
                             "password=%DB_PASSWORD%", "password=process.env.DB_PASSWORD",
                             'password=os.environ["DB_PASSWORD"]', 'password=getenv("DB_PASS")',
                             "password=/run/secrets/db", "password.hint=ask someone",
                             "password=${A}${B}/x", "token==value1", "password=false"],
            "a.sh": ["PASSWORD=$(cat /x/secret)", 'PASSWORD="$1"', "PASSWORD=`cat secret`",
                     "PASSWORD=$HOME/file", "PASSWORD=${1:-}", "[ $TOKEN == abcdefgh ]"],
            "Makefile": ["TOKEN := $(shell get-token)"],
            "a.py": ["password = other_value", "connect(password=password1)", "token: string",
                     "def run(token: SecretText):", 'api_key=os.environ["API_KEY"]'],
            "a.ts": ["token: string;", "password=props.password;"],
            "a.go": ["token := readToken()"],
            "a.md": ["The token: string is", "password: see the wiki"]}
        for file, lines in keep.items():
            for line in lines:
                with self.subTest(file, line=line):
                    self.assertEqual(f"a\n{line}\nb\n", redact.redact(f"a\n{line}\nb\n", file))

    def test_secret_in_a_path_ends_with_its_part(self):
        self.assertEqual("a/password=[SECRET:assigned-secret-line]/src/b.py",
                         redact.redact_path(f"a/password={FAKE_PASSWORD}/src/b.py"))
        self.assertEqual("a/password=x/token.py", redact.redact_path("a/password=x/token.py"))

    def test_largest_hostile_texts_finish_in_time(self):
        """For each rule, the slowest of the 1 MB texts that were tried, and some near misses."""
        parts = {"private-key": '"\n"', "aws-key": "AKIA" + "A" * 16 + " ", "github-token": "ghp_",
                 "slack-token": "xoxb-", "google-api-key": "AIza", "jwt": ".eyJaaaaaaaa.",
                 "url-password": "a.a.a.a.a.a.a://b:c@", "assigned-secret": 'password="aaaaaa"',
                 "assigned-secret-single": "password='",
                 "assigned-secret-escaped": 'token\\":\\"\\\\',
                 "assigned-secret-line": "\npassword=${a?}",
                 "assigned-secret-plain": "\npassword=a",
                 "assigned-secret-flow": ",password: a", "assigned-secret-inline": "password=a"}
        self.assertEqual(set(parts), {name for name, *_ in redact.patterns()})
        joined = ["\n\ufeff"]
        joined += ["_eyJ", "-eyJaaaaaaaa", "_eyJaaaaaaaa.", "e", "ey", "_eyJaaaaaaaae", "a_",
                   "%22", "://a:", "a_://b:c@", "token_1", "_AKIA", "_ghp_" + "a" * 35,
                   "password="]
        for name, part in [*parts.items(), ("backslash", "\\"), ("begin", BEGIN),
                           *zip(joined, joined), ("long header", "_eyJ" + "e" * MB)]:
            text = part * (MB // len(part) + 1)
            text = ((BEGIN if name == "private-key" else "") + text)[:MB]
            start = time.monotonic()
            result = redact.redact(text)
            with self.subTest(name):
                self.assertLess(time.monotonic() - start, 10)
                self.assertEqual(len(re.findall("\n", text)), len(re.findall("\n", result)))


class RulesTest(TempCase):
    """Valid JSON with a wrong structure would otherwise turn a rule off without a word.

    The commands refuse any other content by its SHA-256. The validator, which decides what gets
    a SHA-256, must refuse it for what it says.
    """

    def setUp(self):
        super().setUp()
        self.skill, self.assets = self.temp / "skill", self.temp / "skill/assets"
        for name in ("assets", "references"):
            shutil.copytree(SHIPPED_SCRIPTS.parent / name, self.skill / name)
        for module, name, value in ((safefiles, "SKILL", str(self.skill)),
                                    (validator, "ROOT", self.assets)):
            patched = mock.patch.object(module, name, value)
            patched.start()
            self.addCleanup(patched.stop)
        clear_rules()
        self.addCleanup(clear_rules)
        self.addCleanup(validator.secret_patterns.cache_clear)
        self.rules = {name: json.loads((ROOT / f"rules/{name}.json").read_text(encoding="utf-8"))
                      for name in ("secrets", "skip")}

    def assert_refused(self, name, content, file=None):
        path = self.assets / (file or f"rules/{name}.json")
        original = path.read_bytes()
        if content is None:
            path.unlink()
        else:
            path.write_text(content, encoding="utf-8")
        clear_rules()
        with self.subTest(name, content=content and content[:300]):
            damaged = path.relative_to(self.skill).as_posix()
            with self.assertRaisesRegex(safefiles.Stop, f"{damaged} .*Install the skill again"):
                safefiles.load_rules(name)
            self.assertTrue(self.content_problems(name), "the validator accepts it")
        path.write_bytes(original)
        clear_rules()

    def content_problems(self, name):
        validator.secret_patterns.cache_clear()
        try:
            schema = validator.load_schema(name)
            data = validator.load(self.assets / f"rules/{name}.json")
            if name == "secrets":
                validator.secret_patterns()
            return list(validator.schema_problems(data, schema))
        except (ValueError, RecursionError) as error:
            return [str(error)]

    def test_unusable_rules_are_named(self):
        first = self.rules["secrets"]["patterns"][0]
        cases = [("secrets", {"patterns": [{**first, **change}]}) for change in (
            {"regex": "("}, {"regex": ""}, {"regex": 5}, {"regex": "a{99999999999999}"},
            {"group": 1, "regex": "a"}, {"group": True}, {"group": -1}, {"group": "0"}, {"id": 1},
            {"id": "a b"}, {"files": []}, {"files": "*.x"}, {"files": [1]}, {"files": None},
            {"id": "a\n"}, {"description": 1}, {"contains": "x"}, {"contains": [""]}, {"file": 1})]
        cases += [("secrets", change) for change in (
            {"patterns": []}, {"patterns": {}}, {"patterns": None}, {"patterns": [{}]},
            {"patterns": ["x"]}, {"not_secret": None}, {"not_secret": {}},
            {"not_secret": {"regex": "("}}, {"not_secret": {"regex": "x"}},
            {"not_secret": {"regex": "(", "description": "x"}})]
        cases += [("skip", {key: value}) for value in ([], None, "x", {}, [1], [""], ["a/b"], [[]])
                  for key in ("folders", "files", "secret_files", "always_keep")]
        cases += [(name, {"format_version": value}) for name in self.rules
                  for value in (True, 1.0, "1", 2, None)]
        cases += [(name, change) for name in self.rules
                  for change in ({"note": [1]}, {"note": None}, {"other": ["x"]})]
        for name, change in cases:
            self.assert_refused(name, json.dumps({**self.rules[name], **change}))
        for name, rules in self.rules.items():
            for key in rules:
                self.assert_refused(name, json.dumps({**rules, key: 5}))
                self.assert_refused(name, json.dumps({k: v for k, v in rules.items() if k != key}))
            self.assertEqual(rules, safefiles.load_rules(name))
            self.assertEqual([], self.content_problems(name))

    def test_schema_without_its_limits_is_refused(self):
        """Also with good rules, because nothing would notice when they are damaged later."""
        def shortened(schema):
            """Yield copies of a schema that each lack one keyword or one field somewhere."""
            for key in schema:
                if key in ("type", "additionalProperties", "required", "properties", "items",
                           "const", "minItems") and not (key == "type" and "enum" in schema):
                    yield {name: value for name, value in schema.items() if name != key}
            for key, field in schema.get("properties", {}).items():
                for changed in shortened(field):
                    yield {**schema, "properties": {**schema["properties"], key: changed}}
            for changed in shortened(schema["items"]) if "items" in schema else ():
                yield {**schema, "items": changed}

        for name in self.rules:
            schema = json.loads((ROOT / f"schemas/{name}.schema.json").read_text(encoding="utf-8"))
            cases = list(shortened(schema))
            self.assertGreater(len(cases), 20)
            for key in schema["required"]:
                cases.append({**schema, "required": [item for item in schema["required"]
                                                     if item != key]})
            cases += [{}, {**schema, "additionalProperties": True}, {**schema, "properties": {}},
                      {**schema, "properties": {**schema["properties"], "format_version": {
                          "type": "integer", "const": 2}}}]
            for case in cases:
                if case.get("required") != [key for key in schema["required"] if key != "note"]:
                    self.assert_refused(name, json.dumps(case), f"schemas/{name}.schema.json")

    def test_unknown_version_is_refused_whatever_the_schema_says(self):
        for name, rules in self.rules.items():
            path = self.assets / f"schemas/{name}.schema.json"
            schema = path.read_text(encoding="utf-8")
            for text in ("{}", schema.replace('"const": 1', '"const": 2'),
                         schema.replace(', "const": 1', "")):
                path.write_text(text, encoding="utf-8")
                self.assert_refused(name, json.dumps({**rules, "format_version": 2}))
            path.write_text(schema, encoding="utf-8")

    def test_repeated_keys_are_refused(self):
        for name, rules in self.rules.items():
            text = json.dumps(rules)
            for key in rules:
                self.assert_refused(name, f'{{"{key}": {json.dumps(rules[key])}, {text[1:]}')
        text = json.dumps(self.rules["secrets"])
        for key in ("id", "regex", "group", "files", "contains", "description"):
            self.assert_refused("secrets", text.replace(f'"{key}": ', f'"{key}": 0, "{key}": ', 1))

    def test_broken_installation_is_named(self):
        for name in self.rules:
            for content in (None, "", "{", '{"format_version": 2}', "[]", "[" * 100_000, "5"):
                self.assert_refused(name, content)
            for content in (None, "", "[]", '{"type": "x"}', '{"type": 5}'):
                self.assert_refused(name, content, f"schemas/{name}.schema.json")

    def test_rules_are_read_once(self):
        """Every part of a run must use the copy that was checked."""
        redact.patterns(), safefiles.load_rules("skip")
        shutil.rmtree(self.skill)
        self.assertEqual(1, len(redact.find_secrets(FAKE_AWS_KEY, "a.env")))
        self.assertEqual("password=${X}", redact.redact("password=${X}", "a.env"))
        self.assertEqual(self.rules["skip"], safefiles.load_rules("skip"))
