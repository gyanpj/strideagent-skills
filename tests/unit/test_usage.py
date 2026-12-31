"""The usage command and its part of the detailed report."""
import json
from types import SimpleNamespace

from tests.support import FAKE_AWS_KEY
from tests.unit.test_report import ReportCase

import safefiles  # isort: skip
import usage  # isort: skip


def line(call="m1", name="claude-sonnet-5-6", minute=0, **counts):
    return json.dumps({"timestamp": f"2026-12-30T10:{minute:02}:00.000Z", "message": {
        "id": call, "model": name, "content": FAKE_AWS_KEY, "usage": {
            "input_tokens": 0, "output_tokens": 0, **counts}}})


class UsageTest(ReportCase):
    def count(self, *lines, **changes):
        log = self.temp / "log.jsonl"
        log.write_text("\n".join(lines) + "\n")
        self.text = usage.run(SimpleNamespace(
            **{"out": str(self.out), "log": [str(log), str(log)], **changes}))
        return json.loads((self.out / "usage.json").read_text())

    def test_counts_and_cost(self):
        data = self.count(
            '{"type": "user"}', "not json", "[1]", '{"message": {"usage": 3}}',
            line(output_tokens=3),  # the same call on two lines: the last count is right
            line(output_tokens=1_000_000, input_tokens=1_000_000, minute=2),
            line("m2", cache_read_input_tokens=10_000_000, cache_creation_input_tokens=3_000_000,
                 cache_creation={"ephemeral_1h_input_tokens": 1_000_000}, minute=23))
        self.assertEqual(23, data["minutes"])
        self.assertEqual([{
            "model": "claude-sonnet-5-6", "calls": 2, "input": 1_000_000,
            "cache_write_5m": 2_000_000, "cache_write_1h": 1_000_000, "cache_read": 10_000_000,
            "output": 1_000_000, "cost_usd": 2 + 5 + 4 + 1 + 10}], data["models"])
        self.assertIn("about $22.00", self.text)
        self.assertNotIn(FAKE_AWS_KEY, json.dumps(data) + self.text)

    def test_without_a_price_only_tokens_are_shown(self):
        fast = json.loads(line("m2", output_tokens=5))
        fast["message"]["usage"]["speed"] = "fast"
        data = self.count(line(name="other-1", output_tokens=5), json.dumps(fast))
        self.assertEqual(["claude-sonnet-5-6:fast", "other-1"],
                         [item["model"] for item in data["models"]])
        self.assertFalse([item for item in data["models"] if "cost_usd" in item])
        self.assertIn("no price is known", self.text)

    def test_the_detailed_report_shows_it(self):
        self.complete()
        self.report()
        (page,) = self.out.glob("Detailed*.html")
        self.assertNotIn("Tokens and cost", page.read_text(encoding="utf-8"))
        self.count(line(output_tokens=1_000_000), line("m2", "other-1", output_tokens=7))
        data = self.report()
        self.assertEqual(2, len(data["usage"]["models"]))
        text = page.read_text(encoding="utf-8")
        for wanted in ("Tokens and cost of this review", "1,000,000", "About $10.00, without the",
                       "Not known", "you do not pay by token"):
            self.assertIn(wanted, text)
        (short,) = self.out.glob("Executive*.html")
        self.assertNotIn("Tokens and cost", short.read_text(encoding="utf-8"))

    def test_what_is_refused(self):
        with self.assertRaisesRegex(safefiles.Stop, "no token counts"):
            self.count("{}")
        with self.assertRaisesRegex(safefiles.Stop, "cannot be read"):
            self.count(line(), log=[str(self.temp / "none.jsonl")])
        (self.out / "usage.json").write_text("mine")
        with self.assertRaisesRegex(safefiles.Stop, "It was kept"):
            self.count(line())
        self.assertEqual("mine", (self.out / "usage.json").read_text())
