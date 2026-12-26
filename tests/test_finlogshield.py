import io
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from finlogshield import Policy, shield, shield_json
from finlogshield.core import MAX_BYTES, Rejected


class ShieldTests(unittest.TestCase):
    def test_nested_and_normalized_keys(self):
        raw = {"User": {"API-Key": "FAKE_ONE", "ＰＡＳＳＷＯＲＤ": "FAKE_TWO"}, "amount_minor": 123}
        r = shield(raw)
        self.assertEqual(r.record, {"User": {"API-Key": "[REDACTED]", "ＰＡＳＳＷＯＲＤ": "[REDACTED]"}, "amount_minor": 123})
        self.assertEqual(r.redactions, 2)
        self.assertEqual(raw["User"]["API-Key"], "FAKE_ONE")

    def test_array_wildcard_exact_root_path(self):
        policy = Policy(paths=[["Details", None, "Internal Reference"]])
        raw = {"details": [{"internal_reference": "FAKE"}], "else": {"internal_reference": "ordinary"}}
        self.assertEqual(shield(raw, policy).record, {"details": [{"internal_reference": "[REDACTED]"}], "else": {"internal_reference": "ordinary"}})

    def test_array_element_path(self):
        self.assertEqual(shield({"ids": ["FAKE", "FAKE"]}, Policy(paths=[["ids", None]])).record,
                         {"ids": ["[REDACTED]", "[REDACTED]"]})

    def test_custom_keys_add_to_defaults(self):
        self.assertEqual(shield({"extra": 123, "otp": 456}, Policy(keys={"extra"})).redactions, 2)

    def test_subtree(self):
        self.assertEqual(shield({"secret": {"values": ["FAKE"]}}).record, {"secret": "[REDACTED]"})

    def test_quarantine_drops_entire_event(self):
        r = shield({"status": "ok", "token": "FAKE"}, Policy(mode="quarantine"))
        self.assertIsNone(r.record)
        self.assertEqual(r.reason, "policy_match")
        self.assertEqual(r.redactions, 0)

    def test_patterns_synthetic(self):
        # Generate fictitious Luhn example dynamically; not a customer record.
        sample = "4" + "0"*14 + "2"
        for value in ("Bearer FAKE_TOKEN_ABC", "password=FAKE_VALUE", "-----BEGIN PRIVATE KEY-----", sample, int(sample)):
            with self.subTest(type=type(value)):
                self.assertEqual(shield({"memo": value}).record["memo"], "[REDACTED]")

    def test_pattern_disable_still_masks_keys(self):
        raw = {"memo": "password=FAKE", "password": "FAKE"}
        r = shield(raw, Policy(detect_patterns=False))
        self.assertEqual(r.record["memo"], raw["memo"])
        self.assertEqual(r.record["password"], "[REDACTED]")

    def test_secret_in_key_quarantined(self):
        r = shield({"password=FAKE_PLACEHOLDER": 1})
        self.assertEqual(r.reason, "suspect_key")
        self.assertIsNone(r.record)

    def test_no_false_positive_for_short_or_invalid_checksum(self):
        for value in ("batch 12", "1234567890123456", 1250, False, None, 0.75):
            self.assertEqual(shield({"memo": value}).record["memo"], value)

    def test_duplicate_and_normalized_collision(self):
        for raw in (b'{"a":1,"a":2}', b'{"A-B":1,"a_b":2}', b'{"secret":{"A-B":1,"a_b":2}}'):
            self.assertIsNone(shield_json(raw).record)

    def test_nonfinite_bad_unicode_and_nonobject(self):
        for raw in (b'{"x":NaN}', b'{"x":Infinity}', b'{"x":1e999}', b'{"x":"\\ud800"}', b'{"a\\u0000":1}', b'[1]', b'{} extra', b'\xff'):
            self.assertIsNone(shield_json(raw).record)

    def test_limits_and_cycle(self):
        value = {}
        for _ in range(40):
            value = {"x":value}
        self.assertEqual(shield(value).reason, "structure_limit")
        cycle = {}
        cycle["nested"] = cycle
        self.assertEqual(shield(cycle).reason, "structure_limit")
        self.assertEqual(shield_json(b" "* (MAX_BYTES + 1)).reason, "size_limit")
        self.assertEqual(shield({"items": [None]*20001}).reason, "structure_limit")

    def test_invalid_policies(self):
        for raw in (b'{"mode":"wrong"}', b'{"paths":["secret"]}', b'{"keys":[1]}', b'{"unknown":1}', b'{"detect_patterns":1}'):
            with self.assertRaises(Rejected):
                Policy.from_json(raw)


class CliTests(unittest.TestCase):
    def run_cli(self, *args, data=b""):
        return subprocess.run([sys.executable, "-m", "finlogshield", *args], input=data, capture_output=True)

    def test_jsonl_no_echo_on_invalid_and_continues(self):
        raw = b'{"token":"FAKE_X"}\n{FAKE_MALFORMED\n{"status":"ok"}\n'
        r = self.run_cli(data=raw)
        self.assertEqual(r.returncode, 1)
        self.assertEqual([json.loads(x) for x in r.stdout.splitlines()], [{"token":"[REDACTED]"},{"status":"ok"}])
        self.assertEqual(json.loads(r.stderr), {"record":2,"reason":"invalid_json"})
        self.assertNotIn(b"FAKE", r.stdout+r.stderr)

    def test_overlong_line_does_not_parse_tail(self):
        raw = b"x"* (MAX_BYTES+3) + b'{"fake_tail":"FAKE"}\n{"status":"ok"}\n'
        r = self.run_cli(data=raw)
        self.assertEqual(r.returncode, 1)
        self.assertEqual(json.loads(r.stdout), {"status":"ok"})
        self.assertNotIn(b"FAKE", r.stderr+r.stdout)

    def test_no_filename_or_option_echo(self):
        for args in (("/tmp/MISSING_FAKE_NAME",), ("--INVALID_FAKE_ARG",), ("--policy","/tmp/MISSING_FAKE_POLICY")):
            r = self.run_cli(*args)
            self.assertEqual(r.returncode, 2)
            self.assertNotIn(b"FAKE", r.stderr+r.stdout)

    def test_quarantine_policy(self):
        with tempfile.TemporaryDirectory() as td:
            policy = Path(td, "policy.json")
            policy.write_text('{"mode":"quarantine"}')
            r = self.run_cli("--policy", str(policy), data=b'{"token":"FAKE"}\n{"event":"safe"}\n')
        self.assertEqual(r.returncode, 1)
        self.assertEqual(json.loads(r.stdout), {"event":"safe"})
        self.assertNotIn(b"FAKE", r.stderr+r.stdout)

    def test_single_json(self):
        r = self.run_cli("--format","json", data=b'{"event":"safe","password":"FAKE"}')
        self.assertEqual(r.returncode, 0)
        self.assertEqual(json.loads(r.stdout), {"event":"safe","password":"[REDACTED]"})


if __name__ == "__main__":
    unittest.main()
