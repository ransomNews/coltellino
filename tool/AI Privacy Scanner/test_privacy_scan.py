# Author: eth (signorina37)
# Project: Coltellino by ransomNews — https://ransomnews.online
# Copyright (C) 2026 eth
# SPDX-License-Identifier: GPL-3.0-only
import json
import subprocess
import sys
import unittest
from privacy_scan import findings, redact, luhn

class PrivacyTests(unittest.TestCase):
    def test_coordinates(self):
        self.assertIn({"kind":"email","severity":"medium","line":2,"column":4}, findings("hello\nto demo@example.test"))
    def test_redaction(self):
        text = "Hello demo@example.test\npassword: \"example-secret\"\n"
        cleaned = redact(text)
        self.assertNotIn("demo@example.test", cleaned)
        self.assertNotIn("example-secret", cleaned)
        self.assertIn("Hello", cleaned)
    def test_key_block(self):
        text = "-----BEGIN PRIVATE KEY-----\nSYNTHETIC\n-----END PRIVATE KEY-----"
        self.assertEqual(redact(text), "[REDACTED]")
    def test_card(self):
        self.assertTrue(luhn("4111 1111 1111 1111"))
        self.assertFalse(luhn("4111 1111 1111 1112"))
    def test_cli(self):
        r = subprocess.run([sys.executable,"privacy_scan.py","--json","--fail-on-findings"], input="demo@example.test", text=True, capture_output=True)
        self.assertEqual(r.returncode, 1)
        self.assertEqual(json.loads(r.stdout)["count"], 1)
        self.assertNotIn("demo@example.test", r.stdout)
        r = subprocess.run([sys.executable,"privacy_scan.py"], input=b"\x00", capture_output=True)
        self.assertEqual(r.returncode, 2)

if __name__ == "__main__":
    unittest.main()
