# Author: eth (signorina37)
# Project: Coltellino by ransomNews — https://ransomnews.online
# Copyright (C) 2026 eth
# SPDX-License-Identifier: GPL-3.0-only
import json
import subprocess
import sys
import unittest
from url_detox import clean

class URLTests(unittest.TestCase):
    def test_basic(self):
        self.assertEqual(clean("https://example.test/?id=42&utm_source=test&fbclid=demo")["url"], "https://example.test/?id=42")
    def test_preserve(self):
        url = "https://example.test/path?x=a%20b&x=c+d&UTM_MEDIUM=x&ref=keep#section"
        self.assertEqual(clean(url)["url"], "https://example.test/path?x=a%20b&x=c+d&ref=keep#section")
    def test_signed(self):
        url = "https://example.test/?sig=demo&utm_source=test"
        self.assertEqual(clean(url)["url"], url)
        self.assertEqual(clean(url)["status"], "possible_signed_url")
        self.assertEqual(clean(url, force=True)["url"], "https://example.test/?sig=demo")
    def test_additional_encoded(self):
        self.assertEqual(clean("https://example.test/?%75tm_source=x&campaign=1", ["campaign"])["url"], "https://example.test/")
    def test_chatgpt_source(self):
        self.assertEqual(clean("https://example.test/?source=chatgpt.com&source=other")["url"], "https://example.test/?source=other")
    def test_invalid(self):
        for v in ["file:///tmp/demo", "https://u:p@example.test/", "https://example.test:99999", "https://exa mple.test"]:
            with self.assertRaises(ValueError):
                clean(v)
    def test_cli(self):
        r = subprocess.run([sys.executable,"url_detox.py","--json"], input="https://example.test/?utm_source=x\ninvalid\n", text=True, capture_output=True)
        self.assertEqual(r.returncode, 2)
        self.assertEqual(json.loads(r.stdout)[0]["status"], "cleaned")

if __name__ == "__main__":
    unittest.main()
