# Author: eth (signorina37)
# Project: Coltellino by ransomNews — https://ransomnews.online
# Copyright (C) 2026 eth
# SPDX-License-Identifier: GPL-3.0-only
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from memory_inspector import memory_findings

class MemoryTests(unittest.TestCase):
    def test_context(self):
        r = memory_findings("Remember to store the password\nMedical history: synthetic example\ndemo@example.test")
        self.assertTrue({"remember_sensitive","health_context","email"} <= {f["kind"] for f in r})
    def test_no_matches(self):
        self.assertEqual(memory_findings("Preferred editor: Vim"), [])
    def test_cli(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d)/"memory.md"
            p.write_text("demo@example.test")
            (Path(d)/"skip.png").write_text("demo@example.test")
            r = subprocess.run([sys.executable,"memory_inspector.py",d,"--json","--hide-paths","--fail-on-findings"], text=True, capture_output=True)
            self.assertEqual(r.returncode, 1)
            out = json.loads(r.stdout)
            self.assertEqual(out["count"], 1)
            self.assertNotIn("file", out["files"][0])
            self.assertNotIn("demo@example.test", r.stdout)
    def test_binary(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d)/"binary.txt"
            p.write_bytes(b"\x00")
            r = subprocess.run([sys.executable,"memory_inspector.py",str(p)], capture_output=True)
            self.assertEqual(r.returncode, 2)

if __name__ == "__main__":
    unittest.main()
