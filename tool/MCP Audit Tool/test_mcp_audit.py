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
from mcp_audit import audit

class MCPTests(unittest.TestCase):
    def test_risky_config(self):
        r = audit({"mcpServers": {"test": {"command": "/bin/bash", "args": ["-c", "/", "--privileged"], "env": {"API_KEY": "dummy-secret"}, "url": "http://example.test/?token=dummy", "autoApprove": ["*"]}}})
        kinds = {f["kind"] for f in r["findings"]}
        self.assertTrue({"shell_execution", "elevated_flags", "broad_path", "inline_credential", "unencrypted_transport", "url_credential", "broad_permission"} <= kinds)
        self.assertNotIn("dummy-secret", json.dumps(r))
    def test_placeholder(self):
        r = audit({"mcp_servers": {"test": {"command": "python", "env": {"API_KEY": "${EXAMPLE_KEY}"}}}})
        self.assertEqual(r["findings"], [])
    def test_unknown(self):
        with self.assertRaises(ValueError):
            audit({"other": {}})
    def test_cli(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d)/"test.json"
            path.write_text('{"servers":{"demo":{"command":"npx"}}}')
            r = subprocess.run([sys.executable, "mcp_audit.py", str(path), "--json", "--fail-on-findings"], capture_output=True, text=True)
            self.assertEqual(r.returncode, 1)
            self.assertEqual(json.loads(r.stdout)[0]["server_count"], 1)
            path.write_text("invalid")
            r = subprocess.run([sys.executable, "mcp_audit.py", str(path)], capture_output=True)
            self.assertEqual(r.returncode, 2)

if __name__ == "__main__":
    unittest.main()
