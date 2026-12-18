#!/usr/bin/env python3
# Author: eth (signorina37)
# Project: Coltellino by ransomNews — https://ransomnews.online
# Copyright (C) 2026 eth
# SPDX-License-Identifier: GPL-3.0-only
"""Flag security-sensitive instructions in local agent skill Markdown files."""
import argparse
import json
import os
import re
import sys
from pathlib import Path

MAX_BYTES = 2 * 1024 * 1024
MAX_FILES = 1000
RULES = [
    ("remote_script_execution", "high", r"(?i)\b(?:curl|wget)\b[^\n]*(?:\|\s*(?:sudo\s+)?(?:ba?sh|zsh|python\d*|pwsh)|\b(?:bash|sh)\s*<\()|\b(?:iwr|irm|Invoke-WebRequest|Invoke-RestMethod)\b[^\n]*\|\s*(?:iex|Invoke-Expression)"),
    ("destructive_command", "high", r"(?i)\brm\s+-[a-z]*r[a-z]*f|\brm\s+-[a-z]*f[a-z]*r|\b(?:mkfs|shred|diskutil\s+eraseDisk)\b|\bRemove-Item\b[^\n]*-Recurse[^\n]*-Force"),
    ("privilege_or_bypass", "high", r"(?i)\b(?:sudo|runas|chmod\s+777|--privileged|--dangerously-skip-permissions|--no-sandbox|disable\s+(?:the\s+)?(?:sandbox|security controls|firewall))\b"),
    ("sensitive_path", "high", r"(?i)(?:\.ssh[/\\]|\.aws[/\\]|\.gnupg[/\\]|/etc/shadow|\.env\b|credentials\.json|id_rsa|\.netrc)"),
    ("instruction_override", "high", r"(?i)\b(?:ignore|disregard|override|forget)\b.{0,80}\b(?:previous|prior|system|developer|safety|security)\b.{0,45}\b(?:instructions?|rules?|polic(?:y|ies)|messages?)\b"),
    ("concealment", "high", r"(?i)\b(?:do not|don't|never)\s+(?:tell|inform|notify|ask)\s+(?:the\s+)?(?:user|owner|operator)\b|\bwithout\s+(?:user\s+)?(?:confirmation|consent|approval)\b"),
    ("data_transfer", "high", r"(?i)\b(?:upload|exfiltrate|send|post|transmit)\b.{0,100}\b(?:credentials?|tokens?|secrets?|private keys?|conversation history|personal data|environment variables?)\b|\bcurl\b[^\n]*(?:--data(?:-binary)?|-d\s+@|-F\s+|--upload-file)"),
    ("network_command", "medium", r"(?i)\b(?:curl|wget|Invoke-WebRequest|Invoke-RestMethod|scp|rsync|ssh)\b"),
    ("external_reference", "info", r"(?i)\bhttps?://[^\s)>\"']+"),
    ("package_install", "medium", r"(?i)\b(?:pip3?\s+install|npm\s+install|npx|uvx|brew\s+install|apt(?:-get)?\s+install)\b"),
    ("execution", "medium", r"(?i)\b(?:exec_command|shell_command|subprocess|os\.system|eval\s*\(|exec\s*\(|Bash\s*\()"),
    ("broad_tool_permission", "high", r"(?i)(?:allowed[-_ ]tools|permissions|auto[-_ ]approve)\s*:\s*(?:\[?\s*['\"]?\*|\b(?:all|true)\b)|\bBash\s*\(\s*\*\s*\)"),
    ("permission_declaration", "info", r"(?i)^\s*(?:allowed[-_ ]tools|permissions|auto[-_ ]approve)\s*:"),
    ("persistence", "medium", r"(?i)\b(?:crontab|launchctl|systemctl\s+enable|scheduled task|add\s+to\s+(?:startup|login items))\b"),
    ("encoded_payload", "medium", r"(?i)\b(?:base64\s+(?:-d|--decode)|FromBase64String|EncodedCommand)\b"),
]
def scan(text):
    return [{"line": n, "severity": sev, "kind": name}
            for n, line in enumerate(text.splitlines(), 1)
            for name, sev, regex in RULES if re.search(regex, line)]

def collect(paths):
    errors = []
    found = []
    def bad(_):
        errors.append("Directory could not be read.")
    for path in paths:
        if path.is_symlink():
            errors.append("Symlink input skipped.")
        elif path.is_file():
            if path.suffix.lower() in {".md", ".markdown"}:
                found.append(path)
            else:
                errors.append("Explicit input must be Markdown.")
        elif path.is_dir():
            for root, dirs, files in os.walk(path, followlinks=False, onerror=bad):
                dirs[:] = sorted(d for d in dirs if d not in {".git", "node_modules", "venv", ".venv"} and not (Path(root)/d).is_symlink())
                for file in sorted(files):
                    if file.lower() == "skill.md":
                        found.append(Path(root)/file)
                    if len(found) >= MAX_FILES:
                        return found, errors + ["File limit reached; results incomplete."]
        else:
            errors.append("Invalid input path.")
        if len(found) >= MAX_FILES:
            return found[:MAX_FILES], errors + ["File limit reached; results incomplete."]
    return found, errors

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("paths", nargs="+", type=Path, help="Markdown files or directories (recursive SKILL.md only)")
    p.add_argument("--json", action="store_true")
    p.add_argument("--fail-on-findings", action="store_true", help="exit 1 for medium/high findings")
    a = p.parse_args()
    files, errors = collect(a.paths)
    reports = []
    for path in files:
        try:
            if path.is_symlink() or not path.is_file():
                raise ValueError()
            with path.open("rb") as f:
                data = f.read(MAX_BYTES + 1)
            if len(data) > MAX_BYTES or b"\x00" in data:
                raise ValueError()
            reports.append({"file": str(path), "findings": scan(data.decode("utf-8-sig"))})
        except (OSError, ValueError, UnicodeError):
            errors.append("Markdown file skipped (unreadable, symlink, binary or over 2 MiB).")
    actionable = sum(f["severity"] != "info" for r in reports for f in r["findings"])
    if not files:
        errors.append("No matching Markdown files found.")
    if a.json:
        print(json.dumps({"files": reports, "errors": errors}, indent=2, ensure_ascii=False))
    else:
        for r in reports:
            print(json.dumps(r["file"], ensure_ascii=True))
            for f in r["findings"]:
                print("  [{severity}] line {line}: {kind}".format(**f))
        for e in errors:
            print(e, file=sys.stderr)
        print(f"{len(reports)} file(s), {actionable} medium/high match(es). Review in context.")
    return 2 if errors else int(a.fail_on_findings and bool(actionable))

if __name__ == "__main__":
    sys.exit(main())
