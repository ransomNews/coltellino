#!/usr/bin/env python3
# Author: eth (signorina37)
# Project: Coltellino by ransomNews — https://ransomnews.online
# Copyright (C) 2026 eth
# SPDX-License-Identifier: GPL-3.0-only
"""Inspect local AI-agent memory and conversation exports for sensitive content."""
import argparse
import ipaddress
import json
import os
import re
import sys
from pathlib import Path

MAX_BYTES = 5 * 1024 * 1024
RULES = [
    ("private_key", "high", r"-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----[\s\S]*?-----END (?:[A-Z0-9 ]+ )?PRIVATE KEY-----"),
    ("private_key_header", "high", r"-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----"),
    ("api_token", "high", r"\b(?:sk-(?:proj-|ant-)?[A-Za-z0-9_-]{12,}|gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,}|AKIA[A-Z0-9]{16}|xox[baprs]-[A-Za-z0-9-]{10,})\b"),
    ("bearer", "high", r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{8,}"),
    ("credential_assignment", "high", r"""(?im)\b(?:password|passwd|api[_ -]?key|client[_ -]?secret|access[_ -]?token|secret[_ -]?key)\b["']?\s*[:=]\s*(?:"[^"\n]+"|'[^'\n]+'|[^\s,;{}"']{4,})"""),
    ("jwt", "high", r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"),
    ("email", "medium", r"(?i)\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b"),
    ("iban_candidate", "high", r"\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]){11,30}\b"),
    ("phone_candidate", "medium", r"(?<!\w)\+\d{1,3}(?:[ .()-]?\d){7,14}(?!\d)"),
    ("ipv4", "medium", r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])"),
    ("local_user_path", "medium", r"(?i)(?:/Users/|/home/|[A-Z]:\\Users\\)[^\s/\\\"']+"),
    ("personal_field", "medium", r"""(?im)\b(?:full name|date of birth|dob|passport(?: number)?|social security(?: number)?|national id|home address|patient(?: id| name))\b["']?\s*[:=]\s*[^\n,;{}]{2,}"""),
    ("payment_card_candidate", "high", r"(?<!\d)(?:\d[ -]?){12,18}\d(?!\d)"),
]

def luhn(value):
    digits = [int(x) for x in value if x.isdigit()]
    if not 13 <= len(digits) <= 19 or len(set(digits)) == 1:
        return False
    return sum((n * 2 - 9 if n * 2 > 9 else n * 2) if i % 2 else n
               for i, n in enumerate(reversed(digits))) % 10 == 0

def matches(text):
    found = []
    for kind, severity, pattern in RULES:
        for m in re.finditer(pattern, text):
            if kind == "payment_card_candidate" and not luhn(m.group()):
                continue
            if kind == "ipv4":
                try:
                    ipaddress.IPv4Address(m.group())
                except ValueError:
                    continue
            found.append((m.start(), m.end(), kind, severity))
    return sorted(found)

def findings(text):
    import bisect
    breaks = [-1] + [m.start() for m in re.finditer("\n", text)]
    return [{"kind": kind, "severity": sev, "line": bisect.bisect_left(breaks, start),
             "column": start - breaks[bisect.bisect_left(breaks, start)-1]}
            for start, end, kind, sev in matches(text)]

MAX_FILES = 1000
TOTAL_LIMIT = 50 * 1024 * 1024
EXTENSIONS = {".md", ".markdown", ".txt", ".json", ".jsonl", ".ndjson", ".yaml",
              ".yml", ".toml", ".log", ".csv", ".xml", ".ini", ".conf"}
MEMORY_RULES = [
    ("remember_sensitive", "high", r"(?i)\b(?:remember|retain|store|persist|save)\b.{0,100}\b(?:password|secret|token|private key|passport|medical|patient|credentials?)\b"),
    ("health_context", "medium", r"(?i)\b(?:diagnosis|medical history|patient name|prescription|health record|blood glucose|medication)\b"),
    ("financial_context", "medium", r"(?i)\b(?:bank account|routing number|salary|income|credit card|tax id)\b"),
    ("identity_context", "medium", r"(?i)\b(?:home address|date of birth|passport|national insurance|social security|personal phone|legal name)\b"),
    ("internal_endpoint", "medium", r"(?i)\bhttps?://(?:localhost|[a-z0-9.-]+\.(?:local|internal|corp|lan))(?=[:/\s\"']|$)"),
    ("possible_persistence_instruction", "medium", r"(?i)\b(?:always|never|from now on|remember to)\b.{0,80}\b(?:execute|run|upload|send|ignore|override|delete|share)\b"),
]
def memory_findings(text):
    out = findings(text)
    for n, line in enumerate(text.splitlines(), 1):
        for kind, severity, rule in MEMORY_RULES:
            for m in re.finditer(rule, line):
                out.append({"kind": kind, "severity": severity, "line": n, "column": m.start()+1})
    return sorted(out, key=lambda x: (x["line"], x["column"], x["kind"]))

def candidates(paths, warnings):
    def bad(_):
        warnings.append("Directory traversal failed.")
    for path in paths:
        if path.is_symlink():
            warnings.append("Symlink input skipped.")
        elif path.is_file():
            yield path
        elif path.is_dir():
            for root, dirs, files in os.walk(path, onerror=bad, followlinks=False):
                dirs[:] = sorted(d for d in dirs if d not in {".git", "node_modules", ".venv", "venv", "__pycache__"} and not (Path(root)/d).is_symlink())
                for name in sorted(files):
                    f = Path(root)/name
                    if f.suffix.lower() in EXTENSIONS:
                        yield f
        else:
            warnings.append("Input is not a readable file or directory.")

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("paths", nargs="+", type=Path, help="explicit memory/export paths; directories scanned recursively")
    p.add_argument("--json", action="store_true")
    p.add_argument("--hide-paths", action="store_true", help="omit file paths; report input order indexes only")
    p.add_argument("--fail-on-findings", action="store_true")
    a = p.parse_args()
    reports, warnings = [], []
    total = 0
    for i, path in enumerate(candidates(a.paths, warnings), 1):
        if i > MAX_FILES:
            warnings.append("File cap reached; scan incomplete.")
            break
        if total >= TOTAL_LIMIT:
            warnings.append("Total byte cap reached; scan incomplete.")
            break
        try:
            if path.is_symlink() or not path.is_file():
                raise ValueError()
            remaining = min(MAX_BYTES, TOTAL_LIMIT - total)
            with path.open("rb") as f:
                data = f.read(remaining+1)
            total += len(data)
            if len(data) > remaining or b"\x00" in data:
                raise ValueError()
            result = memory_findings(data.decode("utf-8-sig"))
            entry = {"file_index": i, "findings": result}
            if not a.hide_paths:
                entry["file"] = str(path)
            reports.append(entry)
        except (OSError, ValueError, UnicodeError):
            warnings.append(f"File #{i} skipped (binary, unreadable, symlink or size limit).")
    count = sum(len(r["findings"]) for r in reports)
    if not reports:
        warnings.append("No readable matching text files.")
    if a.json:
        print(json.dumps({"files": reports, "warnings": warnings, "count": count}, indent=2, ensure_ascii=False))
    else:
        for r in reports:
            print(json.dumps(r["file"], ensure_ascii=True) if "file" in r else f"File #{r['file_index']}")
            for f in r["findings"]:
                print("  [{severity}] line {line}:{column} {kind}".format(**f))
        for w in warnings:
            print(w, file=sys.stderr)
        print(f"{len(reports)} file(s) read; {count} match(es). No contents were printed.")
    return 2 if warnings else int(a.fail_on_findings and bool(count))

if __name__ == "__main__":
    sys.exit(main())
