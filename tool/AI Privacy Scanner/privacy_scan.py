#!/usr/bin/env python3
# Author: eth (signorina37)
# Project: Coltellino by ransomNews — https://ransomnews.online
# Copyright (C) 2026 eth
# SPDX-License-Identifier: GPL-3.0-only
"""Offline, heuristic privacy scan of text before sharing it."""
import argparse
import ipaddress
import json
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

def redact(text):
    merged = []
    for start, end, kind, sev in matches(text):
        if merged and start < merged[-1][1]:
            merged[-1][1] = max(merged[-1][1], end)
        else:
            merged.append([start, end])
    for start, end in reversed(merged):
        text = text[:start] + "[REDACTED]" + text[end:]
    return text

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("file", nargs="?", default="-", help="UTF-8 text file or - for stdin")
    p.add_argument("--json", action="store_true", help="machine-readable findings")
    p.add_argument("--redact", action="store_true", help="print transformed text instead of report")
    p.add_argument("--fail-on-findings", action="store_true")
    a = p.parse_args()
    if a.json and a.redact:
        p.error("--json and --redact are mutually exclusive")
    try:
        if a.file == "-":
            data = sys.stdin.buffer.read(MAX_BYTES+1)
        else:
            path = Path(a.file)
            if not path.is_file():
                raise ValueError("not a regular file")
            with path.open("rb") as f:
                data = f.read(MAX_BYTES+1)
        if len(data) > MAX_BYTES or b"\x00" in data:
            raise ValueError("input exceeds 5 MiB or is binary")
        text = data.decode("utf-8-sig")
    except (OSError, ValueError, UnicodeError):
        print("Cannot read input: expected readable UTF-8 text (max 5 MiB).", file=sys.stderr)
        return 2
    result = findings(text)
    if a.redact:
        sys.stdout.write(redact(text))
    elif a.json:
        print(json.dumps({"findings": result, "count": len(result)}, indent=2))
    else:
        for item in result:
            print("{severity:6} {kind:28} line {line}:{column}".format(**item))
        print(f"{len(result)} match(es). No matches does not mean safe to share.")
    return int(a.fail_on_findings and bool(result))

if __name__ == "__main__":
    sys.exit(main())
