# AI Memory Inspector

A local tool that scans AI memory files and conversation exports for possible secrets, personal data, and sensitive instructions without modifying them.

**Coltellino / ransomNews** · v0.1.0 · GPL-3.0-only

**Author:** eth (signorina37)  
**Project:** Coltellino by [ransomNews](https://ransomnews.online)  
**Copyright:** (C) 2026 eth  
**License:** GPL-3.0-only

Inspect your local agent memory files, conversation exports and context notes for potentially sensitive information before sharing, synchronizing or importing them. It does not connect to AI accounts, query cloud services or modify memory.

## Requirements

Python 3.9+; standard library only. macOS, Linux or Windows.

## Usage

```sh
python3 memory_inspector.py /path/to/memory.md
python3 memory_inspector.py /path/to/agent-memory /path/to/chat-export.json --json
python3 memory_inspector.py /path/to/agent-memory --hide-paths --fail-on-findings
python3 -m unittest discover -v
```

Supply only paths you are authorized to inspect. Explicit regular files are checked as UTF-8; directories are searched for common text/Markdown/JSON/log/config formats. Dependency and version-control directories are skipped. Symlink entries are skipped. No automatic home-directory scan.

## Checks

- Credential/token shapes, private keys, payment-card candidates and credential assignments.
- Email, IP, phone and IBAN-like identifiers, labeled personal data and local account paths.
- Terms indicating medical, financial, identity or internal endpoint context.
- Instructions to retain sensitive information or persist potentially risky behavior.

Outputs list filenames, rule labels, severity and line/column coordinates. Matched content is never printed. `--hide-paths` removes file paths from reports; use default output if you need to locate a finding. Paths and reports may themselves be sensitive.

## Limits and exit codes

Up to 1,000 candidate files, 5 MiB per file and 50 MiB total. Binary, invalid UTF-8 and over-limit files are skipped and reported as incomplete. 0 = complete; 1 = findings with `--fail-on-findings`; 2 = incomplete/unreadable/no matching input.

This is a heuristic, not a full privacy assessment. It does not parse binary databases, decrypt memory, perform OCR, analyze semantic relationships or reliably validate every identifier. JSON is scanned as raw text, so escaped/encoded or obfuscated content may be missed. False positives are expected, especially for context words. Review privately; nothing is deleted or redacted.

## License

GNU General Public License v3.0 only. See [LICENSE](LICENSE).
