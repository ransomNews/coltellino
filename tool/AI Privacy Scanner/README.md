# AI Privacy Scanner

An offline scanner that identifies possible credentials and personal data in text before you share it with an AI assistant, with optional redaction.

**Coltellino / ransomNews** · v0.1.0 · GPL-3.0-only

**Author:** eth (signorina37)  
**Project:** Coltellino by [ransomNews](https://ransomnews.online)  
**Copyright:** (C) 2026 eth  
**License:** GPL-3.0-only

Check text locally before sharing it with an AI assistant, chatbot, colleague or external service. No API, account, connection, or model required.

## Requirements

Python 3.9+; standard library only. Works on macOS, Linux and Windows with Python installed.

## Usage

```sh
python3 privacy_scan.py prompt.txt
python3 privacy_scan.py prompt.txt --json
python3 privacy_scan.py prompt.txt --fail-on-findings
python3 privacy_scan.py - < prompt.txt
python3 privacy_scan.py prompt.txt --redact > prompt.cleaned.txt
python3 -m unittest discover -v
```

Use a separate output file when redirecting; never redirect onto your original input.

## Detection

- Private key blocks, common API token shapes, JWTs, bearer tokens and credential assignments.
- Email, candidate phone numbers, IBAN-like values, IPv4 addresses and local user paths.
- Payment-card candidates checked with Luhn and selected labeled identity fields.

The report contains rule labels, severity, and 1-based line/column coordinates, not matched text. Overlapping rules may produce multiple findings. `--redact` replaces matching spans with `[REDACTED]` and prints the remaining text; review it privately before sharing.

## Output and exit codes

0 = completed; 1 = findings with `--fail-on-findings`; 2 = invalid arguments/input. `--json` and `--redact` cannot be combined.

## Limitations

UTF-8 text only, max 5 MiB. No PDF parsing, image OCR, semantic understanding, or exhaustive PII detection. IBAN, phone, identity fields and token rules are heuristic. Names and unlabeled personal context may be missed. A zero-result scan or redacted output is not a guarantee of anonymization. Work offline; reports and sanitized text remain sensitive.

## License

GNU General Public License v3.0 only. See [LICENSE](LICENSE).
