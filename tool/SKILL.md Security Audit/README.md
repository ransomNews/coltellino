# SKILL.md Security Audit

An offline scanner for agent skill files that flags risky instructions, sensitive paths, unsafe commands, and potential data disclosure.

**Coltellino / ransomNews** · v0.1.0 · GPL-3.0-only

**Author:** eth (signorina37)  
**Project:** Coltellino by [ransomNews](https://ransomnews.online)  
**Copyright:** (C) 2026 eth  
**License:** GPL-3.0-only

Static, offline review of security-sensitive instructions in agent skill files. Useful before installing a skill or reviewing a skill collection.

## Requirements

Python 3.9+; standard library only. No model, network, subprocess or package installation.

## Usage

```sh
python3 skill_audit.py /path/to/SKILL.md
python3 skill_audit.py /path/to/skills --json
python3 skill_audit.py /path/to/skills --fail-on-findings
python3 -m unittest discover -v
```

Explicit Markdown files are accepted. Directory scans recurse for files named SKILL.md (case insensitive), skip common dependency/version-control directories and symbolic links, and stop at 1,000 files. Each input is limited to 2 MiB of UTF-8 text.

## Checks

- Remote script execution, destructive operations, privilege escalation and sandbox bypass.
- Sensitive paths, instruction overrides, concealment and possible data transfer.
- Network and package commands, executable code references, permissions, persistence and encoded payloads.

Reports show paths, line numbers, rule identifiers and severity, without displaying matched text. An informational external link is not evidence of malicious behavior.

## Output and exit codes

0 = completed; 1 = medium/high matches with `--fail-on-findings`; 2 = invalid, skipped or incomplete inputs. `--json` includes per-file reports and errors.

## Limitations

Textual matching only, not a YAML parser or malware sandbox. Does not follow links, inspect companion scripts, evaluate code, or understand intent. Matches may occur in examples, documentation, warnings or defensive instructions. Obfuscated, multilingual and multi-line instructions may be missed. Review results in context; absence of findings does not establish trust. Never run a skill simply because it passes this audit.

## License

GNU General Public License v3.0 only. See [LICENSE](LICENSE).
