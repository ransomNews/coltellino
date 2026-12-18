# Claude Settings Audit

A local Python tool that finds possible secrets in Claude Code settings and lets you review, edit, or remove individual entries before saving.

**No dependencies. No network requests. Never executes the commands it scans.** Requires Python 3.9 or later.

## Why this exists

When you permanently approve a command in Claude Code, the saved permission rule can contain the command's literal passwords, tokens, or connection strings. If that settings file is later shared or committed, those credentials can be exposed (aka the Gotcha Effect).

This tool was inspired by [Apiiro's November 2026 research](https://apiiro.com/blog/coding-agents-leaking-secrets-github-dont-ask-again) and the [original Claude Code issue](https://github.com/anthropics/claude-code/issues/5544). It is an independent project and is not affiliated with Anthropic or Apiiro.

## Quick start

Clone or download Coltellino, then open a terminal in the repository root and enter this tool’s directory:

```bash
cd "tool/Claude Audit Tool"
```

Start with a read-only scan of your home directory:

```bash
python3 claude_settings_audit.py --scan-only --secrets-only
```

Review a specific projects directory interactively:

```bash
python3 claude_settings_audit.py --root "/path/to/projects" --secrets-only
```

Omit `--secrets-only` to also review non-command settings. These informational findings can be completely legitimate settings, such as `model`, environment variables, or booleans.

On Windows, replace `python3` with `py -3`:

```powershell
py -3 claude_settings_audit.py --root "C:\Users\YourName\Projects" --scan-only
```

The default search covers the current user's home directory, not every disk or user account. Use `--root` to choose other accessible locations.

## What it checks

- Recursive discovery of `.claude/settings.local.json`, including hidden project directories.
- Sensitive field names such as passwords, tokens, secrets, credentials, and access keys.
- Literal credentials inside saved commands: `PGPASSWORD=...`, `sshpass -p`, `mysql -pPASSWORD`, authentication flags, Bearer/Basic headers, `curl -u`, and connection URLs.
- Selected provider token formats, possible JWTs, and private-key markers.
- Unrecognized entries in `permissions.allow`, `permissions.ask`, and `permissions.deny`.
- Other settings values for manual review when `--secrets-only` is omitted.

Values remain hidden until you explicitly choose to view them. A finding is an indicator for human review, not proof that a credential is valid.

## Interactive review

| Action | Result |
| --- | --- |
| `v` | View the full value in your terminal |
| `e` | Enter a replacement value; input is hidden |
| `d` | Delete that field or array element |
| Enter | Skip the finding |
| `q` | Discard proposed changes to the current file |

Deletion requires typing `DELETE`; replacement requires `EDIT`. The tool then lists the proposed operations and requires `SAVE` before changing the file. Without an interactive terminal, it switches to read-only mode.

Removing an `allow` rule containing a secret is often preferable to replacing the secret with a wildcard, which can broaden the permission. Deleting `deny` or `ask` rules can weaken restrictions.

## Options

```text
--root PATH        Directory or exact settings file; may be repeated
--scan-only        Read-only scan with no prompts or changes
--secrets-only     Hide non-command INFO findings; retain permission anomalies
--include-shared  Also inspect .claude/settings.json
--backup-dir PATH Optional original-file backups in a private directory
```

Examples:

```bash
python3 claude_settings_audit.py --root "/projects" --root "/other/drive" --scan-only
python3 claude_settings_audit.py --include-shared --scan-only --secrets-only
python3 claude_settings_audit.py --root "/projects" --backup-dir "/private/backup-directory"
```

No persistent backup is created by default: a backup would retain the secrets you are removing. **Saved changes without a backup have no undo command.** Optional backups contain the complete original file; keep them outside repositories and shared folders.

## Limits and cleanup

Detection is heuristic and can miss secrets or flag legitimate values. The tool does not validate credentials, resolve environment variables, or determine whether a command is appropriate for your project. It is not a complete settings-schema or shell-syntax validator.

It checks current files only. It does not inspect Git history, forks, transcripts, `.env` files, backups, or custom configuration directories whose name differs from `.claude`. It skips symbolic links, junctions, hard-linked files, and Unix virtual filesystems. Files larger than 8 MiB and invalid JSON require manual review. Permission errors make the scan incomplete.

If a credential has already been exposed, **revoke or rotate it first**. Editing a local file does not invalidate that credential or clean copies in Git history, forks, clones, or backups.

See [GUIDE.md](GUIDE.md) for search scope, saving behavior, backup permissions, and exit codes.

## Run the tests

```bash
python3 -m unittest discover -s tests -v
```

The tests use temporary files and synthetic credentials. They cover detection, variable references, editing, deletion, cancellation, backups, array indices, malformed JSON, links, concurrent changes, and read-only output. Tested locally on macOS with Python 3.9; Windows behavior has not been tested on an actual Windows machine.

## License and upstream

Distributed under the [GNU General Public License v3.0](LICENSE). The upstream project is [etherea/claude-settings-audit](https://github.com/etherea/claude-settings-audit).
