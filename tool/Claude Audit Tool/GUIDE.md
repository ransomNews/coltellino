# User guide

## Requirements and scope

Use Python 3.9 or later. The script uses only the Python standard library. It does not need Claude Code to be running or installed to inspect an existing settings file.

By default, the script searches the current user's home directory recursively for files named `.claude/settings.local.json`. It does not search every account or every disk automatically. Repeated `--root` options let you select directories, disks, or exact settings files. Use a terminal with normal access to your own projects; administrator access is not required for those files.

To examine shared and user-level `.claude/settings.json` files as well, use `--include-shared`.

For a read-only search of the accessible macOS/Linux filesystem:

```bash
python3 claude_settings_audit.py --root / --scan-only --secrets-only
```

This can be slow and will often encounter inaccessible directories. It does not bypass operating-system access controls. Use a narrower project directory for interactive cleanup.

On Windows, specify the drives or directories you want to inspect:

```powershell
py -3 claude_settings_audit.py --root "C:\Users\YourName" --scan-only
py -3 claude_settings_audit.py --root "C:\" --root "D:\" --scan-only
```

The script does not follow symbolic links or junctions, rejects files with multiple hard links and non-regular files, and skips `/proc`, `/sys`, and `/dev`. The file size limit is 8 MiB. Invalid UTF-8, duplicate JSON keys, non-object documents, and excessive nesting require manual review rather than automatic repair.

## Understanding findings

| Label | Meaning |
| --- | --- |
| `SECRET` | A possible credential indicator that needs review |
| `REVIEW` | An unrecognized permission entry or malformed permission-list structure |
| `INFO` | A non-command setting that may be entirely legitimate |

Simple references such as `$API_TOKEN` and `${API_TOKEN}` are distinguished from literal values. Variables and secret-store references are not resolved. Credential validity is never checked against a service.

The permission-rule check is approximate. Recognized tool rules such as `Read`, `Edit`, and `WebFetch` are treated as relevant configuration even though they are not shell commands. Hook commands and credential helpers are still checked for secret indicators, but never executed. The tool does not check whether referenced programs are installed.

Suppress informational findings with `--secrets-only`. This still keeps malformed-permission findings; the name does not mean every remaining finding is a confirmed secret.

Fields are identified by JSON Pointer, for example `/permissions/allow/2` means the third array element. Each finding displays the file, field path, reason, JSON type, and length. Values remain hidden until you choose `v`.

Full-value display can leave secrets in terminal scrollback or terminal recordings. Control characters are escaped before display.

## Editing and deleting

For a string replacement, enter plain text without surrounding JSON quotation marks. For other JSON types, enter valid JSON of the same type. Press Enter with no value to cancel replacement. The entire selected value is replaced; this is not a substring editor.

An unrecognized permission-rule syntax is rejected during editing. Replacement values containing recognizable secret indicators trigger a warning. These checks do not certify that a replacement is safe or fully valid for your Claude Code version.

Deleting a finding removes its field or array element, not the entire settings file. A malformed permission-list finding can refer to the whole list, so check the displayed path before accepting deletion. Deleting or editing `deny` and `ask` rules can weaken existing restrictions.

Type `DELETE` to queue a deletion, `EDIT` to queue a replacement, and `SAVE` after reviewing the proposed operation list to save the current file. Skipped findings remain unchanged. `q` discards queued changes to that file. Interrupting the program does not undo files already saved earlier in the scan.

The script never silently changes files: `--scan-only` is always read-only, and a non-interactive terminal also activates read-only mode.

## Saving and concurrent changes

The script writes a temporary file in the same directory and replaces the original with it. It checks the original file's identity, metadata, and content before replacement and aborts if a change is detected. Close Claude Code while cleaning its settings to reduce write conflicts: this check is not a shared lock and cannot eliminate all races with other processes.

Saved JSON is reformatted with two-space indentation. On POSIX systems, the replacement file has permissions `0600`. Original ACLs, extended attributes, and other file metadata are not automatically preserved. On Windows, access permissions depend on inherited ACLs.

## Optional backups

No persistent backup is created by default, to avoid retaining another copy of the secrets. Changes saved without a backup have no built-in undo operation.

If you want an original-file backup, choose a private directory outside repositories and shared synchronization folders:

```bash
python3 claude_settings_audit.py --root "/projects" --backup-dir "/private/backup-directory"
```

Backups have random filenames and contain the complete original file, including credentials. On POSIX, the backup directory must have private permissions (`0700`), and backup files are created with permissions `0600`. On Windows, select a personal directory protected by appropriate ACLs. Never publish these backups.

A backup can remain even if a later error prevents the cleanup from being saved.

## Exit codes and errors

| Code | Meaning |
| --- | --- |
| `0` | No remaining findings in examined files, including when no matching files were found |
| `1` | Findings remain, including INFO findings |
| `2` | Errors or inaccessible paths made the scan incomplete |
| `130` | User interruption |

All filesystem errors are counted; at most the first twelve error details are displayed. A successful exit does not prove that no credentials exist elsewhere on the machine or in an unrecognized form.

## After discovering an exposed credential

Revoke or rotate exposed credentials before cleanup. Review Git history, forks, clones, published packages, and distributed backups separately. This script does not clean them or change repository ignore rules.

The repository's `.gitignore` helps keep local settings and common secret files out of future commits. It does not protect files already tracked by Git or every possible credential file.
