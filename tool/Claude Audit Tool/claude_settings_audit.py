#!/usr/bin/env python3
"""Local, interactive audit of .claude/settings.local.json. Python >= 3.9.

Standard library only. Never executes scanned commands; no network access.
Apiiro research: https://apiiro.com/blog/coding-agents-leaking-secrets-github-dont-ask-again
"""

import argparse
import copy
import getpass
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys
import tempfile
import uuid
from dataclasses import dataclass

MAX_BYTES = 8 * 1024 * 1024
SENSITIVE = re.compile(
    r"password|passwd|passphrase|pwd|secret|token|credential|privatekey|"
    r"apikey|accesskey|authorization|connectionstring|databaseurl|"
    r"redisurl|mongodburi|sas(?:signature)?|clientsecret", re.I)
VALUE = r'''(?P<value>"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|\$\{[^{}]+\}|\$\([^\n]*?\)|[^\s,;\)\]}&"']+)'''
ASSIGN = re.compile(
    r'''(?=(?<![\w])['"]?(?P<key>[A-Za-z_][\w.-]*)['"]?\s*(?:=|:)\s*''' + VALUE + ")")
LONG_FLAG = re.compile(
    r"(?i)(?:--(?:password|passwd|passphrase|token|api[-_]?key|access[-_]?key|"
    r"secret|client[-_]?secret|credential|auth[-_]?token))\s+(?:" + VALUE + ")")
AUTH = re.compile(r"(?i)\b(?:Bearer|Basic)\s+" + VALUE)
URL_AUTH = re.compile(r"[A-Za-z][A-Za-z0-9+.-]*://[^\s/:@]+:([^\s/@]+)@")
SSH_PASS = re.compile(r"(?i)\bsshpass\s+-p\s*" + VALUE)
MYSQL_PASS = re.compile(r"(?i)\b(?:mysql|mariadb)\b[^\n;|]*?\s-p" + VALUE)
CURL_USER = re.compile(r"(?i)\b(?:curl|wget)\b[^\n;|]*?\s(?:-u|--user|--http-password)\s+" + VALUE)
PROVIDER = re.compile(
    r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b|"
    r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|"
    r"glpat-[A-Za-z0-9_-]{16,}|npm_[A-Za-z0-9]{20,}|"
    r"sk-(?:ant-|proj-)?[A-Za-z0-9_-]{16,}|AIza[A-Za-z0-9_-]{30,}|"
    r"xox[baprs]-[A-Za-z0-9-]{15,}|sb_secret_[A-Za-z0-9_-]{16,})\b")
JWT = re.compile(r"\beyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\b")
PRIVATE = re.compile(r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----")
REFERENCE = re.compile(
    r"(?:\$[A-Za-z_][\w]*|\$\{[A-Za-z_][\w]*\}|\$env:[\w]+|%[\w]+%|"
    r"\$\([\s\S]+\)|`[^`]+`|(?:op|vault|secret|secretsmanager)://\S+|"
    r"<[^<>]+>|\*+|\[REDACTED\]|REDACTED)", re.I)
RULE = re.compile(r"([A-Za-z_][\w.*-]*)(?:\(([\s\S]*)\))?")
TOOLS = {"Bash", "PowerShell", "Read", "Edit", "Write", "Glob", "Grep",
         "WebFetch", "WebSearch", "Agent", "Task", "Skill", "NotebookEdit", "Cd"}
PERMISSION_LISTS = {("permissions", x) for x in ("allow", "deny", "ask")}


def sensitive_name(name):
    compact = re.sub(r"[^a-z0-9]", "", name.lower())
    return bool(SENSITIVE.search(compact)) and not compact.endswith("helper")


def literal(value):
    value = value.strip().strip("\"'")
    return bool(value) and not REFERENCE.fullmatch(value)


def secret_reasons(text):
    """Heuristics cover short, ordinary passwords as well as recognizable tokens."""
    reasons = []
    for match in ASSIGN.finditer(text):
        value = match['value'].strip("\"'")
        if match['key'].lower() == 'authorization':
            if value.lower() in ('bearer', 'basic'):
                continue  # AUTH checks the following credential value.
            value = re.sub(r'(?i)^(?:Bearer|Basic)\s+', '', value)
        if sensitive_name(match['key']) and literal(value):
            reasons.append("literal value assigned to a sensitive name")
    for regex, label in (
        (LONG_FLAG, "authentication flag with a literal value"),
        (AUTH, "Bearer/Basic header with a literal credential"),
        (SSH_PASS, "literal password in sshpass -p"),
        (MYSQL_PASS, "literal password in mysql/mariadb -p"),
        (CURL_USER, "literal authentication value in curl/wget"),
    ):
        if any(literal(m['value']) for m in regex.finditer(text)):
            reasons.append(label)
    if any(literal(m[1]) for m in URL_AUTH.finditer(text)):
        reasons.append("literal password in a connection URL")
    if PROVIDER.search(text):
        reasons.append("recognizable provider key/token format")
    if JWT.search(text):
        reasons.append("possible embedded JWT")
    if PRIVATE.search(text):
        reasons.append("embedded private key")
    return list(dict.fromkeys(reasons))


@dataclass
class Finding:
    path: tuple
    level: str
    reasons: list


def inspect_settings(document, review_all=True):
    findings = []

    def visit(value, path=(), inherited=False):
        if path in PERMISSION_LISTS and not isinstance(value, list):
            findings.append(Finding(path, "REVIEW", ["permission list is not a JSON array"]))
            return
        if len(path) == 3 and path[:2] in PERMISSION_LISTS:
            reasons = secret_reasons(value) if isinstance(value, str) else []
            match = RULE.fullmatch(value) if isinstance(value, str) else None
            recognized = match and (match[1] in TOOLS or match[1].startswith("mcp__") or match[1] == "*")
            if match and match[1] in ("Bash", "PowerShell") and match[2] is not None and not match[2].strip():
                recognized = False
            if not recognized:
                reasons.append("unrecognized permission rule: review manually")
            if reasons:
                findings.append(Finding(path, "SECRET" if secret_reasons(str(value)) else "REVIEW", reasons))
            return
        if isinstance(value, dict) and value:
            for key, child in value.items():
                visit(child, path + (key,), inherited or sensitive_name(key))
            return
        if isinstance(value, list) and value:
            for index, child in enumerate(value):
                visit(child, path + (index,), inherited)
            return
        reasons = secret_reasons(value) if isinstance(value, str) else []
        if inherited and value is not None and value != "" and value != {} and value != []:
            if not isinstance(value, str) or literal(value):
                reasons.append("sensitive field name with an explicit value")
        if reasons:
            findings.append(Finding(path, "SECRET", list(dict.fromkeys(reasons))))
        elif review_all and path:
            # Hook commands and helpers are executable configuration;
            # they are still checked for secrets, but never executed.
            is_command = path[-1] in ("command", "apiKeyHelper", "awsAuthRefresh", "awsCredentialExport")
            if not (is_command and isinstance(value, str) and value.strip()):
                findings.append(Finding(path, "INFO", [
                    "non-command value: may be legitimate configuration (e.g. model, env, booleans)"
                ]))

    visit(document)
    return findings


def display(value):
    """ASCII JSON escaping also neutralizes terminal control sequences."""
    return json.dumps(value, ensure_ascii=True, allow_nan=False)


def pointer(path):
    return "/" + "/".join(str(p).replace("~", "~0").replace("/", "~1") for p in path)


def at(document, path):
    for component in path:
        document = document[component]
    return document


class AuditError(Exception):
    pass


def reject_links(path):
    for part in (path,) + tuple(path.parents):
        if part.is_symlink() or (hasattr(part, "is_junction") and part.is_junction()):
            raise AuditError("path contains a symbolic link/junction: skipped")


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise AuditError("duplicate JSON keys: manual repair required")
        result[key] = value
    return result


def parse_json(text):
    def bad_constant(_):
        raise AuditError("invalid JSON constant")
    return json.loads(text, object_pairs_hook=unique_object, parse_constant=bad_constant)


def snapshot(path):
    reject_links(path)
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    fd = os.open(str(path), flags)
    with os.fdopen(fd, "rb") as stream:
        meta = os.fstat(stream.fileno())
        if not stat.S_ISREG(meta.st_mode) or meta.st_nlink != 1:
            raise AuditError("not a regular file with a single hard link: skipped")
        raw = stream.read(MAX_BYTES + 1)
    if len(raw) > MAX_BYTES:
        raise AuditError("file exceeds the 8 MiB limit: review manually")
    fingerprint = (meta.st_dev, meta.st_ino, meta.st_mtime_ns, meta.st_size,
                   meta.st_mode, hashlib.sha256(raw).digest())
    return raw, fingerprint


def load(path):
    raw, fingerprint = snapshot(path)
    try:
        document = parse_json(raw.decode("utf-8-sig"))
    except (UnicodeError, ValueError):
        # Do not print parser exceptions: they may contain credentials.
        raise AuditError("invalid JSON/UTF-8: file left unchanged") from None
    if not isinstance(document, dict):
        raise AuditError("the JSON document must be an object")
    return document, fingerprint


def discover(roots, include_shared, on_error):
    names = {"settings.local.json"}
    if include_shared:
        names.add("settings.json")
    seen = set()
    for root in roots:
        root = Path(os.path.abspath(os.path.expanduser(str(root))))
        try:
            reject_links(root)
            if root.is_file():
                if root.name not in names or root.parent.name != ".claude":
                    raise AuditError("requested file must match .claude/settings[.local].json")
                candidates = [root]
            elif root.is_dir():
                candidates = None
            else:
                raise AuditError("search root does not exist or is inaccessible")
        except (OSError, AuditError) as exc:
            on_error(root, exc)
            continue
        if candidates is not None:
            if str(root) not in seen:
                seen.add(str(root))
                yield root
            continue
        for directory, dirs, files in os.walk(root, followlinks=False,
                                              onerror=lambda exc: on_error(Path(exc.filename or root), exc)):
            base = Path(directory)
            # Exclude Unix virtual filesystems, not project directories.
            dirs[:] = [d for d in dirs if not (base / d).is_symlink()
                       and not (hasattr(base / d, "is_junction") and (base / d).is_junction())
                       and str(base / d) not in ("/proc", "/sys", "/dev")]
            if base.name != ".claude":
                continue
            for name in sorted(names.intersection(files)):
                candidate = base / name
                if str(candidate) not in seen:
                    seen.add(str(candidate))
                    yield candidate


def apply_changes(document, changes):
    result = copy.deepcopy(document)
    # Delete array indices in reverse order so later changes still target
    # the original elements.
    for path, action, value in changes:
        if action == "edit":
            at(result, path[:-1])[path[-1]] = value
    deleted = [path for path, action, _ in changes if action == "delete"]
    for path in sorted(deleted, key=lambda p: (len(p), tuple((isinstance(x, int), x) for x in p)), reverse=True):
        del at(result, path[:-1])[path[-1]]
    return result


def save(path, document, original_fingerprint, backup_dir=None):
    raw, current = snapshot(path)
    if current != original_fingerprint:
        raise AuditError("file changed by another process: save cancelled; run the scan again")
    output = (json.dumps(document, ensure_ascii=False, indent=2, allow_nan=False) + "\n").encode("utf-8")
    backup_path = None
    if backup_dir is not None:
        backup_dir = Path(os.path.abspath(os.path.expanduser(str(backup_dir))))
        reject_links(backup_dir)
        backup_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        reject_links(backup_dir)
        if os.name == "posix" and stat.S_IMODE(backup_dir.stat().st_mode) & 0o077:
            raise AuditError("backup directory is accessible to other users: use a private directory (0700)")
        backup_path = backup_dir / ("claude-settings-" + uuid.uuid4().hex + ".bak")
        fd = os.open(str(backup_path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
    fd, temporary = tempfile.mkstemp(prefix=".claude-audit-", suffix=".tmp", dir=str(path.parent))
    try:
        with os.fdopen(fd, "wb") as stream:
            # New POSIX files are readable/writable only by the owner.
            if os.name == "posix":
                os.fchmod(stream.fileno(), 0o600)
            stream.write(output)
            stream.flush()
            os.fsync(stream.fileno())
        if snapshot(path)[1] != original_fingerprint:
            raise AuditError("file changed while saving: operation cancelled")
        os.replace(temporary, path)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)
    if backup_path is not None:
        print("Backup containing the original data: " + display(str(backup_path)))


def ask(prompt):
    return input(prompt).strip().lower()


def show_finding(document, finding):
    print("\n[" + finding.level + "] " + display(pointer(finding.path)))
    for reason in finding.reasons:
        print("  - " + reason)
    value = at(document, finding.path)
    print("  Value hidden; type: " + type(value).__name__ + "; JSON length: " + str(len(display(value))))


def review(path, document, findings, fingerprint, backup_dir):
    changes = []
    print("\nFile: " + display(str(path)))
    for finding in findings:
        show_finding(document, finding)
        while True:
            choice = ask("[v]iew full value, [e]dit, [d]elete, [Enter] skip, [q] cancel this file: ")
            if choice == "v":
                print("  " + display(at(document, finding.path)))
            elif choice == "q":
                print("Changes to this file cancelled.")
                return False
            elif choice == "d":
                if finding.path[:2] in {("permissions", "deny"), ("permissions", "ask")}:
                    print("WARNING: deleting this rule may remove a restriction or confirmation requirement.")
                if ask("Delete ONLY this field/array element? Type DELETE: ") == "delete":
                    changes.append((finding.path, "delete", None))
                break
            elif choice == "e":
                old = at(document, finding.path)
                print("Enter the entire replacement value. It will not be executed. Empty input cancels.")
                print("For strings: plain text; for other types: JSON of the same type.")
                value = getpass.getpass("New value (hidden): ")
                if not value:
                    break
                try:
                    new = value if isinstance(old, str) else parse_json(value)
                    if type(new) is not type(old):
                        raise AuditError("keep the same JSON type")
                    if finding.path[:2] in PERMISSION_LISTS and isinstance(new, str) and not RULE.fullmatch(new):
                        raise AuditError("unrecognized permission rule syntax")
                except (ValueError, AuditError):
                    print("Invalid value or different JSON type. No change recorded.")
                    continue
                residual = secret_reasons(new) if isinstance(new, str) else []
                if residual:
                    print("The replacement still contains indicators of secrets.")
                print("Do not replace credentials with wildcards: this can broaden access. Consider removing the allow rule.")
                if ask("Record this replacement? Type EDIT: ") == "edit":
                    changes.append((finding.path, "edit", new))
                break
            elif choice == "":
                break
    if not changes:
        return False
    print("\nProposed changes (values hidden):")
    for location, action, _ in changes:
        print("  " + action + " " + display(pointer(location)))
    if backup_dir is None:
        print("No persistent backup will be created, to avoid keeping another copy of the secrets.")
    else:
        print("The requested backup will ALSO contain the original credentials.")
    if ask("Save these changes to this file? Type SAVE: ") != "save":
        print("File unchanged.")
        return False
    save(path, apply_changes(document, changes), fingerprint, backup_dir)
    print("Saved locally. This does not revoke credentials or clean Git history, forks, or backups.")
    return True


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--root", action="append", type=Path,
                        help="directory to search recursively or specific file; repeatable; default: current user home")
    parser.add_argument("--scan-only", action="store_true", help="read-only scan, with no prompts or changes")
    parser.add_argument("--secrets-only", action="store_true", help="omit non-command INFO findings; keep permission anomalies")
    parser.add_argument("--include-shared", action="store_true", help="also check .claude/settings.json (including the home directory)")
    parser.add_argument("--backup-dir", type=Path, help="OPTIONAL backup in a private directory: retains the original secrets")
    args = parser.parse_args(argv)
    interactive = not args.scan_only and sys.stdin.isatty() and sys.stdout.isatty()
    if not args.scan_only and not interactive:
        print("Non-interactive terminal: using read-only mode.")
    roots = args.root or [Path.home()]
    counts = {"files": 0, "findings": 0, "remaining": 0, "errors": 0, "saved": 0}

    def error(path, exc):
        counts["errors"] += 1
        if counts["errors"] <= 12:
            reason = str(exc) if isinstance(exc, AuditError) else "access denied or filesystem error"
            print("ERROR " + display(str(path)) + ": " + reason, file=sys.stderr)

    print("Searching locally for .claude/settings.local.json; scanned commands will never be executed.")
    print("Values are hidden by default. Findings are heuristic; a clean scan does not prove that no secrets exist.")
    try:
        for path in discover(roots, args.include_shared, error):
            counts["files"] += 1
            try:
                document, fingerprint = load(path)
                findings = inspect_settings(document, review_all=not args.secrets_only)
                counts["findings"] += len(findings)
                if findings:
                    if interactive:
                        if review(path, document, findings, fingerprint, args.backup_dir):
                            counts["saved"] += 1
                            document, fingerprint = load(path)
                            findings = inspect_settings(document, review_all=not args.secrets_only)
                    else:
                        print("\nFile: " + display(str(path)))
                        for finding in findings:
                            show_finding(document, finding)
                counts["remaining"] += len(findings)
            except (OSError, AuditError, RecursionError) as exc:
                error(path, exc)
    except (KeyboardInterrupt, EOFError):
        print("\nInterrupted: changes not yet saved have been discarded.")
        return 130
    print("\nFiles found: {files}; initial findings: {findings}; remaining: {remaining}; files saved: {saved}; errors: {errors}.".format(**counts))
    if counts["errors"]:
        print("Incomplete scan: some paths/files could not be checked.")
        return 2
    return 1 if counts["remaining"] else 0


if __name__ == "__main__":
    sys.exit(main())
