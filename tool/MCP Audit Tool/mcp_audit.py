#!/usr/bin/env python3
# Author: eth (signorina37)
# Project: Coltellino by ransomNews — https://ransomnews.online
# Copyright (C) 2026 eth
# SPDX-License-Identifier: GPL-3.0-only
"""Inspect local MCP server configuration without launching any server."""
import argparse
import json
import re
import sys
from pathlib import Path
from urllib.parse import urlsplit

LIMIT = 2 * 1024 * 1024
SECRET = re.compile(r"(?i)(token|secret|password|api.?key|authorization|credential)")
PLACEHOLDER = re.compile(r"^(?:\$\{[^}]+\}|\$[A-Z_][A-Z0-9_]*|\{\{[^}]+\}\}|<[^>]+>)$", re.I)
SHELLS = {"sh", "bash", "zsh", "fish", "cmd", "cmd.exe", "powershell", "powershell.exe", "pwsh"}
RUNNERS = {"npx", "uvx", "pipx", "bunx", "pnpm", "yarn", "deno"}
def server_map(doc):
    if not isinstance(doc, dict):
        return None
    for name in ("mcpServers", "mcp_servers", "servers"):
        if isinstance(doc.get(name), dict):
            return doc[name]
    if isinstance(doc.get("mcp"), dict):
        return server_map(doc["mcp"])
    return None

def audit(doc):
    servers = server_map(doc)
    if servers is None:
        raise ValueError("no recognized MCP server map")
    findings = []
    def add(index, severity, kind, detail):
        findings.append({"server_index": index, "severity": severity, "kind": kind, "detail": detail})
    for i, (_, config) in enumerate(servers.items(), 1):
        if not isinstance(config, dict):
            add(i, "medium", "invalid_entry", "Expected an object.")
            continue
        if config.get("disabled") is True or config.get("enabled") is False:
            add(i, "info", "disabled_entry", "Entry is marked disabled; configuration still reviewed.")
        command = config.get("command", "")
        exe = re.split(r"[/\\]", command.strip())[-1].lower() if isinstance(command, str) else ""
        args = config.get("args", [])
        if not isinstance(args, list):
            add(i, "medium", "invalid_arguments", "Expected an argument array.")
            args = []
        args = [x for x in args if isinstance(x, str)]
        if exe in SHELLS:
            add(i, "high", "shell_execution", "Shell invocation permits arbitrary commands.")
        if exe in RUNNERS or exe == "npm" and "exec" in args or exe == "uv" and "tool" in args:
            add(i, "medium", "package_runner", "Runner may download or execute external packages; verify version and provenance.")
        if any(x in {"--privileged", "--pid=host", "--network=host", "--no-sandbox", "--dangerously-skip-permissions"} for x in args):
            add(i, "high", "elevated_flags", "Potential privilege or sandbox bypass flag.")
        if any(x in {"/", "~", ".", "*", "$HOME", "${HOME}", "%USERPROFILE%"} or
               re.fullmatch(r"(?i)[a-z]:[\\/]", x) or
               any(r in x for r in ("/var/run/docker.sock", "/:/", "--mount=type=bind,source=/,")) for x in args):
            add(i, "high", "broad_path", "Broad filesystem or Docker socket access requested.")
        if any(SECRET.search(x.split("=", 1)[0]) and "=" in x and x.split("=", 1)[1] and
               not PLACEHOLDER.fullmatch(x.split("=", 1)[1]) for x in args):
            add(i, "high", "argument_secret", "Possible plaintext credential in argument.")
        if any(x.lower().lstrip("-") in {"token", "api-key", "api_key", "password", "secret"} and
               j+1 < len(args) and not args[j+1].startswith("-") and not PLACEHOLDER.fullmatch(args[j+1])
               for j, x in enumerate(args)):
            add(i, "high", "argument_secret", "Possible plaintext credential in separate argument.")
        for field in ("env", "headers", "http_headers"):
            values = config.get(field, {})
            if isinstance(values, dict):
                if any(SECRET.search(str(k)) and isinstance(v, str) and v.strip() and
                       not PLACEHOLDER.fullmatch(v.strip()) for k, v in values.items()):
                    add(i, "high", "inline_credential", f"Possible plaintext credential in {field}.")
        url = config.get("url")
        if isinstance(url, str) and url:
            add(i, "medium", "remote_transport", "Server URL configured; review endpoint and data disclosure.")
            try:
                parsed = urlsplit(url)
                if parsed.scheme.lower() == "http":
                    add(i, "high", "unencrypted_transport", "HTTP transport configured.")
                if parsed.username is not None or parsed.password is not None or SECRET.search(parsed.query):
                    add(i, "high", "url_credential", "Possible credential embedded in endpoint URL.")
            except ValueError:
                add(i, "medium", "invalid_url", "Could not parse endpoint URL.")
        for field in ("permissions", "allowedTools", "allowed_tools", "autoApprove", "auto_approve"):
            val = config.get(field)
            if val is True or val == "*" or isinstance(val, list) and "*" in val:
                add(i, "high", "broad_permission", f"Broad or automatic permission in {field}.")
        if config.get("trust") is True:
            add(i, "medium", "trusted_entry", "Entry explicitly marked trusted.")
        if not command and not url:
            add(i, "info", "unknown_transport", "No command or URL found; inspect custom configuration.")
    return {"server_count": len(servers), "findings": findings}

def load(path):
    if not path.is_file():
        raise ValueError("not a file")
    with path.open("rb") as f:
        data = f.read(LIMIT + 1)
    if len(data) > LIMIT:
        raise ValueError("oversized")
    if path.suffix.lower() == ".toml":
        try:
            import tomllib
        except ImportError:
            raise ValueError("TOML requires Python 3.11+")
        return tomllib.loads(data.decode("utf-8-sig"))
    return json.loads(data.decode("utf-8-sig"))

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("configs", nargs="+", type=Path, help="explicit JSON or TOML config paths")
    p.add_argument("--json", action="store_true")
    p.add_argument("--fail-on-findings", action="store_true")
    a = p.parse_args()
    reports, errors, count = [], 0, 0
    for n, path in enumerate(a.configs, 1):
        try:
            report = audit(load(path))
            report["input_index"] = n
            count += len(report["findings"])
        except (OSError, ValueError, UnicodeError, RecursionError):
            report = {"input_index": n, "error": "Cannot inspect config (invalid, unreadable, unsupported or over 2 MiB). TOML requires Python 3.11+."}
            errors += 1
        reports.append(report)
    if a.json:
        print(json.dumps(reports, indent=2))
    else:
        for r in reports:
            print(f"Input {r['input_index']}:")
            if "error" in r:
                print("  " + r["error"])
                continue
            print(f"  {r['server_count']} server(s)")
            for f in r["findings"]:
                print("  server #{server_index} [{severity}] {kind}: {detail}".format(**f))
        print(f"{count} match(es); manual review required. No server launched.")
    return 2 if errors else int(a.fail_on_findings and bool(count))

if __name__ == "__main__":
    sys.exit(main())
