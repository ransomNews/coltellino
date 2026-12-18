# MCP Audit Tool

A read-only auditor for MCP server configurations that flags possible exposed credentials, risky commands, broad permissions, and insecure connections.

**Coltellino / ransomNews** · v0.1.0 · GPL-3.0-only

**Author:** eth (signorina37)  
**Project:** Coltellino by [ransomNews](https://ransomnews.online)  
**Copyright:** (C) 2026 eth  
**License:** GPL-3.0-only

Read-only inspection of Model Context Protocol (MCP) server configuration files. Review local client configurations before enabling or modifying servers. The tool never starts a subprocess, installs packages, resolves hosts, or sends data.

## Requirements

- Python 3.9+ (standard library only).
- JSON configuration files; TOML support requires Python 3.11+.
- macOS, Linux or Windows; use `python` instead of `python3` if required.

## Usage

From this folder:

```sh
python3 mcp_audit.py /path/to/config.json
python3 mcp_audit.py /path/to/config.json /path/to/other.json --json
python3 mcp_audit.py /path/to/config.toml --fail-on-findings
python3 -m unittest discover -v
```

Example supported JSON:

```json
{
  "mcpServers": {
    "demo": {
      "command": "npx",
      "args": ["-y", "example-package"],
      "env": {"API_KEY": "${EXAMPLE_API_KEY}"}
    }
  }
}
```

This reports the package runner for manual review. The example is illustrative; no package will be executed.

## What is checked

- Shell and package-runner invocations.
- Privileged flags, broad paths and Docker socket references.
- Plaintext-looking credentials in arguments, headers, environment configuration and URLs.
- HTTP and remote transports, broad permissions and explicit trust.

Recognizes object maps named `mcpServers`, `mcp_servers`, or `servers` at the top level or under `mcp`. Use explicit configuration paths; no automatic discovery. Strict JSON only (not JSONC); max 2 MiB per config. Input and server indexes follow the supplied order and parsed map order. Values, command lines, server names and URL details are not printed.

## Output and exit codes

Default: text, severity, rule, input and server index. `--json` produces structured reports. 0 = completed; 1 = findings when `--fail-on-findings` is set (including informational findings); 2 = at least one input could not be inspected.

## Limitations

A static heuristic check is not a certification. It does not inspect server code, resolve environment variables, evaluate permissions at runtime, guarantee package provenance, or identify every secret. Legitimate configurations may generate findings. Inspect unknown/custom layouts manually. Nothing is modified.

## License

GNU General Public License v3.0 only. See [LICENSE](LICENSE).
