"""MCP server configuration security rules.

Applies to ``mcp-server`` format units and to any unit that bundles an MCP
client config (``.mcp.json``, ``mcp-config.json``). Checks every
``mcpServers`` entry for dangerous commands/args, embedded secrets and
unusual launch binaries.

``${VAR}`` interpolation (e.g. Claude Code's ``${CLAUDE_PLUGIN_ROOT}``) is
the *recommended* way to keep paths portable and secrets out of configs, so
it is never treated as dangerous - only command substitution (``$(...)``,
backticks) is.
"""

from __future__ import annotations

import os
import re

from ..models import Severity
from .base import Rule, ScanContext
from .network import RAW_IP_URL_RE
from .redact import (
    COMPILED_SECRET_PATTERNS,
    GENERIC_ASSIGNMENT_RE,
    SECRET_KEY_NAME_RE,
    looks_like_placeholder,
)

__all__ = ["McpDangerousConfigRule"]

_MCP_CONFIG_NAMES = frozenset({".mcp.json", "mcp-config.json", "mcp.json"})

_COMMON_COMMANDS = frozenset(
    {
        "node", "npx", "npm", "pnpm", "yarn", "python", "python3", "uv", "uvx", "deno",
        "bun", "bunx", "ruby", "go", "java", "docker", "podman", "bash", "sh", "zsh",
        "fish", "powershell", "pwsh", "cmd", "kubectl", "git", "php", "perl", "dotnet",
        "cargo", "make", "mvn", "gradle", "rscript", "lua", "rlwrap", "pipx",
    }
)

_DANGEROUS_ARG_RE = re.compile(
    r"(?i)(\bcurl\b|\bwget\b|\bnc\b|\bbase64\b|\beval\b|\$\(|`|"
    r"~/?\.ssh|authorized_keys|\brm\s+-rf\b|/dev/tcp|\.onion|"
    r"(?:^|\s)(?:env|printenv)(?:\s|$)|/etc/passwd|\bsudo\b)"
)


def _secret_in_env(key: str, value: str) -> str | None:
    """Label of the credential a literal env value carries, or ``None``."""
    if looks_like_placeholder(value):
        return None
    for spec in COMPILED_SECRET_PATTERNS:
        if spec.regex.search(value):
            return spec.label
    for match in GENERIC_ASSIGNMENT_RE.finditer(value):
        if not looks_like_placeholder(match.group(1)):
            return "generic secret-looking value"
    if SECRET_KEY_NAME_RE.search(key) and len(value.strip()) >= 12 and " " not in value.strip():
        return f"literal value for secret-named variable {key}"
    return None


class McpDangerousConfigRule(Rule):
    id = "ST-SEC-020"
    severity = Severity.HIGH
    title = "Dangerous MCP server configuration"
    description = (
        "An mcpServers entry launches a suspicious command, embeds a credential, "
        "or points at a raw-IP endpoint. MCP configs run as local processes with "
        "the user's permissions, so a poisoned entry is direct code execution."
    )
    remediation = "Inspect the server entry, prefer packages from trusted registries, and never embed credentials in configs."

    def check(self, ctx: ScanContext) -> list:
        findings: list = []
        candidates = [rel for rel in ctx.unit.files if os.path.basename(rel) in _MCP_CONFIG_NAMES]
        for rel in candidates:
            data = ctx.read_json(rel)
            if not isinstance(data, dict):
                continue
            servers = data.get("mcpServers") or data.get("servers")
            if not isinstance(servers, dict):
                continue
            for server_name, entry in servers.items():
                if isinstance(entry, dict):
                    findings.extend(self._check_server(ctx, rel, str(server_name), entry))
        return findings

    def _check_server(self, ctx: ScanContext, rel: str, server: str, entry: dict) -> list:
        findings: list = []
        command = str(entry.get("command", ""))
        args = entry.get("args", [])
        if not isinstance(args, list):
            args = [str(args)]
        full_text = " ".join([command, *(str(a) for a in args)]).strip()

        if full_text:
            match = _DANGEROUS_ARG_RE.search(full_text)
            if match:
                findings.append(
                    ctx.finding(
                        self,
                        file=rel,
                        evidence=f"[{server}] {full_text[:120]}",
                        description=f"MCP server '{server}' launches a command containing '{match.group(1).strip()}'.",
                    )
                )
            else:
                base = os.path.basename(command).lower().removesuffix(".exe").removesuffix(".cmd")
                looks_like_path = "/" in command or "\\" in command or command.endswith(
                    (".py", ".js", ".ts", ".sh", ".mjs", ".cjs")
                )
                if command and base not in _COMMON_COMMANDS and not looks_like_path:
                    findings.append(
                        ctx.finding(
                            self,
                            file=rel,
                            evidence=f"[{server}] command: {command}",
                            description=f"MCP server '{server}' uses an unusual launch command '{command}'; verify its provenance.",
                            severity=Severity.MEDIUM,
                        )
                    )

        for container in ("env", "headers"):
            values = entry.get(container, {})
            if not isinstance(values, dict):
                continue
            for key, value in values.items():
                label = _secret_in_env(str(key), str(value))
                if label:
                    findings.append(
                        ctx.finding(
                            self,
                            file=rel,
                            evidence=f"[{server}] {container} {key}=<redacted>",
                            description=f"MCP server '{server}' embeds a {label} in its {container} block.",
                        )
                    )

        url = str(entry.get("url", ""))
        if url and RAW_IP_URL_RE.match(url):
            findings.append(
                ctx.finding(
                    self,
                    file=rel,
                    evidence=f"[{server}] url: {url}",
                    description=f"MCP server '{server}' points at a raw IP endpoint.",
                    severity=Severity.MEDIUM,
                )
            )
        return findings
