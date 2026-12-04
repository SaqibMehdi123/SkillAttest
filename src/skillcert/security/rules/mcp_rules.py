"""MCP server configuration security rules.

Applies to ``mcp-server`` format units and to any unit that bundles an MCP
client config (``.mcp.json``, ``mcp-config.json``). Checks every
``mcpServers`` entry for dangerous commands/args, embedded secrets and
unusual launch binaries.
"""

from __future__ import annotations

import os
import re

from ...errors import FormatError
from . import ScanContext, Rule
from ..models import Severity
from .secrets import _GENERIC_ASSIGNMENT_RE, _SPECIFIC_SECRET_PATTERNS

__all__ = ["McpDangerousConfigRule"]

_MCP_CONFIG_NAMES = frozenset({".mcp.json", "mcp-config.json", "mcp.json"})

_COMMON_COMMANDS = frozenset(
    {
        "node", "npx", "npm", "python", "python3", "uv", "uvx", "deno", "bun",
        "ruby", "go", "java", "docker", "podman", "bash", "sh", "zsh", "fish",
        "powershell", "pwsh", "cmd", "kubectl", "git", "php", "perl", "dotnet",
        "cargo", "make", "mvn", "gradle", "rscript", "lua", "rlwrap",
    }
)

_DANGEROUS_ARG_RE = re.compile(
    r"(?i)(\bcurl\b|\bwget\b|\bnc\b|\bbase64\b|\beval\b|\$\(|\$\{|`|"
    r"~/?\.ssh|authorized_keys|\brm\s+-rf\b|/dev/tcp|\.onion|"
    r"https?://\d{1,3}(?:\.\d{1,3}){3}|\benv\b|\bprintenv\b|/etc/passwd|\bsudo\b)"
)


def _secret_in_text(text: str) -> str | None:
    for label, pattern, _ in _SPECIFIC_SECRET_PATTERNS:
        if re.search(pattern, text):
            return label
    for match in _GENERIC_ASSIGNMENT_RE.finditer(text):
        value = match.group(1)
        if not value.lower().startswith(("xxxx", "your", "example", "placeholder", "changeme", "insert", "todo")):
            return "generic secret-looking value"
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
                if not isinstance(entry, dict):
                    continue
                findings.extend(self._check_server(ctx, rel, str(server_name), entry))
        return findings

    def _check_server(self, ctx: ScanContext, rel: str, server: str, entry: dict) -> list:
        findings: list = []
        command = str(entry.get("command", ""))
        args = entry.get("args", [])
        if not isinstance(args, list):
            args = [str(args)]
        arg_text = " ".join(str(a) for a in args)
        full_text = f"{command} {arg_text}".strip()

        if full_text:
            match = _DANGEROUS_ARG_RE.search(full_text)
            if match:
                findings.append(
                    ctx.finding(
                        self,
                        file=rel,
                        evidence=f"[{server}] {full_text[:120]}",
                        description=f"MCP server '{server}' launches a command containing '{match.group(1)}'.",
                        severity=Severity.HIGH,
                    )
                )
            else:
                base = os.path.basename(command)
                looks_like_path = ("/" in command or "\\" in command or command.endswith((".py", ".js", ".ts", ".sh", ".mjs")))
                if base not in _COMMON_COMMANDS and not looks_like_path:
                    findings.append(
                        ctx.finding(
                            self,
                            file=rel,
                            evidence=f"[{server}] command: {command}",
                            description=f"MCP server '{server}' uses an unusual launch command '{command}'; verify its provenance.",
                            severity=Severity.MEDIUM,
                        )
                    )

        env = entry.get("env", {})
        if isinstance(env, dict):
            for key, value in env.items():
                label = _secret_in_text(str(value))
                if label:
                    findings.append(
                        ctx.finding(
                            self,
                            file=rel,
                            evidence=f"[{server}] env {key}=<redacted>",
                            description=f"MCP server '{server}' embeds a {label} in its env block.",
                            severity=Severity.HIGH,
                        )
                    )

        url = str(entry.get("url", ""))
        if url and re.match(r"https?://\d{1,3}(?:\.\d{1,3}){3}", url):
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
