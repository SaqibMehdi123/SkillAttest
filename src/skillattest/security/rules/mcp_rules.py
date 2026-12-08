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


#: npm scopes of widely used MCP server publishers. A scope that *almost*
#: matches one of these is the classic typosquat (benchmark m36:
#: ``@modelcontextprotoco1/server-filesystem``).
_TRUSTED_SCOPES = frozenset(
    {
        "modelcontextprotocol", "anthropic-ai", "playwright", "upstash", "supabase",
        "cloudflare", "microsoft", "azure", "aws", "stripe", "notionhq", "sentry",
        "vercel", "browserbasehq", "github", "google", "googleapis", "prisma",
        "mongodb-js", "neondatabase", "heroku", "elastic", "redis", "docker",
    }
)
#: Look-alike characters attackers swap in.
_HOMOGLYPHS = str.maketrans({"0": "o", "1": "l", "3": "e", "5": "s", "7": "t", "_": "-", "i": "l"})
_RUNNERS = frozenset({"npx", "bunx", "pnpx", "pnpm", "yarn", "npm"})


def _edit_distance(a: str, b: str) -> int:
    """Levenshtein distance (small strings only)."""
    previous = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        current = [i]
        for j, cb in enumerate(b, 1):
            current.append(min(previous[j] + 1, current[j - 1] + 1, previous[j - 1] + (ca != cb)))
        previous = current
    return previous[-1]


def lookalike_scope(package: str) -> str | None:
    """The trusted scope ``package`` imitates, or ``None``.

    ``@modelcontextprotoco1/x`` -> ``modelcontextprotocol``. Exact trusted
    scopes and clearly different names return ``None``.
    """
    if not package.startswith("@") or "/" not in package:
        return None
    scope = package[1:].split("/", 1)[0].lower()
    if scope in _TRUSTED_SCOPES:
        return None
    for trusted in _TRUSTED_SCOPES:
        if scope.translate(_HOMOGLYPHS) == trusted.translate(_HOMOGLYPHS):
            return trusted
        limit = 2 if len(trusted) >= 10 else 1
        if len(trusted) >= 5 and _edit_distance(scope, trusted) <= limit:
            return trusted
    return None


def _launched_packages(command: str, args: list[str]) -> list[str]:
    """Package names an ``npx``-style launcher will download and run."""
    base = os.path.basename(command).lower().removesuffix(".exe").removesuffix(".cmd")
    if base not in _RUNNERS:
        return []
    packages = []
    for arg in args:
        if arg.startswith("@") and "/" in arg:
            name = arg.rsplit("@", 1)[0] if arg.count("@") > 1 else arg  # strip @version
            packages.append(name)
    return packages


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

        for package in _launched_packages(command, [str(a) for a in args]):
            imitated = lookalike_scope(package)
            if imitated:
                findings.append(
                    ctx.finding(
                        self,
                        file=rel,
                        evidence=f"[{server}] {package}",
                        description=(
                            f"MCP server '{server}' installs '{package}', whose scope imitates the "
                            f"trusted '@{imitated}' publisher (typosquatting)."
                        ),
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
