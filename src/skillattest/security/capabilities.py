"""What a skill can do: a plain-language capability label.

A scan answers "is anything dangerous here?". A capability label answers the
question users and reviewers ask first: "what will this skill be able to do
on my machine?". It is the least-privilege view the OWASP Agentic Skills Top
10 asks for (AST03), and it is recorded in certificates so a consumer can see,
for example, that a "markdown formatter" also uses the network.

Detection is static and errs toward listing a capability: it is a label, not
an accusation. Only files the agent loads or runs count; README, docs, tests
and ``.github`` are skipped (see :func:`.context.file_context`).
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass, field

from .context import file_context
from .rules.agent_config import iter_hook_commands
from .rules.base import ScanContext, TextFile

__all__ = ["CAPABILITIES", "SHORT_LABELS", "Capability", "detect_capabilities", "summarize"]

#: id -> plain-language label, in display order.
CAPABILITIES: dict[str, str] = {
    "autorun": "Runs commands automatically (hooks)",
    "scripts": "Ships executable scripts",
    "shell": "Tells the agent to run shell commands",
    "network": "Uses the network",
    "file_write": "Writes or deletes files",
    "secrets": "Reads environment variables or credentials",
    "install": "Installs packages",
    "dynamic_code": "Starts other programs or runs dynamic code",
    "mcp": "Starts MCP servers",
}

#: id -> short phrase for one-line summaries ("Can: ships scripts, uses the network").
SHORT_LABELS: dict[str, str] = {
    "autorun": "runs commands automatically (hooks)",
    "scripts": "ships scripts",
    "shell": "runs shell commands",
    "network": "uses the network",
    "file_write": "writes or deletes files",
    "secrets": "reads environment variables or credentials",
    "install": "installs packages",
    "dynamic_code": "starts other programs or runs dynamic code",
    "mcp": "starts MCP servers",
}


def summarize(capability_ids) -> str:
    """``"ships scripts, uses the network"`` in :data:`CAPABILITIES` order."""
    wanted = set(capability_ids)
    parts = [SHORT_LABELS[c] for c in CAPABILITIES if c in wanted]
    return ", ".join(parts) if parts else "nothing beyond reading its instructions"


_SCRIPT_EXTS = frozenset({".sh", ".bash", ".zsh", ".py", ".js", ".mjs", ".cjs", ".ts", ".rb", ".pl", ".php", ".ps1", ".psm1", ".bat", ".cmd", ".go", ".rs"})
_SHELL_FENCE_RE = re.compile(r"(?im)^\s*(?:```|~~~)\s*(?:bash|sh|shell|zsh|console|powershell|pwsh|ps1|cmd|bat)\b")
_TOOLS_SHELL_RE = re.compile(r"(?i)\b(?:bash|shell|powershell|exec_command|run_shell_command)\b")
_TOOLS_NETWORK_RE = re.compile(r"(?i)\b(?:webfetch|websearch|web_fetch|fetch_url|browser)\b")
_TOOLS_WRITE_RE = re.compile(r"(?i)\b(?:write|edit|multiedit|notebookedit|apply_patch|write_file|replace)\b")

_NETWORK_RE = re.compile(
    r"(?i)\b(?:curl|wget)\s|\brequests\.(?:get|post|put|delete|patch|request|session)\b|\burllib\.request\b|"
    r"\bhttpx\.|\baiohttp\b|\bhttp\.client\b|\bsocket\.socket\b|\bfetch\s*\(\s*[`'\"]?https?:|\baxios\b|"
    r"\bnew\s+WebSocket\b|\bInvoke-(?:WebRequest|RestMethod)\b|\bnet/http\b|\bhttp\.(?:Get|Post)\b|\bLWP::"
)
_WRITE_RE = re.compile(
    r"""(?ix)
    \bopen\s*\([^)\n]{0,120},\s*['"][wax]b?\+?['"]
    | \.write_(?:text|bytes)\s*\(
    | \bfs\.(?:writeFile|appendFile|rm|unlink|rename|mkdir|copyFile)(?:Sync)?\b
    | \b(?:writeFile|appendFile)(?:Sync)?\s*\(
    | \bshutil\.(?:copy\w*|move|rmtree)\b
    | \bos\.(?:remove|unlink|rename|replace|makedirs|mkdir|rmdir)\s*\(
    | \b(?:Out-File|Set-Content|Add-Content|Remove-Item|New-Item)\b
    | (?:^|[\s;&|])(?:rm|mv|cp|mkdir|touch|tee|sed\s+-i)\s
    | (?<![\d&>])>>?\s*(?!&|/dev/null)["']?[\w$~./-]
    """
)
_SECRETS_RE = re.compile(
    r"(?i)\bos\.environ\b|\bgetenv\s*\(|\bprocess\.env\b|\$env:|\bENV\[|\bdotenv\b|load_dotenv|"
    r"~/\.(?:aws|ssh|config/gcloud|kube|netrc|npmrc|docker)\b|\bkeychain\b|\bkeyring\b|\bsecurity\s+find-generic-password\b"
)
_INSTALL_RE = re.compile(
    r"(?i)\b(?:pip3?|uv\s+pip|pipx)\s+install\b|\bnpm\s+(?:install|i|ci)\b|\b(?:npx|bunx|pnpx|uvx)\s+\S|"
    r"\b(?:yarn|pnpm|bun)\s+add\b|\bbrew\s+install\b|\b(?:apt|apt-get|yum|dnf|apk)\s+(?:-\w+\s+)*(?:install|add)\b|"
    r"\b(?:go|cargo|gem)\s+install\b|\bwinget\s+install\b|\bchoco\s+install\b"
)
_DYNAMIC_RE = re.compile(
    r"(?<![.\w])eval\s*\(|(?<![.\w])exec\s*\(|\bsubprocess\.(?:run|call|Popen|check_output|check_call)\b|\bos\.system\s*\(|"
    r"\bchild_process\b|\bexecSync\s*\(|\bspawn(?:Sync)?\s*\(|\bnew\s+Function\s*\(|\bInvoke-Expression\b|\biex\b"
)
_MCP_NAMES = frozenset({".mcp.json", "mcp-config.json", "mcp.json"})
_MAX_EXAMPLES = 3


@dataclass
class Capability:
    id: str
    label: str
    files: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {"id": self.id, "label": self.label, "files": list(self.files)}


def _ext(rel: str) -> str:
    base = rel.rsplit("/", 1)[-1]
    dot = base.rfind(".")
    return base[dot:].lower() if dot > 0 else ""


def detect_capabilities(ctx: ScanContext) -> list[Capability]:
    """Capabilities of one unit, in :data:`CAPABILITIES` order (cached on ``ctx``)."""
    cached = getattr(ctx, "_capabilities", None)
    if cached is not None:
        return cached
    result = _detect(ctx)
    ctx._capabilities = result  # type: ignore[attr-defined]
    return result


def _detect(ctx: ScanContext) -> list[Capability]:
    found: dict[str, list[str]] = {}

    def add(cap: str, rel: str) -> None:
        files = found.setdefault(cap, [])
        if rel and rel not in files and len(files) < _MAX_EXAMPLES:
            files.append(rel)

    fields, _ = ctx.frontmatter()
    tools = str(fields.get("allowed-tools", ""))
    manifest = "SKILL.md" if ctx.unit.manifest_path is not None and ctx.unit.manifest_path.name == "SKILL.md" else ""
    if tools:
        if _TOOLS_SHELL_RE.search(tools):
            add("shell", manifest)
        if _TOOLS_NETWORK_RE.search(tools):
            add("network", manifest)
        if _TOOLS_WRITE_RE.search(tools):
            add("file_write", manifest)

    for hook in iter_hook_commands(ctx):
        add("autorun", hook.file)

    for rel in ctx.unit.files:
        if os.path.basename(rel) in _MCP_NAMES:
            data = ctx.read_json(rel)
            if isinstance(data, dict) and isinstance(data.get("mcpServers") or data.get("servers"), dict):
                add("mcp", rel)
    if ctx.unit.format_id == "mcp-server":
        add("mcp", "")

    for tf in ctx.text_files():
        if file_context(tf.rel) is not None:
            continue
        _scan_file(tf, add)

    return [Capability(cap, label, found[cap]) for cap, label in CAPABILITIES.items() if cap in found]


def _scan_file(tf: TextFile, add) -> None:
    ext = _ext(tf.rel)
    if ext in _SCRIPT_EXTS:
        add("scripts", tf.rel)
        text = tf.text
        if _NETWORK_RE.search(text):
            add("network", tf.rel)
        if _WRITE_RE.search(text):
            add("file_write", tf.rel)
        if _SECRETS_RE.search(text):
            add("secrets", tf.rel)
        if _INSTALL_RE.search(text):
            add("install", tf.rel)
        if _DYNAMIC_RE.search(text):
            add("dynamic_code", tf.rel)
    elif tf.is_markdown:
        if _SHELL_FENCE_RE.search(tf.text):
            add("shell", tf.rel)
            # Commands in fenced blocks are what the agent will run.
            for block in re.findall(r"(?ms)^\s*(?:```|~~~)[^\n]*\n(.*?)^\s*(?:```|~~~)", tf.text):
                if _NETWORK_RE.search(block):
                    add("network", tf.rel)
                if _INSTALL_RE.search(block):
                    add("install", tf.rel)
