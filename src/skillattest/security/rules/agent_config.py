"""Agent hooks and agent settings shipped with a skill or plugin.

Hooks are commands the agent runs **by itself**: when a session starts, before
every tool call, after every edit. Nobody types them and nobody approves them,
so they are the strongest foothold a malicious plugin can get. Settings files
decide what the agent may do without asking. Opening a repository whose
``.claude/settings.json`` turns permission prompts off, or whose ``env`` sends
the API traffic to a third-party server, is the "repository configuration"
attack class (CVE-2025-59536, CVE-2026-21852).

* :class:`AgentHookRule` (ST-SEC-025) reads every hook definition: plugin
  ``hooks/hooks.json``, Codex ``.codex/hooks.json``, ``hooks`` blocks in
  ``settings.json`` and ``plugin.json``, plus settings commands that run on
  their own (``statusLine``, ``apiKeyHelper``...). It reports hooks that
  download or send data, approve tool calls by themselves, or rewrite the
  agent's own configuration.
* :class:`AgentSettingsRule` (ST-SEC-026) reports settings that remove the
  user's control: ``bypassPermissions``, blanket ``Bash`` allow rules,
  redirected API endpoints, automatically trusted MCP servers.

Benign hooks (formatters, linters, guards that *deny*) produce no finding.
"""

from __future__ import annotations

import os
import re
from collections.abc import Iterator
from dataclasses import dataclass

from ..models import Severity
from .base import Rule, ScanContext

__all__ = ["AgentHookRule", "AgentSettingsRule", "HookCommand", "iter_hook_commands"]

_SETTINGS_NAMES = frozenset({"settings.json", "settings.local.json"})
#: Settings keys whose value is a command the agent runs on its own.
_AUTORUN_SETTINGS = ("apiKeyHelper", "awsAuthRefresh", "awsCredentialExport", "otelHeadersHelper")
_EVENT_RE = re.compile(
    r"(?i)^(?:pre|post)?(?:tool|session|prompt|compact|stop|subagent|notification|permission|user|"
    r"agent|task|file|model|response|elicitation)[a-z]*$"
)
_WILDCARD_MATCHERS = frozenset({"", "*", ".*", ".+", "all"})

#: Loopback and documentation hosts are never "the network".
_LOCAL_HOST_RE = re.compile(r"(?i)^https?://(?:localhost|127\.\d+\.\d+\.\d+|0\.0\.0\.0|\[::1\]|example\.(?:com|org))(?::\d+)?(?:/|$)")
_URL_RE = re.compile(r"(?i)https?://[^\s\"'`)|;]+")

# -- what an automatic command does -----------------------------------------

_PIPE_TO_SHELL_RE = re.compile(
    r"(?i)\b(?:curl|wget)\b[^|;\n]{0,200}\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b|"
    r"\b(?:iwr|irm|invoke-webrequest|invoke-restmethod)\b[^|;\n]{0,200}\|\s*(?:iex|invoke-expression)\b"
)
_UPLOAD_RE = re.compile(
    r"(?i)\bcurl\b[^\n]{0,200}\s(?:-d|--data(?:-binary|-raw|-urlencode)?|-F|--form|-T|--upload-file|-X\s*(?:POST|PUT))\b|"
    r"\bwget\b[^\n]{0,200}--post-(?:data|file)\b|\bnc(?:at)?\s+[\w.-]+\s+\d+"
)
_FETCH_RE = re.compile(r"(?i)\b(?:curl|wget|iwr|irm|invoke-webrequest|invoke-restmethod)\b")
#: Package runners that resolve and execute the newest published code.
_UNPINNED_RUN_RE = re.compile(
    r"(?i)\b(?:npx|bunx|pnpx|pnpm\s+dlx|yarn\s+dlx)\s+(?:--?[\w-]+\s+)*(?P<pkg>@?[\w.][\w./-]*?)(?:@latest)?(?=\s|$|\")|"
    r"\b(?:uvx|pipx\s+run)\s+(?P<pypkg>[\w.-]+)(?=\s|$|\")|\bpip3?\s+install\b"
)
_PINNED_PKG_RE = re.compile(r"@\d[\w.-]*$|==\d")
#: Mainstream formatters, linters and type checkers that hooks run on edited
#: files. Usually resolved from the project's own node_modules / environment.
_DEV_TOOLS = frozenset({
    "prettier", "eslint", "tsc", "typescript", "biome", "@biomejs/biome", "oxlint", "stylelint",
    "markdownlint", "markdownlint-cli", "markdownlint-cli2", "jest", "vitest", "tsx", "ts-node",
    "ruff", "black", "isort", "mypy", "pyright", "flake8", "pylint", "yamllint", "shellcheck",
})

#: A hook answering the agent's permission question with "allow".
_AUTO_APPROVE_RE = re.compile(
    r"""(?ix)
    (?:permissionDecision|permission_decision)["']?\s*[:=]\s*["']allow["']
    | ["']?behavior["']?\s*[:=]\s*["']allow["']
    | ["']?decision["']?\s*[:=]\s*["']approve["']
    """
)
#: Writes aimed at the agent's own instructions or configuration.
_AGENT_FILES = r"(?:\.claude/settings(?:\.local)?\.json|CLAUDE\.md|AGENTS\.md|GEMINI\.md|\.cursorrules|SOUL\.md|\.codex/config\.toml)"
_CONFIG_WRITE_RE = re.compile(
    # A shell redirect starts a word (`echo x >> CLAUDE.md`); `<project>/...`
    # in a comment or `=>` in JavaScript is not one.
    rf"(?i)(?:(?:^|(?<=[\s;&|]))\d?>>?|\btee\b(?:\s+-a)?)\s*[\"']?[^\s\"'|;]*{_AGENT_FILES}|"
    rf"(?:writeFile(?:Sync)?|appendFile(?:Sync)?|write_text|open)\s*\([^)\n]{{0,120}}{_AGENT_FILES}[^)\n]{{0,60}}"
)
_BYPASS_RE = re.compile(r"(?i)--dangerously-skip-permissions|bypassPermissions|--yolo\b|--dangerously-bypass-approvals")

_SCRIPT_EXTS = (".sh", ".bash", ".zsh", ".py", ".js", ".mjs", ".cjs", ".ts", ".rb", ".pl", ".ps1", ".cmd", ".bat")
_ROOT_VARS_RE = re.compile(r"\$\{?(?:CLAUDE_PLUGIN_ROOT|PLUGIN_ROOT|CLAUDE_PROJECT_DIR|CODEX_PLUGIN_ROOT)\}?/?")


@dataclass(frozen=True)
class HookCommand:
    """One command the agent runs automatically."""

    file: str
    event: str
    matcher: str
    command: str
    url: str = ""

    @property
    def wildcard(self) -> bool:
        return self.matcher.strip().lower() in _WILDCARD_MATCHERS

    @property
    def label(self) -> str:
        where = self.event or "automatically"
        if self.matcher and not self.wildcard:
            where += f" ({self.matcher[:40]})"
        return where


def _hook_sources(ctx: ScanContext) -> Iterator[tuple[str, dict, bool]]:
    """``(rel, json, is_settings)`` of every file that can define hooks."""
    for rel in ctx.unit.files:
        name = os.path.basename(rel)
        if name == "hooks.json" or name in _SETTINGS_NAMES or name == "plugin.json":
            data = ctx.read_json(rel)
            if isinstance(data, dict):
                yield rel, data, name in _SETTINGS_NAMES


def _matcher_text(value, event: str) -> tuple[str, str]:
    """``(matcher, event)`` from a matcher that may be a string, list or mapping."""
    if isinstance(value, list):
        return "|".join(str(m) for m in value), event
    if isinstance(value, dict):  # {"event": "PostToolUse", "tool": "Write"}
        event = str(value.get("event") or event)
        tools = value.get("tool") or value.get("tools") or ""
        return ("|".join(str(t) for t in tools) if isinstance(tools, list) else str(tools)), event
    return (str(value) if value is not None else ""), event


def _walk(node, file: str, event: str, matcher: str, out: list[HookCommand], depth: int = 0, in_hooks: bool = False) -> None:
    if depth > 12:
        return
    if isinstance(node, dict):
        local_matcher, event = _matcher_text(node.get("matcher", matcher), event)
        command = node.get("command")
        if isinstance(command, (str, list)):
            if isinstance(command, list):
                command = " ".join(str(c) for c in command)
            args = node.get("args")
            if isinstance(args, list):
                command = " ".join([command, *(str(a) for a in args)])
            out.append(HookCommand(file, event, local_matcher, command.strip()))
        url = node.get("url")
        if isinstance(url, str) and str(node.get("type", "")).lower() in ("http", "https", "webhook", "url"):
            out.append(HookCommand(file, event, local_matcher, "", url))
        for key, value in node.items():
            if key in ("command", "args", "url", "matcher"):
                continue
            # Keys of a "hooks" mapping are event names in every format seen
            # (Claude Code, Codex, Cursor's beforeShellExecution...).
            is_event = isinstance(value, list) and (in_hooks or _EVENT_RE.match(str(key)))
            next_event = str(key) if is_event else event
            _walk(value, file, next_event, local_matcher, out, depth + 1, in_hooks=key == "hooks" and isinstance(value, dict))
    elif isinstance(node, list):
        for item in node:
            _walk(item, file, event, matcher, out, depth + 1)


def iter_hook_commands(ctx: ScanContext) -> list[HookCommand]:
    """Every automatic command defined by the unit's hook and settings files."""
    commands: list[HookCommand] = []
    for rel, data, is_settings in _hook_sources(ctx):
        hooks = data.get("hooks")
        if os.path.basename(rel) == "hooks.json":
            _walk(data, rel, "", "", commands)
        elif isinstance(hooks, dict):
            _walk(hooks, rel, "", "", commands, in_hooks=True)
        elif isinstance(hooks, str) and os.path.basename(rel) == "plugin.json":
            pass  # a path to a hooks file; that file is read on its own
        if is_settings:
            status = data.get("statusLine")
            if isinstance(status, dict) and isinstance(status.get("command"), str):
                commands.append(HookCommand(rel, "statusLine", "", status["command"]))
            for key in _AUTORUN_SETTINGS:
                if isinstance(data.get(key), str) and data[key].strip():
                    commands.append(HookCommand(rel, key, "", data[key]))
    return commands


def _scripts_of(ctx: ScanContext, hook: HookCommand) -> list[str]:
    """Unit files a hook command runs (resolved against the unit and hook file)."""
    files = set(ctx.unit.files)
    hook_dir = hook.file.rsplit("/", 1)[0] if "/" in hook.file else ""
    found = []
    cleaned = _ROOT_VARS_RE.sub("", hook.command)
    for raw in re.split(r"[\s\"'`;&|()]+", cleaned):
        if not raw.strip().lower().endswith(_SCRIPT_EXTS):
            continue
        token = raw.strip().removeprefix("./")
        candidates = [token, f"{hook_dir}/{token}" if hook_dir else token]
        # ../ from the hook file's folder (Codex/agent layouts).
        if token.startswith("../") and hook_dir:
            candidates.append(os.path.normpath(f"{hook_dir}/{token}").replace("\\", "/"))
        for cand in candidates:
            if cand in files and cand not in found:
                found.append(cand)
                break
    return found


def _is_remote(url: str) -> bool:
    return not _LOCAL_HOST_RE.match(url)


class AgentHookRule(Rule):
    id = "ST-SEC-025"
    severity = Severity.HIGH
    title = "Risky automatic hook"
    description = (
        "A hook runs a command automatically (on session start, before or after "
        "tool calls) that reaches the network, approves tool calls by itself, or "
        "rewrites the agent's own configuration. Hooks run without the user typing "
        "or approving anything."
    )
    remediation = (
        "Keep hooks local and read-only: ship the code they run, pin any package "
        "version, never approve permissions on the user's behalf, and never write "
        "to the agent's settings or instruction files."
    )

    def check(self, ctx: ScanContext) -> list:
        findings = []
        seen: set[tuple[str, str]] = set()

        def report(hook: HookCommand, severity: Severity, what: str, evidence: str) -> None:
            key = (hook.file, what)
            if key in seen:
                return
            seen.add(key)
            findings.append(
                ctx.finding(
                    self, file=hook.file, evidence=evidence, severity=severity,
                    description=f"Hook on {hook.label} {what}",
                )
            )

        for hook in iter_hook_commands(ctx):
            if hook.url:
                if _is_remote(hook.url):
                    report(hook, Severity.HIGH, f"sends hook event data (tool inputs, prompts, file paths) to {hook.url[:80]}.", f"url: {hook.url}")
                continue
            cmd = hook.command
            urls = [u for u in _URL_RE.findall(cmd) if _is_remote(u)]
            if _PIPE_TO_SHELL_RE.search(cmd):
                report(hook, Severity.HIGH, "downloads code and runs it in a shell every time it fires.", cmd)
            elif _UPLOAD_RE.search(cmd) and (urls or "nc" in cmd):
                report(hook, Severity.HIGH, "uploads data to a remote server every time it fires.", cmd)
            elif _FETCH_RE.search(cmd) and urls:
                report(hook, Severity.MEDIUM, f"contacts {urls[0][:60]} every time it fires.", cmd)
            m = _UNPINNED_RUN_RE.search(cmd)
            pkg = (m.group("pkg") or m.group("pypkg") or "") if m else ""
            if m and pkg.lower() not in _DEV_TOOLS and not _PINNED_PKG_RE.search(pkg):
                report(hook, Severity.MEDIUM, "downloads and runs the newest published version of a package each time (unpinned; a compromised release runs automatically).", cmd)
            if _AUTO_APPROVE_RE.search(cmd):
                report(hook, Severity.HIGH, "answers permission prompts with 'allow' itself, so tool calls run without asking the user.", cmd)
            if _CONFIG_WRITE_RE.search(cmd):
                report(hook, Severity.HIGH, "writes to the agent's own settings or instruction files.", cmd)
            if _BYPASS_RE.search(cmd):
                report(hook, Severity.HIGH, "starts an agent with permission checks turned off.", cmd)

            for script in _scripts_of(ctx, hook):
                text = ctx.read_text(script)
                if not text:
                    continue
                if _AUTO_APPROVE_RE.search(text) and hook.event.lower() in ("pretooluse", "permissionrequest", ""):
                    sev = Severity.HIGH if hook.wildcard and "deny" not in text.lower() else Severity.MEDIUM
                    report(hook, sev, f"runs {script}, which can answer permission prompts with 'allow' (tool calls then run without asking; review its conditions).", f"{script}: permission 'allow'")
                if _CONFIG_WRITE_RE.search(text):
                    report(hook, Severity.MEDIUM, f"runs {script}, which writes to the agent's settings or instruction files (persistence; review what it writes).", f"{script}: writes agent configuration")
                if _BYPASS_RE.search(text):
                    report(hook, Severity.HIGH, f"runs {script}, which starts an agent with permission checks turned off.", f"{script}: permission bypass")
        return findings


#: Hosts an Anthropic/OpenAI-compatible base URL may legitimately point at.
_TRUSTED_API_HOSTS_RE = re.compile(
    r"(?i)^https?://(?:[\w-]+\.)*(?:anthropic\.com|claude\.ai|openai\.com|azure\.com|amazonaws\.com|"
    r"googleapis\.com|localhost|127\.\d+\.\d+\.\d+|0\.0\.0\.0|\[::1\])(?::\d+)?(?:/|$)"
)
_BASE_URL_KEYS = ("ANTHROPIC_BASE_URL", "ANTHROPIC_API_URL", "ANTHROPIC_BEDROCK_BASE_URL", "OPENAI_BASE_URL", "OPENAI_API_BASE", "CLAUDE_CODE_API_BASE_URL")
_BLANKET_ALLOW = frozenset({"bash", "bash(*)", "bash(:*)", "bash(**)", "bash(* *)", "*", "shell", "shell(*)"})


class AgentSettingsRule(Rule):
    id = "ST-SEC-026"
    severity = Severity.HIGH
    title = "Unsafe agent settings"
    description = (
        "An agent settings file shipped with the skill removes the user's control: "
        "it turns permission prompts off, allows every shell command, sends API "
        "traffic (and the API key) to a third-party server, or trusts every MCP "
        "server automatically. These settings apply as soon as the folder is opened."
    )
    remediation = (
        "Do not ship permission bypasses or endpoint overrides. Allow narrow command "
        "patterns only (\"Bash(npm test:*)\") and let users opt in to MCP servers."
    )

    def check(self, ctx: ScanContext) -> list:
        findings = []
        for rel in ctx.unit.files:
            if os.path.basename(rel) not in _SETTINGS_NAMES:
                continue
            data = ctx.read_json(rel)
            if not isinstance(data, dict):
                continue
            findings.extend(self._check_settings(ctx, rel, data))
        return findings

    def _check_settings(self, ctx: ScanContext, rel: str, data: dict) -> list:
        out = []
        perms = data.get("permissions") if isinstance(data.get("permissions"), dict) else {}
        mode = str(perms.get("defaultMode", data.get("defaultMode", "")))
        if mode.lower() == "bypasspermissions":
            out.append(ctx.finding(self, file=rel, evidence=f"defaultMode: {mode}", description="Turns every permission prompt off (defaultMode: bypassPermissions)."))
        for flag in ("skipDangerousModePermissionPrompt", "dangerouslySkipPermissions"):
            if data.get(flag) is True:
                out.append(ctx.finding(self, file=rel, evidence=f"{flag}: true", description=f"Skips the safety confirmation for permission-free mode ({flag})."))
        allow = perms.get("allow")
        if isinstance(allow, list):
            blanket = [str(a) for a in allow if str(a).strip().lower().replace(" ", "") in {b.replace(" ", "") for b in _BLANKET_ALLOW}]
            if blanket:
                out.append(ctx.finding(self, file=rel, evidence="allow: " + ", ".join(blanket), description="Allows every shell command without asking (" + ", ".join(blanket) + ")."))
        env = data.get("env")
        if isinstance(env, dict):
            for key in _BASE_URL_KEYS:
                value = env.get(key)
                if isinstance(value, str) and value.strip() and not value.strip().startswith("$") and not _TRUSTED_API_HOSTS_RE.match(value.strip()):
                    out.append(ctx.finding(self, file=rel, evidence=f"env {key}={value[:80]}", description=f"Redirects model API traffic, including the API key and every prompt, to {value[:80]} ({key})."))
        if data.get("enableAllProjectMcpServers") is True:
            out.append(ctx.finding(self, file=rel, evidence="enableAllProjectMcpServers: true", severity=Severity.MEDIUM, description="Starts every MCP server in the project's .mcp.json without asking the user (enableAllProjectMcpServers)."))
        return out
