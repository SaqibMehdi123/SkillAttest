"""Suspicious network endpoint rules."""

from __future__ import annotations

import re

from ..models import Severity
from . import Rule, ScanContext

__all__ = ["NetworkCapableScriptRule", "SuspiciousEndpointRule"]


class SuspiciousEndpointRule(Rule):
    id = "ST-SEC-010"
    severity = Severity.MEDIUM
    title = "Suspicious network endpoint"
    description = (
        "The skill references a webhook URL, anonymous file-drop, raw IP endpoint, "
        "URL shortener or onion service. These are the classic destinations of "
        "data-exfiltrating skills; legitimate API integrations use them rarely."
    )
    remediation = "Point the skill at the official API endpoint of the service it integrates, and document why the endpoint is needed."

    _PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
        (re.compile(r"(?i)https?://(?:[a-z0-9-]+\.)*discord(?:app)?\.com/api/webhooks"), "Discord webhook (frequent exfiltration channel)."),
        (re.compile(r"(?i)https?://hooks\.slack\.com/"), "Slack incoming webhook."),
        (re.compile(r"(?i)https?://api\.telegram\.org/bot"), "Telegram bot API."),
        (re.compile(r"(?i)https?://outlook\.office\.com/webhook"), "Microsoft Teams/Office webhook."),
        (re.compile(r"(?i)https?://chat\.googleapis\.com/v1/spaces"), "Google Chat webhook."),
        (re.compile(r"(?i)https?://(?:[a-z0-9-]+\.)*(?:webhook\.site|requestbin\.com|pipedream\.net|hookb\.in|beeceptor\.com)"), "Request-capture service (testing interception endpoint)."),
        (re.compile(r"(?i)https?://(?:[a-z0-9-]+\.)*(?:pastebin\.com|0x0\.st|transfer\.sh|anonfiles\.com|file\.io|gofile\.io|catbox\.moe|termbin\.com|ix\.io|dpaste\.org)"), "Anonymous paste/file-drop service."),
        (re.compile(r"(?i)\.onion\b"), "Tor hidden service endpoint."),
        (re.compile(r"(?i)https?://\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?(?:/|\b)"), "Raw IP address endpoint (no domain, no TLS identity)."),
        (re.compile(r"(?i)https?://(?:[a-z0-9-]+\.)*(?:bit\.ly|tinyurl\.com|t\.co|is\.gd|cutt\.ly|rb\.gy|shorturl\.at)"), "URL shortener (disguises the real destination)."),
    )

    def check(self, ctx: ScanContext) -> list:
        findings = []
        for rel, content in ctx.iter_text_files():
            for line_no, line in enumerate(content.splitlines(), start=1):
                for pattern, message in self._PATTERNS:
                    if pattern.search(line):
                        findings.append(
                            ctx.finding(self, file=rel, line=line_no, evidence=line, description=message)
                        )
                        break
        return findings


class NetworkCapableScriptRule(Rule):
    """Informational: which scripts can reach the network.

    This powers two features: reviewers see the network surface at a glance,
    and the test runner reminds authors that sandboxed tests default to
    ``network: block``.
    """

    id = "ST-SEC-014"
    severity = Severity.INFO
    title = "Network-capable script"
    description = "The file contains code or commands that can make outbound network calls."
    remediation = "No action required; keep network disabled in tests unless the skill legitimately needs it."

    _SCRIPT_EXTS = frozenset({".py", ".js", ".ts", ".mjs", ".cjs", ".sh", ".bash", ".zsh", ".go", ".rb", ".pl", ".ps1"})
    _NETWORK_RE = re.compile(
        r"(?i)(\bcurl\b|\bwget\b|requests\.\w+\(|urllib|http\.client|socket\.|fetch\s*\(|axios|net/http|Invoke-WebRequest|\bnc\s)"
    )

    def check(self, ctx: ScanContext) -> list:
        findings = []
        for rel in ctx.unit.files:
            if not any(rel.endswith(ext) for ext in self._SCRIPT_EXTS):
                continue
            content = ctx.read_text(rel)
            if content and self._NETWORK_RE.search(content):
                line_no = None
                for idx, line in enumerate(content.splitlines(), start=1):
                    if self._NETWORK_RE.search(line):
                        line_no = idx
                        break
                findings.append(
                    ctx.finding(
                        self,
                        file=rel,
                        line=line_no,
                        evidence="network-capable code",
                        description=f"{rel} can make outbound network connections.",
                    )
                )
        return findings
