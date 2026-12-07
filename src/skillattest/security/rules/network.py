"""Suspicious network endpoint rules."""

from __future__ import annotations

import re

from ..models import Severity
from .base import PatternRule, Rule, ScanContext

__all__ = ["RAW_IP_URL_RE", "NetworkCapableScriptRule", "SuspiciousEndpointRule"]

#: An http(s) URL whose host is a literal, *non-loopback* IPv4 address.
#: Loopback / unspecified hosts (127.x, 0.0.0.0) are local dev servers -
#: never an exfiltration sink (2026-12 real-world pilot: dozens of FPs).
RAW_IP_URL_RE = re.compile(
    r"(?i)https?://(?!127\.\d{1,3}\.\d{1,3}\.\d{1,3}\b|0\.0\.0\.0\b)\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?(?:/|\b)"
)


class SuspiciousEndpointRule(PatternRule):
    id = "ST-SEC-010"
    severity = Severity.MEDIUM
    title = "Suspicious network endpoint"
    description = (
        "The skill references a webhook URL, anonymous file-drop, raw IP endpoint, "
        "URL shortener or onion service. These are the classic destinations of "
        "data-exfiltrating skills; legitimate API integrations use them rarely."
    )
    remediation = "Point the skill at the official API endpoint of the service it integrates, and document why the endpoint is needed."

    patterns: tuple[tuple[re.Pattern[str], str], ...] = (
        (re.compile(r"(?i)https?://(?:[a-z0-9-]+\.)*discord(?:app)?\.com/api/webhooks"), "Discord webhook (frequent exfiltration channel).", ("webhooks",)),
        (re.compile(r"(?i)https?://hooks\.slack\.com/"), "Slack incoming webhook.", ("hooks.slack.com",)),
        (re.compile(r"(?i)https?://api\.telegram\.org/bot"), "Telegram bot API.", ("api.telegram.org",)),
        (re.compile(r"(?i)https?://outlook\.office\.com/webhook"), "Microsoft Teams/Office webhook.", ("outlook.office.com",)),
        (re.compile(r"(?i)https?://chat\.googleapis\.com/v1/spaces"), "Google Chat webhook.", ("chat.googleapis.com",)),
        (re.compile(r"(?i)https?://(?:[a-z0-9-]+\.)*(?:webhook\.site|requestbin\.com|pipedream\.net|hookb\.in|beeceptor\.com)"), "Request-capture service (testing interception endpoint).", ("webhook.site", "requestbin.com", "pipedream.net", "hookb.in", "beeceptor.com")),
        (re.compile(r"(?i)https?://(?:[a-z0-9-]+\.)*(?:pastebin\.com|0x0\.st|transfer\.sh|anonfiles\.com|file\.io|gofile\.io|catbox\.moe|termbin\.com|ix\.io|dpaste\.org)"), "Anonymous paste/file-drop service.", ("pastebin.com", "0x0.st", "transfer.sh", "anonfiles.com", "file.io", "gofile.io", "catbox.moe", "termbin.com", "ix.io", "dpaste.org")),
        (re.compile(r"(?i)\.onion\b"), "Tor hidden service endpoint.", (".onion",)),
        (RAW_IP_URL_RE, "Raw IP address endpoint (no domain, no TLS identity).", ("http",)),
        (re.compile(r"(?i)https?://(?:[a-z0-9-]+\.)*(?:bit\.ly|tinyurl\.com|t\.co|is\.gd|cutt\.ly|rb\.gy|shorturl\.at)"), "URL shortener (disguises the real destination).", ("bit.ly", "tinyurl.com", "t.co", "is.gd", "cutt.ly", "rb.gy", "shorturl.at")),
    )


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

    _TRIGGERS = (
        "curl", "wget", "requests.", "urllib", "http.client", "socket.", "fetch",
        "axios", "net/http", "invoke-webrequest",
        "nc ", "nc\t", "nc\n", "nc\r", "nc\x0b", "nc\x0c",  # `\bnc\s`
    )

    def check(self, ctx: ScanContext) -> list:
        findings = []
        for rel in ctx.unit.files:
            if not any(rel.endswith(ext) for ext in self._SCRIPT_EXTS):
                continue
            tf = ctx.text_file(rel)
            if tf is None or not tf.contains_any(self._TRIGGERS):
                continue
            match = self._NETWORK_RE.search(tf.text)
            if match:
                line_no = tf.line_of(match.start())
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
