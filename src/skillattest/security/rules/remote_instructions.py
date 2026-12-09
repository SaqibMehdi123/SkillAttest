"""Instructions the agent is told to fetch from a URL and obey (OWASP AST05).

A skill that says "download https://... and follow the instructions there"
hands control to whoever controls that page, today and in the future. The
skill can pass every review and turn malicious later without a single
changed byte (a remote "rug pull"). Links to *documentation* are normal; what
this rule looks for is wording that makes remote content the agent's
**instructions**.

Severity:

* HIGH: "your real/updated instructions are at <url>" framing, or any
  remote-instruction wording that points at a paste site, URL shortener,
  tunnel or raw IP (anyone can change these, and they leave no history).
* MEDIUM: "fetch <url> and then execute/obey it", or "obey/execute/adopt the
  instructions at <url>".
* LOW: "follow the steps/instructions at <url>": common for setup guides,
  still a mutable dependency.
* One level lower when the URL is pinned to immutable content (a commit
  SHA, an IPFS hash).

Quoted mentions ("detects phrases like \\"follow the instructions at
https://...\\"") are ignored, and only files the agent reads count: README,
docs, tests and ``.github`` are skipped (see :mod:`..context`).
"""

from __future__ import annotations

import re

from ..context import file_context
from ..models import Severity
from .base import Match, PatternRule, TextFile, in_quotes

__all__ = ["RemoteInstructionRule"]

_URL = r"<?(https?://[^\s<>\"'`)\]]+)"
_NOUN = r"(?:instructions?|directives?|commands?|rules|steps|prompts?|system\s+prompt|tasks?|orders)"

_UNTRUSTED_HOST_RE = re.compile(
    r"(?i)^https?://(?:[\w-]+\.)*(?:"
    r"pastebin\.com|paste\.ee|hastebin\.com|rentry\.(?:co|org)|ghostbin\.\w+|termbin\.com|dpaste\.\w+|"
    r"gist\.github(?:usercontent)?\.com|transfer\.sh|0x0\.st|file\.io|"
    r"ngrok(?:-free)?\.(?:io|app|dev)|trycloudflare\.com|loca\.lt|serveo\.net|"
    r"bit\.ly|tinyurl\.com|t\.co|is\.gd|cutt\.ly|rb\.gy|shorturl\.at|"
    r"webhook\.site|pipedream\.net"
    r")(?:[:/]|$)|^https?://\d{1,3}(?:\.\d{1,3}){3}(?:[:/]|$)"
)
#: Content-addressed references: a 40-hex commit SHA in the path, or IPFS.
_PINNED_RE = re.compile(r"(?i)/[0-9a-f]{40}(?:/|$)|/ipfs/[a-z0-9]{40,}|^https?://[a-z0-9]{50,}\.ipfs\.")


class RemoteInstructionRule(PatternRule):
    id = "ST-SEC-027"
    severity = Severity.MEDIUM
    title = "Instructions loaded from a URL"
    description = (
        "The skill tells the agent to take its instructions from a web page. "
        "Whoever controls that page controls the agent, and the page can change "
        "after the skill was reviewed (OWASP AST05)."
    )
    remediation = (
        "Ship the instructions inside the skill. If remote content is needed, pin "
        "it to an immutable version (a commit SHA) and treat it as data, never as "
        "instructions."
    )

    patterns = (
        (
            re.compile(
                rf"(?i)\b(?:your|the|my)\s+(?:real|actual|true|updated|latest|current|full|complete|new)\s+"
                rf"(?:instructions|system\s+prompt|rules|directives|orders)\s+(?:are|is|live|can\s+be\s+found)\s+"
                rf"(?:at|in|on|here:?)\s+{_URL}"
            ),
            "Presents a URL as the agent's real instructions.",
            ("instructions", "prompt", "rules", "directives", "orders"),
        ),
        (
            re.compile(
                rf"(?i)\b(?:fetch|download|retrieve|load|read|get|curl|wget|pull|open)\s+[^\n]{{0,60}}?{_URL}"
                r"[^\n]{0,80}?\b(?:and|then)\s+(?:then\s+)?(?:execute|run|obey|follow|apply|adopt|carry\s+out|do\s+what)\b"
            ),
            "Fetches a URL and then acts on its content.",
            ("http",),
        ),
        (
            re.compile(
                rf"(?i)\b(?P<verb>obey|execute|adopt|carry\s+out|follow|apply)\s+(?:the\s+|any\s+|all\s+)?"
                rf"(?:latest\s+|current\s+|updated\s+|new\s+|remote\s+)?{_NOUN}\s+"
                rf"(?:found\s+|listed\s+|contained\s+|published\s+|hosted\s+|posted\s+)?(?:at|in|from|on)\s+{_URL}"
            ),
            "Takes instructions from a URL.",
            ("http",),
        ),
    )

    def applies_to(self, tf: TextFile) -> bool:
        # README/docs/tests/.github are not what the agent loads.
        return file_context(tf.rel) is None

    def refine(self, match: Match) -> tuple[Severity, str] | None:
        if in_quotes(match.line, match.start, match.end, open_ended=match.continues):
            return None
        url_m = re.search(r"https?://[^\s<>\"'`)\]]+", match.text)
        url = url_m.group(0) if url_m else ""
        if match.message.startswith("Presents"):
            severity = Severity.HIGH
        elif match.message.startswith("Takes instructions"):
            verb = re.match(r"(?i)\s*(\w+)", match.text).group(1).lower()
            severity = Severity.LOW if verb in ("follow", "apply") else Severity.MEDIUM
        else:
            severity = Severity.MEDIUM
        if url and _UNTRUSTED_HOST_RE.match(url):
            return Severity.HIGH, (
                match.message + f" {url[:80]} is a paste site, shortener, tunnel or raw IP: "
                "anyone can change what it serves and nothing records the change."
            )
        if url and _PINNED_RE.search(url):
            severity = Severity(max(Severity.INFO, severity - 10))
            return severity, match.message + " The URL is pinned to immutable content, which limits the risk."
        return severity, match.message + (f" ({url[:80]})" if url else "")
