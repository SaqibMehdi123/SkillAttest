"""Secrets detection rules.

Evidence is always redacted before it enters a finding: only the first six
and last four characters of a detected secret are shown. A full secret is
never written to reports, JSON, SARIF or certificates.
"""

from __future__ import annotations

import re

from . import ScanContext, Rule, find_line
from ...formats.frontmatter import as_list
from ..models import Severity

__all__ = ["ExposedCredentialRule", "SensitiveFileRule"]


def redact(text: str) -> str:
    """Redact anything that looks like a secret inside an evidence line."""
    redacted = text
    for pattern in _REDACT_PATTERNS:
        redacted = pattern.sub(lambda m: m.group(0)[:6] + "\u2026" + m.group(0)[-4:], redacted)
    return redacted


_SPECIFIC_SECRET_PATTERNS: list[tuple[str, str, str]] = [
    # (label, regex, remediation hint)
    ("AWS access key ID", r"\bAKIA[0-9A-Z]{16}\b", "rotate the key and move it to environment configuration"),
    ("GitHub token", r"\bgh[pousr]_[A-Za-z0-9]{36,255}\b", "revoke the token and load it from the environment"),
    ("OpenAI or Anthropic API key", r"\bsk-(?:ant-api03-|proj-)?[A-Za-z0-9_\-]{20,}\b", "rotate the API key"),
    ("Google API key", r"\bAIza[0-9A-Za-z_\-]{35}\b", "remove the key and restrict it in the cloud console"),
    ("Slack token", r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b", "revoke the Slack token"),
    ("Stripe live key", r"\b[sr]k_live_[0-9a-zA-Z]{20,}\b", "roll the Stripe key immediately"),
    ("Twilio API key", r"\bSK[0-9a-f]{32}\b", "rotate the Twilio credentials"),
    ("SendGrid key", r"\bSG\.[A-Za-z0-9_\-]{16,}\.[A-Za-z0-9_\-]{16,}\b", "rotate the SendGrid key"),
    ("Telegram bot token", r"\b[0-9]{8,10}:AA[A-Za-z0-9_\-]{33}\b", "revoke the bot token via BotFather"),
    ("JSON web token", r"\beyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{5,}\b", "issue a new token; JWTs are credentials"),
    ("private key block", r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP |ENCRYPTED )?PRIVATE KEY-----", "remove the private key and rotate the keypair"),
]

_REDACT_PATTERNS = [re.compile(src) for _, src, _ in _SPECIFIC_SECRET_PATTERNS]

_GENERIC_ASSIGNMENT_RE = re.compile(
    r"(?i)\b(?:api[_-]?key|apikey|secret(?:[_-]?key)?|access[_-]?token|auth[_-]?token|"
    r"client[_-]?secret|password|passwd|pwd)\b\s*[:=]\s*[\"']?([A-Za-z0-9+/_\-]{16,})[\"']?"
)

_PLACEHOLDER_PREFIXES = (
    "xxxx", "your", "you", "example", "placeholder", "changeme", "change-me",
    "insert", "todo", "dummy", "replace", "sample", "test", "fake", "abcabc",
    "not-a", "notyour", "secret-here", "xxx",
)


class ExposedCredentialRule(Rule):
    id = "ST-SEC-001"
    severity = Severity.HIGH
    title = "Exposed credential"
    description = (
        "A string that matches a known credential format (API key, token, private "
        "key) was found in the skill's files. Anyone who installs the skill can "
        "read it."
    )
    remediation = (
        "Remove the secret, rotate it with the provider, and reference it from "
        "environment variables or the agent's secret store instead."
    )

    def check(self, ctx: ScanContext) -> list:
        findings = []
        for rel, content in ctx.iter_text_files():
            lines = content.splitlines()
            for label, pattern, hint in _SPECIFIC_SECRET_PATTERNS:
                for match in re.finditer(pattern, content):
                    line_no = content.count("\n", 0, match.start()) + 1
                    evidence = redact(lines[line_no - 1] if line_no <= len(lines) else match.group(0))
                    findings.append(
                        ctx.finding(
                            self,
                            file=rel,
                            line=line_no,
                            evidence=evidence,
                            description=f"{label} detected: {hint}.",
                        )
                    )
            for match in _GENERIC_ASSIGNMENT_RE.finditer(content):
                value = match.group(1)
                # A value immediately followed by "(" is a function call
                # (e.g. api_key=get_gcp_access_token()), not a literal secret.
                if match.end(1) < len(content) and content[match.end(1)] == "(":
                    continue
                if value.lower().startswith(_PLACEHOLDER_PREFIXES):
                    continue
                if re.fullmatch(r"[0-9]+", value):  # plain numbers are usually IDs
                    continue
                line_no = content.count("\n", 0, match.start()) + 1
                evidence = redact(lines[line_no - 1] if line_no <= len(lines) else match.group(0))
                findings.append(
                    ctx.finding(
                        self,
                        file=rel,
                        line=line_no,
                        evidence=evidence,
                        severity=Severity.MEDIUM,
                        description=(
                            "Generic secret-looking assignment (possible credential). "
                            "Verify it is a placeholder; real secrets must not ship inside skills."
                        ),
                    )
                )
        return findings


_SENSITIVE_FILE_RE = re.compile(
    r"(^|/)(\.env($|\.)|.*\.pem$|.*\.key$|id_rsa.*|id_ed25519.*|.*\.p12$|.*\.pfx$|"
    r"\.npmrc$|\.netrc$|credentials.*\.(json|csv|ya?ml)$|service[-_]?account.*\.json$|.*\.kdbx$)"
)

_ENV_SECRET_KEYS_RE = re.compile(
    # Matches a whole key whose *components* (split on _ or -) include a
    # secret-ish word: KEY, TOKEN, SECRET, PASSWORD, ... - so real-world
    # names like AWS_SECRET_ACCESS_KEY, GITHUB_TOKEN, OPENAI_API_KEY and
    # db-password all match, while KEYBOARD_LAYOUT or TOKENIZER do not.
    r"(?i)(?:^|[_-])(?:api[_-]?key|access[_-]?key|secret|key|token|password|passwd|pwd|credential|credentials|private[_-]?key)(?:[_-]|$)"
)


class SensitiveFileRule(Rule):
    id = "ST-SEC-002"
    severity = Severity.MEDIUM
    title = "Sensitive file committed to skill"
    description = (
        "The skill bundles a file type that conventionally holds secrets "
        "(.env, private key, credentials export). Its mere presence in a "
        "distributable skill is a supply-chain risk."
    )
    remediation = "Remove the file from the skill; provide a .example template instead."

    def check(self, ctx: ScanContext) -> list:
        findings = []
        for rel in ctx.unit.files:
            if _SENSITIVE_FILE_RE.search(rel):
                findings.append(
                    ctx.finding(
                        self,
                        file=rel,
                        evidence="sensitive file name",
                        description=f"{rel} matches sensitive file naming conventions.",
                    )
                )
        # An .env-style file with any secret-like assignment is high impact.
        for rel, content in ctx.iter_text_files():
            base = rel.rsplit("/", 1)[-1]
            if not (base == ".env" or base.startswith(".env.")):
                continue
            for line in content.splitlines():
                stripped = line.strip()
                if not stripped or stripped.startswith("#"):
                    continue
                key, sep, value = stripped.partition("=")
                value = value.strip().strip("\"'")
                if (
                    sep
                    and _ENV_SECRET_KEYS_RE.search(key.strip())
                    and len(value) >= 8
                    and not value.lower().startswith(_PLACEHOLDER_PREFIXES)
                ):
                    findings.append(
                        ctx.finding(
                            self,
                            file=rel,
                            line=find_line(content, stripped),
                            evidence=f"{key.strip()}=<redacted>",
                            severity=Severity.HIGH,
                            description=f".env file {rel} contains a populated secret variable.",
                        )
                    )
                    break
        return findings
