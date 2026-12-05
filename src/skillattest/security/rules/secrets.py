"""Secrets detection rules.

Evidence is always redacted before it enters a finding: only the first six
and last four characters of a detected secret are shown. A full secret is
never written to reports, JSON, SARIF or certificates. Since 0.2.2 the
redaction patterns live in :mod:`skillattest.security.rules.redact` and are
applied to *every* rule's evidence, so a secret on a line that matches
several rules can no longer leak through the other rule's snippet.
"""

from __future__ import annotations

import re

from ..models import Severity
from . import Rule, ScanContext, find_line
from .redact import SECRET_PATTERNS, redact

__all__ = ["ExposedCredentialRule", "SensitiveFileRule"]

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
            for label, pattern, hint in SECRET_PATTERNS:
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
