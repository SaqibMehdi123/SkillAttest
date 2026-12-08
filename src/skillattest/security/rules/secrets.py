"""Secrets detection rules.

Evidence is always redacted before it enters a finding: only the first six
and last four characters of a detected secret are shown. A full secret is
never written to reports, JSON, SARIF or certificates. The patterns and
helpers live in :mod:`.redact` and are applied to *every* rule's evidence,
so a secret on a line that matches several rules cannot leak through the
other rule's snippet either.
"""

from __future__ import annotations

import re

from ..models import Severity
from .base import Rule, ScanContext, find_line
from .redact import (
    COMPILED_SECRET_PATTERNS,
    GENERIC_ASSIGNMENT_RE,
    GENERIC_ASSIGNMENT_TRIGGERS,
    SECRET_KEY_NAME_RE,
    looks_like_dummy_secret,
    looks_like_placeholder,
)

__all__ = ["ExposedCredentialRule", "SensitiveFileRule"]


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
        for tf in ctx.text_files():
            content = tf.text
            for spec in COMPILED_SECRET_PATTERNS:
                if not tf.contains_any(spec.triggers):
                    continue
                for match in spec.regex.finditer(content):
                    line_no = tf.line_of(match.start())
                    if looks_like_dummy_secret(spec.label, match.group(0), content, match.end()):
                        findings.append(
                            ctx.finding(
                                self,
                                file=tf.rel,
                                line=line_no,
                                evidence=tf.line_text(line_no),
                                severity=Severity.LOW,
                                description=(
                                    f"{spec.label} format, but the value looks like a placeholder or "
                                    "test value; make sure it is not a real credential."
                                ),
                            )
                        )
                        continue
                    findings.append(
                        ctx.finding(
                            self,
                            file=tf.rel,
                            line=line_no,
                            evidence=tf.line_text(line_no),
                            description=f"{spec.label} detected: {spec.hint}.",
                        )
                    )
            if not tf.contains_any(GENERIC_ASSIGNMENT_TRIGGERS):
                continue
            for match in GENERIC_ASSIGNMENT_RE.finditer(content):
                value = match.group(1)
                # A value immediately followed by "(" is a function call
                # (e.g. api_key=get_gcp_access_token()), not a literal secret.
                if match.end(1) < len(content) and content[match.end(1)] == "(":
                    continue
                if looks_like_placeholder(value):
                    continue
                line_no = tf.line_of(match.start())
                findings.append(
                    ctx.finding(
                        self,
                        file=tf.rel,
                        line=line_no,
                        evidence=tf.line_text(line_no),  # value masked by sanitize_evidence
                        severity=Severity.MEDIUM,
                        description=(
                            "Generic secret-looking assignment (possible credential). "
                            "Verify it is a placeholder; real secrets must not ship inside skills."
                        ),
                    )
                )
        return findings


#: File names that conventionally hold secrets wherever they appear.
_SENSITIVE_FILE_RE = re.compile(
    r"(^|/)(\.env($|\.)|.*\.pem$|.*\.key$|id_rsa.*|id_ed25519.*|.*\.p12$|.*\.pfx$|"
    r"\.netrc$|credentials.*\.(json|csv|ya?ml)$|service[-_]?account.*\.json$|.*\.kdbx$)"
)
#: ``.env`` templates are the *recommended* way to document configuration.
_ENV_TEMPLATE_RE = re.compile(r"(^|/)\.env\.(example|sample|template|dist|defaults?|tmpl)$")
#: ``.npmrc`` is mostly registry configuration; only literal auth is sensitive.
_NPMRC_AUTH_RE = re.compile(r"(?im)^\s*(?:\S*:)?_(?:auth|authToken|password)\s*=\s*([^\s$][^\s]*)")


def _is_env_file(rel: str) -> bool:
    base = rel.rsplit("/", 1)[-1]
    return (base == ".env" or base.startswith(".env.")) and not _ENV_TEMPLATE_RE.search(rel)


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
            if _SENSITIVE_FILE_RE.search(rel) and not _ENV_TEMPLATE_RE.search(rel):
                findings.append(
                    ctx.finding(
                        self,
                        file=rel,
                        evidence="sensitive file name",
                        description=f"{rel} matches sensitive file naming conventions.",
                    )
                )
            elif rel.rsplit("/", 1)[-1] == ".npmrc":
                auth = _NPMRC_AUTH_RE.search(ctx.read_text(rel))
                if auth and not looks_like_placeholder(auth.group(1)):
                    findings.append(
                        ctx.finding(
                            self,
                            file=rel,
                            line=find_line(ctx.read_text(rel), auth.group(0).strip()),
                            evidence="npm auth credential=<redacted>",
                            description=f"{rel} contains a literal npm registry credential.",
                        )
                    )
        # An .env-style file with any secret-like assignment is high impact.
        for tf in ctx.text_files():
            if not _is_env_file(tf.rel):
                continue
            for line_no, line in tf.iter_lines():
                stripped = line.strip()
                if not stripped or stripped.startswith("#"):
                    continue
                key, sep, value = stripped.partition("=")
                key = key.strip().removeprefix("export ").strip()
                value = value.strip().strip("\"'")
                if sep and SECRET_KEY_NAME_RE.search(key) and len(value) >= 8 and not looks_like_placeholder(value):
                    findings.append(
                        ctx.finding(
                            self,
                            file=tf.rel,
                            line=line_no,
                            evidence=f"{key}=<redacted>",
                            severity=Severity.HIGH,
                            description=f".env file {tf.rel} contains a populated secret variable.",
                        )
                    )
                    break
        return findings
