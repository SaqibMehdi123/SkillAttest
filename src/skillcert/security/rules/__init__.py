"""Rule framework for the SkillCert security scanner.

Every detector is a :class:`Rule` that receives a :class:`ScanContext`
(lazy, cached access to the unit's files) and returns findings. Rules are
self-contained so third parties can add their own via custom rule packs
(JSON/YAML regex packs loaded by :mod:`skillcert.security.scanner`) or by
subclassing :class:`Rule`.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from typing import Iterator

from ... import __version__
from ...formats.base import SkillUnit
from ...formats.frontmatter import parse_frontmatter
from ..models import Finding, Severity

__all__ = ["Rule", "ScanContext", "BUILTIN_RULES", "RULES_VERSION", "MAX_FILE_SCAN_BYTES"]

#: Version of the built-in rule pack (recorded in certificates).
RULES_VERSION = "2026.12.0"

#: Files larger than this are skipped by content rules (structural rules
#: still see their size).
MAX_FILE_SCAN_BYTES = 2_000_000

#: Extensions considered "known binary" for the unexpected-binary rule.
KNOWN_BINARY_EXTS = frozenset(
    {".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".webp", ".pdf", ".woff", ".woff2", ".ttf", ".otf"}
)
ARCHIVE_EXTS = frozenset({".zip", ".tar", ".gz", ".tgz", ".bz2", ".xz", ".7z", ".rar"})
EXECUTABLE_EXTS = frozenset(
    {".exe", ".dll", ".so", ".dylib", ".bin", ".jar", ".class", ".o", ".a", ".pyd", ".wasm", ".app", ".deb", ".rpm", ".msi", ".dmg"}
)

EVIDENCE_MAX = 160


def sanitize_evidence(text: str, limit: int = EVIDENCE_MAX) -> str:
    """Collapse and cap an evidence snippet."""
    snippet = " ".join(text.split())
    if len(snippet) > limit:
        snippet = snippet[: limit - 1] + "\u2026"
    return snippet


def find_line(content: str, needle: str) -> int | None:
    """Return the 1-based line number of the first line containing ``needle``."""
    for idx, line in enumerate(content.splitlines(), start=1):
        if needle in line:
            return idx
    return None


class ScanContext:
    """Lazy, cached file access for one skill unit during a scan."""

    def __init__(self, unit: SkillUnit):
        self.unit = unit
        self._text_cache: dict[str, str] = {}
        self._json_cache: dict[str, dict | None] = {}

    # -- file access ------------------------------------------------------

    def size(self, rel: str) -> int:
        try:
            return (self.unit.path / rel).stat().st_size
        except OSError:
            return 0

    def read_text(self, rel: str) -> str:
        if rel in self._text_cache:
            return self._text_cache[rel]
        path = self.unit.path / rel
        try:
            if path.stat().st_size > MAX_FILE_SCAN_BYTES:
                self._text_cache[rel] = ""
                return ""
            raw = path.read_bytes()
        except OSError:
            self._text_cache[rel] = ""
            return ""
        if b"\x00" in raw[:8192]:  # binary file
            self._text_cache[rel] = ""
            return ""
        text = raw.decode("utf-8", errors="replace")
        self._text_cache[rel] = text
        return text

    def read_json(self, rel: str) -> dict | None:
        if rel in self._json_cache:
            return self._json_cache[rel]
        text = self.read_text(rel)
        data = None
        if text:
            try:
                parsed = __import__("json").loads(text)
                data = parsed if isinstance(parsed, dict) else None
            except ValueError:
                data = None
        self._json_cache[rel] = data
        return data

    def iter_text_files(self) -> Iterator[tuple[str, str]]:
        """Yield ``(relative_path, content)`` for every text file in the unit."""
        for rel in self.unit.files:
            content = self.read_text(rel)
            if content:
                yield rel, content

    def frontmatter(self) -> tuple[dict[str, str], bool]:
        """Return ``(fields, has_frontmatter)`` for the unit manifest."""
        if self.unit.manifest_path is None:
            return {}, False
        rel = str(self.unit.manifest_path.relative_to(self.unit.path))
        if self.unit.manifest_path.name != "SKILL.md":
            return {}, False
        fm = parse_frontmatter(self.read_text(rel))
        return fm.fields, fm.has_frontmatter

    # -- finding factory --------------------------------------------------

    def finding(
        self,
        rule: "Rule",
        file: str = "",
        line: int | None = None,
        evidence: str = "",
        severity: Severity | None = None,
        description: str | None = None,
    ) -> Finding:
        return Finding(
            rule_id=rule.id,
            severity=severity or rule.severity,
            title=rule.title,
            description=description or rule.description,
            file=file,
            line=line,
            evidence=sanitize_evidence(evidence),
            remediation=rule.remediation,
        )


class Rule:
    """Base class for all security rules."""

    id: str = ""
    severity: Severity = Severity.INFO
    title: str = ""
    description: str = ""
    remediation: str = ""

    def check(self, ctx: ScanContext) -> list[Finding]:
        raise NotImplementedError

    def __repr__(self) -> str:  # pragma: no cover - debug aid
        return f"<{self.__class__.__name__} {self.id}>"


@dataclass
class RegexRule(Rule):
    """A rule driven by one or more regex patterns (base for packs)."""

    patterns: tuple[tuple[str, str], ...] = ()  # (compiled-source, message)

    def compile(self) -> list[tuple[re.Pattern[str], str]]:
        return [(re.compile(src, re.MULTILINE), msg) for src, msg in self.patterns]

    def check(self, ctx: ScanContext) -> list[Finding]:
        findings: list[Finding] = []
        for pattern, message in self.compile():
            for rel, content in ctx.iter_text_files():
                match = pattern.search(content)
                if match:
                    line = content.count("\n", 0, match.start()) + 1
                    findings.append(
                        ctx.finding(
                            self,
                            file=rel,
                            line=line,
                            evidence=content.splitlines()[line - 1] if content.splitlines() else "",
                            description=message,
                        )
                    )
        return findings


# Rule instances are assembled here from the individual packs; import at the
# bottom to avoid circular imports.
from . import injection, manifest_rules, mcp_rules, network, obfuscation, secrets, shell  # noqa: E402

BUILTIN_RULES: list[Rule] = [
    # secrets pack
    secrets.ExposedCredentialRule(),
    secrets.SensitiveFileRule(),
    # prompt-injection pack
    injection.InstructionOverrideRule(),
    injection.ExfiltrationInstructionRule(),
    injection.ConcealmentRule(),
    injection.HiddenInstructionRule(),
    # shell pack
    shell.RemoteCodeExecutionRule(),
    shell.DestructiveCommandRule(),
    shell.PersistenceTamperingRule(),
    shell.CredentialHarvestingRule(),
    shell.SudoUsageRule(),
    # obfuscation pack
    obfuscation.ObfuscatedPayloadRule(),
    obfuscation.HiddenUnicodeRule(),
    # network pack
    network.SuspiciousEndpointRule(),
    network.NetworkCapableScriptRule(),
    # manifest pack
    manifest_rules.ManifestValidityRule(),
    manifest_rules.DescriptionQualityRule(),
    manifest_rules.SymlinkEscapeRule(),
    manifest_rules.UnexpectedBinaryRule(),
    manifest_rules.OversizedSkillRule(),
    manifest_rules.BroadToolAccessRule(),
    # MCP pack
    mcp_rules.McpDangerousConfigRule(),
]
