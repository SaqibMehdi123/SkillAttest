"""Data model for security scan results."""

from __future__ import annotations

import os
import time
from dataclasses import dataclass, field
from enum import IntEnum
from pathlib import Path

__all__ = ["Finding", "ScanReport", "Severity", "UnitScan"]


class Severity(IntEnum):
    """Ordered severity levels (comparison operators work as expected)."""

    INFO = 10
    LOW = 20
    MEDIUM = 30
    HIGH = 40
    CRITICAL = 50

    @property
    def label(self) -> str:
        return self.name.lower()

    @classmethod
    def parse(cls, value: str) -> Severity:
        try:
            return cls[value.strip().upper()]
        except KeyError:
            raise ValueError(
                f"unknown severity {value!r}; expected one of: "
                + ", ".join(s.name.lower() for s in cls)
            ) from None

    @property
    def sarif_level(self) -> str:
        if self >= Severity.HIGH:
            return "error"
        if self >= Severity.MEDIUM:
            return "warning"
        return "note"


@dataclass(frozen=True)
class Finding:
    """A single scan finding.

    ``evidence`` is redacted by the rules that produce findings (secrets are
    never echoed in full) and capped in length.
    """

    rule_id: str
    severity: Severity
    title: str
    description: str
    file: str = ""
    line: int | None = None
    evidence: str = ""
    remediation: str = ""

    def to_dict(self) -> dict:
        from .taxonomy import standards_for  # local: taxonomy imports this module

        return {
            "rule_id": self.rule_id,
            "severity": self.severity.label,
            "title": self.title,
            "description": self.description,
            "file": self.file,
            "line": self.line,
            "evidence": self.evidence,
            "remediation": self.remediation,
            **standards_for(self.rule_id),
        }


@dataclass
class UnitScan:
    """Findings for one skill unit."""

    unit_name: str
    format_id: str
    unit_path: str = ""
    findings: list[Finding] = field(default_factory=list)
    #: What the unit can do (``security.capabilities``): ``[{"id", "label", "files"}]``.
    capabilities: list[dict] = field(default_factory=list)
    #: ``--deep`` AI review record (``security.deep_review``), when one ran.
    deep_review: dict | None = None

    def to_dict(self) -> dict:
        data = {
            "unit": self.unit_name,
            "format": self.format_id,
            "unit_path": self.unit_path,
            "findings": [f.to_dict() for f in self.findings],
            "capabilities": self.capabilities,
        }
        if self.deep_review is not None:
            data["deep_review"] = self.deep_review
        return data


@dataclass
class ScanReport:
    """Aggregate scan report across all units."""

    units: list[UnitScan] = field(default_factory=list)
    fail_on: Severity = Severity.HIGH
    rules_run: int = 0
    scanner_version: str = ""
    duration_ms: int = 0
    started_at: float = field(default_factory=time.time)
    #: Root path that was scanned (used for SARIF artifact URIs).
    scan_root: str = ""
    #: Waivers applied from ``.skillattest-ignore.yaml`` files (see :mod:`.ignores`).
    ignored: list = field(default_factory=list)
    #: ``--deep`` run summary (model, counts), or None when no AI review ran.
    ai_review: dict | None = None

    def scan_root_to_uri(self) -> str:
        """The scan root as a ``file:///.../`` base URI, or "" when unknown.

        SARIF requires base URIs to end with ``/``; ``Path.as_uri`` also
        yields a valid URI on Windows (``file:///C:/...``), which plain
        string concatenation did not.
        """
        if not self.scan_root:
            return ""
        try:
            uri = Path(self.scan_root).resolve().as_uri()
        except ValueError:
            return ""
        return uri if uri.endswith("/") else uri + "/"

    @property
    def findings(self) -> list[Finding]:
        return [f for unit in self.units for f in unit.findings]

    def findings_for(self, unit_path: str | os.PathLike[str]) -> list[Finding]:
        """Findings of the unit at ``unit_path``.

        Keyed by path, never by name: two skills that share a ``name`` in
        one collection must not inherit each other's findings.
        """
        key = str(unit_path)
        return [f for unit in self.units if unit.unit_path == key for f in unit.findings]

    def capabilities_for(self, unit_path: str | os.PathLike[str]) -> list[dict]:
        """Capability label of the unit at ``unit_path`` (``[]`` when unknown)."""
        key = str(unit_path)
        return next((u.capabilities for u in self.units if u.unit_path == key), [])

    @property
    def counts(self) -> dict[str, int]:
        counts = {s.name.lower(): 0 for s in Severity}
        for f in self.findings:
            counts[f.severity.label] += 1
        return counts

    @property
    def max_severity(self) -> Severity | None:
        if not self.findings:
            return None
        return max(f.severity for f in self.findings)

    @property
    def passed(self) -> bool:
        return not any(f.severity >= self.fail_on for f in self.findings)

    @property
    def ignored_count(self) -> int:
        """Findings waived by ignore files (they are not in ``findings``)."""
        return sum(i.findings for i in self.ignored)

    def to_dict(self) -> dict:
        return {
            "units": [u.to_dict() for u in self.units],
            "counts": self.counts,
            "total_findings": len(self.findings),
            "fail_on": self.fail_on.label,
            "passed": self.passed,
            "rules_run": self.rules_run,
            "scanner_version": self.scanner_version,
            "duration_ms": self.duration_ms,
            "scan_root": self.scan_root,
            "ignored": [i.to_dict() for i in self.ignored],
            "ai_review": self.ai_review,
        }
