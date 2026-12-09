"""SARIF 2.1.0 output for GitHub code scanning and other CI consumers."""

from __future__ import annotations

import os
from pathlib import Path

from ..fsutil import is_within
from ..security.models import ScanReport
from ..security.taxonomy import OWASP_AST, cwe_for, owasp_for, security_severity

__all__ = ["default_sarif_root", "scan_to_sarif"]

_SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
_DOCS_BASE = "https://github.com/SaqibMehdi123/SkillAttest/blob/main/docs"


def default_sarif_root(target: str | os.PathLike[str]) -> Path:
    """The directory SARIF artifact URIs should be relative to.

    GitHub code scanning resolves relative URIs against the repository
    checkout, which is the working directory in CI. So when the scanned
    target lives under the current directory, URIs are made relative to it
    (``skills/one/SKILL.md``); otherwise to the target itself.
    """
    base = Path(target).resolve()
    if base.is_file():
        base = base.parent
    cwd = Path.cwd().resolve()
    return cwd if is_within(base, cwd) else base


def _location_uri(root: str, unit, finding) -> str:
    """URI relative to ``root`` so annotations land on the right file.

    Without ``unit_path`` (e.g. hand-built reports) the unit-relative name
    is used, which is correct only for single-skill scans.
    """
    location = finding.file or f"{unit.unit_name}/"
    if not finding.file or not unit.unit_path or not root:
        return location
    try:
        full = os.path.join(unit.unit_path, finding.file)
        rel = os.path.relpath(full, root)
        return rel.replace(os.sep, "/")
    except ValueError:  # e.g. different drives on Windows
        return location


def _tags(rule_id: str) -> list[str]:
    """``security`` plus OWASP Agentic Skills and CWE tags for a rule."""
    tags = ["security"]
    tags += [f"OWASP-{ast}: {OWASP_AST[ast]}" for ast in owasp_for(rule_id)]
    tags += [f"external/cwe/{cwe.lower()}" for cwe in cwe_for(rule_id)]
    return tags


def scan_to_sarif(report: ScanReport, tool_version: str = "", scan_root: str | os.PathLike | None = None) -> dict:
    """Convert a scan report into a SARIF 2.1.0 document.

    ``scan_root`` (see :func:`default_sarif_root`) makes every artifact URI
    relative to the repository root, so a finding in ``skills/one`` is
    reported as ``skills/one/SKILL.md`` instead of just ``SKILL.md``
    (which would point GitHub annotations at the wrong file). The report
    itself is not modified.
    """
    root = str(scan_root) if scan_root is not None else report.scan_root
    base_uri = ScanReport(scan_root=root).scan_root_to_uri() if root else ""
    rules: dict[str, dict] = {}
    results: list[dict] = []
    for unit in report.units:
        for finding in unit.findings:
            if finding.rule_id not in rules:
                rules[finding.rule_id] = {
                    "id": finding.rule_id,
                    "name": finding.title,
                    "shortDescription": {"text": finding.title},
                    "fullDescription": {"text": finding.description},
                    "defaultConfiguration": {"level": finding.severity.sarif_level},
                    "properties": {
                        "skill": unit.unit_name,
                        "skill_format": unit.format_id,
                        "tags": _tags(finding.rule_id),
                        # GitHub code scanning ranks alerts by this number;
                        # it requires the "security" tag above.
                        "security-severity": security_severity(finding.severity),
                    },
                    "helpUri": f"{_DOCS_BASE}/RULES.md#{finding.rule_id.lower()}",
                }
            location_uri = _location_uri(root, unit, finding)
            result: dict = {
                "ruleId": finding.rule_id,
                "level": finding.severity.sarif_level,
                "message": {
                    "text": f"{finding.title}: {finding.description}"
                    + (f" Evidence: {finding.evidence}" if finding.evidence else "")
                },
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": location_uri, "uriBaseId": "%SRCROOT%"},
                            "region": {"startLine": finding.line or 1},
                        }
                    }
                ],
                "properties": {"skill": unit.unit_name, "remediation": finding.remediation},
            }
            results.append(result)

    return {
        "$schema": _SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "skillattest",
                        "version": tool_version,
                        "informationUri": "https://github.com/SaqibMehdi123/SkillAttest",
                        "rules": list(rules.values()),
                    }
                },
                "originalUriBaseIds": {"%SRCROOT%": {"uri": base_uri}},
                "results": results,
            }
        ],
    }
