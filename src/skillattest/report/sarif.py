"""SARIF 2.1.0 output for GitHub code scanning and other CI consumers."""

from __future__ import annotations

import os

from ..security.models import ScanReport

__all__ = ["scan_to_sarif"]

_SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
_DOCS_BASE = "https://github.com/SaqibMehdi123/SkillAttest/blob/main/docs"


def _location_uri(report: ScanReport, unit, finding) -> str:
    """URI relative to the scan root so annotations land on the right file.

    Without ``unit_path`` (e.g. hand-built reports) the unit-relative name
    is used, which is correct only for single-skill scans.
    """
    location = finding.file or f"{unit.unit_name}/"
    if not finding.file or not unit.unit_path:
        return location
    try:
        full = os.path.join(unit.unit_path, finding.file)
        rel = os.path.relpath(full, report.scan_root)
        return rel.replace(os.sep, "/")
    except ValueError:
        return location


def scan_to_sarif(report: ScanReport, tool_version: str = "", scan_root: str | os.PathLike | None = None) -> dict:
    """Convert a scan report into a SARIF 2.1.0 document.

    ``scan_root`` (the path that was scanned) makes every artifact URI
    relative to the repository root, so a finding in ``skills/one`` is
    reported as ``skills/one/SKILL.md`` instead of just ``SKILL.md``
    (which would point GitHub annotations at the wrong file).
    """
    if scan_root is not None:
        report.scan_root = str(scan_root)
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
                    "properties": {"skill": unit.unit_name, "skill_format": unit.format_id},
                    "helpUri": f"{_DOCS_BASE}/RULES.md#{finding.rule_id.lower()}",
                }
            location_uri = _location_uri(report, unit, finding)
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
                "originalUriBaseIds": {"%SRCROOT%": {"uri": report.scan_root_to_uri()}},
                "results": results,
            }
        ],
    }
