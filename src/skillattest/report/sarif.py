"""SARIF 2.1.0 output for GitHub code scanning and other CI consumers."""

from __future__ import annotations

import os
from pathlib import Path

from ..fsutil import is_within
from ..security.models import ScanReport
from ..security.taxonomy import OWASP_AST, cwe_for, owasp_for, security_severity

__all__ = ["default_sarif_root", "merge_sarif", "scan_to_sarif"]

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


def merge_sarif(documents: list[dict]) -> dict:
    """Combine SARIF documents from several scans into one document with one
    run, as GitHub code scanning accepts only one run per category.

    Rules are combined by id. Locations from a scan whose source root differs
    from the first one become absolute ``file:`` URIs, so no finding is
    reported against the wrong file.
    """
    from urllib.parse import urljoin

    runs = [run for doc in documents for run in doc.get("runs", [])]
    if not runs:
        return {"$schema": _SARIF_SCHEMA, "version": "2.1.0", "runs": []}
    first = runs[0]
    root = first.get("originalUriBaseIds", {}).get("%SRCROOT%", {}).get("uri", "")
    rules: dict[str, dict] = {}
    results: list[dict] = []
    for run in runs:
        for rule in run.get("tool", {}).get("driver", {}).get("rules", []):
            rules.setdefault(rule["id"], rule)
        run_root = run.get("originalUriBaseIds", {}).get("%SRCROOT%", {}).get("uri", "")
        for result in run.get("results", []):
            if run_root != root:
                for loc in result.get("locations", []):
                    art = loc.get("physicalLocation", {}).get("artifactLocation", {})
                    if art.get("uriBaseId") == "%SRCROOT%" and run_root:
                        art["uri"] = urljoin(run_root, art.get("uri", ""))
                        art.pop("uriBaseId", None)
            results.append(result)
    driver = dict(first["tool"]["driver"])
    driver["rules"] = list(rules.values())
    index = {rule["id"]: i for i, rule in enumerate(driver["rules"])}
    for result in results:
        if "ruleIndex" in result and result.get("ruleId") in index:
            result["ruleIndex"] = index[result["ruleId"]]
    merged_run = {key: value for key, value in first.items() if key not in ("tool", "results")}
    merged_run["tool"] = {**first["tool"], "driver": driver}
    merged_run["results"] = results
    return {"$schema": documents[0].get("$schema", _SARIF_SCHEMA), "version": "2.1.0", "runs": [merged_run]}


def _merge_files(out: str, inputs: list[str]) -> int:
    import json

    documents = [json.loads(Path(f).read_text(encoding="utf-8")) for f in inputs]
    Path(out).write_text(json.dumps(merge_sarif(documents), indent=2) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":  # used by the GitHub Action: python -m skillattest.report.sarif OUT IN...
    import sys

    if len(sys.argv) < 3:
        print("usage: python -m skillattest.report.sarif OUT.sarif IN.sarif [IN.sarif ...]", file=sys.stderr)
        sys.exit(2)
    sys.exit(_merge_files(sys.argv[1], sys.argv[2:]))
