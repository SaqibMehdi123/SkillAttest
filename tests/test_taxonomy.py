"""OWASP Agentic Skills Top 10 / CWE mapping, SARIF tags and `skillattest rules`."""

from __future__ import annotations

import json

from skillattest.cli import main
from skillattest.report.sarif import scan_to_sarif
from skillattest.security.models import Finding, ScanReport, Severity, UnitScan
from skillattest.security.scanner import builtin_rules
from skillattest.security.taxonomy import (
    OWASP_AST,
    RULE_STANDARDS,
    owasp_counts,
    security_severity,
    standards_for,
)


def test_every_builtin_rule_is_mapped():
    """A new rule must be placed in the taxonomy on purpose."""
    missing = [r.id for r in builtin_rules() if r.id not in RULE_STANDARDS]
    assert missing == []


def test_mapping_uses_known_ids_only():
    for owasp, cwe in RULE_STANDARDS.values():
        assert set(owasp) <= set(OWASP_AST)
        assert all(c.startswith("CWE-") for c in cwe)


def test_finding_dict_carries_standards():
    f = Finding("ST-SEC-001", Severity.HIGH, "t", "d")
    data = f.to_dict()
    assert data["owasp_ast"] == ["AST01"] and data["cwe"] == ["CWE-798"]
    assert standards_for("ACME-001") == {"owasp_ast": [], "cwe": []}


def test_owasp_counts_in_ast_order():
    findings = [Finding("ST-SEC-027", Severity.LOW, "t", "d"), Finding("ST-SEC-003", Severity.HIGH, "t", "d")]
    assert list(owasp_counts(findings).items()) == [("AST01", 1), ("AST05", 1), ("AST07", 1)]


def test_sarif_rule_tags_and_security_severity():
    report = ScanReport(units=[UnitScan("s", "agent-skills", findings=[Finding("ST-SEC-007", Severity.HIGH, "RCE", "d", file="SKILL.md", line=3)])])
    rule = scan_to_sarif(report)["runs"][0]["tool"]["driver"]["rules"][0]
    tags = rule["properties"]["tags"]
    assert tags[0] == "security"
    assert "OWASP-AST01: Malicious Skills" in tags
    assert "external/cwe/cwe-494" in tags
    assert rule["properties"]["security-severity"] == security_severity(Severity.HIGH) == "8.0"


def test_rules_command_json(capsys):
    assert main(["rules", "--json"]) == 0
    data = json.loads(capsys.readouterr().out)
    ids = [r["id"] for r in data["rules"]]
    assert ids == sorted(ids) and len(ids) == len(builtin_rules())
    assert all("owasp_ast" in r and "cwe" in r for r in data["rules"])


def test_rules_command_owasp_coverage(capsys):
    assert main(["rules", "--owasp", "--json"]) == 0
    rows = json.loads(capsys.readouterr().out)["owasp_agentic_skills_top10"]
    assert [r["id"] for r in rows] == list(OWASP_AST)
    assert all(r["rules"] or r["feature"] for r in rows)  # every risk is addressed somehow


def test_rules_command_text(capsys):
    assert main(["rules", "--no-color"]) == 0
    out = capsys.readouterr().out
    assert "ST-SEC-001" in out and "CWE-798" in out
