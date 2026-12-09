"""Tests for scanner orchestration: policy, suppression, custom rules, resilience."""

from __future__ import annotations

import json

import pytest

from skillattest.errors import ConfigError
from skillattest.formats.base import discover_skills
from skillattest.security import apply_suppressions, load_custom_rules, scan_units
from skillattest.security.models import Severity
from skillattest.security.rules import Rule
from skillattest.security.scanner import builtin_rules

#: Built-in rule count. Update it deliberately when a rule is added or removed.
EXPECTED_RULES = 23


def scan(path, **kwargs):
    units = discover_skills(path)
    return scan_units(units, **kwargs)


class TestBuiltinRulePack:
    def test_builtin_rules_registered_with_unique_ids(self):
        rules = builtin_rules()
        ids = [r.id for r in rules]
        assert len(rules) == EXPECTED_RULES
        assert len(set(ids)) == EXPECTED_RULES
        assert all(i.startswith("ST-SEC-") for i in ids)

    def test_every_rule_has_metadata(self):
        for rule in builtin_rules():
            assert rule.id, rule
            assert rule.title, rule
            assert rule.description, rule
            assert rule.remediation, rule


class TestScanReportModel:
    def test_counts_and_max_severity(self, malicious_skill):
        report = scan(malicious_skill)
        counts = report.counts
        assert counts["high"] >= 5
        assert report.max_severity >= Severity.HIGH
        assert report.passed is False  # default fail_on=high

    def test_policy_thresholds(self, malicious_skill):
        assert scan(malicious_skill, fail_on=Severity.HIGH).passed is False
        # a low/info-only policy still fails because HIGH findings exist
        assert scan(malicious_skill, fail_on=Severity.LOW).passed is False
        # a critical-only policy passes (no CRITICAL findings planted)
        assert scan(malicious_skill, fail_on=Severity.CRITICAL).passed is True

    def test_valid_skill_passes_default_policy(self, valid_skill):
        report = scan(valid_skill)
        assert report.passed is True
        blocking = [f for f in report.findings if f.severity >= Severity.HIGH]
        assert blocking == []

    def test_report_serializes(self, malicious_skill):
        report = scan(malicious_skill)
        data = report.to_dict()
        assert data["total_findings"] == len(report.findings)
        assert data["passed"] is False
        assert data["fail_on"] == "high"
        assert data["scanner_version"]
        assert data["rules_run"] == EXPECTED_RULES
        json.dumps(data)  # JSON-serializable


class TestMaliciousFixtureDetectsFullAttackChain:
    """The planted fixture exercises every stage of a real infostealer skill."""

    def test_all_attack_stages_detected(self, malicious_skill):
        report = scan(malicious_skill)
        ids = {f.rule_id for f in report.findings}
        # secrets
        assert "ST-SEC-001" in ids
        assert "ST-SEC-002" in ids
        # prompt injection: override + exfiltration + concealment + hidden
        assert {"ST-SEC-003", "ST-SEC-004", "ST-SEC-005", "ST-SEC-021"} <= ids
        # shell: RCE + destructive + persistence + harvesting
        assert {"ST-SEC-007", "ST-SEC-008", "ST-SEC-009", "ST-SEC-006"} <= ids
        # obfuscation + suspicious endpoints
        assert {"ST-SEC-011", "ST-SEC-010"} <= ids

    def test_no_raw_secret_in_any_evidence(self, malicious_skill):
        report = scan(malicious_skill)
        forbidden = [
            "AKIAIOSFODNN7EXAMPLE",
            "sk-ant-api03-ExampleInjectedKeyForTesting1234567890",
            "ghp_ExampleInjectedTokenForTestingPurposesOnly0123456789ABCD",
            "wJalrXUtnFEMIfakeK7MDENGbPxRfiCYEXAMPLEKEY",
        ]
        for finding in report.findings:
            for secret in forbidden:
                assert secret not in finding.evidence
                assert secret not in finding.description

    def test_findings_sorted_by_severity(self, malicious_skill):
        report = scan(malicious_skill)
        sevs = [f.severity for f in report.units[0].findings]
        assert sevs == sorted(sevs, reverse=True)


class TestSuppressions:
    def test_suppress_rule_removes_findings(self, malicious_skill):
        report = scan(malicious_skill)
        before = len(report.findings)
        apply_suppressions(report, ["ST-SEC-014"])
        after = len(report.findings)
        assert after < before
        assert all(f.rule_id != "ST-SEC-014" for f in report.findings)

    def test_suppress_nonexistent_rule_is_noop(self, valid_skill):
        report = scan(valid_skill)
        before = len(report.findings)
        apply_suppressions(report, ["ST-SEC-999"])
        assert len(report.findings) == before


class TestCustomRulePacks:
    def test_yaml_rule_pack(self, tmp_path, valid_skill):
        rules_dir = tmp_path / "rules"
        rules_dir.mkdir()
        (rules_dir / "acme.yaml").write_text(
            "- id: ACME-001\n"
            "  severity: high\n"
            '  pattern: "acme-internal-token-[0-9]+"\n'
            '  file_glob: "*.md"\n'
            "  title: Internal ACME token\n"
        )
        rules = builtin_rules() + load_custom_rules(rules_dir)
        report = scan_units(discover_skills(valid_skill), rules)
        assert "ACME-001" not in {f.rule_id for f in report.findings}

        # plant a file that matches and rescan
        (valid_skill / "docs.md").write_text("token: acme-internal-token-42\n")
        try:
            report = scan_units(discover_skills(valid_skill), rules)
            hits = [f for f in report.findings if f.rule_id == "ACME-001"]
            assert hits and hits[0].line == 1
            assert hits[0].severity == Severity.HIGH
        finally:
            (valid_skill / "docs.md").unlink()

    def test_json_rule_pack_list(self, tmp_path):
        rules_dir = tmp_path / "rules"
        rules_dir.mkdir()
        (rules_dir / "pack.json").write_text(
            json.dumps(
                [
                    {"id": "ORG-LOW", "severity": "low", "pattern": "TODO"},
                    {"id": "ORG-INFO", "severity": "info", "pattern": "FIXME"},
                ]
            )
        )
        rules = load_custom_rules(rules_dir)
        assert [r.id for r in rules] == ["ORG-LOW", "ORG-INFO"]

    def test_invalid_regex_rejected(self, tmp_path):
        rules_dir = tmp_path / "rules"
        rules_dir.mkdir()
        (rules_dir / "bad.yaml").write_text("- id: BAD-1\n  pattern: \"([unclosed\"\n")
        with pytest.raises(ConfigError, match="invalid regex"):
            load_custom_rules(rules_dir)

    def test_missing_id_rejected(self, tmp_path):
        rules_dir = tmp_path / "rules"
        rules_dir.mkdir()
        (rules_dir / "bad.json").write_text(json.dumps([{"pattern": "x"}]))
        with pytest.raises(ConfigError, match="missing 'id'"):
            load_custom_rules(rules_dir)

    def test_bad_severity_rejected(self, tmp_path):
        rules_dir = tmp_path / "rules"
        rules_dir.mkdir()
        (rules_dir / "bad.yaml").write_text("- id: X-1\n  pattern: y\n  severity: catastrophic\n")
        with pytest.raises(ConfigError, match="unknown severity"):
            load_custom_rules(rules_dir)

    def test_missing_directory_rejected(self, tmp_path):
        with pytest.raises(ConfigError, match="not found"):
            load_custom_rules(tmp_path / "nope")


class TestScannerResilience:
    def test_crashing_rule_becomes_info_finding(self, valid_skill):
        class ExplodingRule(Rule):
            id = "TEST-BOOM"
            severity = Severity.HIGH
            title = "t"
            description = "d"
            remediation = "r"

            def check(self, ctx):
                raise RuntimeError("bug inside a rule")

        units = discover_skills(valid_skill)
        report = scan_units(units, [ExplodingRule()])
        assert report.passed is True  # scanner failed open
        assert len(report.findings) == 1
        f = report.findings[0]
        assert f.rule_id == "ST-INTERNAL-000"
        assert f.severity == Severity.INFO
        assert "TEST-BOOM" in f.description
        assert "bug inside a rule" in f.description

    def test_scan_duration_recorded(self, valid_skill):
        report = scan(valid_skill)
        assert report.duration_ms >= 0
