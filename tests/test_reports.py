"""Tests for SVG badge rendering and report output (SARIF / markdown / console)."""

from __future__ import annotations

import json
import re
import xml.etree.ElementTree as ET

import pytest

from skillattest.cert.badge import render_badge, render_badge_from_certificate
from skillattest.cert.signer import VerifyResult
from skillattest.formats.base import discover_skills
from skillattest.report import scan_to_sarif, use_color
from skillattest.report.console import print_scan_report, print_test_summaries, print_verify_result
from skillattest.report.markdown import render_markdown_report
from skillattest.security import scan_units
from skillattest.security.models import Severity


class TestBadge:
    def test_grade_badges_valid_svg(self):
        for grade, color in (("A", "#2da44e"), ("B", "#97ca00"), ("C", "#dfb317"), ("F", "#e05d44")):
            svg = render_badge(grade)
            assert svg.startswith("<svg")
            assert color in svg
            if grade == "F":
                # 0.2.2: a failing grade is never labelled "verified"
                assert "failed" in svg
                assert "verified" not in svg
            else:
                assert "verified" in svg
            ET.fromstring(svg)  # well-formed XML

    def test_case_insensitive_grade(self):
        assert render_badge("a") == render_badge("A")

    def test_unsigned_grade_is_gray(self):
        svg = render_badge("A", signed=False)
        assert "unsigned" in svg
        assert "#6e6e6e" in svg
        assert "#2da44e" not in svg

    def test_unverified_badge(self):
        svg = render_badge(None)
        assert "unverified" in svg

    def test_custom_subtitle(self):
        svg = render_badge(None, subtitle="scanning failed")
        assert "scanning failed" in svg

    def test_cert_digest_in_title(self):
        svg = render_badge("A", cert_digest="ab" * 32)
        assert "abababababab" in svg  # first 12 chars

    def test_xss_safe(self):
        svg = render_badge(None, subtitle='<script>alert("x")</script>')
        assert "<script>" not in svg
        assert "&lt;script&gt;" in svg
        ET.fromstring(svg)

    def test_from_certificate_envelope(self):
        envelope = {"payload": {"grade": "A"}, "signature": "sig", "issuer": {}}
        svg = render_badge_from_certificate(envelope)
        assert "verified" in svg

    def test_from_unsigned_payload(self):
        payload = {"grade": "B", "issuer": {"key_fingerprint": "cd" * 32}}
        svg = render_badge_from_certificate(payload)
        assert "unsigned" in svg
        assert "cdcd" in svg


class TestSarif:
    def _sarif(self, malicious_skill):
        units = discover_skills(malicious_skill)
        report = scan_units(units)
        return scan_to_sarif(report, "0.1.0"), report

    def test_sarif_structure(self, malicious_skill):
        sarif, _ = self._sarif(malicious_skill)
        assert sarif["version"] == "2.1.0"
        assert sarif["$schema"].endswith("sarif-2.1.0.json")
        run = sarif["runs"][0]
        assert run["tool"]["driver"]["name"] == "skillattest"
        assert run["tool"]["driver"]["version"] == "0.1.0"
        assert run["tool"]["driver"]["informationUri"]
        assert run["tool"]["driver"]["rules"]
        assert run["results"]
        json.dumps(sarif)  # fully serializable

    def test_result_fields(self, malicious_skill):
        sarif, _ = self._sarif(malicious_skill)
        for result in sarif["runs"][0]["results"]:
            assert re.fullmatch(r"ST-SEC-\d+", result["ruleId"])
            assert result["level"] in ("error", "warning", "note")
            assert result["message"]["text"]
            loc = result["locations"][0]["physicalLocation"]
            assert loc["artifactLocation"]["uri"]
            assert loc["region"]["startLine"] >= 1
            assert result["properties"]["skill"]

    def test_severity_level_mapping(self, malicious_skill):
        sarif, report = self._sarif(malicious_skill)
        levels = {r["ruleId"] for r in sarif["runs"][0]["results"] if r["level"] == "error"}
        assert levels  # high findings exist and map to error
        by_id: dict = {}
        for f in report.findings:
            by_id[f.rule_id] = max(f.severity, by_id.get(f.rule_id, f.severity))
        for rid in levels:
            assert by_id[rid] >= Severity.HIGH

    def test_rules_indexed_with_help(self, malicious_skill):
        sarif, _ = self._sarif(malicious_skill)
        for rule in sarif["runs"][0]["tool"]["driver"]["rules"]:
            assert rule["id"]
            assert rule["shortDescription"]["text"]
            assert rule["helpUri"].endswith(rule["id"].lower())

    def test_empty_report_still_valid(self, valid_skill):
        units = discover_skills(valid_skill)
        report = scan_units(units)
        sarif = scan_to_sarif(report, "0.1.0")
        assert sarif["runs"][0]["results"] == []


class TestMarkdownReport:
    def _report(self, valid_skill):
        units = discover_skills(valid_skill)
        return scan_units(units)

    def test_contains_grade_and_sections(self, valid_skill):
        md = render_markdown_report(
            report=self._report(valid_skill),
            summaries=[],
            grade="B",
            score=90.0,
            signed=True,
        )
        assert "grade **B** (90.0)" in md
        assert "### Security" in md
        assert "### Functional tests" in md
        assert "_No functional test suite" in md
        assert "skillattest verify" in md

    def test_test_table_rendered(self, valid_skill):
        from skillattest.testing.runner import RunSummary, TestResult

        s = RunSummary(suite_name="suite", skill_name="text-reverser")
        s.results = [
            TestResult(name="a", status="pass", duration_ms=1),
            TestResult(name="b", status="fail", duration_ms=1),
        ]
        md = render_markdown_report(
            report=self._report(valid_skill), summaries=[s],
            grade="B", score=75.0, signed=False,
        )
        assert "| `text-reverser` | suite | 2 | 1 | 1 | 0 |" in md
        assert "unsigned" in md

    def test_judge_skip_note(self, valid_skill):
        from skillattest.testing.runner import RunSummary, TestResult

        s = RunSummary(suite_name="suite", skill_name="x")
        s.results = [TestResult(name="a", status="pass", duration_ms=1)]
        s.judge_skipped = 2
        md = render_markdown_report(
            report=self._report(valid_skill), summaries=[s],
            grade="A", score=100.0,
        )
        assert "2 judge evaluation(s) skipped" in md
        assert "SKILLATTEST_LLM_API_KEY" in md


class TestConsoleOutput:
    def test_scan_report_renders(self, malicious_skill, capsys):
        units = discover_skills(malicious_skill)
        report = scan_units(units)
        print_scan_report(report, color=False)
        out = capsys.readouterr().out
        assert "SkillAttest security scan" in out
        assert "ST-SEC-007" in out
        assert "RESULT: FAIL" in out
        assert "Policy: fails on high+" in out

    def test_scan_report_pass(self, valid_skill, capsys):
        units = discover_skills(valid_skill)
        print_scan_report(scan_units(units), color=False)
        out = capsys.readouterr().out
        assert "RESULT: PASS" in out
        assert "no findings" in out

    @pytest.mark.sandbox
    def test_test_summary_renders(self, valid_skill, capsys):
        from skillattest.testing.runner import run_suite
        from skillattest.testing.suite import load_suite

        units = discover_skills(valid_skill)
        summary = run_suite(load_suite(valid_skill / "skillattest.yaml"), units[0])
        print_test_summaries([summary], color=False, judge_available=False)
        out = capsys.readouterr().out
        assert "SkillAttest functional tests" in out
        assert "PASS" in out
        assert "Total: 5" in out
        assert "passed: 5" in out
        # valid-skill's suite has no judge case, so no skip note
        if summary.judge_skipped == 0:
            assert "judge skipped" not in out

    def test_verify_result_renders(self, capsys):
        print_verify_result(
            VerifyResult(valid=False, errors=["signature verification failed: InvalidSignature"]),
            ["certificate expired on 2020-01-01T00:00:00Z"],
            color=False,
        )
        out = capsys.readouterr().out
        assert "INVALID" in out
        assert "signature verification failed" in out
        assert "WARNING" in out

    def test_use_color_respects_no_color(self, monkeypatch):
        monkeypatch.setenv("NO_COLOR", "1")
        assert use_color() is False
        monkeypatch.delenv("NO_COLOR")
        assert use_color() is False  # pytest captures are not ttys
