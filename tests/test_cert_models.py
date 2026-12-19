"""Tests for certificate grading, payload schema and full verification."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from skillattest.cert.models import (
    GRADE_ORDER,
    UnitGrade,
    build_payload,
    compute_unit_grade,
    overall_grade,
    verify_certificate,
)
from skillattest.cert.signer import generate_keypair, load_private_key, sign_payload
from skillattest.formats.base import discover_skills
from skillattest.security import scan_units
from skillattest.security.models import Finding, Severity
from skillattest.testing.hash import canonical_tree_hash
from skillattest.testing.runner import RunSummary, TestResult


def finding(sev: Severity, rule="ST-TEST-1"):
    return Finding(rule_id=rule, severity=sev, title="t", description="d")


def summary(total=4, passed=4, judge_skipped=0, exercising=None, content=None):
    """``exercising``/``content``: how many cases run the skill's code / also
    check its output (default: every case, i.e. a suite that meets the A minimum)."""
    exercising = total if exercising is None else exercising
    content = exercising if content is None else content
    s = RunSummary(suite_name="s", skill_name="k")
    results = [
        TestResult(
            name=f"c{i}", status="pass" if i < passed else "fail", duration_ms=1,
            exercises_skill=i < exercising, checks_content=i < content,
        )
        for i in range(total)
    ]
    s.results = results
    s.judge_skipped = judge_skipped
    return s


class TestUnitGrading:
    def test_perfect_skill_with_suite_is_A(self):
        g = compute_unit_grade([], summary())
        assert g.grade == "A"
        assert g.score == 100.0
        assert g.reasons == []

    def test_a_needs_three_cases(self):
        g = compute_unit_grade([], summary(total=2, passed=2))
        assert g.grade == "B"
        assert any("2 case(s) ran, 3 needed" in r for r in g.reasons)

    def test_a_needs_cases_that_run_the_skill(self):
        g = compute_unit_grade([], summary(total=5, passed=5, exercising=1))
        assert g.grade == "B"
        assert any("1 case(s) run the skill's own code, 2 needed" in r for r in g.reasons)

    def test_a_needs_an_output_check(self):
        g = compute_unit_grade([], summary(total=4, passed=4, exercising=4, content=0))
        assert g.grade == "B"
        assert any("also checks its output" in r for r in g.reasons)

    def test_a_minimum_met_exactly(self):
        g = compute_unit_grade([], summary(total=3, passed=3, exercising=2, content=1))
        assert g.grade == "A"

    def test_no_suite_caps_at_B(self):
        g = compute_unit_grade([], None)
        assert g.grade == "B"
        assert g.score == 90.0
        assert any("capped at B" in r for r in g.reasons)

    def test_failing_suite_caps_at_B(self):
        g = compute_unit_grade([], summary(total=4, passed=3))
        assert g.grade == "B"
        assert any("failing" in r for r in g.reasons)

    def test_high_finding_is_F_regardless_of_tests(self):
        g = compute_unit_grade([finding(Severity.HIGH)], summary())
        assert g.grade == "F"
        assert g.score == 0.0
        assert "block certification" in g.reasons[0]

    def test_critical_finding_is_F(self):
        assert compute_unit_grade([finding(Severity.CRITICAL)], None).grade == "F"

    def test_medium_findings_reduce_score(self):
        g = compute_unit_grade([finding(Severity.MEDIUM)] * 2, summary())
        # security = 100 - 16 = 84, blended with 100 -> 92 -> A
        assert g.score == 92.0
        assert g.grade == "A"

    def test_many_mediums_drop_to_C(self):
        findings = [finding(Severity.MEDIUM, f"ST-X-{i}") for i in range(6)]
        g = compute_unit_grade(findings, summary(total=2, passed=1))
        # security = 100-48 = 52; tests 50% -> (52+50)/2 = 51 -> F
        assert g.grade == "F"

    def test_low_and_info_findings_weigh_less(self):
        findings = [finding(Severity.LOW)] * 3 + [finding(Severity.INFO)]
        g = compute_unit_grade(findings, summary())
        # security = 100 - 9 - 1 = 90; blended = 95 -> A
        assert g.score == 95.0
        assert g.grade == "A"

    def test_security_floor_at_40(self):
        findings = [finding(Severity.MEDIUM, f"ST-M-{i}") for i in range(10)]
        g = compute_unit_grade(findings, summary(total=4, passed=4))
        # security floored at 40, blended with 100 -> 70 -> C
        assert g.score == 70.0
        assert g.grade == "C"

    def test_judge_skip_recorded_as_reason(self):
        g = compute_unit_grade([], summary(judge_skipped=1))
        assert any("judge case(s) skipped" in r for r in g.reasons)

    def test_empty_summary_behaves_like_no_suite(self):
        empty = RunSummary(suite_name="s", skill_name="k")
        g = compute_unit_grade([], empty)
        assert g.grade == "B"  # capped


class TestOverallGrade:
    def test_weakest_skill_wins(self):
        grades = [UnitGrade("A", 95, []), UnitGrade("B", 80, []), UnitGrade("C", 65, [])]
        g = overall_grade(grades)
        assert g.grade == "C"
        assert g.score == 65
        assert any("weakest" in r for r in g.reasons)

    def test_all_same_grade_no_weakest_note(self):
        grades = [UnitGrade("A", 100, []), UnitGrade("A", 92, [])]
        g = overall_grade(grades)
        assert g.grade == "A"
        assert not any("weakest" in r for r in g.reasons)

    def test_empty_collection_is_F(self):
        g = overall_grade([])
        assert g.grade == "F"
        assert "no skill units" in g.reasons[0]

    def test_grade_order(self):
        assert GRADE_ORDER == ("A", "B", "C", "F")


class TestBuildPayload:
    def test_payload_schema_and_fields(self, valid_skill):
        units = discover_skills(valid_skill)
        report = scan_units(units)
        s = summary(total=5, passed=5)
        s.skill_name = units[0].name
        s.skill_dir = str(units[0].path)
        payload = build_payload(
            units=units,
            report=report,
            summaries={str(units[0].path): s},
            grade=UnitGrade("A", 100.0, []),
            issuer_name="Test Issuer",
            key_fingerprint="ab" * 32,
            tool_version="0.1.0",
            rules_version="2026.12.0",
            validity_days=90,
            judge_used=False,
            llm_model=None,
            suppressed_rules=[],
        )
        assert payload["schema"] == "skillattest-certificate/v1"
        assert payload["grade"] == "A"
        assert payload["issuer"]["name"] == "Test Issuer"
        assert payload["issuer"]["key_fingerprint"] == "ab" * 32
        assert payload["policy"]["fail_on"] == "high"
        assert payload["evaluation"]["mode"] == "deterministic"
        assert payload["tests"]["cases"] == 5
        assert payload["tests"]["pass_rate"] == 1.0
        skill = payload["skills"][0]
        assert skill["name"] == "text-reverser"
        assert skill["format"] == "agent-skills"
        assert skill["content_hash"] == canonical_tree_hash(valid_skill)
        assert skill["vercel_computed_hash"] is None  # not a vercel layout
        assert skill["has_suite"] is True
        assert skill["tests"]["passed"] == 5
        # timestamps parse and expire in the future
        issued = datetime.strptime(payload["issued_at"], "%Y-%m-%dT%H:%M:%SZ")
        expires = datetime.strptime(payload["expires_at"], "%Y-%m-%dT%H:%M:%SZ")
        assert expires - issued == timedelta(days=90)
        assert expires > datetime.now(timezone.utc).replace(tzinfo=None)

    def test_vercel_skill_carries_vercel_hash(self, fixtures):
        units = discover_skills(fixtures / "vercel-repo")
        report = scan_units(units)
        payload = build_payload(
            units=units, report=report, summaries={},
            grade=UnitGrade("B", 90.0, []),
            issuer_name="", key_fingerprint=None,
            tool_version="0.1.0", rules_version="x", validity_days=30,
            judge_used=False, llm_model=None, suppressed_rules=[],
        )
        assert payload["skills"][0]["vercel_computed_hash"] is not None


class TestVerifyCertificate:
    def _signed(self, tmp_path, valid_skill, **certify_kwargs):
        units = discover_skills(valid_skill)
        report = scan_units(units)
        payload = build_payload(
            units=units, report=report, summaries={},
            grade=UnitGrade("B", 90.0, []), issuer_name="t",
            key_fingerprint=None, tool_version="0.1.0", rules_version="x",
            validity_days=certify_kwargs.get("validity_days", 90),
            judge_used=False, llm_model=None, suppressed_rules=[],
        )
        keys = generate_keypair(tmp_path / "keys", name="signer")
        key = load_private_key(keys[0])
        return sign_payload(payload, key)

    def test_valid_certificate_with_content(self, tmp_path, valid_skill):
        envelope = self._signed(tmp_path, valid_skill)
        result, warnings = verify_certificate(envelope, skill_path=valid_skill)
        assert result.valid is True
        assert warnings == []

    def test_content_drift_warning(self, tmp_path, valid_skill):
        envelope = self._signed(tmp_path, valid_skill)
        # user edits the skill after certification
        (valid_skill / "SKILL.md").write_text(
            (valid_skill / "SKILL.md").read_text() + "\n## edited after certification\n"
        )
        try:
            result, _warnings = verify_certificate(envelope, skill_path=valid_skill)
            assert result.valid is False  # 0.2.2: content drift is a hard failure
            assert any("hash mismatch" in e for e in result.errors)
        finally:
            content = (valid_skill / "SKILL.md").read_text()
            (valid_skill / "SKILL.md").write_text(content.replace("\n## edited after certification\n", ""))

    def test_expired_certificate_warns(self, tmp_path, valid_skill):
        envelope = self._signed(tmp_path, valid_skill, validity_days=-10)
        result, warnings = verify_certificate(envelope)
        assert result.valid is True  # signature valid; expiry is a warning
        assert any("expired" in w for w in warnings)

    def test_expiry_check_can_be_skipped(self, tmp_path, valid_skill):
        envelope = self._signed(tmp_path, valid_skill, validity_days=-10)
        result, warnings = verify_certificate(envelope, check_expiry=False)
        assert result.valid is True
        assert warnings == []

    def test_malformed_expiry_is_error(self, tmp_path, valid_skill):
        # tampering would break the signature first, so the signer itself
        # must produce a payload with a malformed expiry (e.g. hand-built)
        envelope = self._signed(tmp_path, valid_skill)
        keys = generate_keypair(tmp_path / "keys2", name="signer2")
        key = load_private_key(keys[0])
        envelope["payload"]["expires_at"] = "not-a-date"
        envelope = sign_payload(envelope["payload"], key)
        result, _ = verify_certificate(envelope)
        assert result.valid is False
        assert any("malformed expires_at" in e for e in result.errors)

    def test_unknown_schema_rejected(self, tmp_path, valid_skill):
        envelope = self._signed(tmp_path, valid_skill)
        envelope["payload"]["schema"] = "evil/v9"
        result, _ = verify_certificate(envelope)
        assert result.valid is False

    def test_missing_skill_at_path_warns(self, tmp_path, valid_skill, fixtures):
        envelope = self._signed(tmp_path, valid_skill)
        result, warnings = verify_certificate(envelope, skill_path=fixtures / "collection-repo")
        assert result.valid is True
        assert any("not found" in w for w in warnings)
