"""Certificate payload schema, grading and verification semantics.

Schema (v1) — full documentation in docs/CERTIFICATE_SPEC.md::

    {
      "schema": "skillcert-certificate/v1",
      "issued_at": "2026-12-05T12:00:00Z",
      "expires_at": "2027-03-05T12:00:00Z",
      "tool": {"name": "skillcert", "version": "...", "rules_version": "..."},
      "issuer": {"name": "...", "key_fingerprint": "sha256-hex" | null},
      "grade": "A" | "B" | "C" | "F",
      "score": 92.5,
      "grade_reasons": ["..."],
      "policy": {"fail_on": "high", "suppressed_rules": []},
      "evaluation": {"mode": "deterministic" | "deterministic+llm-judge", "llm_model": null},
      "security": {"passed": true, "counts": {...}, "total_findings": 2},
      "tests": {"suites": 1, "cases": 4, "passed": 4, "failed": 0, "errored": 0,
                "pass_rate": 1.0, "judge_used": false, "judge_skipped": 0},
      "skills": [
        {"name": "...", "format": "agent-skills",
         "content_hash": "<canonical-tree-sha256>", "hash_algorithm": "skillcert-tree-sha256",
         "vercel_computed_hash": "<hash or null>", "files": 3,
         "findings": {"high": 0, ...},
         "tests": {"cases": 4, "passed": 4, "pass_rate": 1.0}}
      ]
    }
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

from ..errors import VerificationError
from ..security.models import ScanReport, Severity
from ..testing.hash import canonical_tree_hash, vercel_computed_hash
from ..testing.runner import RunSummary
from ..testing.suite import find_suite
from .signer import VerifyResult, verify_envelope

__all__ = [
    "GRADE_ORDER",
    "UnitGrade",
    "compute_unit_grade",
    "overall_grade",
    "build_payload",
    "verify_certificate",
]

GRADE_ORDER = ("A", "B", "C", "F")


@dataclass(frozen=True)
class UnitGrade:
    grade: str
    score: float
    reasons: list[str]


def compute_unit_grade(findings: list, summary: RunSummary | None) -> UnitGrade:
    """Grade one skill unit from its findings and test summary.

    Rules:
    * any HIGH or CRITICAL finding -> F (not certifiable);
    * security score: 100 - 8*medium - 3*low - 1*info (floor 40);
    * functional score: suite pass rate; without a suite the unit caps at B;
    * a suite with failures caps at B;
    * final score blends 50/50 security and functional (no suite: security*0.9);
    * grades: A >= 90, B >= 75, C >= 60, else F.
    """
    reasons: list[str] = []
    blocking = [f for f in findings if f.severity >= Severity.HIGH]
    if blocking:
        worst = max(f.severity for f in blocking)
        reasons.append(
            f"{len(blocking)} finding(s) at {worst.label} or above severity block certification"
        )
        return UnitGrade("F", 0.0, reasons)

    counts = {s.name.lower(): 0 for s in Severity}
    for f in findings:
        counts[f.severity.label] += 1
    security_score = max(40, 100 - 8 * counts["medium"] - 3 * counts["low"] - counts["info"])

    has_suite = summary is not None and summary.total > 0
    if has_suite:
        test_score = summary.pass_rate * 100
        score = 0.5 * security_score + 0.5 * test_score
        if summary.pass_rate < 1.0:
            reasons.append("test suite has failing or erroring cases")
        if summary.judge_skipped:
            reasons.append(f"{summary.judge_skipped} judge case(s) skipped (no LLM configured)")
    else:
        score = security_score * 0.9
        reasons.append("no functional test suite (grade capped at B)")

    if score >= 90:
        grade = "A"
    elif score >= 75:
        grade = "B"
    elif score >= 60:
        grade = "C"
    else:
        grade = "F"
    # Enforce the documented caps: an A requires a full suite that fully
    # passes; anything less tops out at B.
    if grade == "A":
        if not has_suite:
            grade = "B"
            reasons.append("A requires a functional test suite; capped at B")
        elif summary.pass_rate < 1.0:
            grade = "B"
            reasons.append("A requires all test cases to pass; capped at B")
    if grade == "F":
        reasons.append("composite score below 60")
    return UnitGrade(grade, round(score, 1), reasons)


def overall_grade(unit_grades: list[UnitGrade]) -> UnitGrade:
    """A collection is as strong as its weakest skill."""
    if not unit_grades:
        return UnitGrade("F", 0.0, ["no skill units found"])
    worst = max(unit_grades, key=lambda g: GRADE_ORDER.index(g.grade))
    reasons = list(worst.reasons)
    if any(g.grade != worst.grade for g in unit_grades):
        reasons.append("grade is the weakest across all skills in the collection")
    return UnitGrade(worst.grade, min(g.score for g in unit_grades), reasons)


def _now() -> datetime:
    return datetime.now(timezone.utc)


def build_payload(
    *,
    units,
    report: ScanReport,
    summaries: dict[str, RunSummary],
    grade: UnitGrade,
    issuer_name: str,
    key_fingerprint: str | None,
    tool_version: str,
    rules_version: str,
    validity_days: int,
    judge_used: bool,
    llm_model: str | None,
    suppressed_rules: list[str],
) -> dict:
    now = _now()
    expires = now + timedelta(days=validity_days)

    skills = []
    for unit in units:
        unit_findings = [f for u in report.units if u.unit_name == unit.name for f in u.findings]
        counts = {s.name.lower(): 0 for s in Severity}
        for f in unit_findings:
            counts[f.severity.label] += 1
        summary = summaries.get(unit.name)
        try:
            content_hash = canonical_tree_hash(unit.path)
        except (OSError, ValueError):
            content_hash = ""
        vercel_hash = None
        if unit.format_id == "vercel-skills":
            try:
                vercel_hash = vercel_computed_hash(unit.path)
            except (OSError, ValueError):
                vercel_hash = None
        skills.append(
            {
                "name": unit.name,
                "format": unit.format_id,
                "content_hash": content_hash,
                "hash_algorithm": "skillcert-tree-sha256",
                "vercel_computed_hash": vercel_hash,
                "files": unit.file_count,
                "has_suite": summary is not None and summary.total > 0,
                "findings": counts,
                "tests": (
                    {
                        "cases": summary.total,
                        "passed": summary.passed,
                        "failed": summary.failed,
                        "errored": summary.errored,
                        "pass_rate": round(summary.pass_rate, 4),
                    }
                    if summary
                    else None
                ),
            }
        )

    total_cases = sum(s.total for s in summaries.values())
    passed_cases = sum(s.passed for s in summaries.values())
    failed_cases = sum(s.failed for s in summaries.values())
    errored_cases = sum(s.errored for s in summaries.values())
    suites = sum(1 for s in summaries.values() if s.total > 0)
    pass_rate = (passed_cases / total_cases) if total_cases else 0.0

    return {
        "schema": "skillcert-certificate/v1",
        "issued_at": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "expires_at": expires.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "tool": {"name": "skillcert", "version": tool_version, "rules_version": rules_version},
        "issuer": {"name": issuer_name, "key_fingerprint": key_fingerprint},
        "grade": grade.grade,
        "score": grade.score,
        "grade_reasons": grade.reasons,
        "policy": {"fail_on": report.fail_on.label, "suppressed_rules": sorted(set(suppressed_rules))},
        "evaluation": {
            "mode": "deterministic+llm-judge" if judge_used else "deterministic",
            "llm_model": llm_model if judge_used else None,
        },
        "security": {
            "passed": report.passed,
            "counts": report.counts,
            "total_findings": len(report.findings),
        },
        "tests": {
            "suites": suites,
            "cases": total_cases,
            "passed": passed_cases,
            "failed": failed_cases,
            "errored": errored_cases,
            "pass_rate": round(pass_rate, 4),
            "judge_used": judge_used,
            "judge_skipped": sum(s.judge_skipped for s in summaries.values()),
        },
        "skills": skills,
    }


def verify_certificate(
    envelope: dict,
    skill_path=None,
    public_key=None,
    check_expiry: bool = True,
) -> tuple[VerifyResult, list[str]]:
    """Full certificate verification: signature, schema, expiry, content hash.

    Returns ``(signer result, semantic warnings)``; warnings cover expiry and
    content drift (non-fatal for signature validity but reported).
    """
    result = verify_envelope(envelope, public_key=public_key)
    warnings: list[str] = []
    if not result.valid:
        return result, warnings
    payload = result.payload or {}

    if payload.get("schema") != "skillcert-certificate/v1":
        result.valid = False
        result.errors.append(f"unknown schema {payload.get('schema')!r}")
        return result, warnings

    if check_expiry:
        expires_at = str(payload.get("expires_at", ""))
        try:
            expiry = datetime.strptime(expires_at, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
            if expiry < _now():
                warnings.append(f"certificate expired on {expires_at}")
        except ValueError:
            result.valid = False
            result.errors.append(f"malformed expires_at {expires_at!r}")

    if skill_path is not None:
        from ..formats.base import discover_skills

        try:
            units = discover_skills(skill_path)
        except Exception as exc:  # noqa: BLE001 - surface as warning text
            warnings.append(f"cannot re-discover skills at {skill_path}: {exc}")
            return result, warnings
        for skill in payload.get("skills", []):
            unit = next((u for u in units if u.name == skill.get("name")), None)
            if unit is None:
                warnings.append(f"skill {skill.get('name')!r} from certificate not found at {skill_path}")
                continue
            actual = canonical_tree_hash(unit.path)
            expected = str(skill.get("content_hash", ""))
            if expected and actual != expected:
                warnings.append(
                    f"content hash mismatch for {skill.get('name')!r}: certificate was issued for different content"
                )
    return result, warnings
