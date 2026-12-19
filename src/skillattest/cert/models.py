"""Certificate payload schema, grading and verification semantics.

Schema (v1) — full documentation in docs/CERTIFICATE_SPEC.md::

    {
      "schema": "skillattest-certificate/v1",
      "issued_at": "2026-12-05T12:00:00Z",
      "expires_at": "2027-03-05T12:00:00Z",
      "tool": {"name": "skillattest", "version": "...", "rules_version": "..."},
      "issuer": {"name": "...", "key_fingerprint": "sha256-hex" | null},
      "grade": "A" | "B" | "C" | "F",
      "score": 92.5,
      "grade_reasons": ["..."],
      "policy": {"fail_on": "high", "suppressed_rules": []},
      "evaluation": {"mode": "deterministic" | "deterministic+llm-judge", "llm_model": null,
                     "ai_review": null},
      "security": {"passed": true, "counts": {...}, "total_findings": 2},
      "tests": {"suites": 1, "cases": 4, "passed": 4, "failed": 0, "errored": 0,
                "pass_rate": 1.0, "judge_used": false, "judge_skipped": 0},
      "skills": [
        {"name": "...", "format": "agent-skills",
         "content_hash": "<canonical-tree-sha256>", "hash_algorithm": "skillattest-tree-sha256",
         "vercel_computed_hash": "<hash or null>", "files": 3,
         "findings": {"high": 0, ...},
         "tests": {"cases": 4, "passed": 4, "pass_rate": 1.0}}
      ]
    }
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path

from ..errors import SkillAttestError
from ..formats.base import discover_skills
from ..security.models import ScanReport, Severity
from ..testing.hash import canonical_tree_hash, vercel_computed_hash
from ..testing.runner import RunSummary
from .signer import VerifyResult, verify_envelope

__all__ = [
    "GRADE_ORDER",
    "UnitGrade",
    "build_payload",
    "compute_unit_grade",
    "overall_grade",
    "verify_certificate",
]

GRADE_ORDER = ("A", "B", "C", "F")

#: The grade A minimum: what the author's tests must prove, beyond passing.
A_MIN_CASES = 3
A_MIN_EXERCISING = 2
A_MIN_EXERCISING_CONTENT = 1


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
    * functional score: suite pass rate over the cases that actually ran;
      without a suite (or with every case skipped) the unit caps at B;
    * a suite with failures or skipped cases caps at B;
    * an A also needs a suite that proves something: at least 3 cases that
      ran, at least 2 of them running the skill's own code, and at least 1
      of those checking what the code produced (not only its exit code);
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
    has_effective_suite = has_suite and summary.judged > 0
    if has_effective_suite:
        test_score = summary.pass_rate * 100
        score = 0.5 * security_score + 0.5 * test_score
        if summary.pass_rate < 1.0:
            reasons.append("test suite has failing or erroring cases")
        if summary.judge_skipped or summary.skipped:
            reasons.append(
                f"{summary.judge_skipped} judge case(s) skipped (no LLM configured)"
            )
    elif has_suite:
        # Every case was skipped (judge-only with no LLM): nothing was
        # actually proven, so the suite earns no credit.
        score = security_score * 0.9
        reasons.append("all test cases skipped (judge cases with no LLM configured); suite earns no credit")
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
    # passes with nothing skipped; anything less tops out at B.
    if grade == "A":
        if not has_effective_suite:
            grade = "B"
            reasons.append("A requires functional tests that actually ran; capped at B")
        elif summary.pass_rate < 1.0:
            grade = "B"
            reasons.append("A requires all test cases to pass; capped at B")
        elif summary.judge_skipped or summary.skipped:
            grade = "B"
            reasons.append("A requires no skipped judge cases; capped at B")
        else:
            gaps = _a_minimum_gaps(summary)
            if gaps:
                grade = "B"
                reasons.append("A requires tests that exercise the skill: " + "; ".join(gaps) + "; capped at B")
    if grade == "F":
        reasons.append("composite score below 60")
    return UnitGrade(grade, round(score, 1), reasons)


def _a_minimum_gaps(summary: RunSummary) -> list[str]:
    """What the suite is missing for the grade A minimum (empty when met)."""
    gaps = []
    if summary.judged < A_MIN_CASES:
        gaps.append(f"{summary.judged} case(s) ran, {A_MIN_CASES} needed")
    if summary.exercising_passed < A_MIN_EXERCISING:
        gaps.append(
            f"{summary.exercising_passed} case(s) run the skill's own code, {A_MIN_EXERCISING} needed"
        )
    if summary.exercising_content_passed < A_MIN_EXERCISING_CONTENT:
        gaps.append("no case that runs the skill's code also checks its output")
    return gaps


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


def _policy_section(report: ScanReport, suppressed_rules: list[str]) -> dict:
    """What was waived, and how: ``--suppress`` rules and ignore-file entries.

    ``ignored`` is present only when an ignore file waived something, so
    certificates without waivers are unchanged.
    """
    policy = {"fail_on": report.fail_on.label, "suppressed_rules": sorted(set(suppressed_rules))}
    ignored = [i.to_dict() for i in getattr(report, "ignored", []) if i.findings]
    if ignored:
        policy["ignored"] = ignored
    return policy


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
    target_root: str | os.PathLike[str] | None = None,
    evaluation_policy: dict | None = None,
    collection_hash: str | None = None,
) -> dict:
    now = _now()
    expires = now + timedelta(days=validity_days)

    root = Path(target_root).resolve() if target_root is not None else None

    def _unit_rel(unit) -> str:
        if root is None:
            return unit.name
        try:
            rel = Path(unit.path).resolve().relative_to(root)
            return rel.as_posix() if str(rel) != "." else "."
        except ValueError:
            return unit.name

    skills = []
    for unit in units:
        unit_findings = report.findings_for(unit.path)
        counts = {s.name.lower(): 0 for s in Severity}
        for f in unit_findings:
            counts[f.severity.label] += 1
        summary = summaries.get(str(unit.path))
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
                "path": _unit_rel(unit),
                "format": unit.format_id,
                "content_hash": content_hash,
                "hash_algorithm": "skillattest-tree-sha256",
                "vercel_computed_hash": vercel_hash,
                "files": unit.file_count,
                "has_suite": summary is not None and summary.total > 0,
                "findings": counts,
                "capabilities": [c["id"] for c in report.capabilities_for(unit.path)],
                "tests": (
                    {
                        "cases": summary.total,
                        "passed": summary.passed,
                        "failed": summary.failed,
                        "errored": summary.errored,
                        "skipped": summary.skipped,
                        "pass_rate": round(summary.pass_rate, 4),
                        "exercising": summary.exercising_passed,
                        "exercising_with_content_checks": summary.exercising_content_passed,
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
    # Skipped (judge-only, no LLM) cases did not run: like the per-unit
    # grade, the pass rate counts only cases that produced a verdict.
    judged_cases = sum(s.judged for s in summaries.values())
    pass_rate = (passed_cases / judged_cases) if judged_cases else 0.0

    evaluation = {
        "mode": "deterministic+llm-judge" if judge_used else "deterministic",
        "llm_model": llm_model if judge_used else None,
        # ``--deep`` AI security review (model, counts), or None.
        "ai_review": getattr(report, "ai_review", None),
    }
    if evaluation_policy:
        evaluation.update(evaluation_policy)

    payload: dict = {
        "schema": "skillattest-certificate/v1",
        "issued_at": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "expires_at": expires.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "tool": {"name": "skillattest", "version": tool_version, "rules_version": rules_version},
        "issuer": {"name": issuer_name, "key_fingerprint": key_fingerprint},
        "grade": grade.grade,
        "score": grade.score,
        "grade_reasons": grade.reasons,
        "policy": _policy_section(report, suppressed_rules),
        "evaluation": evaluation,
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
    if collection_hash:
        payload["collection_hash"] = collection_hash
    return payload


def verify_certificate(
    envelope: dict,
    skill_path=None,
    public_key=None,
    check_expiry: bool = True,
    pin=None,
) -> tuple[VerifyResult, list[str]]:
    """Full certificate verification: signature, schema, expiry, content.

    Returns ``(signer result, semantic warnings)``. Hard failures (signature,
    schema, content drift, skills added after certification) set
    ``result.valid = False``; expiry and removed skills are warnings.
    """
    result = verify_envelope(envelope, public_key=public_key, pin=pin)
    warnings: list[str] = []
    if not result.valid:
        return result, warnings
    payload = result.payload or {}

    if payload.get("schema") != "skillattest-certificate/v1":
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
        try:
            units = discover_skills(skill_path)
        except (SkillAttestError, OSError) as exc:
            warnings.append(f"cannot re-discover skills at {skill_path}: {exc}")
            return result, warnings

        root = Path(skill_path)
        try:
            root = root.resolve()
        except OSError:
            pass

        def _unit_rel(unit) -> str:
            try:
                rel = Path(unit.path).resolve().relative_to(root)
                return rel.as_posix() if str(rel) != "." else "."
            except ValueError:
                return ""

        cert_skills = list(payload.get("skills", []))
        matched_unit_indices: set[int] = set()
        matched_any = False
        for skill in cert_skills:
            name = skill.get("name")
            rel = str(skill.get("path") or "")
            unit = None
            for idx, u in enumerate(units):
                if idx in matched_unit_indices:
                    continue
                if rel and rel != "." and _unit_rel(u) == rel:
                    unit = u
                    matched_unit_indices.add(idx)
                    break
            if unit is None:
                for idx, u in enumerate(units):
                    if idx in matched_unit_indices:
                        continue
                    if u.name == name:
                        unit = u
                        matched_unit_indices.add(idx)
                        break
            if unit is None:
                warnings.append(f"skill {name!r} from certificate not found at {skill_path}")
                continue
            matched_any = True
            actual = canonical_tree_hash(unit.path)
            expected = str(skill.get("content_hash", ""))
            if not expected:
                result.valid = False
                result.errors.append(
                    f"certificate carries no content hash for {name!r}: its content cannot be verified"
                )
            elif actual != expected:
                result.valid = False
                result.errors.append(
                    f"content hash mismatch for {name!r}: the certificate was issued "
                    "for different content (tampered or drifted)"
                )
        # Skills present on disk but not covered by the certificate mean
        # files were added after certification - reject. (Only when the
        # certificate actually belongs to this directory; a totally
        # different directory is reported via the warnings above.)
        if matched_any:
            for idx, u in enumerate(units):
                if idx in matched_unit_indices:
                    continue
                covered = any(
                    str(s.get("path") or "") not in ("", ".") and _unit_rel(u) == str(s.get("path"))
                    for s in cert_skills
                ) or any(s.get("name") == u.name for s in cert_skills)
                if not covered:
                    result.valid = False
                    result.errors.append(
                        f"skill {u.name!r} at {_unit_rel(u) or u.path} is not covered by "
                        "the certificate (added after certification?)"
                    )
        # Collection-level hash: catches files added outside any unit
        # (e.g. a root install.sh) even when every unit still matches.
        expected_collection = str(payload.get("collection_hash") or "")
        if matched_any and expected_collection and root.is_dir():
            actual_collection = canonical_tree_hash(root)
            if actual_collection != expected_collection:
                result.valid = False
                # A changed skill already explains the mismatch; only report
                # it on its own when every skill still matches.
                if not result.errors:
                    result.errors.append(
                        "collection hash mismatch: files outside the certified skills were "
                        "added, removed or changed after the certificate was issued"
                    )
    return result, warnings
