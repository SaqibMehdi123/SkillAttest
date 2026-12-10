"""``skillattest check``: the one-command answer to "is this skill OK to use?".

Scans the skill, runs its tests when this machine can isolate them, grades
the result and explains it in plain words - no flags, no keys, no files
written. It is the starting point for developers; ``certify`` is for
publishing a signed certificate once ``check`` passes.

Unlike ``test``/``certify`` (which refuse to run without isolation),
``check`` stays useful everywhere: when neither Linux namespaces nor Docker
are available, the tests are skipped *and the result says so*.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

from .cert.models import UnitGrade
from .formats.base import SkillUnit, discover_skills
from .pipeline import grade_units, run_unit_suites
from .security import apply_ignore_files, resolve_rules, scan_units
from .security.deep_review import apply_deep_review
from .security.models import Finding, ScanReport, Severity
from .testing.runner import RunSummary
from .testing.sandbox import DEFAULT_MAX_CASE_TIMEOUT, SandboxPolicy, choose_mode
from .testing.suite import find_suite, is_placeholder_suite

__all__ = ["CheckOutcome", "check"]

#: How many problems the summary lists before pointing at ``scan``.
TOP_PROBLEMS = 5

NO_ISOLATION_NOTE = (
    "not run - this computer cannot isolate them safely "
    "(needs Linux, or Docker on macOS/Windows)"
)


@dataclass
class CheckOutcome:
    """Everything ``skillattest check`` found, plus plain-language helpers."""

    path: Path
    units: list[SkillUnit]
    report: ScanReport
    summaries: list[RunSummary]
    grade: UnitGrade
    has_tests: bool
    tests_note: str = ""
    sandbox: str | None = None
    warnings: list[str] = field(default_factory=list)
    #: Set for ``check https://github.com/...`` (a :class:`~.remote.RemoteSource`).
    remote: object | None = None

    @property
    def display_path(self) -> str:
        """What the user asked to check: the local path or the repository."""
        return self.remote.display if self.remote is not None else str(self.path)

    # -- verdict ---------------------------------------------------------

    @property
    def serious(self) -> list[Finding]:
        return [f for f in self.report.findings if f.severity >= Severity.HIGH]

    @property
    def to_review(self) -> list[Finding]:
        return [f for f in self.report.findings if f.severity == Severity.MEDIUM]

    @property
    def minor(self) -> list[Finding]:
        return [f for f in self.report.findings if f.severity <= Severity.LOW]

    @property
    def tests_failed(self) -> bool:
        return any(not s.all_passed for s in self.summaries)

    @property
    def passed(self) -> bool:
        """Same contract as ``certify``: safe, certifiable, tests green."""
        return self.grade.grade != "F" and self.report.passed and not self.tests_failed

    @property
    def verdict(self) -> str:
        if not self.report.passed:
            count = len([f for f in self.report.findings if f.severity >= self.report.fail_on])
            return f"FAIL - {count} serious problem(s) found"
        if self.tests_failed:
            return "FAIL - the skill's own tests are failing"
        if self.grade.grade == "F":
            return "FAIL - too many problems (grade F)"
        if self.grade.grade == "A":
            return "PASS - no known risky patterns, author's tests pass (grade A)"
        return f"PASS - no serious problems found (grade {self.grade.grade})"

    @property
    def tests_line(self) -> str:
        if self.summaries:
            passed = sum(s.passed for s in self.summaries)
            total = sum(s.total for s in self.summaries)
            return f"{passed} of {total} of the author's tests passed"
        if self.has_tests:
            return self.tests_note or "not run"
        return "none yet (a skill needs tests to reach grade A)"

    @property
    def next_step(self) -> str:
        if self.remote is not None:
            if not self.report.passed or self.grade.grade == "F":
                return f"Do not install this skill. Full list of problems: skillattest scan {self.remote.url}"
            return (
                "No serious problems in this static check. After installing, run "
                "'skillattest check <installed folder>' to include the skill's own tests."
            )
        target = str(self.path)
        if not self.report.passed or self.grade.grade == "F":
            return f"Fix the problems above, then run again: skillattest check {target}"
        if self.tests_failed:
            return f"See which tests fail and why: skillattest test {target}"
        if not self.has_tests:
            return f"Add tests that show the skill works: skillattest init {target}"
        if not self.summaries:
            return f"Tests need Linux or Docker. With Docker installed: skillattest check {target} --sandbox docker"
        return f"Publish a signed certificate: skillattest certify {target}"

    @property
    def capability_ids(self) -> list[str]:
        """Union of the capabilities of every unit checked."""
        seen: list[str] = []
        for unit in self.report.units:
            for cap in unit.capabilities:
                if cap["id"] not in seen:
                    seen.append(cap["id"])
        return seen

    @property
    def capabilities_line(self) -> str:
        from .security.capabilities import summarize

        return summarize(self.capability_ids)

    def top_problems(self, limit: int = TOP_PROBLEMS) -> list[tuple[str, Finding]]:
        """``(skill name, finding)`` for the most severe medium+ findings."""
        multi = len(self.report.units) > 1
        ranked = [
            (u.unit_name if multi else "", f)
            for u in self.report.units
            for f in u.findings
            if f.severity >= Severity.MEDIUM
        ]
        ranked.sort(key=lambda item: -item[1].severity)
        return ranked[:limit]

    def to_dict(self) -> dict:
        return {
            "path": self.display_path,
            "remote": self.remote.to_dict() if self.remote is not None else None,
            "passed": self.passed,
            "verdict": self.verdict,
            "grade": self.grade.grade,
            "score": self.grade.score,
            "skills": [u.name for u in self.units],
            "security": {
                "serious": len(self.serious),
                "to_review": len(self.to_review),
                "minor": len(self.minor),
                "ignored": self.report.ignored_count,
            },
            "ignored": [i.to_dict() for i in self.report.ignored],
            "capabilities": {u.unit_name: u.capabilities for u in self.report.units},
            "ai_review": self.report.ai_review,
            "tests": {
                "has_tests": self.has_tests,
                "ran": bool(self.summaries),
                "summary": self.tests_line,
                "sandbox": self.sandbox,
            },
            "problems": [
                {"skill": skill, **finding.to_dict()} for skill, finding in self.top_problems()
            ],
            "next_step": self.next_step,
            "warnings": self.warnings,
        }


def _has_real_suite(unit: SkillUnit) -> bool:
    suite = find_suite(unit.path)
    return suite is not None and not is_placeholder_suite(suite)


def check(
    path: str | os.PathLike[str] = ".",
    *,
    fail_on: Severity = Severity.HIGH,
    timeout: float = 10.0,
    max_timeout: float = DEFAULT_MAX_CASE_TIMEOUT,
    network: str = "block",
    sandbox: str = "auto",
    docker_image: str = "python:3.12-slim",
    allow_unsafe: bool = False,
    judge=None,
    use_ignore_files: bool = True,
    jobs: int = 1,
    deep: bool = False,
    deep_model: str | None = None,
    deep_client=None,
    deep_provider: str | None = None,
    run_tests: bool = True,
) -> CheckOutcome:
    """Scan, test (when isolation is available) and grade ``path``.

    ``deep`` adds the AI security review (:mod:`.security.deep_review`);
    it sends the skill's files to the model provider.

    Raises :class:`~skillattest.errors.SkillAttestError` only for
    operational problems (unreadable path, malformed test suite, ``deep``
    without the SDK or credentials).
    """
    target = Path(path)
    units = discover_skills(target)
    report = scan_units(units, resolve_rules(None), fail_on=fail_on)
    if deep:
        apply_deep_review(report, units, client=deep_client, model=deep_model, provider=deep_provider)
    warnings: list[str] = []
    if use_ignore_files:
        warnings += apply_ignore_files(report, units, target)

    has_tests = any(_has_real_suite(u) for u in units)
    summaries: list[RunSummary] = []
    note = ""
    mode = None
    if has_tests and not run_tests:
        note = "not run (static check only)"
    elif has_tests:
        mode = choose_mode(sandbox)
        if mode is None and allow_unsafe:
            mode = "local"  # explicit opt-in to the proxy-only fallback
        if mode is None:
            note = NO_ISOLATION_NOTE
        else:
            policy = SandboxPolicy(
                timeout=timeout,
                max_timeout=max(max_timeout, timeout),
                network=network,
                mode=mode,
                docker_image=docker_image,
                allow_unsafe=allow_unsafe,
            )
            summaries = run_unit_suites(units, judge=judge, base_policy=policy, warnings=warnings, jobs=jobs)

    grade = grade_units(units, report, {s.skill_dir: s for s in summaries})
    return CheckOutcome(
        path=target,
        units=units,
        report=report,
        summaries=summaries,
        grade=grade,
        has_tests=has_tests,
        tests_note=note,
        sandbox=mode if summaries else None,
        warnings=warnings,
    )
