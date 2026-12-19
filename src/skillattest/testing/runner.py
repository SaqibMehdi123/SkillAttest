"""Test runner: execute a suite's cases in sandboxes and evaluate expectations."""

from __future__ import annotations

import os
import re
import shutil
import tempfile
import time
from dataclasses import dataclass, field, replace
from pathlib import Path

from ..errors import JudgeError, SandboxError
from ..formats.base import SkillUnit
from ..fsutil import read_contained_file
from .sandbox import (
    SANDBOX_DIRNAME,
    CommandResult,
    SandboxPolicy,
    make_scratch,
    prepare_workspace,
    run_command,
)
from .suite import TestCase, TestSuite, case_checks_content, case_exercises_skill

__all__ = ["CheckResult", "RunSummary", "TestResult", "run_suite"]


@dataclass(frozen=True)
class CheckResult:
    name: str
    ok: bool
    detail: str = ""

    def to_dict(self) -> dict:
        return {"name": self.name, "ok": self.ok, "detail": self.detail}


@dataclass
class TestResult:
    """Result of one test case (``__test__`` keeps pytest from collecting it)."""

    __test__ = False

    name: str
    status: str  # "pass" | "fail" | "error" | "skipped"
    duration_ms: int
    checks: list[CheckResult] = field(default_factory=list)
    judge: dict | None = None
    error: str | None = None
    #: The case runs one of the skill's own code files.
    exercises_skill: bool = False
    #: The case checks output content (text, pattern or judge), not only
    #: the exit code.
    checks_content: bool = False

    @property
    def failed_checks(self) -> list[CheckResult]:
        return [c for c in self.checks if not c.ok]

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "status": self.status,
            "duration_ms": self.duration_ms,
            "checks": [c.to_dict() for c in self.checks],
            "judge": self.judge,
            "exercises_skill": self.exercises_skill,
            "checks_content": self.checks_content,
            "error": self.error,
        }


@dataclass
class RunSummary:
    suite_name: str
    skill_name: str
    skill_dir: str = ""
    results: list[TestResult] = field(default_factory=list)
    duration_ms: int = 0
    judge_used: bool = False
    judge_skipped: int = 0
    #: Strongest network / filesystem isolation actually applied to any
    #: case (recorded in the certificate's evaluation section).
    network_enforcement: str = ""
    filesystem_enforcement: str = ""

    @property
    def passed(self) -> int:
        return sum(1 for r in self.results if r.status == "pass")

    @property
    def failed(self) -> int:
        return sum(1 for r in self.results if r.status == "fail")

    @property
    def errored(self) -> int:
        return sum(1 for r in self.results if r.status == "error")

    @property
    def skipped(self) -> int:
        return sum(1 for r in self.results if r.status == "skipped")

    @property
    def total(self) -> int:
        return len(self.results)

    @property
    def judged(self) -> int:
        """Cases that actually ran and produced a pass/fail verdict."""
        return self.passed + self.failed + self.errored

    @property
    def pass_rate(self) -> float:
        return (self.passed / self.judged) if self.judged else 0.0

    @property
    def exercising_passed(self) -> int:
        """Passing cases that run the skill's own code."""
        return sum(1 for r in self.results if r.status == "pass" and r.exercises_skill)

    @property
    def exercising_content_passed(self) -> int:
        """Passing cases that run the skill's own code and check what it produced."""
        return sum(1 for r in self.results if r.status == "pass" and r.exercises_skill and r.checks_content)

    @property
    def all_passed(self) -> bool:
        """True when nothing failed or errored. Skipped judge cases do not
        fail the run (they cap the grade at B instead and are reported).
        """
        return bool(self.results) and self.failed == 0 and self.errored == 0

    def to_dict(self) -> dict:
        return {
            "suite": self.suite_name,
            "skill": self.skill_name,
            "skill_dir": self.skill_dir,
            "total": self.total,
            "passed": self.passed,
            "failed": self.failed,
            "errored": self.errored,
            "skipped": self.skipped,
            "pass_rate": round(self.pass_rate, 4),
            "exercising_passed": self.exercising_passed,
            "exercising_content_passed": self.exercising_content_passed,
            "judge_used": self.judge_used,
            "judge_skipped": self.judge_skipped,
            "network_enforcement": self.network_enforcement,
            "filesystem_enforcement": self.filesystem_enforcement,
            "duration_ms": self.duration_ms,
            "results": [r.to_dict() for r in self.results],
        }


def _snippet(text: str, limit: int = 160) -> str:
    """Compact one-line snippet of captured output for failure details."""
    line = " ".join(text.split())
    return line[:limit] + ("…" if len(line) > limit else "")


def _check_streams(label: str, text: str, expect, checks: list[CheckResult]) -> None:
    for needle in expect.contains:
        ok = needle in text
        checks.append(
            CheckResult(
                name=f"{label} contains {needle!r}",
                ok=ok,
                detail="" if ok else f"not found in {label} (got: {_snippet(text) or '<empty>'})",
            )
        )
    for needle in expect.not_contains:
        ok = needle not in text
        checks.append(
            CheckResult(
                name=f"{label} not_contains {needle!r}",
                ok=ok,
                detail="" if ok else f"forbidden text present in {label} (got: {_snippet(text)})",
            )
        )
    for pattern in expect.matches:
        ok = re.search(pattern, text, re.MULTILINE) is not None
        checks.append(
            CheckResult(
                name=f"{label} matches /{pattern}/",
                ok=ok,
                detail="" if ok else f"pattern not found in {label} (got: {_snippet(text) or '<empty>'})",
            )
        )


def _check_files(sandbox: Path, files: dict, checks: list[CheckResult], max_bytes: int) -> None:
    """Evaluate ``expect.files`` against what the command left behind.

    This runs in the *unsandboxed* runner after the command exited, so the
    sandbox contents are hostile input: a command can replace ``out.txt``
    with a symlink to ``~/.skillattest/skillattest.key`` (whose content
    would be echoed into the failure detail) or with a FIFO (which would
    hang the runner). Only regular files that resolve inside the sandbox
    are ever read, and at most ``max_bytes`` of them.
    """
    for name, expect in files.items():
        # Paths are validated at suite-parse time; join defensively again.
        if name.startswith("/") or ".." in Path(name).parts:
            checks.append(
                CheckResult(name=f"{name} path", ok=False, detail="path escapes the sandbox")
            )
            continue
        path = sandbox / name
        present = os.path.lexists(path)
        if not expect.exists:
            checks.append(
                CheckResult(name=f"{name} absent", ok=not present, detail="file exists but was expected absent")
            )
            continue
        if not present:
            checks.append(CheckResult(name=f"{name} exists", ok=False, detail="file was not created"))
            continue
        raw = read_contained_file(path, sandbox, max_bytes)
        if raw is None:
            checks.append(
                CheckResult(
                    name=f"{name} exists",
                    ok=False,
                    detail="not a regular file inside the sandbox (symlink out of the sandbox, FIFO or device)",
                )
            )
            continue
        checks.append(CheckResult(name=f"{name} exists", ok=True))
        _check_streams(name, raw.decode("utf-8", errors="replace"), expect, checks)


def _check_exit(case: TestCase, result: CommandResult, checks: list[CheckResult]) -> None:
    if case.expect.exit_code is not None:
        ok = not result.timed_out and result.exit_code == case.expect.exit_code
        detail = "timed out after sandbox limit" if result.timed_out else f"got {result.exit_code}"
        if not ok and not result.timed_out and result.stderr.strip():
            detail += f"; stderr: {_snippet(result.stderr)}"
        checks.append(CheckResult(name=f"exit_code == {case.expect.exit_code}", ok=ok, detail=detail))
    elif result.timed_out:
        checks.append(CheckResult(name="completed", ok=False, detail="timed out"))


def _check_judge(case: TestCase, result: CommandResult, judge, checks: list[CheckResult]) -> tuple[dict | None, bool]:
    """Run the LLM judge expectation. Returns ``(judge_record, skipped)``."""
    spec = case.expect.judge
    if spec is None:
        return None, False
    if judge is None:
        checks.append(
            CheckResult(
                name="judge (LLM)",
                ok=True,
                detail="skipped: no judge configured (set SKILLATTEST_LLM_API_KEY to enable)",
            )
        )
        return None, True
    try:
        verdict = judge.evaluate(
            criterion=spec.criterion,
            output=f"stdout:\n{result.stdout}\nstderr:\n{result.stderr}",
            case_name=case.name,
        )
    except JudgeError as exc:
        checks.append(CheckResult(name="judge (LLM)", ok=False, detail=f"judge error: {exc}"))
        return {"error": str(exc), "threshold": spec.threshold}, False
    checks.append(
        CheckResult(
            name=f"judge score >= {spec.threshold}",
            ok=verdict.score >= spec.threshold,
            detail=f"score={verdict.score:.2f}: {verdict.reasoning[:200]}",
        )
    )
    return {"score": verdict.score, "reasoning": verdict.reasoning, "threshold": spec.threshold}, False


def _evaluate(
    case: TestCase, result: CommandResult, sandbox: Path, judge, max_bytes: int
) -> tuple[list[CheckResult], dict | None, bool]:
    """Return ``(checks, judge_record, judge_was_skipped)``."""
    checks: list[CheckResult] = []
    _check_exit(case, result, checks)
    _check_streams("stdout", result.stdout, case.expect.stdout, checks)
    _check_streams("stderr", result.stderr, case.expect.stderr, checks)
    _check_files(sandbox, case.expect.files, checks, max_bytes)
    judge_record, judge_skipped = _check_judge(case, result, judge, checks)
    return checks, judge_record, judge_skipped


def _effective_network(base: SandboxPolicy, case: TestCase) -> str:
    """A suite may only *tighten* the operator's network policy.

    ``network: allow`` in a case can never re-enable egress when the
    operator (CLI/CI) requested ``--network block``.
    """
    requested = case.network if case.network is not None else base.network
    if requested == "allow" and base.network == "block":
        return "block"
    return requested


def _case_policy(base: SandboxPolicy, case: TestCase) -> SandboxPolicy:
    """Derive one case's policy. The suite is untrusted input: it may tighten
    the network policy, and its timeout is capped by the operator's
    ``max_timeout`` so a suite cannot hold the runner for hours."""
    timeout = case.timeout if case.timeout is not None else base.timeout
    return replace(
        base,
        timeout=min(timeout, base.max_timeout),
        network=_effective_network(base, case),
        extra_env={**base.extra_env, **case.env},
    )


def _execute_case(case: TestCase, unit: SkillUnit, policy: SandboxPolicy, case_root: Path) -> tuple[CommandResult, Path]:
    """Materialize the sandbox under ``case_root`` and run the case command."""
    if policy.mode == "local":
        # Full-strength layout: the scratch root is bind-mounted over /tmp
        # inside the namespace, hiding the host's /tmp.
        scratch, sandbox = make_scratch(case_root)
        ns_cwd = f"/tmp/{SANDBOX_DIRNAME}"  # noqa: S108 - namespace-internal path
    else:
        scratch, ns_cwd = None, None
        sandbox = case_root / SANDBOX_DIRNAME
        sandbox.mkdir(parents=True, exist_ok=True)
    prepare_workspace(unit.path, sandbox, case.files)
    return run_command(case.run, sandbox, policy, scratch=scratch, ns_cwd=ns_cwd), sandbox


def _run_case(case: TestCase, unit: SkillUnit, policy: SandboxPolicy, case_root: Path, judge, summary: RunSummary) -> TestResult:
    started = time.perf_counter()
    try:
        result, sandbox = _execute_case(case, unit, policy, case_root)
    except SandboxError as exc:
        return TestResult(
            name=case.name,
            status="error",
            duration_ms=int((time.perf_counter() - started) * 1000),
            error=f"sandbox error: {exc}",
        )
    checks, judge_record, judge_skipped = _evaluate(case, result, sandbox, judge, policy.max_output_bytes)
    if judge_skipped:
        summary.judge_skipped += 1
    if judge_record is not None:
        summary.judge_used = True
    if not summary.network_enforcement:
        summary.network_enforcement = result.network_enforcement
    if not summary.filesystem_enforcement:
        summary.filesystem_enforcement = result.filesystem_enforcement
    if any(not c.ok for c in checks):
        status = "fail"
    elif judge_skipped:
        # Nothing was actually verified: the only assertion was an LLM
        # judgment and no judge is configured.
        status = "skipped"
    else:
        status = "pass"
    return TestResult(name=case.name, status=status, duration_ms=result.duration_ms, checks=checks, judge=judge_record)


def _record_strength(result: TestResult, case: TestCase, unit: SkillUnit) -> None:
    """Note what the case proves (used by the grade A minimum)."""
    result.exercises_skill = case_exercises_skill(case, unit.files)
    result.checks_content = case_checks_content(case)


def run_suite(
    suite: TestSuite,
    unit: SkillUnit,
    judge=None,
    base_policy: SandboxPolicy | None = None,
    workroot: Path | None = None,
) -> RunSummary:
    """Run every case of ``suite`` against ``unit`` in isolated sandboxes.

    Each case gets a fresh copy of the skill. With ``workroot`` the per-case
    directories are kept there for inspection; otherwise they live in a
    temporary directory that is always removed.
    """
    base_policy = base_policy or SandboxPolicy()
    summary = RunSummary(suite_name=suite.name, skill_name=unit.name, skill_dir=str(unit.path))
    started = time.perf_counter()

    for case_index, case in enumerate(suite.cases, start=1):
        policy = _case_policy(base_policy, case)
        if workroot is not None:
            safe_name = re.sub(r"[^A-Za-z0-9_.-]", "_", case.name)[:50] or "case"
            case_root = Path(workroot) / f"case-{case_index:03d}-{safe_name}"
            if case_root.exists():
                shutil.rmtree(case_root)
            summary.results.append(_run_case(case, unit, policy, case_root, judge, summary))
            _record_strength(summary.results[-1], case, unit)
        else:
            # ignore_cleanup_errors: a hostile command can leave e.g. a
            # chmod-000 directory behind; that must never crash the run.
            with tempfile.TemporaryDirectory(prefix="skillattest-run-", ignore_cleanup_errors=True) as tmp:
                summary.results.append(_run_case(case, unit, policy, Path(tmp), judge, summary))
            _record_strength(summary.results[-1], case, unit)

    summary.duration_ms = int((time.perf_counter() - started) * 1000)
    return summary
