"""Test runner: execute a suite's cases in sandboxes and evaluate expectations."""

from __future__ import annotations

import re
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path

from ..errors import SandboxError
from ..formats.base import SkillUnit
from .sandbox import SANDBOX_DIRNAME, SandboxPolicy, make_scratch, prepare_workspace, run_command
from .suite import TestSuite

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


def _check_files(sandbox: Path, files: dict, checks: list[CheckResult]) -> None:
    for name, expect in files.items():
        # Paths are validated at suite-parse time; join defensively again.
        if name.startswith("/") or ".." in Path(name).parts:
            checks.append(
                CheckResult(name=f"{name} path", ok=False, detail="path escapes the sandbox")
            )
            continue
        path = sandbox / name
        if not expect.exists:
            checks.append(
                CheckResult(name=f"{name} absent", ok=not path.exists(), detail="file exists but was expected absent")
            )
            continue
        if not path.exists():
            checks.append(CheckResult(name=f"{name} exists", ok=False, detail="file was not created"))
            continue
        checks.append(CheckResult(name=f"{name} exists", ok=True))
        try:
            content = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            content = ""
        _check_streams(name, content, expect, checks)


def _evaluate(case, result, sandbox: Path, judge) -> tuple[list[CheckResult], dict | None, bool]:
    """Return ``(checks, judge_record, judge_was_skipped)``."""
    checks: list[CheckResult] = []
    judge_record: dict | None = None
    judge_skipped = False

    if case.expect.exit_code is not None:
        ok = not result.timed_out and result.exit_code == case.expect.exit_code
        detail = "timed out after sandbox limit" if result.timed_out else f"got {result.exit_code}"
        if not ok and not result.timed_out and result.stderr.strip():
            detail += f"; stderr: {_snippet(result.stderr)}"
        checks.append(
            CheckResult(
                name=f"exit_code == {case.expect.exit_code}",
                ok=ok,
                detail=detail,
            )
        )
    elif result.timed_out:
        checks.append(CheckResult(name="completed", ok=False, detail="timed out"))

    _check_streams("stdout", result.stdout, case.expect.stdout, checks)
    _check_streams("stderr", result.stderr, case.expect.stderr, checks)
    _check_files(sandbox, case.expect.files, checks)

    if case.expect.judge is not None:
        if judge is None:
            judge_skipped = True
            checks.append(
                CheckResult(
                    name="judge (LLM)",
                    ok=True,
                    detail="skipped: no judge configured (set SKILLATTEST_LLM_API_KEY to enable)",
                )
            )
        else:
            from ..errors import JudgeError

            try:
                verdict = judge.evaluate(
                    criterion=case.expect.judge.criterion,
                    output=f"stdout:\n{result.stdout}\nstderr:\n{result.stderr}",
                    case_name=case.name,
                )
            except JudgeError as exc:
                checks.append(
                    CheckResult(
                        name="judge (LLM)",
                        ok=False,
                        detail=f"judge error: {exc}",
                    )
                )
                return checks, {"error": str(exc), "threshold": case.expect.judge.threshold}, False
            ok = verdict.score >= case.expect.judge.threshold
            judge_record = {"score": verdict.score, "reasoning": verdict.reasoning, "threshold": case.expect.judge.threshold}
            checks.append(
                CheckResult(
                    name=f"judge score >= {case.expect.judge.threshold}",
                    ok=ok,
                    detail=f"score={verdict.score:.2f}: {verdict.reasoning[:200]}",
                )
            )
    return checks, judge_record, judge_skipped


def _effective_network(base: SandboxPolicy, case) -> str:
    """A suite may only *tighten* the operator's network policy.

    ``network: allow`` in a case can never re-enable egress when the
    operator (CLI/CI) requested ``--network block``.
    """
    requested = case.network if case.network is not None else base.network
    if requested == "allow" and base.network == "block":
        return "block"
    return requested


def run_suite(
    suite: TestSuite,
    unit: SkillUnit,
    judge=None,
    base_policy: SandboxPolicy | None = None,
    workroot: Path | None = None,
) -> RunSummary:
    """Run every case of ``suite`` against ``unit`` in isolated sandboxes."""
    base_policy = base_policy or SandboxPolicy()
    summary = RunSummary(
        suite_name=suite.name,
        skill_name=unit.name,
        skill_dir=str(unit.path),
    )
    started = time.perf_counter()

    for case_index, case in enumerate(suite.cases, start=1):
        case_policy = SandboxPolicy(
            timeout=case.timeout if case.timeout is not None else base_policy.timeout,
            network=_effective_network(base_policy, case),
            env_allowlist=base_policy.env_allowlist,
            extra_env={**base_policy.extra_env, **case.env},
            max_output_bytes=base_policy.max_output_bytes,
            mode=base_policy.mode,
            docker_image=base_policy.docker_image,
            allow_unsafe=base_policy.allow_unsafe,
        )
        case_started = time.perf_counter()
        try:
            if workroot is not None:
                safe_name = re.sub(r"[^A-Za-z0-9_.-]", "_", case.name)[:50] or "case"
                case_root = workroot / f"case-{case_index:03d}-{safe_name}"
                if case_root.exists():
                    import shutil

                    shutil.rmtree(case_root)
            else:
                case_root = Path(tempfile.mkdtemp(prefix="skillattest-run-"))
            if case_policy.mode == "local":
                # Full-strength layout: the scratch root is bind-mounted
                # over /tmp inside the namespace, hiding the host's /tmp.
                scratch, sandbox = make_scratch(case_root)
                ns_cwd = f"/tmp/{SANDBOX_DIRNAME}"  # noqa: S108 - namespace-internal path
            else:
                scratch = None
                sandbox = case_root / SANDBOX_DIRNAME
                sandbox.mkdir(parents=True, exist_ok=True)
                ns_cwd = None
            prepare_workspace(unit.path, sandbox, case.files)
            result = run_command(case.run, sandbox, case_policy, scratch=scratch, ns_cwd=ns_cwd)
        except SandboxError as exc:
            summary.results.append(
                TestResult(
                    name=case.name,
                    status="error",
                    duration_ms=int((time.perf_counter() - case_started) * 1000),
                    error=f"sandbox error: {exc}",
                )
            )
            continue

        checks, judge_record, judge_skipped = _evaluate(case, result, sandbox, judge)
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
            # Nothing was actually verified for this case: the only
            # assertion was an LLM judgment and no judge is configured.
            status = "skipped"
        else:
            status = "pass"
        summary.results.append(
            TestResult(
                name=case.name,
                status=status,
                duration_ms=result.duration_ms,
                checks=checks,
                judge=judge_record,
            )
        )

    summary.duration_ms = int((time.perf_counter() - started) * 1000)
    return summary
