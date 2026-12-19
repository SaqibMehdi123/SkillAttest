"""Human-readable terminal output with ANSI coloring (auto-disabled)."""

from __future__ import annotations

import os
import sys
from pathlib import Path

from ..cert.signer import VerifyResult
from ..security.models import ScanReport, Severity

__all__ = [
    "print_cert_info",
    "print_check_result",
    "print_scan_report",
    "print_test_summaries",
    "print_verify_result",
    "use_color",
]

_RESET = "\033[0m"
_BOLD = "\033[1m"
_DIM = "\033[2m"
_RED = "\033[31m"
_GREEN = "\033[32m"
_YELLOW = "\033[33m"
_CYAN = "\033[36m"
_WHITE = "\033[97m"

_SEVERITY_STYLE = {
    Severity.CRITICAL: _RED + _BOLD,
    Severity.HIGH: _RED,
    Severity.MEDIUM: _YELLOW,
    Severity.LOW: _CYAN,
    Severity.INFO: _DIM,
}


def use_color(stream=None) -> bool:
    stream = stream or sys.stdout
    if os.environ.get("NO_COLOR"):
        return False
    return hasattr(stream, "isatty") and stream.isatty()


def _c(text: str, code: str, color: bool) -> str:
    return f"{code}{text}{_RESET}" if color else text


def _echo(message: str = "") -> None:
    print(message)


def print_ignored(ignored: list[dict], color: bool = True, indent: str = "  ") -> None:
    """Waivers from ignore files (dicts as in ``policy.ignored``)."""
    used = [i for i in ignored if i.get("findings")]
    if not used:
        return
    total = sum(int(i.get("findings") or 0) for i in used)
    sources = sorted({str(i.get("source") or "") for i in used})
    _echo(_c(f"{indent}Ignored:   {total} finding(s) waived by {', '.join(sources)}", _YELLOW, color))
    for i in used:
        files = ", ".join(i.get("files") or [])
        _echo(_c(f"{indent}           {i.get('rule')} in {files} ({i.get('findings')}) - {i.get('reason')}", _DIM, color))


def ai_review_line(ai_review: dict | None) -> str:
    """``"claude-opus-5-5 found 2 problems (1 unverified claim dropped)"``, or ""."""
    if not ai_review:
        return ""
    if ai_review_failed(ai_review):
        errors = ai_review.get("errors", 0)
        what = "the skill" if errors == 1 else f"any of the {errors} skills"
        return f"did not run - {_reviewer(ai_review)} could not review {what}"
    found = ai_review.get("findings", 0)
    line = f"{_reviewer(ai_review)} found {found} problem{'s' if found != 1 else ''}"
    extras = []
    dropped = ai_review.get("unverified_dropped", 0)
    if dropped:
        extras.append(f"{dropped} unverified claim{'s' if dropped != 1 else ''} dropped")
    errors = ai_review.get("errors", 0)
    if errors:
        extras.append(f"{errors} skill{'s' if errors != 1 else ''} could not be reviewed")
    return line + (f" ({', '.join(extras)})" if extras else "")


def _reviewer(ai_review: dict) -> str:
    """``claude-opus-5-5``, or ``gpt-x (openai)`` for other providers."""
    model = ai_review.get("model", "?")
    provider = ai_review.get("provider") or "anthropic"
    return model if provider == "anthropic" else f"{model} ({provider})"


def ai_review_failed(ai_review: dict | None) -> bool:
    """True when ``--deep`` ran but no skill could be reviewed at all."""
    if not ai_review:
        return False
    errors = ai_review.get("errors", 0)
    return bool(errors) and errors >= ai_review.get("units", 0)


def print_ai_review(report: ScanReport, color: bool, label: str, indent: str) -> None:
    """The ``AI review:`` line, then each skill's error on its own line."""
    _echo(f"{label}{ai_review_line(report.ai_review)}")
    for unit in report.units:
        error = (unit.deep_review or {}).get("error")
        if error:
            _echo(_c(f"{indent}{unit.unit_name}: {error}", _YELLOW, color))


def _unit_locations(units) -> dict[int, str]:
    """Where each unit is, relative to the folder all of them share, when a
    scan found more than one unit (so a reader can see what was covered)."""
    paths = [u.unit_path for u in units if u.unit_path]
    if len(units) < 2 or len(paths) != len(units):
        return {}
    try:
        base = Path(os.path.commonpath(paths))
        return {id(u): Path(u.unit_path).relative_to(base).as_posix() or "." for u in units}
    except ValueError:
        return {}


def print_scan_report(report: ScanReport, color: bool = True) -> None:
    _echo(_c("SkillAttest security scan", _BOLD, color))
    _echo()
    where = _unit_locations(report.units)
    for unit in report.units:
        label = f"  {unit.unit_name}  ({unit.format_id})"
        if where.get(id(unit)):
            label += f"  {where[id(unit)]}"
        _echo(_c(label, _BOLD, color))
        if unit.capabilities:
            from ..security.capabilities import summarize

            _echo(_c(f"    can: {summarize(c['id'] for c in unit.capabilities)}", _DIM, color))
        if not unit.findings:
            _echo(f"    {_c('no findings', _GREEN, color)}")
            continue
        for f in unit.findings:
            sev = _c(f.severity.label.upper().ljust(8), _SEVERITY_STYLE[f.severity], color)
            location = f"{f.file}:{f.line}" if f.line else (f.file or "-")
            _echo(f"    {sev} {f.rule_id}  {_c(location, _DIM, color)}")
            _echo(f"           {f.title}")
            if f.evidence:
                _echo(_c(f"           evidence: {f.evidence}", _DIM, color))
        _echo()

    counts = report.counts
    parts = []
    style_by_name = {
        "critical": _RED + _BOLD,
        "high": _RED,
        "medium": _YELLOW,
        "low": _CYAN,
        "info": _DIM,
    }
    for name, count in counts.items():
        if count:
            parts.append(_c(f"{count} {name}", style_by_name.get(name, ""), color))
    _echo(f"  Findings: {', '.join(parts) if parts else 'none'}")
    _echo(f"  Policy: fails on {_c(report.fail_on.label + '+', _BOLD, color)}  |  "
          f"Rules run: {report.rules_run}  |  Duration: {report.duration_ms} ms")
    if report.ai_review:
        print_ai_review(report, color, label="  AI review: ", indent="    ")
    print_ignored([i.to_dict() for i in report.ignored], color=color)
    if report.passed:
        _echo(_c("  RESULT: PASS", _GREEN + _BOLD, color))
    else:
        _echo(_c("  RESULT: FAIL (findings at or above the policy threshold)", _RED + _BOLD, color))
    _echo()


def print_test_summaries(summaries, color: bool = True, judge_available: bool = False) -> None:
    _echo(_c("SkillAttest functional tests", _BOLD, color))
    _echo()
    if not summaries:
        _echo(f"  {_c('no test suite', _YELLOW, color)}  "
              f"{_c('(add one with: skillattest init <skill> - grade A needs passing tests)', _DIM, color)}")
        _echo()
    for summary in summaries:
        header = f"  {summary.skill_name} - suite '{summary.suite_name}'"
        _echo(_c(header, _BOLD, color))
        if not summary.results:
            _echo(f"    {_c('no test cases', _YELLOW, color)}"
                  f"  {_c('(add skillattest.yaml to prove the skill works)', _DIM, color)}")
            _echo()
            continue
        for result in summary.results:
            if result.status == "pass":
                icon, code = "PASS", _GREEN
            elif result.status == "fail":
                icon, code = "FAIL", _RED
            elif result.status == "skipped":
                icon, code = "SKIP", _YELLOW
            else:
                icon, code = "ERROR", _RED + _BOLD
            line = f"    {_c(icon.ljust(5), code, color)} {result.name}  {_c(f'{result.duration_ms} ms', _DIM, color)}"
            _echo(line)
            for check in result.failed_checks:
                _echo(_c(f"           - {check.name}: {check.detail}", _RED, color))
            if result.error:
                _echo(_c(f"           - {result.error}", _RED, color))
        judge_note = ""
        if summary.judge_skipped:
            note = "set SKILLATTEST_LLM_API_KEY to enable the LLM judge"
            judge_note = _c(f"  |  judge skipped: {summary.judge_skipped} ({note})" if not judge_available
                            else f"  |  judge skipped: {summary.judge_skipped}", _YELLOW, color)
        _echo(
            f"    Total: {summary.total}  passed: {_c(str(summary.passed), _GREEN, color)}  "
            f"failed: {_c(str(summary.failed), _RED if summary.failed else '', color)}  "
            f"errored: {summary.errored}  skipped: {summary.skipped}{judge_note}"
        )
        _echo()


def print_cert_info(payload: dict, cert_path: str, badge_path: str, signed: bool, color: bool = True) -> None:
    _echo(_c("SkillAttest certificate", _BOLD, color))
    _echo()
    grade = str(payload.get("grade", "?"))
    grade_color = {"A": _GREEN, "B": _GREEN, "C": _YELLOW}.get(grade, _RED)
    _echo(f"  Grade:   {_c(grade, grade_color + _BOLD, color)}  (score {payload.get('score', '?')})")
    status = "signed (Ed25519)" if signed else _c("UNSIGNED", _YELLOW, color)
    _echo(f"  Status:  {status}")
    issuer = payload.get("issuer", {})
    if issuer.get("key_fingerprint"):
        _echo(_c(f"  Issuer:  {issuer.get('name') or 'unknown'}  key {str(issuer['key_fingerprint'])[:16]}\u2026", _DIM, color))
    _echo(f"  Issued:  {payload.get('issued_at')}   Expires: {payload.get('expires_at')}")
    security = payload.get("security", {})
    _echo(f"  Security: {'pass' if security.get('passed') else 'fail'}  "
          f"({security.get('total_findings', 0)} findings)")
    tests = payload.get("tests", {})
    _echo(f"  Tests:   {tests.get('passed', 0)}/{tests.get('cases', 0)} passed"
          + (f"  (judge: {tests.get('judge_skipped', 0)} skipped)" if tests.get("judge_skipped") else ""))
    print_ignored(list((payload.get("policy") or {}).get("ignored") or []), color=color, indent="  ")
    for skill in payload.get("skills", []):
        _echo(_c(f"  Skill:   {skill.get('name')} [{skill.get('format')}] "
                 f"hash {str(skill.get('content_hash', ''))[:16]}\u2026", _DIM, color))
    _echo()
    _echo(f"  Certificate: {cert_path}")
    _echo(f"  Badge:       {badge_path}")
    _echo()


#: Shown when a signature is intact but nobody said whose signature to trust.
UNPINNED_EXPLANATION = (
    "Nothing in the certificate changed after it was signed, but you did not say whose",
    "signature to trust. Anyone can sign a certificate, so this does not show who issued it.",
    "Pin the issuer: --pubkey <issuer's .pub file>, or --github-repo OWNER/REPO (keyless).",
)


def print_verify_result(
    result: VerifyResult,
    warnings: list[str],
    color: bool = True,
    *,
    issuer_pinned: bool = True,
    allow_any_issuer: bool = False,
) -> None:
    if result.valid and issuer_pinned:
        _echo(_c("  VALID: signed by the issuer you pinned", _GREEN + _BOLD, color))
    elif result.valid:
        title = "  SIGNATURE INTACT - ISSUER NOT CHECKED"
        if allow_any_issuer:
            title += " (accepted with --allow-any-issuer)"
        _echo(_c(title, _YELLOW + _BOLD, color))
        lines = UNPINNED_EXPLANATION if allow_any_issuer else (*UNPINNED_EXPLANATION, "To accept any issuer anyway: --allow-any-issuer")
        for line in lines:
            _echo(_c(f"    {line}", _YELLOW, color))
    else:
        _echo(_c("  INVALID", _RED + _BOLD, color))
        for error in result.errors:
            _echo(_c(f"    - {error}", _RED, color))
    if result.fingerprint:
        _echo(_c(f"  Issuer key: {result.fingerprint[:16]}\u2026", _DIM, color))
    if result.identity:
        _echo(f"  Signed by:  {result.identity}  (keyless, Sigstore)")
    for warning in warnings:
        _echo(_c(f"  WARNING: {warning}", _YELLOW, color))
    _echo()


def print_check_result(outcome, color: bool = True) -> None:
    """Plain-language summary for ``skillattest check`` (a CheckOutcome)."""
    names = ", ".join(u.name for u in outcome.units[:3])
    if len(outcome.units) > 3:
        names += f" and {len(outcome.units) - 3} more"
    _echo(_c(f"SkillAttest check: {names}", _BOLD, color))
    if getattr(outcome, "remote", None) is not None:
        _echo(_c(f"  from {outcome.remote.display} (downloaded to a temporary folder, now deleted)", _DIM, color))
    _echo()
    verdict_style = (_GREEN if outcome.passed else _RED) + _BOLD
    _echo(f"  Result:    {_c(outcome.verdict, verdict_style, color)}")
    _echo(
        f"  Security:  {len(outcome.serious)} serious, {len(outcome.to_review)} to review, "
        f"{len(outcome.minor)} minor notes"
    )
    _echo(f"  Tests:     {outcome.tests_line}")
    _echo(f"  Can:       {outcome.capabilities_line}")
    if outcome.report.ai_review:
        print_ai_review(outcome.report, color, label="  AI review: ", indent="             ")
    print_ignored([i.to_dict() for i in outcome.report.ignored], color=color)
    if outcome.report.ignored_count:
        _echo(_c(f"             To see them anyway: skillattest check {outcome.display_path} --no-ignore-file", _DIM, color))

    problems = outcome.top_problems()
    if problems:
        _echo()
        _echo(_c("  Fix these first:", _BOLD, color))
        for number, (skill, f) in enumerate(problems, start=1):
            where = f"{f.file}:{f.line}" if f.line else (f.file or "(skill)")
            if skill:
                where = f"{skill}/{where}"
            style = _SEVERITY_STYLE[f.severity]
            _echo(f"    {number}. {where}  {f.title}  {_c('[' + f.severity.label + ']', style, color)}")
            if f.remediation:
                _echo(_c(f"       How to fix: {f.remediation}", _DIM, color))
        hidden = len(outcome.serious) + len(outcome.to_review) - len(problems)
        if hidden > 0:
            _echo(f"    ... and {hidden} more (full list: skillattest scan {outcome.display_path})")

    for warning in outcome.warnings:
        _echo(_c(f"  Note: {warning}", _YELLOW, color))
    _echo()
    _echo(f"  Next step: {outcome.next_step}")
    _echo()
