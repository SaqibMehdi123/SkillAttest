"""Markdown reports for READMEs and pull-request comments."""

from __future__ import annotations

from ..security.models import ScanReport
from ..security.taxonomy import OWASP_AST, owasp_counts
from ..testing.runner import RunSummary

__all__ = ["render_markdown_report"]

_SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def render_markdown_report(
    *,
    report: ScanReport,
    summaries: list[RunSummary],
    grade: str,
    score: float,
    cert_file: str = "skillattest.cert.json",
    badge_file: str = ".skillattest/skillattest-badge.svg",
    signed: bool = True,
    payload: dict | None = None,
) -> str:
    lines: list[str] = []
    status = "verified" if signed else "unsigned"
    if grade == "F":
        status = "failed"
    lines.append(f"![SkillAttest](./{badge_file})")
    lines.append("")
    lines.append(f"## SkillAttest report - grade **{grade}** ({score}) - {status}")
    lines.append("")

    lines.append("### Security")
    counts = report.counts
    count_parts = [f"{v} {k}" for k, v in counts.items() if v] or ["no findings"]
    lines.append(f"- Findings: {', '.join(count_parts)}")
    lines.append(f"- Policy: fail on `{report.fail_on.label}+` - **{'PASS' if report.passed else 'FAIL'}**")
    owasp = owasp_counts(report.findings)
    if owasp:
        lines.append(
            "- OWASP Agentic Skills Top 10: "
            + ", ".join(f"{ast} {OWASP_AST[ast]} ({n})" for ast, n in owasp.items())
        )
    if report.ai_review:
        from .console import ai_review_failed, ai_review_line

        note = "" if ai_review_failed(report.ai_review) else "; quotes verified against the files"
        lines.append(f"- AI review (`--deep`): {ai_review_line(report.ai_review)}{note}")
    suppressed = []
    if payload is not None:
        suppressed = list(payload.get("policy", {}).get("suppressed_rules") or [])
    if suppressed:
        lines.append(
            f"- Suppressed rules: {', '.join(f'`{r}`' for r in suppressed)} "
            "(findings for these rules are excluded from the grade)"
        )
    for waiver in report.ignored:
        if waiver.findings:
            entry = waiver.entry
            lines.append(
                f"- Ignored `{entry.rule}` in {', '.join(f'`{f}`' for f in entry.files)} "
                f"({waiver.findings} finding(s), {entry.source}): {entry.reason}"
            )
    lines.append("")

    if any(u.capabilities for u in report.units):
        lines.append("### What it can do")
        for unit in report.units:
            caps = unit.capabilities
            if not caps:
                continue
            prefix = f"`{unit.unit_name}`: " if len(report.units) > 1 else ""
            lines.append(f"- {prefix}" + "; ".join(
                f"{c['label']}" + (f" ({', '.join(f'`{f}`' for f in c['files'][:2])})" if c.get("files") else "")
                for c in caps
            ))
        lines.append("")

    lines.append("### Functional tests")
    if summaries:
        lines.append("| skill | suite | cases | passed | failed | errored | skipped | pass rate |")
        lines.append("|---|---|---|---|---|---|---|---|")
        for s in summaries:
            lines.append(
                f"| `{s.skill_name}` | {s.suite_name} | {s.total} | {s.passed} | {s.failed} | "
                f"{s.errored} | {s.skipped} | {s.pass_rate:.0%} |"
            )
        if any(s.judge_skipped for s in summaries):
            skipped = sum(s.judge_skipped for s in summaries)
            lines.append("")
            lines.append(
                f"> {skipped} judge evaluation(s) skipped - set `SKILLATTEST_LLM_API_KEY` "
                "to enable LLM-as-judge checks."
            )
    else:
        lines.append("_No functional test suite found - add a `skillattest.yaml` to prove the skill works._")
    lines.append("")

    lines.append("### Evaluation policy")
    if payload is not None:
        evaluation = payload.get("evaluation", {})
        network = evaluation.get("network", "?")
        sandbox = evaluation.get("sandbox", "?")
        net_enf = ", ".join(evaluation.get("network_enforcement", []) or ["not-run"])
        fs_enf = ", ".join(evaluation.get("filesystem_enforcement", []) or ["not-run"])
        unsafe = evaluation.get("unsafe_local_allowed", False)
        lines.append(f"- Network: `{network}` (enforced: {net_enf})")
        lines.append(f"- Sandbox: `{sandbox}` (filesystem enforcement: {fs_enf})")
        if unsafe:
            lines.append(
                "- WARNING: `--allow-unsafe-local` was used - tests ran with reduced isolation."
            )
    lines.append("")

    lines.append("### Verification")
    lines.append("```bash")
    lines.append(f"skillattest verify {cert_file} <path-to-skill>")
    lines.append("```")
    lines.append("")
    return "\n".join(lines)
