"""Markdown reports for READMEs and pull-request comments."""

from __future__ import annotations

from ..security.models import ScanReport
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
) -> str:
    lines: list[str] = []
    status = "verified" if signed else "unsigned"
    lines.append(f"![SkillAttest](./{badge_file})")
    lines.append("")
    lines.append(f"## SkillAttest report - grade **{grade}** ({score}) - {status}")
    lines.append("")

    lines.append("### Security")
    counts = report.counts
    count_parts = [f"{v} {k}" for k, v in counts.items() if v] or ["no findings"]
    lines.append(f"- Findings: {', '.join(count_parts)}")
    lines.append(f"- Policy: fail on `{report.fail_on.label}+` - **{'PASS' if report.passed else 'FAIL'}**")
    lines.append("")

    lines.append("### Functional tests")
    if summaries:
        lines.append("| skill | suite | cases | passed | failed | errored | pass rate |")
        lines.append("|---|---|---|---|---|---|---|")
        for s in summaries:
            lines.append(
                f"| `{s.skill_name}` | {s.suite_name} | {s.total} | {s.passed} | {s.failed} | "
                f"{s.errored} | {s.pass_rate:.0%} |"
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

    lines.append("### Verification")
    lines.append("```bash")
    lines.append(f"skillattest verify {cert_file} <path-to-skill>")
    lines.append("```")
    lines.append("")
    return "\n".join(lines)
