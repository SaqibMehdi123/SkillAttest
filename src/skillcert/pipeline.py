"""The certification pipeline: discover -> scan -> test -> grade -> sign -> badge."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

from . import __version__
from .cert.badge import render_badge_from_certificate
from .cert.models import UnitGrade, build_payload, compute_unit_grade, overall_grade
from .cert.signer import generate_keypair, key_fingerprint, load_private_key, sign_payload
from .config import default_key_paths
from .errors import SigningError
from .formats.base import SkillUnit, discover_skills
from .report.markdown import render_markdown_report
from .report.sarif import scan_to_sarif
from .security import RULES_VERSION, apply_suppressions, load_custom_rules, scan_units
from .security.models import ScanReport, Severity
from .security.scanner import builtin_rules
from .testing.judges import get_judge
from .testing.runner import RunSummary, run_suite
from .testing.sandbox import SandboxPolicy
from .testing.suite import SuiteError, find_suite, load_suite

__all__ = ["CertifyOutcome", "certify", "CERT_FILE", "BADGE_FILE", "REPORT_FILE", "SARIF_FILE"]

CERT_FILE = "skillcert.cert.json"
BADGE_FILE = "skillcert-badge.svg"
REPORT_FILE = "report.md"
SARIF_FILE = "scan.sarif"


@dataclass
class CertifyOutcome:
    units: list[SkillUnit]
    report: ScanReport
    summaries: list[RunSummary]
    grade: UnitGrade
    payload: dict
    envelope: dict
    signed: bool
    cert_path: Path | None = None
    badge_path: Path | None = None
    markdown_path: Path | None = None
    sarif_path: Path | None = None
    warnings: list[str] = field(default_factory=list)

    @property
    def passed(self) -> bool:
        """True only when security policy passes, the grade is certifiable and
        every functional test case passed (the CI exit-code contract)."""
        return (
            self.grade.grade != "F"
            and self.report.passed
            and all(s.all_passed for s in self.summaries)
        )


def _resolve_rules(custom_rules_dir, suppress):
    rules = builtin_rules()
    if custom_rules_dir:
        rules.extend(load_custom_rules(custom_rules_dir))
    return rules


def _run_tests(units, judge, base_policy, warnings):
    summaries: list[RunSummary] = []
    for unit in units:
        suite_path = find_suite(unit.path)
        if suite_path is None:
            continue
        try:
            suite = load_suite(suite_path)
        except SuiteError as exc:
            warnings.append(f"{unit.name}: {exc}")
            continue
        summaries.append(run_suite(suite, unit, judge=judge, base_policy=base_policy))
    return summaries


def certify(
    path,
    *,
    fail_on: Severity = Severity.HIGH,
    custom_rules_dir=None,
    suppress: list[str] | None = None,
    key_path: str | None = None,
    unsigned: bool = False,
    out_dir: str | None = None,
    validity_days: int = 90,
    issuer_name: str = "",
    judge=None,
    base_policy: SandboxPolicy | None = None,
    write_sarif: bool = True,
) -> CertifyOutcome:
    """Run the full certification pipeline over ``path``.

    Never raises for skill-level problems (findings, failing tests) - those are
    expressed through :attr:`CertifyOutcome.passed` and the grade. Raises
    :class:`~skillcert.errors.SkillCertError` only for operational problems
    (unreadable paths, missing keys, malformed suites).
    """
    suppress = list(suppress or [])
    units = discover_skills(path)
    rules = _resolve_rules(custom_rules_dir, suppress)
    report = scan_units(units, rules, fail_on=fail_on)
    apply_suppressions(report, suppress)

    warnings: list[str] = []
    summaries = _run_tests(units, judge, base_policy, warnings)
    by_skill = {s.skill_name: s for s in summaries}

    unit_grades = []
    for unit in units:
        unit_findings = [f for u in report.units if u.unit_name == unit.name for f in u.findings]
        unit_grades.append(compute_unit_grade(unit_findings, by_skill.get(unit.name)))
    grade = overall_grade(unit_grades)

    judge_used = any(s.judge_used for s in summaries)
    llm_model = judge.config.model if judge is not None else None

    private_key = None
    fingerprint = None
    if not unsigned:
        priv_default, _ = default_key_paths()
        resolved = Path(key_path) if key_path else Path(priv_default)
        if not resolved.is_file():
            raise SigningError(
                f"no signing key at {resolved}. Run 'skillcert keygen' first, pass "
                "--key <path>, or use --unsigned for an unsigned certificate."
            )
        private_key = load_private_key(resolved)
        fingerprint = key_fingerprint(private_key.public_key())

    payload = build_payload(
        units=units,
        report=report,
        summaries=by_skill,
        grade=grade,
        issuer_name=issuer_name,
        key_fingerprint=fingerprint,
        tool_version=__version__,
        rules_version=RULES_VERSION,
        validity_days=validity_days,
        judge_used=judge_used,
        llm_model=llm_model,
        suppressed_rules=suppress,
    )

    if private_key is not None:
        envelope = sign_payload(payload, private_key, issuer_name=issuer_name, tool_version=__version__)
        signed = True
    else:
        envelope = {
            "payload": payload,
            "signature": None,
            "algorithm": "Ed25519",
            "public_key": None,
            "public_key_fingerprint": None,
            "issuer_name": issuer_name,
            "tool_version": __version__,
        }
        signed = False

    # Write artifacts.
    base = Path(out_dir) if out_dir else Path(path) / ".skillcert"
    base.mkdir(parents=True, exist_ok=True)
    import json

    cert_path = base / CERT_FILE
    cert_path.write_text(json.dumps(envelope, indent=2) + "\n", encoding="utf-8")
    badge_path = base / BADGE_FILE
    badge_path.write_text(render_badge_from_certificate(envelope), encoding="utf-8")
    markdown_path = base / REPORT_FILE
    markdown_path.write_text(
        render_markdown_report(
            report=report,
            summaries=summaries,
            grade=grade.grade,
            score=grade.score,
            cert_file=str(cert_path),
            badge_file=str(badge_path),
            signed=signed,
        ),
        encoding="utf-8",
    )
    sarif_path = None
    if write_sarif:
        sarif_path = base / SARIF_FILE
        sarif_path.write_text(json.dumps(scan_to_sarif(report, __version__), indent=2) + "\n", encoding="utf-8")

    return CertifyOutcome(
        units=units,
        report=report,
        summaries=summaries,
        grade=grade,
        payload=payload,
        envelope=envelope,
        signed=signed,
        cert_path=cert_path,
        badge_path=badge_path,
        markdown_path=markdown_path,
        sarif_path=sarif_path,
        warnings=warnings,
    )
