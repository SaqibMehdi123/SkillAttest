"""The certification pipeline: discover -> scan -> test -> grade -> sign -> badge."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

from . import __version__
from .cert.badge import render_badge_from_certificate
from .cert.models import UnitGrade, build_payload, compute_unit_grade, overall_grade
from .cert.signer import key_fingerprint, load_private_key, sign_payload
from .config import default_key_paths
from .errors import SigningError
from .formats.base import SkillUnit, discover_skills
from .report.markdown import render_markdown_report
from .report.sarif import scan_to_sarif
from .security import RULES_VERSION, apply_suppressions, load_custom_rules, scan_units
from .security.models import ScanReport, Severity
from .security.scanner import builtin_rules
from .testing.hash import canonical_tree_hash
from .testing.runner import RunSummary, run_suite
from .testing.sandbox import SandboxPolicy
from .testing.suite import find_suite, is_placeholder_suite, load_suite

__all__ = ["BADGE_FILE", "CERT_FILE", "REPORT_FILE", "SARIF_FILE", "CertifyOutcome", "certify"]

CERT_FILE = "skillattest.cert.json"
BADGE_FILE = "skillattest-badge.svg"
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


def _run_tests(units, judge, base_policy: SandboxPolicy, warnings) -> list[RunSummary]:
    """Run every discovered suite; results are keyed by unit *path* (not
    name) so two skills that share a name cannot inherit each other's
    results. Malformed suites raise (operational error, exit 2)."""
    summaries: list[RunSummary] = []
    for unit in units:
        suite_path = find_suite(unit.path)
        if suite_path is None:
            continue
        if is_placeholder_suite(suite_path):
            warnings.append(
                f"{unit.name}: suite {suite_path.name} is an untouched 'skillattest init' "
                "placeholder - it earns no grading credit; replace it with real checks"
            )
            continue
        suite = load_suite(suite_path)  # SuiteError propagates (exit 2)
        summaries.append(run_suite(suite, unit, judge=judge, base_policy=base_policy))
    return summaries


def _evaluation_policy(base_policy: SandboxPolicy, summaries: list[RunSummary]) -> dict:
    """Record exactly what the sandbox enforced during evaluation."""
    network = {s.network_enforcement for s in summaries if s.network_enforcement}
    filesystem = {s.filesystem_enforcement for s in summaries if s.filesystem_enforcement}
    return {
        "network": base_policy.network,
        "sandbox": base_policy.mode,
        "network_enforcement": sorted(network) or ["not-run"],
        "filesystem_enforcement": sorted(filesystem) or ["not-run"],
        "unsafe_local_allowed": bool(base_policy.allow_unsafe),
    }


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
    :class:`~skillattest.errors.SkillAttestError` only for operational problems
    (unreadable paths, missing keys, malformed suites).
    """
    suppress = list(suppress or [])
    base_policy = base_policy or SandboxPolicy()
    target = Path(path)
    units = discover_skills(path)
    rules = _resolve_rules(custom_rules_dir, suppress)
    report = scan_units(units, rules, fail_on=fail_on)
    apply_suppressions(report, suppress)

    warnings: list[str] = []
    summaries = _run_tests(units, judge, base_policy, warnings)
    by_path = {str(s.skill_dir): s for s in summaries}

    unit_grades = []
    for unit in units:
        unit_findings = [f for u in report.units if u.unit_name == unit.name for f in u.findings]
        unit_grades.append(compute_unit_grade(unit_findings, by_path.get(str(unit.path))))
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
                f"no signing key at {resolved}. Run 'skillattest keygen' first, pass "
                "--key <path>, or use --unsigned for an unsigned certificate."
            )
        private_key = load_private_key(resolved)
        fingerprint = key_fingerprint(private_key.public_key())

    # Collection-level hash: covers every file of the target (only the
    # .skillattest artifact directory is excluded) so verify can detect
    # ANY file added after certification, inside or outside skill units.
    collection_hash = None
    try:
        if target.is_dir():
            collection_hash = canonical_tree_hash(target)
    except (OSError, ValueError):
        collection_hash = None

    payload = build_payload(
        units=units,
        report=report,
        summaries=by_path,
        grade=grade,
        issuer_name=issuer_name,
        key_fingerprint=fingerprint,
        tool_version=__version__,
        rules_version=RULES_VERSION,
        validity_days=validity_days,
        judge_used=judge_used,
        llm_model=llm_model,
        suppressed_rules=suppress,
        target_root=target,
        evaluation_policy=_evaluation_policy(base_policy, summaries),
        collection_hash=collection_hash,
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

    # Write artifacts. A file target (e.g. an MCP config) gets its
    # artifacts next to the file, not inside it.
    if out_dir:
        base = Path(out_dir)
    elif target.is_file():
        base = target.parent / ".skillattest"
    else:
        base = target / ".skillattest"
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
            cert_file=CERT_FILE,
            badge_file=BADGE_FILE,
            signed=signed,
            payload=payload,
        ),
        encoding="utf-8",
    )
    sarif_path = None
    if write_sarif:
        sarif_path = base / SARIF_FILE
        sarif_path.write_text(
            json.dumps(scan_to_sarif(report, __version__, scan_root=target), indent=2) + "\n",
            encoding="utf-8",
        )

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
