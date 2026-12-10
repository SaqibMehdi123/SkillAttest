"""The certification pipeline: discover -> scan -> test -> grade -> sign -> artifacts.

:func:`certify` is the orchestration behind ``skillattest certify`` and the
GitHub Action. Each stage is a small function so library users can reuse
them; the CI exit-code contract is expressed by :attr:`CertifyOutcome.passed`.
"""

from __future__ import annotations

import json
import multiprocessing
from concurrent.futures import ProcessPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path

from . import __version__
from .cert import keyless as keyless_signing
from .cert.badge import render_badge_from_certificate
from .cert.models import UnitGrade, build_payload, compute_unit_grade, overall_grade
from .cert.signer import key_fingerprint, load_private_key, sign_payload, unsigned_envelope
from .config import default_key_paths
from .errors import ConfigError, SigningError
from .formats.base import SkillUnit, discover_skills
from .fsutil import ARTIFACT_DIRNAME, is_within
from .report.markdown import render_markdown_report
from .report.sarif import default_sarif_root, scan_to_sarif
from .security import (
    RULES_VERSION,
    apply_ignore_files,
    apply_suppressions,
    resolve_rules,
    scan_units,
)
from .security.deep_review import apply_deep_review
from .security.models import ScanReport, Severity
from .testing.hash import canonical_tree_hash
from .testing.runner import RunSummary, run_suite
from .testing.sandbox import SandboxPolicy, preflight
from .testing.suite import find_suite, is_placeholder_suite, load_suite

__all__ = [
    "BADGE_FILE",
    "CERT_FILE",
    "REPORT_FILE",
    "SARIF_FILE",
    "CertifyOutcome",
    "certify",
    "grade_units",
    "run_unit_suites",
]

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


# --- stages ----------------------------------------------------------------------


def _load_signing_key(key_path: str | None, unsigned: bool):
    """Load the signing key up front (fail fast, before any test runs)."""
    if unsigned:
        return None
    resolved = Path(key_path) if key_path else Path(default_key_paths()[0])
    if not resolved.is_file():
        raise SigningError(
            f"no signing key at {resolved}. Run 'skillattest keygen' first, pass "
            "--key <path>, or use --unsigned for an unsigned certificate."
        )
    return load_private_key(resolved)


def run_unit_suites(
    units: list[SkillUnit],
    *,
    judge=None,
    base_policy: SandboxPolicy,
    warnings: list[str] | None = None,
    skip_placeholders: bool = True,
    jobs: int = 1,
) -> list[RunSummary]:
    """Run every unit's functional suite.

    Malformed suites raise :class:`~skillattest.errors.SuiteError` and an
    unusable sandbox raises :class:`~skillattest.errors.SandboxError` *before*
    the first case runs (both operational errors, exit 2). Untouched
    ``skillattest init`` placeholders earn no credit and are skipped.
    """
    planned = []
    for unit in units:
        suite_path = find_suite(unit.path)
        if suite_path is None:
            continue
        if skip_placeholders and is_placeholder_suite(suite_path):
            if warnings is not None:
                warnings.append(
                    f"{unit.name}: suite {suite_path.name} is an untouched 'skillattest init' "
                    "placeholder - it earns no grading credit; replace it with real checks"
                )
            continue
        planned.append((unit, load_suite(suite_path)))  # validate every suite first
    if planned:
        preflight(base_policy)
    if jobs <= 1 or len(planned) <= 1:
        return [run_suite(suite, unit, judge=judge, base_policy=base_policy) for unit, suite in planned]
    # Separate worker processes (spawned, never forked from a threaded
    # parent) so each suite keeps its own sandbox timers and signal handlers.
    # Results come back in the same order as the sequential path.
    ctx = multiprocessing.get_context("spawn")
    with ProcessPoolExecutor(max_workers=min(jobs, len(planned)), mp_context=ctx) as pool:
        futures = [
            pool.submit(run_suite, suite, unit, judge=judge, base_policy=base_policy)
            for unit, suite in planned
        ]
        return [f.result() for f in futures]


def grade_units(units: list[SkillUnit], report: ScanReport, by_path: dict[str, RunSummary]) -> UnitGrade:
    """Grade every unit (keyed by path, never by name) and combine them."""
    return overall_grade(
        [compute_unit_grade(report.findings_for(u.path), by_path.get(str(u.path))) for u in units]
    )


def _collection_hash(target: Path) -> str | None:
    """Hash of the whole target directory (only ``.skillattest`` and git
    metadata excluded) so ``verify`` detects ANY file added after
    certification, inside or outside skill units."""
    try:
        return canonical_tree_hash(target) if target.is_dir() else None
    except (OSError, ValueError):
        return None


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


def _artifact_dir(target: Path, out_dir: str | None, warnings: list[str]) -> Path:
    """Where artifacts go. A file target (an MCP config) gets them next to
    the file. An ``--out`` inside the certified directory would change the
    collection hash after the fact, unless it is a ``.skillattest`` folder."""
    if not out_dir:
        return (target.parent if target.is_file() else target) / ARTIFACT_DIRNAME
    base = Path(out_dir)
    if target.is_dir():
        resolved_out, resolved_target = base.resolve(), target.resolve()
        inside = is_within(resolved_out, resolved_target)
        excluded = ARTIFACT_DIRNAME in resolved_out.relative_to(resolved_target).parts if inside else False
        if inside and not excluded:
            warnings.append(
                f"output directory {base} is inside the certified target; files written there "
                "will make 'skillattest verify' report a collection hash mismatch. Use a directory "
                f"outside the target or one named {ARTIFACT_DIRNAME}."
            )
    return base


def _write_artifacts(base: Path, outcome: CertifyOutcome, *, sarif_root: Path, write_sarif: bool) -> None:
    base.mkdir(parents=True, exist_ok=True)
    outcome.cert_path = base / CERT_FILE
    outcome.cert_path.write_text(json.dumps(outcome.envelope, indent=2) + "\n", encoding="utf-8")
    outcome.badge_path = base / BADGE_FILE
    outcome.badge_path.write_text(render_badge_from_certificate(outcome.envelope), encoding="utf-8")
    outcome.markdown_path = base / REPORT_FILE
    outcome.markdown_path.write_text(
        render_markdown_report(
            report=outcome.report,
            summaries=outcome.summaries,
            grade=outcome.grade.grade,
            score=outcome.grade.score,
            cert_file=CERT_FILE,
            badge_file=BADGE_FILE,
            signed=outcome.signed,
            payload=outcome.payload,
        ),
        encoding="utf-8",
    )
    if write_sarif:
        outcome.sarif_path = base / SARIF_FILE
        sarif = scan_to_sarif(outcome.report, __version__, scan_root=sarif_root)
        outcome.sarif_path.write_text(json.dumps(sarif, indent=2) + "\n", encoding="utf-8")


# --- orchestration ---------------------------------------------------------------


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
    keyless: bool = False,
    use_ignore_files: bool = True,
    jobs: int = 1,
    deep: bool = False,
    deep_model: str | None = None,
    deep_client=None,
    deep_provider: str | None = None,
) -> CertifyOutcome:
    """Run the full certification pipeline over ``path``.

    Never raises for skill-level problems (findings, failing tests) - those are
    expressed through :attr:`CertifyOutcome.passed` and the grade. Raises
    :class:`~skillattest.errors.SkillAttestError` only for operational problems
    (unreadable paths, missing keys, malformed suites, unusable sandbox).
    """
    if validity_days <= 0:
        raise ConfigError(f"validity_days must be positive, got {validity_days}")
    suppress = list(suppress or [])
    base_policy = base_policy or SandboxPolicy()
    target = Path(path)
    warnings: list[str] = []

    if keyless and (unsigned or key_path):
        raise ConfigError("--keyless cannot be combined with --key or --unsigned")
    if keyless and not keyless_signing.keyless_available():
        raise SigningError("keyless signing needs the optional extra: pip install 'skillattest[keyless]' (Python 3.11+)")
    if keyless and not keyless_signing.ambient_identity_available():
        raise SigningError(
            "keyless signing needs a CI identity: run it in GitHub Actions with "
            "'permissions: id-token: write' (or set SIGSTORE_ID_TOKEN). Locally, use --key instead."
        )
    private_key = _load_signing_key(key_path, unsigned or keyless)
    units = discover_skills(target)
    report = scan_units(units, resolve_rules(custom_rules_dir), fail_on=fail_on)
    if deep:
        apply_deep_review(report, units, client=deep_client, model=deep_model, provider=deep_provider)
    apply_suppressions(report, suppress)
    if use_ignore_files:
        warnings += apply_ignore_files(report, units, target)

    summaries = run_unit_suites(units, judge=judge, base_policy=base_policy, warnings=warnings, jobs=jobs)
    by_path = {s.skill_dir: s for s in summaries}
    grade = grade_units(units, report, by_path)

    payload = build_payload(
        units=units,
        report=report,
        summaries=by_path,
        grade=grade,
        issuer_name=issuer_name,
        key_fingerprint=key_fingerprint(private_key.public_key()) if private_key else None,
        tool_version=__version__,
        rules_version=RULES_VERSION,
        validity_days=validity_days,
        judge_used=any(s.judge_used for s in summaries),
        llm_model=judge.config.model if judge is not None else None,
        suppressed_rules=suppress,
        target_root=target,
        evaluation_policy=_evaluation_policy(base_policy, summaries),
        collection_hash=_collection_hash(target),
    )
    if keyless:
        envelope = keyless_signing.sign_payload_keyless(payload, issuer_name=issuer_name, tool_version=__version__)
    elif private_key is not None:
        envelope = sign_payload(payload, private_key, issuer_name=issuer_name, tool_version=__version__)
    else:
        envelope = unsigned_envelope(payload, issuer_name=issuer_name, tool_version=__version__)

    outcome = CertifyOutcome(
        units=units,
        report=report,
        summaries=summaries,
        grade=grade,
        payload=payload,
        envelope=envelope,
        signed=keyless or private_key is not None,
        warnings=warnings,
    )
    _write_artifacts(
        _artifact_dir(target, out_dir, warnings),
        outcome,
        sarif_root=default_sarif_root(target),
        write_sarif=write_sarif,
    )
    return outcome
