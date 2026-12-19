"""SkillAttest command-line interface.

Exit codes (stable contract for CI):

* 0 - success (scan passed policy / tests passed / certificate verified)
* 1 - completed, but the result is negative (findings, failing tests, bad grade)
* 2 - operational error (unreadable path, malformed suite, missing key,
  sandbox isolation unavailable, ...)
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from . import __version__
from .cert.keyless import IdentityPin
from .cert.models import GRADE_ORDER, verify_certificate
from .cert.revocation import DEFAULT_REVOCATIONS_URL, load_revocations
from .cert.signer import generate_keypair, key_fingerprint, load_private_key, load_public_key
from .config import default_key_paths, env_flag
from .errors import ConfigError, SkillAttestError
from .formats.base import discover_skills, list_formats
from .pipeline import CERT_FILE, certify, run_unit_suites
from .quickcheck import check as quick_check
from .remote import fetch_github, is_remote
from .report import (
    default_sarif_root,
    print_cert_info,
    print_check_result,
    print_ignored,
    print_scan_report,
    print_test_summaries,
    print_verify_result,
    scan_to_sarif,
    use_color,
)
from .security import (
    RULES_VERSION,
    apply_ignore_files,
    apply_suppressions,
    builtin_rules,
    resolve_rules,
    scan_units,
)
from .security.ai_providers import PROVIDER_NAMES
from .security.deep_review import apply_deep_review
from .security.models import Severity
from .testing.judges import get_judge
from .testing.sandbox import DEFAULT_MAX_CASE_TIMEOUT, SandboxPolicy, choose_mode

EXIT_OK = 0
EXIT_NEGATIVE = 1
EXIT_ERROR = 2


def _positive_float(text: str) -> float:
    try:
        value = float(text)
    except ValueError:
        raise argparse.ArgumentTypeError(f"expected a number, got {text!r}") from None
    if value <= 0:
        raise argparse.ArgumentTypeError(f"must be positive, got {text}")
    return value


def _positive_int(text: str) -> int:
    try:
        value = int(text)
    except ValueError:
        raise argparse.ArgumentTypeError(f"expected an integer, got {text!r}") from None
    if value <= 0:
        raise argparse.ArgumentTypeError(f"must be positive, got {text}")
    return value


# ---------------------------------------------------------------------------
# Argument parser
# ---------------------------------------------------------------------------


def _add_scan_options(parser: argparse.ArgumentParser, remote: bool = False) -> None:
    parser.add_argument(
        "path",
        help="skill directory, skill collection, MCP config file"
        + (" or GitHub URL (checked before install)" if remote else ""),
    )
    parser.add_argument(
        "--fail-on",
        choices=["info", "low", "medium", "high", "critical"],
        default="high",
        help="policy: fail when findings reach this severity (default: high)",
    )
    parser.add_argument("--rules-dir", help="directory with custom JSON/YAML regex rule packs")
    parser.add_argument(
        "--suppress",
        action="append",
        default=[],
        metavar="RULE_ID",
        help="suppress a rule's findings (repeatable; recorded in the certificate)",
    )
    parser.add_argument("--sarif", metavar="PATH", help="also write a SARIF 2.1.0 report")
    _add_ignore_option(parser)


def _add_ignore_option(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--no-ignore-file",
        action="store_true",
        help=(
            "do not apply the skill's own .skillattest-ignore.yaml waivers - use this "
            "when checking a skill you did not write"
        ),
    )


def _add_exec_options(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--timeout", type=_positive_float, default=10.0,
        help="default per-case timeout in seconds (default: 10)",
    )
    parser.add_argument(
        "--max-case-timeout",
        type=_positive_float,
        default=DEFAULT_MAX_CASE_TIMEOUT,
        help=(
            "hard cap for any case, including per-case 'timeout:' values set by the suite "
            f"(default: {DEFAULT_MAX_CASE_TIMEOUT:g})"
        ),
    )
    parser.add_argument(
        "--network",
        choices=["block", "allow"],
        default="block",
        help="sandbox network policy for test commands (default: block)",
    )
    parser.add_argument(
        "--sandbox",
        choices=["auto", "local", "docker"],
        default="auto",
        help=(
            "how tests are isolated (default: auto - Linux namespaces when available, "
            "otherwise Docker; local/docker force one)"
        ),
    )
    parser.add_argument("--docker-image", default="python:3.12-slim", help="image for docker sandbox mode")
    parser.add_argument(
        "--jobs", "-j", type=_positive_int, default=1,
        help="run the test suites of this many skills in parallel (default: 1)",
    )
    parser.add_argument(
        "--allow-unsafe-local",
        action="store_true",
        help=(
            "EXPLICIT OPT-IN: run tests without namespace isolation when the "
            "kernel refuses it (proxy-only network blocking, NO filesystem or "
            "process isolation). Recorded in the certificate. Prefer "
            "--sandbox docker for untrusted skills."
        ),
    )


def _add_deep_options(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--deep",
        action="store_true",
        help=(
            "also run an AI security review that reads the whole skill. Sends the skill's "
            "files to the AI provider (default Anthropic: needs skillattest[ai] and "
            "'ant auth login' or ANTHROPIC_API_KEY)"
        ),
    )
    parser.add_argument(
        "--deep-provider",
        metavar="NAME",
        choices=PROVIDER_NAMES,
        help=(
            "AI provider for --deep: " + ", ".join(PROVIDER_NAMES) + " "
            "(default: $SKILLATTEST_DEEP_PROVIDER or anthropic). Others read their usual "
            "key variable, e.g. OPENAI_API_KEY or GEMINI_API_KEY; ollama needs none"
        ),
    )
    parser.add_argument(
        "--deep-model",
        metavar="MODEL",
        help=(
            "model for --deep (default: $SKILLATTEST_DEEP_MODEL, or claude-opus-5-5 for "
            "anthropic; required for other providers)"
        ),
    )


def _add_output_options(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--json", action="store_true", help="machine-readable JSON output on stdout")
    parser.add_argument("--no-color", action="store_true", help="disable ANSI colors")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="skillattest",
        description=(
            "Check an AI agent skill for risky patterns, run its own tests, and sign a "
            "certificate of what was checked. Start with: skillattest check <skill-folder>"
        ),
    )
    parser.add_argument("--version", action="version", version=f"skillattest {__version__}")
    sub = parser.add_subparsers(dest="command", metavar="COMMAND")

    p_check = sub.add_parser(
        "check", help="START HERE: check a skill for risky patterns and run its tests (plain-language result)"
    )
    p_check.add_argument(
        "path", nargs="?", default=".",
        help="skill folder, collection, MCP config or GitHub URL (default: .)",
    )
    p_check.add_argument(
        "--fail-on",
        choices=["info", "low", "medium", "high", "critical"],
        default="high",
        help="fail when problems reach this severity (default: high)",
    )
    _add_ignore_option(p_check)
    _add_deep_options(p_check)
    _add_exec_options(p_check)
    _add_output_options(p_check)

    p_scan = sub.add_parser("scan", help="security-scan a skill or skill collection (full findings list)")
    _add_scan_options(p_scan, remote=True)
    _add_deep_options(p_scan)
    _add_output_options(p_scan)

    p_test = sub.add_parser("test", help="run a skill's functional test suite in a sandbox")
    _add_exec_options(p_test)
    _add_output_options(p_test)
    p_test.add_argument("path", help="skill directory (must contain a skillattest.yaml)")

    p_certify = sub.add_parser("certify", help="scan + test + grade + signed certificate + badge")
    _add_scan_options(p_certify)
    _add_deep_options(p_certify)
    _add_exec_options(p_certify)
    _add_output_options(p_certify)
    p_certify.add_argument("--key", help="path to the Ed25519 private key (default: ~/.skillattest/skillattest.key)")
    p_certify.add_argument("--unsigned", action="store_true", help="produce an unsigned certificate (no key needed)")
    p_certify.add_argument(
        "--keyless",
        action="store_true",
        help="sign with this CI run's identity via Sigstore - no key to manage "
        "(GitHub Actions with 'id-token: write'; needs skillattest[keyless])",
    )
    p_certify.add_argument(
        "--validity-days", type=_positive_int, default=90, help="certificate validity window (default: 90)"
    )
    p_certify.add_argument("--issuer-name", default="", help="issuer name recorded in the certificate")
    p_certify.add_argument("--out", help="output directory (default: <path>/.skillattest)")

    p_verify = sub.add_parser("verify", help="check a skill's certificate: signature, expiry, unchanged content")
    p_verify.add_argument(
        "cert",
        help="skill folder (its .skillattest/skillattest.cert.json is used) or a certificate file",
    )
    p_verify.add_argument(
        "path", nargs="?", help="skill path to compare against (default: the folder given above)"
    )
    p_verify.add_argument(
        "--pubkey",
        help="the issuer's public key (.pub file): accept only certificates signed with it",
    )
    p_verify.add_argument(
        "--github-repo",
        metavar="OWNER/REPO",
        help="keyless certificates: require that this GitHub repository's workflow signed it",
    )
    p_verify.add_argument("--identity", help="keyless certificates: require this exact signer identity")
    p_verify.add_argument("--identity-issuer", help="keyless certificates: required OIDC issuer for --identity")
    p_verify.add_argument(
        "--allow-any-issuer",
        action="store_true",
        help=(
            "accept an intact signature without a pinned issuer (--pubkey, --github-repo or "
            "--identity). The result then does not show who issued the certificate"
        ),
    )
    p_verify.add_argument("--no-expiry-check", action="store_true", help="skip the expiry check")
    p_verify.add_argument(
        "--min-grade",
        choices=list(GRADE_ORDER),
        default="C",
        help="exit 1 when the certified grade is below this (default: C, i.e. F fails)",
    )
    p_verify.add_argument(
        "--revocations",
        nargs="?",
        const=DEFAULT_REVOCATIONS_URL,
        metavar="URL_OR_FILE",
        help=(
            "revocation list to check (default: $SKILLATTEST_REVOCATIONS, else SkillAttest's own "
            "list). Checked on every verify; a revoked key, identity or skill fails"
        ),
    )
    p_verify.add_argument(
        "--no-revocations",
        action="store_true",
        help="skip the revocation check (no network needed)",
    )
    p_verify.add_argument(
        "--strict",
        action="store_true",
        help="exit 1 when the certificate waived any finding (--suppress or an ignore file)",
    )
    _add_output_options(p_verify)

    p_keygen = sub.add_parser("keygen", help="generate an Ed25519 signing keypair")
    p_keygen.add_argument("--out-dir", help="output directory (default: ~/.skillattest)")
    p_keygen.add_argument("--name", default="skillattest", help="key file base name (default: skillattest)")
    p_keygen.add_argument("--force", action="store_true", help="overwrite an existing key")

    p_init = sub.add_parser("init", help="scaffold a skillattest.yaml test suite for a skill")
    p_init.add_argument("path", help="skill directory (a single skill with SKILL.md)")
    p_init.add_argument("--force", action="store_true", help="overwrite an existing suite")

    p_formats = sub.add_parser("formats", help="list supported skill formats")
    _add_output_options(p_formats)

    p_rules = sub.add_parser(
        "rules", help="list the built-in security rules with their OWASP Agentic Skills Top 10 and CWE mapping"
    )
    p_rules.add_argument("--owasp", action="store_true", help="show OWASP Agentic Skills Top 10 coverage instead")
    _add_output_options(p_rules)

    return parser


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _color(args) -> bool:
    return not getattr(args, "no_color", False) and use_color()


def _emit_json(data: dict) -> None:
    print(json.dumps(data, indent=2))


def _write_json(path: str | Path, data: dict) -> None:
    Path(path).write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")


def _allow_unsafe(args) -> bool:
    return bool(args.allow_unsafe_local) or env_flag("SKILLATTEST_ALLOW_UNSAFE")


def _sandbox_policy(args) -> SandboxPolicy:
    # `auto` -> namespaces, else Docker; with neither, "local" makes the
    # preflight fail closed with an explanation (exit 2).
    mode = choose_mode(args.sandbox) or "local"
    return SandboxPolicy(
        timeout=args.timeout,
        max_timeout=max(args.max_case_timeout, args.timeout),
        network=args.network,
        mode=mode,
        docker_image=args.docker_image,
        allow_unsafe=_allow_unsafe(args),
    )


def _resolve_certificate(cert_arg: str, skill_arg: str | None) -> tuple[Path, str | None]:
    """``verify <folder>`` uses the folder's own certificate and content.

    Accepts a certificate file (classic form), a skill folder, or a
    ``.skillattest`` artifact folder.
    """
    given = Path(cert_arg)
    if not given.is_dir():
        return given, skill_arg
    if given.name == ".skillattest":
        return given / CERT_FILE, skill_arg or str(given.parent)
    return given / ".skillattest" / CERT_FILE, skill_arg or str(given)


# ---------------------------------------------------------------------------
# Command implementations
# ---------------------------------------------------------------------------


def _cmd_scan(args) -> int:
    if is_remote(args.path):
        with fetch_github(args.path) as remote:
            return _scan(args, remote.root, remote)
    return _scan(args, args.path, None)


def _scan(args, path, remote) -> int:
    units = discover_skills(path)
    report = scan_units(units, resolve_rules(args.rules_dir), Severity.parse(args.fail_on))
    if args.deep:
        apply_deep_review(report, units, model=args.deep_model, provider=args.deep_provider)
    apply_suppressions(report, args.suppress)
    if remote is not None:
        # Someone else's skill must not waive its own findings.
        warnings = list(remote.warnings)
    else:
        warnings = [] if args.no_ignore_file else apply_ignore_files(report, units, path)
    if args.sarif:
        _write_json(args.sarif, scan_to_sarif(report, __version__, scan_root=default_sarif_root(path)))
    if args.json:
        data = report.to_dict()
        if remote is not None:
            data["remote"] = remote.to_dict()
        _emit_json(data)
    else:
        if remote is not None:
            print(f"Checked {remote.display} (downloaded to a temporary folder, now deleted)")
        print_scan_report(report, color=_color(args))
    for warning in warnings:
        print(f"warning: {warning}", file=sys.stderr)
    return EXIT_OK if report.passed else EXIT_NEGATIVE


def _reject_remote(path: str, command: str) -> None:
    if is_remote(path):
        raise ConfigError(
            f"'{command}' needs a local folder: clone the repository first "
            f"(to look at a skill before installing it, use: skillattest check {path})"
        )


def _cmd_test(args) -> int:
    _reject_remote(args.path, "test")
    units = discover_skills(args.path)
    judge = get_judge()
    summaries = run_unit_suites(
        units, judge=judge, base_policy=_sandbox_policy(args), skip_placeholders=False, jobs=args.jobs
    )
    if not summaries:
        print(
            "no test suites found: add a skillattest.yaml next to each SKILL.md "
            "('skillattest init <skill-dir>' scaffolds one)",
            file=sys.stderr,
        )
        return EXIT_ERROR
    if args.json:
        _emit_json({"suites": [s.to_dict() for s in summaries]})
    else:
        print_test_summaries(summaries, color=_color(args), judge_available=judge is not None)
    return EXIT_OK if all(s.all_passed for s in summaries) else EXIT_NEGATIVE


def _cmd_certify(args) -> int:
    _reject_remote(args.path, "certify")
    judge = get_judge()
    outcome = certify(
        args.path,
        fail_on=Severity.parse(args.fail_on),
        custom_rules_dir=args.rules_dir,
        suppress=args.suppress,
        key_path=args.key,
        unsigned=args.unsigned,
        keyless=args.keyless,
        use_ignore_files=not args.no_ignore_file,
        out_dir=args.out,
        validity_days=args.validity_days,
        issuer_name=args.issuer_name,
        judge=judge,
        base_policy=_sandbox_policy(args),
        write_sarif=True,
        jobs=args.jobs,
        deep=args.deep,
        deep_model=args.deep_model,
        deep_provider=args.deep_provider,
    )
    if args.sarif and outcome.sarif_path:
        # --sarif requested a specific location; copy the generated one.
        Path(args.sarif).write_text(outcome.sarif_path.read_text(encoding="utf-8"), encoding="utf-8")
    if args.json:
        _emit_json(
            {
                "grade": outcome.grade.grade,
                "score": outcome.grade.score,
                "passed": outcome.passed,
                "signed": outcome.signed,
                "certificate": str(outcome.cert_path),
                "badge": str(outcome.badge_path),
                "report": str(outcome.markdown_path),
                "sarif": str(outcome.sarif_path) if outcome.sarif_path else None,
                "security": outcome.report.to_dict(),
                "tests": [s.to_dict() for s in outcome.summaries],
                "warnings": outcome.warnings,
            }
        )
    else:
        color = _color(args)
        print_scan_report(outcome.report, color=color)
        print_test_summaries(outcome.summaries, color=color, judge_available=judge is not None)
        print_cert_info(outcome.payload, str(outcome.cert_path), str(outcome.badge_path), outcome.signed, color=color)
    for warning in outcome.warnings:
        print(f"warning: {warning}", file=sys.stderr)
    return EXIT_OK if outcome.passed else EXIT_NEGATIVE


def _cmd_check(args) -> int:
    if is_remote(args.path):
        with fetch_github(args.path) as remote:
            return _check(args, remote.root, remote)
    return _check(args, args.path, None)


def _check(args, path, remote) -> int:
    outcome = quick_check(
        path,
        fail_on=Severity.parse(args.fail_on),
        timeout=args.timeout,
        max_timeout=max(args.max_case_timeout, args.timeout),
        network=args.network,
        sandbox=args.sandbox,
        docker_image=args.docker_image,
        allow_unsafe=_allow_unsafe(args),
        judge=get_judge(),
        # A remote skill is someone else's: its own waivers do not apply and
        # nothing from it runs (static check only).
        use_ignore_files=remote is None and not args.no_ignore_file,
        run_tests=remote is None,
        jobs=args.jobs,
        deep=args.deep,
        deep_model=args.deep_model,
        deep_provider=args.deep_provider,
    )
    if remote is not None:
        outcome.remote = remote
        outcome.warnings = list(remote.warnings) + outcome.warnings
    if args.json:
        _emit_json(outcome.to_dict())
    else:
        print_check_result(outcome, color=_color(args))
    return EXIT_OK if outcome.passed else EXIT_NEGATIVE


def _cmd_verify(args) -> int:
    cert_path, skill_path = _resolve_certificate(args.cert, args.path)
    try:
        envelope = json.loads(cert_path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        hint = ""
        if Path(args.cert).is_dir():
            hint = " (no certificate in this folder yet - create one with: skillattest certify " + args.cert + ")"
        print(f"error: cannot read certificate {cert_path}: {exc}{hint}", file=sys.stderr)
        return EXIT_ERROR
    public_key = load_public_key(args.pubkey) if args.pubkey else None
    result, warnings = verify_certificate(
        envelope,
        skill_path=skill_path,
        public_key=public_key,
        pin=IdentityPin(github_repo=args.github_repo, identity=args.identity, issuer=args.identity_issuer),
        check_expiry=not args.no_expiry_check,
    )
    revoked = []
    revocation_source, explicit = _revocation_source(args)
    revocation_note = ""
    if revocation_source:
        try:
            revoked = load_revocations(revocation_source).check(
                envelope, fingerprint=result.fingerprint, identity=result.identity
            )
        except SkillAttestError as exc:
            if explicit:
                raise
            # The default list is best effort: offline use keeps working.
            revocation_note = f"could not check revocations: {exc} (skip it with --no-revocations)"
    issuer_pinned = public_key is not None or bool(args.github_repo or args.identity)
    issuer_failed = result.valid and not issuer_pinned and not args.allow_any_issuer
    payload = result.payload if isinstance(result.payload, dict) else {}
    grade = str(payload.get("grade") or "?")
    grade_failed = grade not in GRADE_ORDER or GRADE_ORDER.index(grade) > GRADE_ORDER.index(args.min_grade)
    policy = payload.get("policy") if isinstance(payload.get("policy"), dict) else {}
    suppressed = list(policy.get("suppressed_rules") or [])
    ignored = [i for i in (policy.get("ignored") or []) if isinstance(i, dict)]
    waived = bool(suppressed or ignored)
    strict_failed = args.strict and waived
    ok = (
        result.valid and not warnings and not grade_failed and not strict_failed
        and not revoked and not issuer_failed
    )
    if args.json:
        _emit_json(
            {
                "valid": result.valid,
                "issuer_pinned": issuer_pinned,
                "trusted": result.valid and issuer_pinned,
                "passed": ok,
                "errors": result.errors,
                "warnings": warnings,
                "fingerprint": result.fingerprint,
                "signed_by": result.identity,
                "grade": grade,
                "grade_below_min": grade_failed,
                "min_grade": args.min_grade,
                "suppressed_rules": suppressed,
                "ignored": ignored,
                "strict_failed": strict_failed,
                "revocations_checked": revocation_source,
                "revocations_error": revocation_note or None,
                "revoked": [r.describe() for r in revoked],
            }
        )
    else:
        print_verify_result(
            result, warnings, color=_color(args),
            issuer_pinned=issuer_pinned, allow_any_issuer=args.allow_any_issuer,
        )
        below = f"  (below the --min-grade {args.min_grade} threshold)" if grade_failed else ""
        distrust = _grade_distrust(result.valid, bool(revoked), issuer_pinned, args.allow_any_issuer)
        if distrust:
            # The grade is a claim inside the certificate; never show it as a result
            # when the certificate cannot be trusted.
            print(f"  Claimed grade: {grade}  (do not rely on it: {distrust})")
        else:
            print(f"  Grade:    {grade}{below}")
        if suppressed:
            print(f"  Suppressed rules: {', '.join(suppressed)}")
        print_ignored(ignored, color=_color(args))
        if strict_failed:
            print("  REJECTED (--strict): the certificate waived findings - see above")
        if revoked:
            for entry in revoked:
                print(f"  REVOKED: {entry.describe()}")
        elif revocation_note:
            print(f"  NOTE: {revocation_note}")
        elif revocation_source:
            print(f"  Revocations: none found in {revocation_source}")
        else:
            print("  Revocations: not checked (--no-revocations)")
        print()
    return EXIT_OK if ok else EXIT_NEGATIVE


def _grade_distrust(valid: bool, revoked: bool, issuer_pinned: bool, allow_any_issuer: bool) -> str | None:
    """Why the certificate's grade must not be read as a result, or None."""
    if not valid:
        return "the certificate is invalid"
    if revoked:
        return "the certificate or its key is revoked"
    if not issuer_pinned and not allow_any_issuer:
        return "the issuer was not checked"
    return None


def _revocation_source(args) -> tuple[str | None, bool]:
    """``(list to check, given explicitly)``. On by default: ``--revocations``,
    else ``$SKILLATTEST_REVOCATIONS`` (``off`` disables), else SkillAttest's list."""
    if args.no_revocations:
        return None, False
    if args.revocations:
        return args.revocations, True
    configured = os.environ.get("SKILLATTEST_REVOCATIONS", "").strip()
    if configured.lower() in ("off", "none", "0", "false", "no"):
        return None, False
    return (configured or DEFAULT_REVOCATIONS_URL), bool(configured)


def _cmd_keygen(args) -> int:
    out_dir = args.out_dir or str(Path(default_key_paths()[0]).parent)
    priv_path, pub_path = generate_keypair(out_dir, name=args.name, force=args.force)
    fingerprint = key_fingerprint(load_private_key(priv_path).public_key())
    print(f"private key: {priv_path}")
    print(f"public key:  {pub_path}")
    print(f"fingerprint: {fingerprint}")
    print()
    print("Next steps:")
    print(f"  1. Keep {priv_path} secret (it signs your certificates).")
    print(f"  2. Publish {pub_path} so others can verify your badges.")
    print(f"  3. Run: skillattest certify <skill-dir> --key {priv_path}")
    return EXIT_OK


_SUITE_TEMPLATE = """\
suite: {name}
description: Functional tests proving {name} works as documented.

# SkillAttest runs each case in an isolated sandbox: a temporary copy of this
# skill directory. The original files are never modified.
# Docs: https://github.com/SaqibMehdi123/SkillAttest/blob/main/docs/TEST_SUITE_SPEC.md
# skillattest-placeholder: replace with real checks

cases:
  - name: smoke test - replace with a real check
    run: {smoke_run}
    expect:
      exit_code: 0
      stdout:
        contains: {contains}

  # - name: writes expected output file
  #   run: {run_placeholder}
  #   files:
  #     input.txt: "sample input"
  #   expect:
  #     exit_code: 0
  #     files:
  #       out.txt:
  #         contains: expected content
  #
  # - name: judged by an LLM (set SKILLATTEST_LLM_API_KEY to enable)
  #   run: {run_placeholder}
  #   expect:
  #     judge:
  #       criterion: "The output explains the concept accurately and cites the input."
  #       threshold: 0.8
"""


def _cmd_init(args) -> int:
    skill_dir = Path(args.path)
    if not (skill_dir / "SKILL.md").is_file():
        print(
            f"error: {skill_dir} does not look like a single skill "
            "(expected a SKILL.md); run init inside each skill directory",
            file=sys.stderr,
        )
        return EXIT_ERROR
    suite_path = skill_dir / "skillattest.yaml"
    if suite_path.exists() and not args.force:
        print(f"error: {suite_path} already exists (use --force to overwrite)", file=sys.stderr)
        return EXIT_ERROR

    scripts_dir = skill_dir / "scripts"
    scripts = sorted(scripts_dir.glob("*.py")) if scripts_dir.is_dir() else []
    if scripts:
        smoke_run = f"python3 {scripts[0].relative_to(skill_dir).as_posix()} --help"
        contains = "usage"
    else:
        smoke_run = 'echo "replace this with a real command from your skill"'
        contains = "replace this"

    suite_path.write_text(
        _SUITE_TEMPLATE.format(
            name=skill_dir.resolve().name,
            smoke_run=smoke_run,
            contains=contains,
            run_placeholder="python3 scripts/your-script.py",
        ),
        encoding="utf-8",
    )
    print(f"created {suite_path}")
    print("next: skillattest test " + str(skill_dir))
    return EXIT_OK


def _cmd_formats(args) -> int:
    if args.json:
        _emit_json({"formats": [{"id": fid, "description": desc} for fid, desc in list_formats()]})
        return EXIT_OK
    print("Supported skill formats:")
    for fid, desc in list_formats():
        print(f"  {fid:<14} {desc}")
    print()
    print(f"rule pack version: {RULES_VERSION} | {len(builtin_rules())} built-in rules")
    return EXIT_OK


def _cmd_rules(args) -> int:
    from .security.taxonomy import OWASP_AST, PRODUCT_COVERAGE, owasp_for, standards_for

    rules = builtin_rules()
    if args.owasp:
        coverage = []
        for ast, name in OWASP_AST.items():
            ids = sorted(r.id for r in rules if ast in owasp_for(r.id))
            coverage.append({"id": ast, "name": name, "rules": ids, "feature": PRODUCT_COVERAGE.get(ast, "")})
        if args.json:
            _emit_json({"rules_version": RULES_VERSION, "owasp_agentic_skills_top10": coverage})
            return EXIT_OK
        print(f"OWASP Agentic Skills Top 10 coverage (rule pack {RULES_VERSION})")
        for row in coverage:
            print(f"  {row['id']} {row['name']}")
            if row["rules"]:
                print(f"         rules:   {', '.join(row['rules'])}")
            if row["feature"]:
                print(f"         feature: {row['feature']}")
        return EXIT_OK
    entries = [
        {"id": r.id, "severity": r.severity.label, "title": r.title, **standards_for(r.id)}
        for r in sorted(rules, key=lambda r: r.id)
    ]
    if args.json:
        _emit_json({"rules_version": RULES_VERSION, "rules": entries})
        return EXIT_OK
    print(f"{len(entries)} built-in rules (rule pack {RULES_VERSION})")
    for e in entries:
        tags = " ".join(e["owasp_ast"] + e["cwe"])
        print(f"  {e['id']}  {e['severity']:<8} {e['title']:<44} {tags}")
    print("\nDetails: https://github.com/SaqibMehdi123/SkillAttest/blob/main/docs/RULES.md")
    return EXIT_OK


_QUICK_START = """\
SkillAttest - check an AI agent skill before you install it.

  skillattest check  path/to/skill     risky patterns + its own tests (start here)
  skillattest init   path/to/skill     add tests so it can reach grade A
  skillattest keygen                   create your signing key (once)
  skillattest certify path/to/skill    publish a signed certificate + badge
  skillattest verify path/to/skill     check a skill's certificate
"""

_COMMANDS = {
    "check": _cmd_check,
    "scan": _cmd_scan,
    "test": _cmd_test,
    "certify": _cmd_certify,
    "verify": _cmd_verify,
    "keygen": _cmd_keygen,
    "init": _cmd_init,
    "formats": _cmd_formats,
    "rules": _cmd_rules,
}


def _harden_stdio() -> None:
    """Never crash on output encoding.

    Findings quote skill text verbatim (CJK, emoji, invisible characters);
    a legacy console or a redirected stream on Windows (cp1252, strict)
    raised UnicodeEncodeError mid-report - a traceback and a misleading
    exit code. Unencodable characters are replaced instead.
    """
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is None:
            continue
        try:
            reconfigure(errors="replace")
        except (ValueError, OSError):  # e.g. a detached stream
            pass


def main(argv: list[str] | None = None) -> int:
    _harden_stdio()
    parser = build_parser()
    args = parser.parse_args(argv)
    if not args.command:
        print(_QUICK_START)
        parser.print_help()
        return EXIT_ERROR
    try:
        return _COMMANDS[args.command](args)
    except SkillAttestError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_ERROR
    except KeyboardInterrupt:  # pragma: no cover
        print("interrupted", file=sys.stderr)
        return 130


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
