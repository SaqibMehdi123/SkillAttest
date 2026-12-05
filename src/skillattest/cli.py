"""SkillAttest command-line interface.

Exit codes (stable contract for CI):

* 0 - success (scan passed policy / tests passed / certificate verified)
* 1 - completed, but the result is negative (findings, failing tests, bad grade)
* 2 - operational error (unreadable path, malformed suite, missing key, ...)
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .cert.models import verify_certificate
from .cert.signer import (
    generate_keypair,
    key_fingerprint,
    load_private_key,
    load_public_key,
)
from .config import default_key_paths
from .errors import SkillAttestError
from .formats.base import discover_skills, list_formats
from .pipeline import certify
from .report import (
    print_cert_info,
    print_scan_report,
    print_test_summaries,
    print_verify_result,
    scan_to_sarif,
    use_color,
)
from .security import RULES_VERSION, apply_suppressions, load_custom_rules, scan_units
from .security.models import Severity
from .security.scanner import builtin_rules
from .testing.judges import get_judge
from .testing.runner import run_suite
from .testing.sandbox import SandboxPolicy
from .testing.suite import find_suite, load_suite

EXIT_OK = 0
EXIT_NEGATIVE = 1
EXIT_ERROR = 2


def _add_scan_options(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("path", help="skill directory, skill collection, or MCP config file")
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


def _add_exec_options(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--timeout", type=float, default=10.0, help="per-case timeout in seconds (default: 10)")
    parser.add_argument(
        "--network",
        choices=["block", "allow"],
        default="block",
        help="sandbox network policy for test commands (default: block)",
    )
    parser.add_argument(
        "--sandbox",
        choices=["local", "docker"],
        default="local",
        help="sandbox mode (default: local namespace isolation; docker adds container isolation)",
    )
    parser.add_argument("--docker-image", default="python:3.12-slim", help="image for docker sandbox mode")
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


def _add_output_options(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--json", action="store_true", help="machine-readable JSON output on stdout")
    parser.add_argument("--no-color", action="store_true", help="disable ANSI colors")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="skillattest",
        description=(
            "CI and trust layer for AI agent skills: security scanning, sandboxed "
            "functional testing, signed certificates and badges."
        ),
    )
    parser.add_argument("--version", action="version", version=f"skillattest {__version__}")
    sub = parser.add_subparsers(dest="command", metavar="COMMAND")

    p_scan = sub.add_parser("scan", help="security-scan a skill or skill collection")
    _add_scan_options(p_scan)
    _add_output_options(p_scan)

    p_test = sub.add_parser("test", help="run a skill's functional test suite in a sandbox")
    _add_exec_options(p_test)
    _add_output_options(p_test)
    p_test.add_argument("path", help="skill directory (must contain a skillattest.yaml)")

    p_certify = sub.add_parser("certify", help="scan + test + grade + signed certificate + badge")
    _add_scan_options(p_certify)
    _add_exec_options(p_certify)
    _add_output_options(p_certify)
    p_certify.add_argument("--key", help="path to the Ed25519 private key (default: ~/.skillattest/skillattest.key)")
    p_certify.add_argument("--unsigned", action="store_true", help="produce an unsigned certificate (no key needed)")
    p_certify.add_argument("--validity-days", type=int, default=90, help="certificate validity window (default: 90)")
    p_certify.add_argument("--issuer-name", default="", help="issuer name recorded in the certificate")
    p_certify.add_argument("--out", help="output directory (default: <path>/.skillattest)")

    p_verify = sub.add_parser("verify", help="verify a certificate's signature, expiry and content hash")
    p_verify.add_argument("cert", help="path to skillattest.cert.json")
    p_verify.add_argument("path", nargs="?", help="optional skill path for content-hash verification")
    p_verify.add_argument("--pubkey", help="trusted public key (overrides the embedded key)")
    p_verify.add_argument("--no-expiry-check", action="store_true", help="skip the expiry check")
    p_verify.add_argument(
        "--min-grade",
        choices=["A", "B", "C", "F"],
        default="C",
        help="exit 1 when the certified grade is below this (default: C, i.e. F fails)",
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

    return parser


# ---------------------------------------------------------------------------
# Command implementations
# ---------------------------------------------------------------------------

def _emit_json(data: dict, out_path: str | None) -> None:
    text = json.dumps(data, indent=2)
    if out_path:
        Path(out_path).write_text(text + "\n", encoding="utf-8")
    else:
        print(text)


def _rules_for(custom_rules_dir):
    rules = builtin_rules()
    if custom_rules_dir:
        rules.extend(load_custom_rules(custom_rules_dir))
    return rules


def _cmd_scan(args) -> int:
    units = discover_skills(args.path)
    report = scan_units(units, _rules_for(args.rules_dir), Severity.parse(args.fail_on))
    apply_suppressions(report, args.suppress)
    if args.sarif:
        Path(args.sarif).write_text(
            json.dumps(scan_to_sarif(report, __version__), indent=2) + "\n", encoding="utf-8"
        )
    if args.json:
        _emit_json(report.to_dict(), None)
    else:
        print_scan_report(report, color=use_color())
    return EXIT_OK if report.passed else EXIT_NEGATIVE


def _sandbox_policy(args) -> SandboxPolicy:
    import os as _os

    allow_unsafe = bool(getattr(args, "allow_unsafe_local", False)) or bool(
        _os.environ.get("SKILLATTEST_ALLOW_UNSAFE")
    )
    return SandboxPolicy(
        timeout=args.timeout,
        network=args.network,
        mode=args.sandbox,
        docker_image=args.docker_image,
        allow_unsafe=allow_unsafe,
    )


def _preflight_sandbox(policy: SandboxPolicy) -> None:
    """Operational checks that must fail BEFORE any case runs (exit 2)."""
    if policy.mode == "docker":
        from .testing.sandbox import assert_docker_daemon

        assert_docker_daemon()


def _cmd_test(args) -> int:
    units = discover_skills(args.path)
    judge = get_judge()
    policy = _sandbox_policy(args)
    _preflight_sandbox(policy)
    summaries = []
    for unit in units:
        suite_path = find_suite(unit.path)
        if suite_path is None:
            continue
        summaries.append(run_suite(load_suite(suite_path), unit, judge=judge, base_policy=policy))
    if not summaries:
        print(
            "no test suites found: add a skillattest.yaml next to each SKILL.md "
            "('skillattest init <skill-dir>' scaffolds one)",
            file=sys.stderr,
        )
        return EXIT_ERROR
    if args.json:
        _emit_json({"suites": [s.to_dict() for s in summaries]}, None)
    else:
        print_test_summaries(summaries, color=use_color(), judge_available=judge is not None)
    all_ok = all(s.all_passed for s in summaries)
    return EXIT_OK if all_ok else EXIT_NEGATIVE


def _cmd_certify(args) -> int:
    judge = get_judge()
    policy = _sandbox_policy(args)
    _preflight_sandbox(policy)
    outcome = certify(
        args.path,
        fail_on=Severity.parse(args.fail_on),
        custom_rules_dir=args.rules_dir,
        suppress=args.suppress,
        key_path=args.key,
        unsigned=args.unsigned,
        out_dir=args.out,
        validity_days=args.validity_days,
        issuer_name=args.issuer_name,
        judge=judge,
        base_policy=policy,
        write_sarif=True,
    )
    if args.sarif and outcome.sarif_path:
        # --sarif requested a specific location; copy the generated one.
        sarif_text = outcome.sarif_path.read_text(encoding="utf-8")
        Path(args.sarif).write_text(sarif_text, encoding="utf-8")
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
                "security": outcome.report.to_dict(),
                "tests": [s.to_dict() for s in outcome.summaries],
                "warnings": outcome.warnings,
            },
            None,
        )
    else:
        print_scan_report(outcome.report, color=use_color())
        print_test_summaries(outcome.summaries, color=use_color(), judge_available=judge is not None)
        print_cert_info(
            outcome.payload,
            str(outcome.cert_path),
            str(outcome.badge_path),
            outcome.signed,
            color=use_color(),
        )
    for warning in outcome.warnings:
        print(f"warning: {warning}", file=sys.stderr)
    return EXIT_OK if outcome.passed else EXIT_NEGATIVE


def _cmd_verify(args) -> int:
    try:
        envelope = json.loads(Path(args.cert).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        print(f"error: cannot read certificate {args.cert}: {exc}", file=sys.stderr)
        return EXIT_ERROR
    public_key = None
    if args.pubkey:
        public_key = load_public_key(args.pubkey)
    result, warnings = verify_certificate(
        envelope,
        skill_path=args.path,
        public_key=public_key,
        check_expiry=not args.no_expiry_check,
    )
    payload = result.payload or {}
    grade = str(payload.get("grade") or "?")
    grade_order = ["A", "B", "C", "F"]
    grade_failed = grade not in grade_order or grade_order.index(grade) > grade_order.index(args.min_grade)
    suppressed = list(payload.get("policy", {}).get("suppressed_rules") or [])
    if args.json:
        _emit_json(
            {
                "valid": result.valid,
                "errors": result.errors,
                "warnings": warnings,
                "fingerprint": result.fingerprint,
                "grade": grade,
                "grade_below_min": grade_failed,
                "min_grade": args.min_grade,
                "suppressed_rules": suppressed,
            },
            None,
        )
    else:
        print_verify_result(result, warnings, color=use_color())
        print(
            f"  Grade:    {grade}"
            + (f"  (below the --min-grade {args.min_grade} threshold)" if grade_failed else "")
        )
        if suppressed:
            print(f"  Suppressed rules: {', '.join(suppressed)}")
        print()
    return EXIT_OK if result.valid and not warnings and not grade_failed else EXIT_NEGATIVE


def _cmd_keygen(args) -> int:
    priv_default, _ = default_key_paths()
    out_dir = args.out_dir or str(Path(priv_default).parent)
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

    scripts = sorted((skill_dir / "scripts").glob("*.py")) if (skill_dir / "scripts").is_dir() else []
    if scripts:
        first = scripts[0].relative_to(skill_dir).as_posix()
        smoke_run = f"python3 {first} --help"
        contains = "usage"
    else:
        smoke_run = 'echo "replace this with a real command from your skill"'
        contains = "replace this"

    name = skill_dir.name
    suite_path.write_text(
        _SUITE_TEMPLATE.format(
            name=name,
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
        _emit_json({"formats": [{"id": fid, "description": desc} for fid, desc in list_formats()]}, None)
        return EXIT_OK
    print("Supported skill formats:")
    for fid, desc in list_formats():
        print(f"  {fid:<14} {desc}")
    print()
    print(f"rule pack version: {RULES_VERSION} | {len(builtin_rules())} built-in rules")
    return EXIT_OK


_COMMANDS = {
    "scan": _cmd_scan,
    "test": _cmd_test,
    "certify": _cmd_certify,
    "verify": _cmd_verify,
    "keygen": _cmd_keygen,
    "init": _cmd_init,
    "formats": _cmd_formats,
}


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not args.command:
        parser.print_help()
        return EXIT_ERROR
    if getattr(args, "no_color", False):
        import os

        os.environ["NO_COLOR"] = "1"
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
