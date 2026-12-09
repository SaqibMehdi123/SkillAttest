"""Scan orchestration: run rules over skill units, apply policy."""

from __future__ import annotations

import fnmatch
import json
import re
import time
from pathlib import Path

from .. import __version__
from ..errors import ConfigError
from ..yamlite import YAMLiteError
from ..yamlite import loads as yamlite_loads
from .capabilities import detect_capabilities
from .context import apply_context
from .models import Finding, ScanReport, Severity, UnitScan
from .rules import BUILTIN_RULES, RULES_VERSION, Rule, ScanContext

__all__ = [
    "RULES_VERSION",
    "CustomRegexRule",
    "apply_suppressions",
    "builtin_rules",
    "load_custom_rules",
    "resolve_rules",
    "scan_units",
]


def builtin_rules() -> list[Rule]:
    """Fresh instances of all built-in rules."""
    return [type(rule)() for rule in BUILTIN_RULES]


class CustomRegexRule(Rule):
    """A user-supplied regex rule loaded from a rule pack."""

    def __init__(self, spec: dict, source: str):
        if not isinstance(spec, dict):
            raise ConfigError(f"{source}: each rule must be a mapping")
        rule_id = str(spec.get("id", "")).strip()
        if not rule_id:
            raise ConfigError(f"{source}: rule is missing 'id'")
        if not re.fullmatch(r"[A-Za-z0-9_.\-]+", rule_id):
            raise ConfigError(f"{source}: invalid rule id {rule_id!r}")
        pattern = str(spec.get("pattern", ""))
        try:
            self._pattern = re.compile(pattern, re.MULTILINE | re.IGNORECASE)
        except re.error as exc:
            raise ConfigError(f"{source}: rule {rule_id} has an invalid regex: {exc}") from None
        try:
            self.severity = Severity.parse(str(spec.get("severity", "medium")))
        except ValueError as exc:
            raise ConfigError(f"{source}: rule {rule_id}: {exc}") from None
        self.id = rule_id
        self.title = str(spec.get("title", f"Custom rule {rule_id}"))
        self.description = str(spec.get("description", "Custom rule from a user-supplied rule pack."))
        self.remediation = str(spec.get("remediation", "Review the matched line."))
        self._glob = str(spec.get("file_glob", "*"))
        self.source = source

    def check(self, ctx: ScanContext) -> list:
        findings = []
        for tf in ctx.text_files():
            if not fnmatch.fnmatch(tf.rel, self._glob):
                continue
            reported: set[int] = set()
            for match in self._pattern.finditer(tf.text):
                line_no = tf.line_of(match.start())
                if line_no in reported:
                    continue  # one finding per line, like the built-in rules
                reported.add(line_no)
                findings.append(ctx.finding(self, file=tf.rel, line=line_no, evidence=tf.line_text(line_no)))
        return findings


def load_custom_rules(rules_dir: str | Path) -> list[CustomRegexRule]:
    """Load custom regex rules from a directory of ``*.json`` / ``*.yaml`` packs.

    Each file holds either a single rule mapping or a list of them::

        - id: ACME-001
          severity: high
          pattern: "acme-internal-token-[0-9]+"
          file_glob: "*.md"
          title: Internal ACME token
          description: References an internal ACME system token.
    """
    directory = Path(rules_dir)
    if not directory.is_dir():
        raise ConfigError(f"rules directory not found: {directory}")
    rules: list[CustomRegexRule] = []
    for path in sorted(directory.iterdir()):
        if path.suffix not in (".json", ".yaml", ".yml"):
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except OSError as exc:
            raise ConfigError(f"{path.name}: unreadable ({exc})") from None
        if path.suffix == ".json":
            try:
                data = json.loads(text)
            except json.JSONDecodeError as exc:
                raise ConfigError(f"{path.name}: invalid JSON ({exc})") from None
        else:
            try:
                data = yamlite_loads(text)
            except YAMLiteError as exc:
                raise ConfigError(f"{path.name}: invalid YAML ({exc})") from None
        entries = data if isinstance(data, list) else [data]
        for entry in entries:
            rules.append(CustomRegexRule(entry, source=path.name))
    return rules


def resolve_rules(custom_rules_dir: str | Path | None = None) -> list[Rule]:
    """Built-in rules plus any custom packs from ``custom_rules_dir``."""
    rules: list[Rule] = builtin_rules()
    if custom_rules_dir:
        rules.extend(load_custom_rules(custom_rules_dir))
    return rules


def scan_units(
    units,
    rules: list[Rule] | None = None,
    fail_on: Severity = Severity.HIGH,
) -> ScanReport:
    """Run every rule over every unit and assemble a :class:`ScanReport`.

    A rule that raises is recorded as an INFO finding and never aborts the
    scan - a trust tool must fail open on its own bugs, not crash.
    """
    rules = rules if rules is not None else builtin_rules()
    report = ScanReport(fail_on=fail_on, scanner_version=__version__)
    started = time.perf_counter()
    for unit in units:
        unit_scan = UnitScan(
            unit_name=unit.name,
            format_id=unit.format_id,
            unit_path=str(unit.path),
        )
        ctx = ScanContext(unit)
        for rule in rules:
            try:
                unit_scan.findings.extend(rule.check(ctx))
            except Exception as exc:
                unit_scan.findings.append(
                    Finding(
                        rule_id="ST-INTERNAL-000",
                        severity=Severity.INFO,
                        title="Rule execution error",
                        description=f"Rule {rule.id} raised {type(exc).__name__}: {exc}. This is a SkillAttest bug, not a skill finding.",
                        file="",
                        line=None,
                        evidence="",
                        remediation="Please report it at https://github.com/SaqibMehdi123/SkillAttest/issues.",
                    )
                )
        unit_scan.findings = apply_context(unit, ctx, unit_scan.findings)
        try:
            unit_scan.capabilities = [c.to_dict() for c in detect_capabilities(ctx)]
        except Exception:  # a label must never break a scan
            unit_scan.capabilities = []
        unit_scan.findings.sort(key=lambda f: (-f.severity, f.file, f.line or 0))
        report.units.append(unit_scan)
    report.duration_ms = int((time.perf_counter() - started) * 1000)
    report.rules_run = len(rules)
    return report


def apply_suppressions(report: ScanReport, rule_ids: list[str]) -> ScanReport:
    """Drop findings whose rule id is suppressed (recorded via report metadata)."""
    suppressed = set(rule_ids)
    if not suppressed:
        return report
    for unit in report.units:
        unit.findings = [f for f in unit.findings if f.rule_id not in suppressed]
    return report
