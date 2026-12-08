"""Per-file waivers: the ``.skillattest-ignore.yaml`` file.

Some skills legitimately contain text that looks like an attack: a skill
that *defends* against prompt injection ships example injections in its
tests, a security guide quotes ``curl | sh``. ``--suppress RULE`` would
switch a rule off for the whole skill - including the ``SKILL.md`` an
attacker would actually use. An ignore file is narrower: it waives one
rule **in named files only**, and every waiver must give a reason::

    # .skillattest-ignore.yaml
    ignore:
      - rule: ST-SEC-005
        files: [tests/, CHANGELOG.md]
        reason: Example injections used to test the skill's own filter.

Because the file ships *with the skill*, a malicious author could write one
too. The guard rails:

* a waiver never applies to the skill's manifest (``SKILL.md``, plugin JSON,
  MCP config) - the files an agent actually loads as instructions - nor to
  findings about the skill as a whole;
* patterns must name real paths: no catch-all ``*``/``**``, nothing outside
  the folder holding the ignore file;
* every waived finding is counted and recorded in the certificate
  (``policy.ignored``) and shown by ``check``/``scan``/``verify``;
* consumers can refuse waivers: ``--no-ignore-file`` (check/scan/certify)
  and ``verify --strict``.

Pattern syntax (deliberately small): paths are relative to the folder that
holds the ignore file and use ``/``; ``*`` matches within one name, ``**``
matches any number of folders, and a pattern ending in ``/`` matches
everything inside that folder.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

from ..errors import ConfigError
from ..formats.base import SkillUnit
from ..fsutil import relative_path_problem
from ..yamlite import YAMLiteError
from ..yamlite import loads as yamlite_loads
from .models import Finding, ScanReport

__all__ = [
    "IGNORE_FILENAMES",
    "AppliedIgnore",
    "IgnoreEntry",
    "apply_ignore_files",
    "find_ignore_file",
    "load_ignore_file",
]

IGNORE_FILENAMES = (".skillattest-ignore.yaml", ".skillattest-ignore.yml")

#: Manifests an agent loads as instructions: never waivable.
_ALWAYS_PROTECTED = frozenset({"skill.md"})

_RULE_ID = re.compile(r"^[A-Z][A-Z0-9]*(?:-[A-Z0-9]+)+$")
_ALLOWED_KEYS = frozenset({"rule", "files", "reason"})
_MAX_ENTRIES = 200


@dataclass(frozen=True)
class IgnoreEntry:
    """One waiver: ``rule`` is ignored in ``files`` because of ``reason``."""

    rule: str
    files: tuple[str, ...]
    reason: str
    #: Where the entry came from, relative to the scanned target (display/audit).
    source: str = ""
    _regexes: tuple[re.Pattern[str], ...] = field(default=(), compare=False, repr=False)

    def matches(self, finding: Finding, rel_path: str) -> bool:
        return finding.rule_id == self.rule and any(rx.fullmatch(rel_path) for rx in self._regexes)


@dataclass
class AppliedIgnore:
    """An entry plus how many findings it actually waived (for the record)."""

    entry: IgnoreEntry
    findings: int = 0

    def to_dict(self) -> dict:
        return {
            "rule": self.entry.rule,
            "files": list(self.entry.files),
            "reason": self.entry.reason,
            "source": self.entry.source,
            "findings": self.findings,
        }


# --- parsing ----------------------------------------------------------------------


def _pattern_regex(pattern: str) -> re.Pattern[str]:
    """Translate the small glob syntax to an anchored regex."""
    if pattern.endswith("/"):
        pattern += "**"
    out = []
    i = 0
    while i < len(pattern):
        if pattern.startswith("**/", i):
            out.append("(?:.*/)?")  # zero or more folders
            i += 3
        elif pattern.startswith("**", i):
            out.append(".*")
            i += 2
        elif pattern[i] == "*":
            out.append("[^/]*")
            i += 1
        elif pattern[i] == "?":
            out.append("[^/]")
            i += 1
        else:
            out.append(re.escape(pattern[i]))
            i += 1
    return re.compile("".join(out))


def _check_pattern(pattern: object, where: str) -> str:
    if not isinstance(pattern, str) or not pattern.strip():
        raise ConfigError(f"{where}: each entry in 'files' must be a non-empty path")
    pattern = pattern.strip()
    while pattern.startswith("./"):
        pattern = pattern[2:]
    problem = relative_path_problem(pattern.rstrip("/") or pattern)
    if problem:
        raise ConfigError(f"{where}: file pattern {pattern!r} is not allowed: {problem}")
    if not re.sub(r"[*?/]", "", pattern):
        raise ConfigError(
            f"{where}: file pattern {pattern!r} matches everything - name the folders or "
            "files to ignore (for example tests/ or docs/attacks.md)"
        )
    return pattern


def _parse_entry(raw: object, where: str, source: str) -> IgnoreEntry:
    if not isinstance(raw, dict):
        raise ConfigError(f"{where}: each ignore entry must be a mapping with rule, files and reason")
    unknown = set(raw) - _ALLOWED_KEYS
    if unknown:
        raise ConfigError(f"{where}: unknown key(s) {sorted(unknown)} (allowed: rule, files, reason)")
    rule = raw.get("rule")
    if not isinstance(rule, str) or not _RULE_ID.match(rule.strip()):
        raise ConfigError(f"{where}: 'rule' must be a rule id such as ST-SEC-005, got {rule!r}")
    files = raw.get("files")
    if isinstance(files, str):
        files = [files]
    if not isinstance(files, list) or not files:
        raise ConfigError(f"{where}: 'files' must list at least one file or folder")
    patterns = tuple(_check_pattern(p, where) for p in files)
    reason = raw.get("reason")
    if not isinstance(reason, str) or not reason.strip():
        raise ConfigError(f"{where}: 'reason' is required - say why these findings are safe to ignore")
    return IgnoreEntry(
        rule=rule.strip(),
        files=patterns,
        reason=" ".join(reason.split()),
        source=source,
        _regexes=tuple(_pattern_regex(p) for p in patterns),
    )


def _reject_broken_flow(value: object, source: str) -> None:
    """YAML-lite keeps an unclosed ``[...`` as text; in a waiver file that is
    always a typo, so refuse it rather than guess."""
    if isinstance(value, str) and value[:1] in "[{":
        raise ConfigError(f"{source} is not valid YAML: unclosed list or mapping {value!r}")
    if isinstance(value, dict):
        for item in value.values():
            _reject_broken_flow(item, source)
    elif isinstance(value, list):
        for item in value:
            _reject_broken_flow(item, source)


def load_ignore_file(path: Path, *, source: str = "") -> list[IgnoreEntry]:
    """Parse and validate an ignore file. Raises :class:`ConfigError`."""
    source = source or path.name
    try:
        data = yamlite_loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError) as exc:
        raise ConfigError(f"cannot read {source}: {exc}") from None
    except YAMLiteError as exc:
        raise ConfigError(f"{source} is not valid YAML: {exc}") from None
    if data is None:
        return []
    _reject_broken_flow(data, source)
    if not isinstance(data, dict) or set(data) - {"ignore"}:
        raise ConfigError(f"{source}: expected a top-level 'ignore:' list")
    raw_entries = data.get("ignore") or []
    if not isinstance(raw_entries, list):
        raise ConfigError(f"{source}: 'ignore' must be a list")
    if len(raw_entries) > _MAX_ENTRIES:
        raise ConfigError(f"{source}: too many entries ({len(raw_entries)} > {_MAX_ENTRIES})")
    return [_parse_entry(raw, f"{source} entry {i + 1}", source) for i, raw in enumerate(raw_entries)]


def find_ignore_file(folder: Path) -> Path | None:
    for name in IGNORE_FILENAMES:
        candidate = folder / name
        if candidate.is_file() and not candidate.is_symlink():
            return candidate
    return None


# --- applying ---------------------------------------------------------------------


def _unit_root(unit: SkillUnit) -> Path:
    return unit.path if unit.path.is_dir() else unit.path.parent


def _protected(unit: SkillUnit, finding: Finding) -> bool:
    """Findings no waiver may hide: manifests and whole-skill findings."""
    if not finding.file:
        return True
    name = finding.file.rsplit("/", 1)[-1].lower()
    if name in _ALWAYS_PROTECTED:
        return True
    if unit.manifest_path is not None:
        try:
            manifest_rel = unit.manifest_path.relative_to(_unit_root(unit)).as_posix()
        except ValueError:
            manifest_rel = unit.manifest_path.name
        if finding.file == manifest_rel:
            return True
    return False


def _rel_to(folder: Path, unit_root: Path, finding_file: str) -> str | None:
    """``finding_file`` (relative to the unit) as a path relative to ``folder``."""
    try:
        prefix = unit_root.resolve().relative_to(folder.resolve()).as_posix()
    except ValueError:
        return None
    return finding_file if prefix in ("", ".") else f"{prefix}/{finding_file}"


def apply_ignore_files(
    report: ScanReport, units: list[SkillUnit], target: str | Path
) -> list[str]:
    """Waive findings covered by ignore files in each unit folder and in
    ``target``. Records what was waived in ``report.ignored``; returns
    warnings (entries that matched nothing). Raises :class:`ConfigError`
    for a malformed ignore file."""
    target_path = Path(target)
    target_root = target_path if target_path.is_dir() else target_path.parent
    loaded: dict[Path, tuple[Path, list[AppliedIgnore]]] = {}

    def entries_for(folder: Path) -> tuple[Path, list[AppliedIgnore]] | None:
        found = find_ignore_file(folder)
        if found is None:
            return None
        key = found.resolve()
        if key not in loaded:
            try:
                source = found.resolve().relative_to(target_root.resolve()).as_posix()
            except ValueError:
                source = found.name
            loaded[key] = (folder, [AppliedIgnore(e) for e in load_ignore_file(found, source=source)])
        return loaded[key]

    by_path = {str(u.path): u for u in units}
    for unit_scan in report.units:
        unit = by_path.get(unit_scan.unit_path)
        if unit is None:
            continue
        root = _unit_root(unit)
        scopes = [s for s in (entries_for(root), entries_for(target_root)) if s is not None]
        if not scopes:
            continue
        kept = []
        for finding in unit_scan.findings:
            waiver = None
            if not _protected(unit, finding):
                for folder, applied in scopes:
                    rel = _rel_to(folder, root, finding.file)
                    waiver = next((a for a in applied if rel is not None and a.entry.matches(finding, rel)), None)
                    if waiver:
                        break
            if waiver:
                waiver.findings += 1
            else:
                kept.append(finding)
        unit_scan.findings = kept

    applied_all = [a for _, applied in loaded.values() for a in applied]
    report.ignored = applied_all
    return [
        f"{a.entry.source}: the entry for {a.entry.rule} in {', '.join(a.entry.files)} "
        "matched nothing - remove it if it is no longer needed"
        for a in applied_all
        if a.findings == 0
    ]
