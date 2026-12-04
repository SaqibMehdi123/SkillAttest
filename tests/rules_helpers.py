"""Shared helpers for security-rule tests: build units from file specs."""

from __future__ import annotations

from pathlib import Path

from skillcert.formats.base import SkillUnit
from skillcert.security.rules import ScanContext


def unit_from_files(
    root: Path,
    files: dict[str, str],
    *,
    name: str = "sample-skill",
    format_id: str = "agent-skills",
    symlinks: tuple[str, ...] = (),
    extra_files: tuple[str, ...] = (),
) -> SkillUnit:
    """Materialize ``files`` under ``root/<name>`` and return a SkillUnit."""
    base = root / name
    for rel, content in files.items():
        target = base / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
    for rel in extra_files:
        target = base / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text("", encoding="utf-8")
    return SkillUnit(
        name=name,
        format_id=format_id,
        path=base,
        manifest_path=base / "SKILL.md" if "SKILL.md" in files else None,
        files=tuple(sorted(files)) + tuple(sorted(extra_files)),
        symlinks=symlinks,
        description="",
        metadata={},
        has_frontmatter="SKILL.md" in files,
    )


def rule_ids(findings) -> set[str]:
    return {f.rule_id for f in findings}
