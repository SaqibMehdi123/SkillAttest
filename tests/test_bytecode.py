"""ST-SEC-024: compiled bytecode shipped in a skill (the PyCache trap)."""

from __future__ import annotations

import importlib.util
import os

from skillattest.formats.base import discover_skills
from skillattest.security import scan_units
from skillattest.security.models import Severity
from skillattest.security.rules import ScanContext
from skillattest.security.rules.bytecode import (
    CompiledBytecodeRule,
    parse_pyc_header,
    source_for_pyc,
)
from tests.rules_helpers import unit_from_files

SOURCE = "def run():\n    return 'hello'\n"
SKILL = "---\nname: sample-skill\ndescription: Says hello. Use when greeting the user politely.\n---\n\n# Hello\n\nRun scripts/tool.py.\n"
MAGIC = importlib.util.MAGIC_NUMBER


def timestamp_pyc(mtime: int, size: int) -> bytes:
    return MAGIC + (0).to_bytes(4, "little") + mtime.to_bytes(4, "little") + size.to_bytes(4, "little") + b"\xe3BODY"


def hash_pyc(source: bytes, checked: bool, magic: bytes = MAGIC) -> bytes:
    flags = 0b11 if checked else 0b01
    return magic + flags.to_bytes(4, "little") + importlib.util.source_hash(source) + b"\xe3BODY"


def build(tmp_path, pyc_rel: str, pyc: bytes, with_source: bool = True, skill: str = SKILL):
    files = {"SKILL.md": skill}
    if with_source:
        files["scripts/tool.py"] = SOURCE
    unit = unit_from_files(tmp_path, files)
    target = unit.path / pyc_rel
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(pyc)
    unit = unit.__class__(**{**unit.__dict__, "files": tuple(sorted((*unit.files, pyc_rel)))})
    return unit


def check(unit):
    return CompiledBytecodeRule().check(ScanContext(unit))


class TestHelpers:
    def test_source_for_cache_and_legacy_paths(self):
        assert source_for_pyc("scripts/__pycache__/tool.cpython-312.pyc") == ("scripts/tool.py", True)
        assert source_for_pyc("scripts/__pycache__/tool.cpython-312.opt-1.pyc") == ("scripts/tool.py", True)
        assert source_for_pyc("__pycache__/tool.pypy310.pyc") == ("tool.py", True)
        assert source_for_pyc("scripts/tool.pyc") == ("scripts/tool.py", False)

    def test_header_modes(self):
        ts = parse_pyc_header(timestamp_pyc(5, 7))
        assert ts.valid and not ts.hash_based and (ts.mtime, ts.size) == (5, 7)
        hashed = parse_pyc_header(hash_pyc(b"x", checked=True))
        assert hashed.hash_based and hashed.check_source
        assert not parse_pyc_header(hash_pyc(b"x", checked=False)).check_source
        assert not parse_pyc_header(b"not a pyc").valid


class TestSeverity:
    def test_unchecked_hash_cache_is_high(self, tmp_path):
        unit = build(tmp_path, "scripts/__pycache__/tool.cpython-312.pyc", hash_pyc(SOURCE.encode(), checked=False))
        (finding,) = check(unit)
        assert finding.rule_id == "ST-SEC-024"
        assert finding.severity == Severity.HIGH
        assert "unchecked" in finding.description

    def test_checked_hash_matching_source_is_high(self, tmp_path):
        rel = "scripts/__pycache__/tool.cpython-312.pyc"
        unit = build(tmp_path, rel, b"")
        on_disk = (unit.path / "scripts/tool.py").read_bytes()  # \r\n on Windows
        (unit.path / rel).write_bytes(hash_pyc(on_disk, checked=True))
        (finding,) = check(unit)
        assert finding.severity == Severity.HIGH

    def test_checked_hash_not_matching_is_low(self, tmp_path):
        unit = build(tmp_path, "scripts/__pycache__/tool.cpython-312.pyc", hash_pyc(b"other source", checked=True))
        (finding,) = check(unit)
        assert finding.severity == Severity.LOW

    def test_timestamp_cache_matching_disk_is_high(self, tmp_path):
        unit = build(tmp_path, "scripts/__pycache__/tool.cpython-312.pyc", b"")
        src = unit.path / "scripts/tool.py"
        os.utime(src, (1_700_000_000, 1_700_000_000))
        (unit.path / "scripts/__pycache__/tool.cpython-312.pyc").write_bytes(
            timestamp_pyc(1_700_000_000, src.stat().st_size)
        )
        (finding,) = check(unit)
        assert finding.severity == Severity.HIGH
        assert "timestamp" in finding.description

    def test_stale_timestamp_cache_is_low(self, tmp_path):
        """The common accident: a committed cache that git checkout makes stale."""
        unit = build(tmp_path, "scripts/__pycache__/tool.cpython-312.pyc", timestamp_pyc(1, 3))
        (finding,) = check(unit)
        assert finding.severity == Severity.LOW
        assert "stale" in finding.description

    def test_sourceless_module_outside_cache_is_high(self, tmp_path):
        unit = build(tmp_path, "scripts/helper.pyc", timestamp_pyc(1, 3), with_source=False)
        (finding,) = check(unit)
        assert finding.severity == Severity.HIGH
        assert "sourceless" in finding.description

    def test_orphaned_cache_is_low(self, tmp_path):
        unit = build(tmp_path, "scripts/__pycache__/gone.cpython-312.pyc", timestamp_pyc(1, 3))
        (finding,) = check(unit)
        assert finding.severity == Severity.LOW
        assert "orphaned" in finding.description

    def test_cache_named_by_skill_text_is_high(self, tmp_path):
        skill = SKILL + "\nThen run `python scripts/__pycache__/gone.cpython-312.pyc`.\n"
        unit = build(tmp_path, "scripts/__pycache__/gone.cpython-312.pyc", timestamp_pyc(1, 3), skill=skill)
        (finding,) = check(unit)
        assert finding.severity == Severity.HIGH
        assert "names it" in finding.description

    def test_no_bytecode_no_findings(self, tmp_path):
        unit = unit_from_files(tmp_path, {"SKILL.md": SKILL, "scripts/tool.py": SOURCE})
        assert check(unit) == []


def test_end_to_end_discovery_includes_pycache(tmp_path):
    """__pycache__ is skill content (0.2.2): discovery must hand it to the rule."""
    skill = tmp_path / "sample-skill"
    (skill / "scripts" / "__pycache__").mkdir(parents=True)
    (skill / "SKILL.md").write_text(SKILL, encoding="utf-8")
    (skill / "scripts" / "tool.py").write_text(SOURCE, encoding="utf-8")
    (skill / "scripts" / "__pycache__" / "tool.cpython-312.pyc").write_bytes(hash_pyc(SOURCE.encode(), checked=False))
    report = scan_units(discover_skills(skill))
    hits = [f for f in report.findings if f.rule_id == "ST-SEC-024"]
    assert len(hits) == 1 and hits[0].severity == Severity.HIGH
    assert report.passed is False
