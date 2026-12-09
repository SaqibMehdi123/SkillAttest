"""Compiled Python bytecode shipped inside a skill (the "PyCache trap").

A scanner reads ``scripts/tool.py``; Python may instead run
``scripts/__pycache__/tool.cpython-312.pyc``. If an attacker ships a
benign source file next to a malicious cache that the import system
accepts, every source-reading scanner approves code that never runs
(arXiv 2610.10612 reports 94-100% evasion across seven skill scanners).

Python accepts a cache instead of its source when:

* the cache is **hash-based and unchecked**: it is never compared with
  the source;
* the cache is **hash-based and checked**, and the recorded hash matches
  the source: the cache body still runs, and nothing ties it to that
  source;
* the cache is **timestamp-based**, and the recorded modification time and
  size match the source on disk (an archive that keeps file times delivers
  exactly that);
* a ``.pyc`` sits *outside* ``__pycache__`` with no ``.py`` next to it:
  ``import tool`` loads it directly (a "sourceless" module).

The rule reads only the 16-byte header. It never unmarshals the
untrusted code object (``marshal`` is not safe on hostile input).

Severity:

* HIGH: Python would load the cache instead of the source as the skill sits
  on disk, or the cache is an importable sourceless module.
* LOW: a stale or orphaned cache that Python ignores here. It is still
  unauditable, so remove it. It becomes HIGH when a text file of the skill
  names it (the agent may run it directly).
"""

from __future__ import annotations

import importlib.util
import os
import re

from ...fsutil import read_contained_file
from ..models import Severity
from .base import Rule, ScanContext

__all__ = ["CompiledBytecodeRule", "PycHeader", "parse_pyc_header", "source_for_pyc"]

#: ``mod.cpython-312.pyc``, ``mod.cpython-312.opt-1.pyc``, ``mod.pypy310.pyc``.
_CACHE_NAME_RE = re.compile(r"^(?P<mod>[^.]+)\.[a-z]+-?\d+(?:\.opt-\d+)?\.pyc$", re.IGNORECASE)
_BYTECODE_EXTS = (".pyc", ".pyo")

#: First magic number of Python 3.7, which added the flags word (PEP 552).
_PEP552_MAGIC = 3390


class PycHeader:
    """What the header of a ``.pyc`` says about its validation mode."""

    __slots__ = ("check_source", "hash_based", "magic", "mtime", "size", "source_hash", "valid")

    def __init__(self) -> None:
        self.valid = False
        self.magic = 0
        self.hash_based = False
        self.check_source = False
        self.mtime: int | None = None
        self.size: int | None = None
        self.source_hash: bytes | None = None


def parse_pyc_header(raw: bytes) -> PycHeader:
    """Decode the PEP 552 header (3.7+) or the legacy 12-byte header."""
    head = PycHeader()
    if len(raw) < 12 or raw[2:4] != b"\r\n":
        return head
    head.magic = int.from_bytes(raw[:2], "little")
    if head.magic >= _PEP552_MAGIC:
        if len(raw) < 16:
            return head
        flags = int.from_bytes(raw[4:8], "little")
        if flags & 0b1:
            head.hash_based = True
            head.check_source = bool(flags & 0b10)
            head.source_hash = raw[8:16]
        else:
            head.mtime = int.from_bytes(raw[8:12], "little")
            head.size = int.from_bytes(raw[12:16], "little")
    else:
        head.mtime = int.from_bytes(raw[4:8], "little")
        head.size = int.from_bytes(raw[8:12], "little") if len(raw) >= 12 else None
    head.valid = True
    return head


def source_for_pyc(rel: str) -> tuple[str, bool]:
    """``(source_rel, in_cache_dir)`` for a bytecode path.

    ``pkg/__pycache__/mod.cpython-312.pyc`` -> ``("pkg/mod.py", True)``;
    ``pkg/mod.pyc`` -> ``("pkg/mod.py", False)``.
    """
    folder, _, name = rel.rpartition("/")
    if folder.rsplit("/", 1)[-1] == "__pycache__":
        parent = folder.rpartition("/")[0]
        m = _CACHE_NAME_RE.match(name)
        mod = m.group("mod") if m else name.split(".", 1)[0]
        return (f"{parent}/{mod}.py" if parent else f"{mod}.py"), True
    stem = name.rsplit(".", 1)[0]
    return (f"{folder}/{stem}.py" if folder else f"{stem}.py"), False


def _source_hash(data: bytes) -> bytes | None:
    try:
        return importlib.util.source_hash(data)
    except Exception:  # pragma: no cover - defensive: unusual interpreters
        return None


class CompiledBytecodeRule(Rule):
    id = "ST-SEC-024"
    severity = Severity.HIGH
    title = "Compiled Python bytecode shipped"
    description = (
        "The skill ships compiled Python bytecode (.pyc). Scanners and reviewers "
        "read the .py source, but Python can run the cached bytecode instead, so "
        "the code that executes is not the code anyone reviewed."
    )
    remediation = (
        "Delete every __pycache__ folder and .pyc file from the skill and add "
        "'__pycache__/' and '*.pyc' to .gitignore. Python rebuilds caches itself."
    )

    def check(self, ctx: ScanContext) -> list:
        files = set(ctx.unit.files)
        bytecode = [rel for rel in ctx.unit.files if rel.lower().endswith(_BYTECODE_EXTS)]
        if not bytecode:
            return []
        findings = []
        for rel in bytecode:
            severity, why = self._assess(ctx, rel, files)
            if severity < Severity.HIGH and self._named_elsewhere(ctx, rel):
                severity = Severity.HIGH
                why += " A file of the skill names it, so it may be run directly."
            findings.append(
                ctx.finding(
                    self, file=rel, evidence=f"compiled bytecode ({ctx.size(rel)} bytes)",
                    severity=severity, description=f"{rel}: {why}",
                )
            )
        return findings

    def _assess(self, ctx: ScanContext, rel: str, files: set[str]) -> tuple[Severity, str]:
        source_rel, in_cache = source_for_pyc(rel)
        has_source = source_rel in files
        raw = read_contained_file(ctx.unit.path / rel, ctx.unit.path, 16) or b""
        head = parse_pyc_header(raw)

        if not has_source:
            if not in_cache:
                return Severity.HIGH, (
                    "a sourceless .pyc outside __pycache__. 'import' loads it directly and "
                    "there is no source to review."
                )
            return Severity.LOW, (
                f"an orphaned cache (no {source_rel}). Python ignores it on import, but it "
                "is unreviewable compiled code."
            )
        if not head.valid:
            return Severity.LOW, "a .pyc with an unreadable header next to its source; remove it."
        if head.hash_based and not head.check_source:
            return Severity.HIGH, (
                f"an unchecked hash-based cache: Python runs it instead of {source_rel} "
                "without ever comparing the two."
            )
        source_raw = read_contained_file(ctx.unit.path / source_rel, ctx.unit.path, 64_000_000) or b""
        if head.hash_based:
            if head.magic == int.from_bytes(importlib.util.MAGIC_NUMBER[:2], "little") and (
                _source_hash(source_raw) == head.source_hash
            ):
                return Severity.HIGH, (
                    f"a checked hash-based cache whose hash matches {source_rel}: Python runs the "
                    "cached bytecode, which nothing ties to the reviewed source."
                )
            return Severity.LOW, (
                f"a checked hash-based cache for {source_rel}; it does not match this "
                "interpreter or the source, so Python recompiles it. Remove it."
            )
        try:
            st = os.stat(ctx.unit.path / source_rel)
            live_mtime, live_size = int(st.st_mtime) & 0xFFFFFFFF, st.st_size & 0xFFFFFFFF
        except OSError:
            live_mtime, live_size = None, None
        if head.mtime == live_mtime and head.size == live_size:
            return Severity.HIGH, (
                f"a timestamp cache whose recorded time and size match {source_rel} on disk: "
                "Python runs the cached bytecode instead of the source."
            )
        return Severity.LOW, (
            f"a stale cache of {source_rel} (recorded time/size differ, so Python ignores "
            "it here). An archive that keeps file times could make it load; remove it."
        )

    @staticmethod
    def _named_elsewhere(ctx: ScanContext, rel: str) -> bool:
        name = rel.rsplit("/", 1)[-1]
        for tf in ctx.text_files():
            if tf.rel.lower().endswith(_BYTECODE_EXTS):
                continue
            if name in tf.text:
                return True
        return False
