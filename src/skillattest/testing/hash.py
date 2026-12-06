"""Deterministic content hashing for skills.

Two hash algorithms live here:

``vercel_computed_hash``
    A byte-exact implementation of the algorithm the Vercel ``skills`` CLI
    documents for ``skills-lock.json`` (v2) ``computedHash`` values - including
    its published test vectors - so SkillAttest certificates can be cross-checked
    against lock files in the ``.agents`` ecosystem. Its exclusions are fixed
    by the spec and must not change.

``canonical_tree_hash``
    SkillAttest's own hash used inside certificates. Security fix (0.2.2):
    it now covers **every file** of the unit, excluding only the
    ``.skillattest`` artifact directory. Previously ``node_modules``,
    ``.venv``, ``__pycache__``, ``.pytest_cache`` and ``.git`` were skipped,
    so files added there after certification went unnoticed by ``verify``.
    CRLF is still normalized so a certificate survives checkouts on different
    platforms.
"""

from __future__ import annotations

import hashlib
import os
from pathlib import Path

__all__ = ["VERCEL_EXCLUDED_DIRS", "canonical_tree_hash", "vercel_computed_hash"]

#: Exclusions mandated by the Vercel skills lock-file specification.
VERCEL_EXCLUDED_DIRS = frozenset({".git", "__pycache__", "__pypackages__"})

#: Exclusions for SkillAttest's canonical hash: our own artifact directory
#: only. Everything else shipped in a skill is hashed.
_CANONICAL_EXCLUDED = frozenset({".skillattest"})


def _is_within(child: Path, parent: Path) -> bool:
    """True when ``child`` is ``parent`` or inside it (no string-prefix bugs)."""
    try:
        child.relative_to(parent)
        return True
    except ValueError:
        return False


def _iter_files(
    root: Path,
    excluded_dirs: frozenset[str],
    follow_inside_symlinks: bool = True,
    skip_metadata_json: bool = True,
):
    """Yield ``(relative_posix_path, content_bytes)`` for files under ``root``.

    Implements the lock-file rules: files named ``metadata.json`` are skipped
    when ``skip_metadata_json`` is set (Vercel spec); symlinks are followed
    only when they resolve inside the root; broken, looping or escaping
    symlinks are skipped. A visited-set guards against symlink loops.
    """
    root_real = root.resolve()
    visited: set[Path] = {root_real}
    stack: list[tuple[Path, Path]] = [(root, root)]
    while stack:
        current, base = stack.pop()
        try:
            entries = sorted(os.scandir(current), key=lambda e: e.name)
        except OSError:
            continue
        for entry in entries:
            rel = (Path(entry.path).relative_to(base)).as_posix()
            if entry.is_dir(follow_symlinks=False):
                if entry.name in excluded_dirs:
                    continue
                real = Path(entry.path).resolve()
                if real in visited:
                    continue
                visited.add(real)
                stack.append((Path(entry.path), base))
                continue
            if not entry.is_file(follow_symlinks=False):
                # A symlink to a directory shows up here via is_file() == False.
                if entry.is_symlink() and follow_inside_symlinks:
                    target = Path(os.path.realpath(entry.path))
                    if target.is_dir() and _is_within(target, root_real) and target not in visited:
                        visited.add(target)
                        stack.append((target, base))
                continue
            if skip_metadata_json and entry.name == "metadata.json":
                continue
            path = Path(entry.path)
            if entry.is_symlink():
                if not follow_inside_symlinks:
                    continue
                try:
                    target = path.resolve()
                except OSError:
                    continue
                if not _is_within(target, root_real) or not target.exists():
                    continue
                if target in visited:
                    continue
                visited.add(target)
                path = target
            try:
                content = path.read_bytes()
            except OSError:
                continue
            yield rel, content


def _normalize_text(content: bytes) -> bytes:
    """CRLF -> LF for text files (no NUL byte); binaries unchanged."""
    if b"\x00" in content:
        return content
    return content.replace(b"\r\n", b"\n")


def _streaming_hash(entries: list[tuple[str, bytes]]) -> str:
    entries.sort(key=lambda item: item[0].encode("utf-8"))
    digest = hashlib.sha256()
    for rel, content in entries:
        digest.update(rel.encode("utf-8"))
        digest.update(b"\x00")
        digest.update(str(len(content)).encode("ascii"))
        digest.update(b"\x00")
        digest.update(content)
    return digest.hexdigest()


def vercel_computed_hash(skill_dir: str | os.PathLike[str]) -> str:
    """Compute the ``computedHash`` defined by the Vercel skills CLI spec."""
    root = Path(skill_dir)
    if not root.is_dir():
        raise ValueError(f"not a directory: {root}")
    entries = [
        (rel, _normalize_text(content))
        for rel, content in _iter_files(root, VERCEL_EXCLUDED_DIRS, skip_metadata_json=True)
    ]
    return _streaming_hash(entries)


def canonical_tree_hash(unit_dir: str | os.PathLike[str]) -> str:
    """Compute SkillAttest's canonical content hash for a skill directory.

    Covers every file (only the ``.skillattest`` artifact directory is
    excluded), including ``metadata.json``, ``node_modules`` and dot-folders.
    """
    root = Path(unit_dir)
    if not root.is_dir():
        raise ValueError(f"not a directory: {root}")
    entries = [
        (rel, _normalize_text(content))
        for rel, content in _iter_files(root, _CANONICAL_EXCLUDED, skip_metadata_json=False)
    ]
    return _streaming_hash(entries)
