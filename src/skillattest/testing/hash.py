"""Deterministic content hashing for skills.

Two hash algorithms live here:

``vercel_computed_hash``
    A byte-exact implementation of the algorithm the Vercel ``skills`` CLI
    documents for ``skills-lock.json`` (v2) ``computedHash`` values - including
    its published test vectors - so SkillAttest certificates can be cross-checked
    against lock files in the ``.agents`` ecosystem. Its exclusions and
    symlink semantics are fixed by that spec and must not change.

``canonical_tree_hash``
    SkillAttest's own hash used inside certificates. It covers every file a
    skill ships (``node_modules``, ``.venv`` and dot-folders included) with
    two deliberate exceptions, both required for verification to be
    reproducible on another machine:

    * the ``.skillattest`` artifact directory (written by ``certify``);
    * genuine git metadata (``.git`` with a ``HEAD``) - its bytes differ
      between clones of the same commit and change on ``git status``.

    Symlinks are hashed by their *link text* (as git stores them) and never
    followed, so adding or retargeting a symlink after certification changes
    the hash even when it points outside the skill. CRLF is normalized in
    text files so a certificate survives checkouts on different platforms.
"""

from __future__ import annotations

import hashlib
import os
from collections.abc import Iterator
from pathlib import Path

from ..fsutil import ARTIFACT_DIRNAME, is_vcs_metadata, is_within

__all__ = ["VERCEL_EXCLUDED_DIRS", "canonical_tree_hash", "vercel_computed_hash"]

#: Exclusions mandated by the Vercel skills lock-file specification.
VERCEL_EXCLUDED_DIRS = frozenset({".git", "__pycache__", "__pypackages__"})


def _normalize_text(content: bytes) -> bytes:
    """CRLF -> LF for text files (no NUL byte); binaries unchanged."""
    if b"\x00" in content:
        return content
    return content.replace(b"\r\n", b"\n")


def _sorted_entries(entries: list[tuple[str, Path | str, str]]) -> list[tuple[str, Path | str, str]]:
    return sorted(entries, key=lambda item: item[0].encode("utf-8"))


def _digest(entries: list[tuple[str, Path | str, str]]) -> str:
    """Hash ``(rel, source, kind)`` entries in byte order of ``rel``.

    ``kind == "file"`` reads ``source`` lazily (one file in memory at a
    time); ``kind == "link"`` hashes ``source`` (the link text) with an
    ``L``-prefixed length, which can never collide with a file entry whose
    length field is all digits.
    """
    digest = hashlib.sha256()
    for rel, source, kind in _sorted_entries(entries):
        if kind == "link":
            payload = str(source).encode("utf-8", errors="surrogateescape")
            length = b"L" + str(len(payload)).encode("ascii")
        else:
            try:
                payload = _normalize_text(Path(source).read_bytes())
            except OSError:
                continue
            length = str(len(payload)).encode("ascii")
        digest.update(rel.encode("utf-8", errors="surrogateescape"))
        digest.update(b"\x00")
        digest.update(length)
        digest.update(b"\x00")
        digest.update(payload)
    return digest.hexdigest()


# --- Vercel computedHash (spec-fixed semantics) ---------------------------------


def _iter_vercel_files(root: Path) -> Iterator[tuple[str, Path]]:
    """Yield ``(relative_posix_path, readable_path)`` per the lock-file rules.

    ``metadata.json`` files are skipped; symlinks are followed only when they
    resolve inside the root; broken, looping or escaping symlinks are
    skipped. A visited-set guards against symlink loops.
    """
    root_real = root.resolve()
    visited: set[Path] = {root_real}
    stack: list[Path] = [root]
    while stack:
        current = stack.pop()
        try:
            entries = sorted(os.scandir(current), key=lambda e: e.name)
        except OSError:
            continue
        for entry in entries:
            rel = Path(entry.path).relative_to(root).as_posix()
            if entry.is_dir(follow_symlinks=False):
                if entry.name in VERCEL_EXCLUDED_DIRS:
                    continue
                real = Path(entry.path).resolve()
                if real not in visited:
                    visited.add(real)
                    stack.append(Path(entry.path))
                continue
            if not entry.is_file(follow_symlinks=False):
                # Symlink to a directory: followed only when it stays inside.
                if entry.is_symlink():
                    target = Path(os.path.realpath(entry.path))
                    if target.is_dir() and is_within(target, root_real) and target not in visited:
                        visited.add(target)
                        stack.append(target)
                continue
            if entry.name == "metadata.json":
                continue
            path = Path(entry.path)
            if entry.is_symlink():
                try:
                    target = path.resolve()
                except OSError:
                    continue
                if not is_within(target, root_real) or not target.exists() or target in visited:
                    continue
                visited.add(target)
                path = target
            yield rel, path


def vercel_computed_hash(skill_dir: str | os.PathLike[str]) -> str:
    """Compute the ``computedHash`` defined by the Vercel skills CLI spec."""
    root = Path(skill_dir)
    if not root.is_dir():
        raise ValueError(f"not a directory: {root}")
    return _digest([(rel, path, "file") for rel, path in _iter_vercel_files(root)])


# --- SkillAttest canonical tree hash ---------------------------------------------


def _iter_canonical_entries(root: Path) -> Iterator[tuple[str, Path | str, str]]:
    """Yield ``(rel, source, kind)`` for every regular file and symlink.

    Directories are descended without following symlinks; special files
    (FIFOs, sockets, devices) carry no content and are skipped.
    """
    stack: list[Path] = [root]
    while stack:
        current = stack.pop()
        try:
            entries = list(os.scandir(current))
        except OSError:
            continue
        for entry in entries:
            path = Path(entry.path)
            rel = path.relative_to(root).as_posix()
            if entry.is_symlink():
                try:
                    yield rel, os.readlink(entry.path), "link"
                except OSError:
                    continue
            elif entry.is_dir(follow_symlinks=False):
                if entry.name == ARTIFACT_DIRNAME or is_vcs_metadata(path):
                    continue
                stack.append(path)
            elif entry.is_file(follow_symlinks=False):
                if entry.name == ".git" and is_vcs_metadata(path):
                    continue  # worktree / submodule pointer file
                yield rel, path, "file"


def canonical_tree_hash(unit_dir: str | os.PathLike[str]) -> str:
    """Compute SkillAttest's canonical content hash for a skill directory."""
    root = Path(unit_dir)
    if not root.is_dir():
        raise ValueError(f"not a directory: {root}")
    return _digest(list(_iter_canonical_entries(root)))
