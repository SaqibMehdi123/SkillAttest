"""Filesystem safety primitives shared by discovery, hashing, scanning and the sandbox.

Every module that touches files a skill controls goes through these helpers,
so the rules for "what counts as inside the skill", "what is VCS metadata"
and "what may be read" are defined exactly once:

* :func:`is_within` - path containment without string-prefix bugs
  (``/skills/foo`` is *not* inside ``/skills/fo``).
* :func:`is_vcs_metadata` - a genuine git metadata directory (or worktree /
  submodule pointer file). Its bytes differ between clones of the same
  commit, so it can never be part of a reproducible content hash. A *fake*
  ``.git`` folder planted to hide a payload is not metadata and is still
  scanned and hashed.
* :func:`relative_path_problem` - validation for skill-authored relative
  paths (suite fixtures and expectations).
* :func:`read_contained_file` - bounded read of a regular file that is
  guaranteed to live inside a root: symlinks escaping the root, FIFOs,
  devices and sockets are refused, so a hostile tree can neither leak host
  files nor hang the reader on ``/dev/zero`` or a named pipe.
"""

from __future__ import annotations

import os
import stat
from pathlib import Path

__all__ = [
    "ARTIFACT_DIRNAME",
    "is_excluded_dir",
    "is_vcs_metadata",
    "is_within",
    "read_contained_file",
    "relative_path_problem",
]

#: SkillAttest's own output directory; never scanned, hashed or copied.
ARTIFACT_DIRNAME = ".skillattest"


def is_within(child: str | os.PathLike[str], parent: str | os.PathLike[str]) -> bool:
    """True when ``child`` equals ``parent`` or lies inside it (component-wise)."""
    try:
        Path(child).relative_to(parent)
        return True
    except ValueError:
        return False


def is_vcs_metadata(path: str | os.PathLike[str]) -> bool:
    """True for a real git metadata entry named ``.git``.

    * a directory containing a ``HEAD`` file (a repository's git dir);
    * a file starting with ``gitdir:`` (worktree / submodule pointer).
    """
    p = Path(path)
    if p.name != ".git" or p.is_symlink():
        return False
    try:
        if p.is_dir():
            return (p / "HEAD").is_file()
        if p.is_file():
            with p.open("rb") as fh:
                return fh.read(7) == b"gitdir:"
    except OSError:
        return False
    return False


def is_excluded_dir(path: str | os.PathLike[str]) -> bool:
    """Directories that are never part of a skill's content."""
    p = Path(path)
    return p.name == ARTIFACT_DIRNAME or is_vcs_metadata(p)


def relative_path_problem(name: object) -> str | None:
    """Return why ``name`` is not a safe sandbox-relative POSIX path, or ``None``.

    Paths must be relative, use forward slashes and be free of ``..``
    components; absolute paths, ``~`` and Windows drives are rejected.
    """
    raw = "" if name is None else str(name)
    if not raw.strip():
        return "file path must not be empty"
    if "\\" in raw:
        return f"file path must use forward slashes, got {raw!r}"
    if raw.startswith("~"):
        return f"file path must not start with '~': {raw!r}"
    if raw.startswith("/"):
        return f"file path must be relative to the sandbox, got absolute path {raw!r}"
    if len(raw) >= 2 and raw[1] == ":":
        return f"file path must not be a drive path: {raw!r}"
    parts = [p for p in raw.split("/") if p not in ("", ".")]
    if not parts:
        return f"file path must name a file, got {raw!r}"
    if ".." in parts:
        return f"file path must not contain '..': {raw!r}"
    return None


def read_contained_file(path: str | os.PathLike[str], root: str | os.PathLike[str], max_bytes: int) -> bytes | None:
    """Read at most ``max_bytes`` of a regular file that resolves inside ``root``.

    Returns ``None`` when the path does not exist, resolves outside
    ``root`` (an escaping symlink), or is not a regular file (directory,
    FIFO, socket, device). Never blocks on special files.
    """
    try:
        root_real = Path(root).resolve()
        real = Path(path).resolve()
    except (OSError, RuntimeError):  # RuntimeError: symlink loop on old Pythons
        return None
    if not is_within(real, root_real):
        return None
    try:
        st = os.stat(real)
        if not stat.S_ISREG(st.st_mode):
            return None
        with open(real, "rb") as fh:
            return fh.read(max_bytes)
    except OSError:
        return None
