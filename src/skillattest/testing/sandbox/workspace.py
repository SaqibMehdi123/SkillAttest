"""Sandbox workspace materialization: a safe copy of the skill per case.

The copy is made by the (unsandboxed) runner process, so it must never
follow a symlink out of the skill: ``shutil.copytree(symlinks=False)`` - the
pre-0.3.0 behaviour - *dereferenced* links, so a skill shipping
``key -> ~/.skillattest/skillattest.key`` had the host's signing key copied
into its sandbox before any namespace masking applied, and ``x -> /dev/zero``
filled the disk. Here:

* regular files are copied;
* relative symlinks that resolve inside the skill are recreated as symlinks
  (or, where the OS refuses symlink creation, replaced by a copy of their
  in-skill target);
* absolute, escaping, dangling and looping symlinks are dropped (the
  scanner reports escaping ones as ST-SEC-017);
* FIFOs, sockets and devices are skipped.
"""

from __future__ import annotations

import os
import shutil
import stat
from pathlib import Path

from ...errors import SandboxError
from ...fsutil import ARTIFACT_DIRNAME, is_within, relative_path_problem
from .namespace import HIDE_DIR, HIDE_FILE

__all__ = ["SANDBOX_DIRNAME", "make_scratch", "prepare_workspace", "validate_case_file_path"]

#: Sandbox directory name inside a per-case scratch root.
SANDBOX_DIRNAME = "sbx"


def validate_case_file_path(name: str) -> None:
    """Reject suite fixture/expectation paths that escape the sandbox.

    Applied at suite-parse time and again defensively at workspace setup.
    """
    problem = relative_path_problem(name)
    if problem is not None:
        raise SandboxError(f"suite {problem}")


def _copy_symlink(link: Path, dest: Path, src_root: Path) -> None:
    target_text = os.readlink(link)
    if os.path.isabs(target_text):
        return  # absolute links point at host paths by construction
    try:
        resolved = (link.parent / target_text).resolve(strict=True)
    except (OSError, RuntimeError):
        return  # dangling or looping
    if not is_within(resolved, src_root):
        return
    try:
        os.symlink(target_text, dest, target_is_directory=resolved.is_dir())
    except OSError:
        if resolved.is_file():  # e.g. Windows without symlink privilege
            shutil.copy2(resolved, dest)


def _copy_tree(src: Path, dest: Path) -> None:
    src_root = src.resolve()
    dest_root = dest.resolve()
    for dirpath, dirnames, filenames in os.walk(src, followlinks=False):
        current = Path(dirpath)
        target_dir = dest / current.relative_to(src)
        target_dir.mkdir(parents=True, exist_ok=True)
        keep = []
        for name in dirnames:
            path = current / name
            if path.is_symlink():
                _copy_symlink(path, target_dir / name, src_root)
            elif name != ARTIFACT_DIRNAME and path.resolve() != dest_root:
                keep.append(name)  # never descend into the copy itself
        dirnames[:] = keep
        for name in filenames:
            path = current / name
            target = target_dir / name
            try:
                mode = path.lstat().st_mode
            except OSError:
                continue
            if stat.S_ISLNK(mode):
                _copy_symlink(path, target, src_root)
            elif stat.S_ISREG(mode):
                shutil.copy2(path, target, follow_symlinks=False)
            # FIFOs, sockets and devices carry no content: skipped.


def prepare_workspace(skill_dir: Path, dest: Path, case_files: dict[str, str] | None = None) -> None:
    """Materialize a sandbox: copy the skill and write per-case fixture files.

    The original skill directory is never modified; tests only ever see the
    copy under ``dest``. Fixture paths must stay inside the sandbox.
    """
    case_files = case_files or {}
    for name in case_files:  # fail fast, before copying anything
        validate_case_file_path(str(name))
    dest = Path(dest)
    dest.mkdir(parents=True, exist_ok=True)
    _copy_tree(Path(skill_dir), dest)
    dest_root = dest.resolve()
    for name, content in case_files.items():
        target = dest / str(name)
        target.parent.mkdir(parents=True, exist_ok=True)
        if not is_within(target.parent.resolve(), dest_root):
            raise SandboxError(f"suite fixture path escapes the sandbox: {name!r}")
        if target.is_symlink() or target.is_file():
            target.unlink()
        elif target.exists():
            shutil.rmtree(target)
        target.write_text(str(content), encoding="utf-8")


def make_scratch(root: Path) -> tuple[Path, Path]:
    """Create the per-case scratch layout under ``root``.

    Returns ``(scratch, sandbox)``: ``scratch`` is bind-mounted over
    ``/tmp`` inside the namespace, and ``sandbox = scratch / 'sbx'`` is
    where the skill copy lives (visible as ``/tmp/sbx`` to the command).
    """
    scratch = Path(root)
    scratch.mkdir(parents=True, exist_ok=True)
    sandbox = scratch / SANDBOX_DIRNAME
    sandbox.mkdir(parents=True, exist_ok=True)
    hide_dir = scratch / HIDE_DIR
    hide_file = scratch / HIDE_FILE
    if not hide_dir.exists():
        hide_dir.mkdir()
    if not hide_file.exists():
        hide_file.touch()
    return scratch, sandbox
