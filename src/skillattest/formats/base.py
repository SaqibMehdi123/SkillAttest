"""Skill format adapters and multi-format discovery.

SkillAttest is format-neutral by design (see docs/ARCHITECTURE.md): the
pipeline operates on :class:`SkillUnit` objects, and this module is the only
place that knows how filesystem layouts differ across agent ecosystems.

Supported formats
-----------------
``agent-skills``
    The Agent Skills open standard: a folder with a ``SKILL.md`` (YAML
    frontmatter with ``name``/``description``) plus optional ``scripts/``,
    ``references/`` and ``assets/``. Used by Anthropic Claude, skills.sh /
    Vercel skills, OpenClaw / ClawHub, Codex, Cursor, Gemini CLI, OpenCode
    and the other 75+ clients of the open ecosystem.

``vercel-skills``
    Same ``SKILL.md`` packaging, but installed by the Vercel ``skills`` CLI
    under ``.agents/skills/`` with a ``skills-lock.json`` containing a
    ``computedHash``. SkillAttest computes the exact same hash so its
    certificates can be cross-checked against the lock file.

``claude-plugin``
    A Claude Code plugin bundle: ``.claude-plugin/plugin.json`` manifest plus
    component folders (``skills/``, ``commands/``, ``agents/``, ``hooks/``,
    ``.mcp.json``), or a ``marketplace.json`` registry listing plugins.

``mcp-server``
    An MCP server configuration: ``.mcp.json`` / ``mcp-config.json`` with an
    ``mcpServers`` object (``command``, ``args``, ``env``), or an MCPB-style
    ``manifest.json``.

``generic``
    Best-effort fallback for any folder of instructions and scripts.

Discovery works on three levels: a path that *is* a skill, a path that is a
*collection* of skills (``skills/``, ``.agents/skills/``, ``.claude/skills/``
or one level of ``*/SKILL.md``), or an MCP config file.
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from pathlib import Path

from ..errors import FormatError
from ..fsutil import ARTIFACT_DIRNAME, is_excluded_dir, is_vcs_metadata, is_within
from .frontmatter import Frontmatter, parse_frontmatter

__all__ = [
    "FORMAT_LABELS",
    "SKILL_NAME_RE",
    "SkillUnit",
    "discover_skills",
    "list_formats",
    "parse_frontmatter",
]

#: Directory names never included when collecting unit files.
#
# Everything a skill ships is scanned and hashed - ``node_modules``,
# ``.venv``, ``__pycache__`` and dot-folders included (payloads hidden there
# used to pass both; fixed in 0.2.2). The only other exclusion is genuine
# git metadata (a ``.git`` with ``HEAD``), decided per directory by
# :func:`skillattest.fsutil.is_excluded_dir`: it is not skill content and its
# bytes differ between clones of the same commit.
EXCLUDED_DIRS = frozenset({ARTIFACT_DIRNAME})

#: Skill name pattern from the Agent Skills specification.
SKILL_NAME_RE = r"^[a-z0-9][a-z0-9-]*$"

FORMAT_LABELS: dict[str, str] = {
    "agent-skills": (
        "Agent Skills open standard (SKILL.md) — Anthropic Claude, skills.sh, "
        "OpenClaw/ClawHub, Codex, Cursor, Gemini CLI, OpenCode"
    ),
    "vercel-skills": "Vercel skills CLI layout (.agents/skills + skills-lock.json)",
    "claude-plugin": "Claude Code plugin bundle (.claude-plugin/plugin.json or marketplace.json)",
    "mcp-server": "MCP server configuration (.mcp.json / mcp-config.json / MCPB manifest)",
    "generic": "Generic package (best-effort scan of markdown and scripts)",
}


@dataclass(frozen=True)
class SkillUnit:
    """One certifiable unit discovered on disk.

    ``path`` is the unit root; ``files`` are POSIX-style relative paths of
    every file inside the unit (excluding dot-directories like ``.git``);
    ``symlinks`` lists relative paths that are symlinks (checked for escape
    by the security scanner); ``manifest_path`` points at the primary
    manifest (``SKILL.md``, plugin JSON or MCP config) if one exists.
    """

    name: str
    format_id: str
    path: Path
    manifest_path: Path | None
    files: tuple[str, ...]
    symlinks: tuple[str, ...] = ()
    description: str = ""
    metadata: dict[str, str] = field(default_factory=dict)
    has_frontmatter: bool = False

    @property
    def file_count(self) -> int:
        return len(self.files)

    def full_path(self, rel: str) -> Path:
        return self.path / rel


def list_formats() -> list[tuple[str, str]]:
    """Return ``(format_id, description)`` pairs for supported formats."""
    return sorted(FORMAT_LABELS.items())


# ---------------------------------------------------------------------------
# File collection
# ---------------------------------------------------------------------------

def _collect_files(root: Path) -> tuple[list[str], list[str]]:
    """Walk ``root`` collecting relative file paths and symlinks.

    Symlinked directories are recorded but never descended into, so a
    malicious skill cannot cause an infinite walk or pull files from outside
    the unit into the scan silently.
    """
    files: list[str] = []
    symlinks: list[str] = []

    def rel(posix_dir: Path, name: str) -> str:
        base = posix_dir.relative_to(root).as_posix()
        return f"{base}/{name}" if base != "." else name

    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        keep: list[str] = []
        for d in sorted(dirnames):
            full = Path(dirpath) / d
            if full.is_symlink():
                symlinks.append(rel(Path(dirpath), d))
                continue
            if is_excluded_dir(full):
                continue
            keep.append(d)
        dirnames[:] = keep
        for fn in sorted(filenames):
            full = Path(dirpath) / fn
            if fn == ".git" and is_vcs_metadata(full):
                continue  # worktree / submodule pointer file
            r = rel(Path(dirpath), fn)
            if full.is_symlink():
                symlinks.append(r)
            files.append(r)
    return files, symlinks


# ---------------------------------------------------------------------------
# Unit loaders
# ---------------------------------------------------------------------------

def _read_text(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


def _load_skill_md(skill_dir: Path, format_id: str) -> SkillUnit:
    manifest = skill_dir / "SKILL.md"
    fm: Frontmatter = parse_frontmatter(_read_text(manifest))
    files, symlinks = _collect_files(skill_dir)
    name = fm.fields.get("name") or skill_dir.name
    return SkillUnit(
        name=name,
        format_id=format_id,
        path=skill_dir,
        manifest_path=manifest,
        files=tuple(files),
        symlinks=tuple(symlinks),
        description=fm.fields.get("description", ""),
        metadata=dict(fm.fields),
        has_frontmatter=fm.has_frontmatter,
    )


def _load_claude_plugin(plugin_dir: Path) -> SkillUnit:
    manifest_path = plugin_dir / ".claude-plugin" / "plugin.json"
    metadata: dict[str, str] = {}
    name = plugin_dir.name
    description = ""
    if manifest_path.is_file():
        try:
            data = json.loads(_read_text(manifest_path))
            name = str(data.get("name") or name)
            description = str(data.get("description") or "")
            metadata = {k: str(v) for k, v in data.items() if isinstance(v, (str, int, float, bool))}
        except (json.JSONDecodeError, OSError):
            pass
    else:
        manifest_path = plugin_dir / "marketplace.json"
    files, symlinks = _collect_files(plugin_dir)
    return SkillUnit(
        name=name,
        format_id="claude-plugin",
        path=plugin_dir,
        manifest_path=manifest_path if manifest_path.is_file() else None,
        files=tuple(files),
        symlinks=tuple(symlinks),
        description=description,
        metadata=metadata,
        has_frontmatter=False,
    )


def _load_mcp_config(config_file: Path, cover_dir: bool) -> SkillUnit:
    """Load an MCP configuration file as a unit.

    ``cover_dir=True`` also scans sibling files (the server implementation),
    used when the user points SkillAttest at a directory containing the config.
    """
    data: dict = {}
    try:
        data = json.loads(_read_text(config_file))
    except (json.JSONDecodeError, OSError):
        data = {}
    if not isinstance(data, dict):
        data = {}
    servers = data.get("mcpServers") or data.get("servers") or {}
    server_names = list(servers.keys()) if isinstance(servers, dict) else []
    name = str(data.get("name") or config_file.stem)
    metadata = {
        "servers": ",".join(str(s) for s in server_names),
        "server_count": str(len(server_names)),
    }
    for key in ("version", "description", "publisher"):
        if key in data:
            metadata[key] = str(data[key])
    if cover_dir:
        files, symlinks = _collect_files(config_file.parent)
        unit_path = config_file.parent
    else:
        rel = config_file.name
        files, symlinks = [rel], []
        unit_path = config_file.parent
    return SkillUnit(
        name=name,
        format_id="mcp-server",
        path=unit_path,
        manifest_path=config_file,
        files=tuple(files),
        symlinks=tuple(symlinks),
        description=str(data.get("description", "")),
        metadata=metadata,
        has_frontmatter=False,
    )


def _load_generic(unit_dir: Path) -> SkillUnit:
    files, symlinks = _collect_files(unit_dir)
    description = ""
    readme = unit_dir / "README.md"
    if readme.is_file():
        for line in _read_text(readme).splitlines():
            if line.startswith("#"):
                description = line.lstrip("# ").strip()
                break
    return SkillUnit(
        name=unit_dir.name,
        format_id="generic",
        path=unit_dir,
        manifest_path=None,
        files=tuple(files),
        symlinks=tuple(symlinks),
        description=description,
        metadata={},
        has_frontmatter=False,
    )


def _units_from_marketplace(root: Path) -> list[SkillUnit]:
    """Expand a Claude Code ``marketplace.json`` into plugin units.

    Only local ``source`` paths that resolve *inside* the marketplace root are
    followed: an absolute path or a ``a/../../..`` traversal in a hostile
    ``marketplace.json`` must never pull host directories into the scan,
    the hash or the sandboxed test run.
    """
    try:
        data = json.loads(_read_text(root / "marketplace.json"))
    except (json.JSONDecodeError, OSError):
        return []
    plugins = data.get("plugins") if isinstance(data, dict) else None
    units: list[SkillUnit] = []
    if isinstance(plugins, list):
        for entry in plugins:
            if not isinstance(entry, dict):
                continue
            source = str(entry.get("source", "")).strip()
            if not source:
                continue
            # Strip a leading "./" (or ".") as a *prefix* only: the old
            # ``lstrip("./")`` mangled dot-folders such as "./.p" into "p",
            # silently skipping marketplace plugins in hidden directories.
            rel_source = source
            while rel_source.startswith("./"):
                rel_source = rel_source[2:]
            if rel_source in (".", "..") or rel_source.startswith("../"):
                continue
            try:
                plugin_dir = (root / rel_source).resolve()
            except (OSError, RuntimeError):
                continue
            if plugin_dir != root and is_within(plugin_dir, root) and plugin_dir.is_dir():
                units.append(_load_claude_plugin(plugin_dir))
    return units


def _in_vercel_layout(skill_dir: Path) -> bool:
    parts = [p.name for p in skill_dir.parents]
    if "skills" in parts:
        idx = parts.index("skills")
        if idx + 1 < len(parts) and parts[idx + 1] == ".agents":
            return True
    return (skill_dir.parent / "skills-lock.json").is_file()


# ---------------------------------------------------------------------------
# Discovery
# ---------------------------------------------------------------------------

def discover_skills(path: str | os.PathLike[str]) -> list[SkillUnit]:
    """Discover every certifiable skill unit under ``path``.

    The path may be a single skill directory, a repository containing a
    collection of skills, an MCP config file, or any generic package. Raises
    :class:`~skillattest.errors.FormatError` when nothing recognizable exists.
    """
    p = Path(path)
    if p.is_file():
        if p.name in (".mcp.json", "mcp-config.json") or _looks_like_mcp_file(p):
            return [_load_mcp_config(p, cover_dir=False)]
        raise FormatError(
            f"{p.name}: not a recognized skill file (expected an MCP config such as .mcp.json)"
        )
    if not p.is_dir():
        raise FormatError(f"path not found: {p}")

    p = p.resolve()

    # 1. The directory itself is a single skill (SKILL.md at its root).
    if (p / "SKILL.md").is_file():
        fmt = "vercel-skills" if _in_vercel_layout(p) else "agent-skills"
        return [_load_skill_md(p, fmt)]

    # 2. The directory itself is a Claude Code plugin.
    if (p / ".claude-plugin" / "plugin.json").is_file():
        return [_load_claude_plugin(p)]

    # 3. A collection (repository, monorepo, marketplace). Every layout is
    #    searched and the results combined: stopping at the first layout
    #    that matched left the rest of the repository unscanned.
    candidates: list[SkillUnit] = []
    if (p / "marketplace.json").is_file():
        candidates += _units_from_marketplace(p)
    #    Well-known skill folders.
    for sub, vercel in ((".agents/skills", True), ("skills", None), (".claude/skills", False)):
        base = p / sub
        if not base.is_dir():
            continue
        for child in sorted(base.iterdir()):
            if child.is_dir() and (child / "SKILL.md").is_file():
                is_vercel = vercel if vercel is not None else (p / "skills-lock.json").is_file()
                candidates.append(_load_skill_md(child, "vercel-skills" if is_vercel else "agent-skills"))
    #    */SKILL.md one level down, then deeper layouts such as
    #    plugins/<plugin>/skills/<skill>/SKILL.md (bounded depth).
    for child in sorted(p.iterdir()):
        if child.is_dir() and (child / "SKILL.md").is_file():
            candidates.append(_load_skill_md(child, "agent-skills"))
    candidates += _discover_nested(p)
    units = _dedupe_units(candidates)

    # 4. MCP server config in this directory. Alongside skills it is its own
    #    unit (the config file); on its own it also covers the sibling files,
    #    which are the server implementation.
    for cand in (".mcp.json", "mcp-config.json"):
        if (p / cand).is_file():
            units.append(_load_mcp_config(p / cand, cover_dir=not units))

    # 5. Generic fallback: any non-empty directory.
    if not units and any(p.iterdir()):
        return [_load_generic(p)]

    if not units:
        raise FormatError(f"no recognizable agent skill at {p}")
    return units


def _dedupe_units(units: list[SkillUnit]) -> list[SkillUnit]:
    """Drop repeats and units that sit inside another unit (a plugin's own
    skills are covered by the plugin unit), keeping the first format seen
    for a path, and return the rest sorted by path."""
    by_path: dict[Path, SkillUnit] = {}
    for unit in units:
        by_path.setdefault(unit.path, unit)
    kept: list[SkillUnit] = []
    for path in sorted(by_path, key=lambda q: (len(q.parts), str(q))):
        if not any(is_within(path, outer.path) for outer in kept):
            kept.append(by_path[path])
    return sorted(kept, key=lambda u: str(u.path))


NESTED_MAX_DEPTH = 5
"""How many directory levels below the target nested discovery searches."""

NESTED_MAX_DIRS = 20_000
"""Directories visited before nested discovery gives up (huge monorepos)."""

_NESTED_SKIP = frozenset({
    "node_modules", "__pycache__", "venv", "site-packages", "dist", "build",
    "test", "tests", "__tests__", "fixtures", "testdata", "test-fixtures",
})
"""Directory names nested discovery never enters: dependencies, build output
and test fixtures (which often hold deliberately malicious sample skills)."""

_NESTED_HIDDEN_OK = frozenset({".claude", ".agents", ".codex", ".cursor"})


def _discover_nested(root: Path) -> list[SkillUnit]:
    """Find skills and plugins nested up to :data:`NESTED_MAX_DEPTH` levels
    deep, breadth-first and in sorted order. A directory that is a skill
    (``SKILL.md``) or a plugin (``.claude-plugin/plugin.json``) becomes one
    unit and is not searched further, so a plugin's own skills are covered
    by the plugin unit instead of being counted twice."""
    units: list[SkillUnit] = []
    queue: list[tuple[Path, int]] = [(root, 0)]
    visited = 0
    while queue and visited < NESTED_MAX_DIRS:
        current, depth = queue.pop(0)
        visited += 1
        try:
            children = sorted(c for c in current.iterdir() if c.is_dir() and not c.is_symlink())
        except OSError:
            continue
        for child in children:
            name = child.name
            if name in _NESTED_SKIP or is_excluded_dir(child):
                continue
            if name.startswith(".") and name not in _NESTED_HIDDEN_OK:
                continue
            if (child / ".claude-plugin" / "plugin.json").is_file():
                units.append(_load_claude_plugin(child))
            elif (child / "SKILL.md").is_file():
                units.append(_load_skill_md(child, "vercel-skills" if _in_vercel_layout(child) else "agent-skills"))
            elif depth + 1 < NESTED_MAX_DEPTH:
                queue.append((child, depth + 1))
    return units


def _looks_like_mcp_file(p: Path) -> bool:
    if p.suffix != ".json":
        return False
    try:
        data = json.loads(_read_text(p))
    except (json.JSONDecodeError, OSError):
        return False
    return isinstance(data, dict) and ("mcpServers" in data or "servers" in data)
