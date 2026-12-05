"""Tolerant YAML frontmatter parsing for SKILL.md files.

The Agent Skills specification only requires flat scalar fields in SKILL.md
frontmatter (``name``, ``description``, plus optional ``license``,
``compatibility``, ``metadata``, ``allowed-tools``). Real-world skills,
however, are written by thousands of authors, so SkillAttest parses frontmatter
with a deliberately forgiving scalar parser instead of a strict YAML
implementation:

* flat ``key: value`` pairs, quoted or unquoted;
* inline comments (``# ...``) outside of quoted values;
* unquoted multi-line continuation (indented lines following an empty value);
* inline lists (``[a, b]``) kept as raw strings plus :func:`as_list`.

Anything more complex is left as its raw string; a security finding is raised
elsewhere if frontmatter cannot be interpreted at all. This keeps SkillAttest
dependency-free (no PyYAML requirement) while never crashing on odd skills.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

__all__ = ["Frontmatter", "as_list", "parse_frontmatter"]

_KEY_RE = re.compile(r"^([A-Za-z0-9_.-]+)\s*:\s*(.*)$")
_QUOTED_RE = re.compile(r"^(\"[^\"]*\"|'[^']*')\s*(?:#.*)?$")


@dataclass
class Frontmatter:
    """Parsed frontmatter of a SKILL.md file.

    ``fields`` maps lowercase keys to raw scalar string values; ``body`` is
    the markdown below the closing ``---``; ``has_frontmatter`` is False when
    no valid frontmatter block was found (in which case ``body`` is the whole
    file text).
    """

    fields: dict[str, str] = field(default_factory=dict)
    body: str = ""
    has_frontmatter: bool = False
    raw: str = ""


def parse_frontmatter(text: str) -> Frontmatter:
    """Parse the frontmatter block of ``text``, tolerantly.

    A block must open with a line that is exactly ``---`` and close with a
    line that is ``---`` or ``...``. If the opening exists but no closer is
    found, the whole text is treated as body (malformed frontmatter is a
    *finding*, not a crash).
    """
    lines = text.splitlines()
    i = 0
    while i < len(lines) and not lines[i].strip():
        i += 1
    if i >= len(lines) or lines[i].strip() != "---":
        return Frontmatter({}, text, has_frontmatter=False)

    raw_lines: list[str] = []
    closer = None
    for j in range(i + 1, len(lines)):
        stripped = lines[j].strip()
        if stripped in ("---", "..."):
            closer = j
            break
        raw_lines.append(lines[j])
    if closer is None:
        return Frontmatter({}, text, has_frontmatter=False)

    body = "\n".join(lines[closer + 1:])
    return Frontmatter(
        fields=_parse_scalar_fields(raw_lines),
        body=body,
        has_frontmatter=True,
        raw="\n".join(raw_lines),
    )


def _strip_comment(value: str) -> str:
    """Remove an inline comment from an unquoted value."""
    out = []
    in_quote = ""
    for ch in value:
        if in_quote:
            if ch == in_quote:
                in_quote = ""
            out.append(ch)
            continue
        if ch in "\"'":
            in_quote = ch
            out.append(ch)
            continue
        if ch == "#":
            break
        out.append(ch)
    return "".join(out).strip()


def _unquote(value: str) -> str:
    if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
        return value[1:-1]
    return value


def _parse_scalar_fields(raw_lines: list[str]) -> dict[str, str]:
    fields: dict[str, str] = {}
    current_key: str | None = None
    for line in raw_lines:
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        if line[0] in (" ", "\t"):
            # Continuation of the pending multi-line scalar value: keep
            # appending until a new top-level key appears.
            if current_key is not None:
                fields[current_key] = (fields[current_key] + " " + line.strip()).strip()
            continue
        match = _KEY_RE.match(line)
        if not match:
            # Not a scalar ``key: value`` (could be a nested mapping); skip
            # gracefully rather than failing.
            current_key = None
            continue
        key, value = match.group(1).lower(), match.group(2).strip()
        if value:
            value = _unquote(_strip_comment(value))
            current_key = key
        else:
            current_key = key
        fields[key] = value
    return fields


def as_list(value: str) -> list[str]:
    """Interpret a raw scalar as a list (``[a, b]`` or comma-separated)."""
    value = value.strip()
    if value.startswith("[") and value.endswith("]"):
        value = value[1:-1]
    if not value:
        return []
    return [part.strip().strip("\"'") for part in value.split(",") if part.strip()]
