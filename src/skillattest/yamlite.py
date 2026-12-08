"""A dependency-free YAML-subset parser ("YAML-lite").

SkillAttest deliberately avoids a hard PyYAML dependency: a trust tool that
installs zero packages is a trust tool people will actually install, and the
two places SkillAttest reads YAML (test suites and custom rule packs) use a
small, well-defined subset:

* mappings and nested mappings (indentation-based);
* lists of scalars and lists of mappings (both ``- item`` styles);
* scalars: strings (quoted or bare), ints, floats, booleans, null;
* inline flow values via JSON (``{...}`` and ``[...]``);
* block scalars (``key: |``);
* comments (``#``) and blank lines.

If a document needs features outside this subset, write it as JSON — the
test-suite loader accepts ``skillattest.json`` as a first-class alternative.
"""

from __future__ import annotations

import json
import re

__all__ = ["YAMLiteError", "loads", "strip_inline_comment"]


class YAMLiteError(ValueError):
    """Raised when a YAML-lite document cannot be parsed."""


_KEY_RE = re.compile(r"^([A-Za-z0-9_.\-/ ]+?)\s*:\s*(.*)$")


def strip_inline_comment(text: str) -> str:
    """Remove a trailing ``# comment`` outside quotes.

    Per YAML, ``#`` only starts a comment at the beginning of the text or
    after whitespace: ``C#``, ``F#`` and ``--tag a#b`` are values, not
    comments.
    """
    out = []
    in_quote = ""
    prev = " "
    for ch in text:
        if in_quote:
            if ch == in_quote:
                in_quote = ""
        elif ch in "\"'":
            in_quote = ch
        elif ch == "#" and prev.isspace():
            break
        out.append(ch)
        prev = ch
    return "".join(out).rstrip()




_DQ_ESCAPES = {"\\": "\\", '"': '"', "n": "\n", "t": "\t", "r": "\r", "0": "\0"}


def _unescape_double(inner: str) -> str:
    """Process double-quoted escape sequences.

    Unknown escapes keep their backslash literally (``"\\d"`` stays ``\\d``)
    so regular expressions written in double-quoted YAML keep working.
    """
    out: list[str] = []
    i = 0
    while i < len(inner):
        ch = inner[i]
        if ch == "\\" and i + 1 < len(inner):
            mapped = _DQ_ESCAPES.get(inner[i + 1])
            if mapped is not None:
                out.append(mapped)
                i += 2
                continue
            out.append(ch)
            i += 1
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _scalar(raw: str):
    raw = raw.strip()
    if not raw:
        return None
    if len(raw) >= 2 and raw[0] == raw[-1] and raw[0] in "\"'":
        inner = raw[1:-1]
        if raw[0] == '"':
            return _unescape_double(inner)
        return inner.replace("''", "'")
    if raw[0] in "[{":
        if raw[-1] != ("]" if raw[0] == "[" else "}"):
            return raw  # not a flow collection (e.g. a regex like [a-z]+)
        try:
            return json.loads(raw)
        except json.JSONDecodeError:
            # Tolerate YAML flow syntax that is not strict JSON: bare words
            # (``[a, b, 3]``), single quotes and trailing commas. Quote every
            # bare token and retry.
            try:
                return json.loads(_quote_flow(raw))
            except json.JSONDecodeError:
                return raw
    low = raw.lower()
    if low in ("true", "yes", "on"):
        return True
    if low in ("false", "no", "off"):
        return False
    if low in ("null", "~"):
        return None
    try:
        return int(raw)
    except ValueError:
        pass
    try:
        return float(raw)
    except ValueError:
        pass
    return raw


def _quote_flow(raw: str) -> str:
    """Best-effort conversion of a YAML flow value into strict JSON."""

    def value(tok: str) -> str:
        tok = tok.strip()
        if not tok:
            return "null"
        if tok[0] in "\"'":
            return '"' + tok[1:-1].replace('"', '\\"') + '"'
        low = tok.lower()
        if low in ("true", "false", "null"):
            return low
        try:
            int(tok)
            return tok
        except ValueError:
            pass
        try:
            float(tok)
            return tok
        except ValueError:
            return '"' + tok.replace('"', '\\"') + '"'

    inner = raw[1:-1].strip()
    if not inner:
        return "[]" if raw[0] == "[" else "{}"
    items = [t for t in (part.strip() for part in inner.split(",")) if t]
    if raw[0] == "[":
        return "[" + ", ".join(value(t) for t in items) + "]"
    parts: list[str] = []
    for item in items:
        key, sep, val = item.partition(":")
        if not sep:
            parts.append(value(item))  # degenerate; json.loads will reject -> raw
        else:
            k = key.strip().strip("\"'")
            parts.append(f'"{k}": {value(val)}')
    return "{" + ", ".join(parts) + "}"


def loads(text: str):
    """Parse a YAML-lite document into Python objects."""
    lines: list[tuple[int, str]] = []
    for lineno, raw_line in enumerate(text.splitlines(), start=1):
        stripped_of_comment = strip_inline_comment(raw_line.rstrip())
        if not stripped_of_comment.strip():
            continue
        indent = len(stripped_of_comment) - len(stripped_of_comment.lstrip(" "))
        content = stripped_of_comment[indent:]
        if content == "---" or content == "...":
            continue
        lines.append((indent, content, lineno))
    if not lines:
        return None
    value, _ = _parse_block(_LineStream(lines), 0, lines[0][0])
    return value


class _LineStream:
    def __init__(self, lines):
        self.lines = lines

    def __len__(self):
        return len(self.lines)

    def __getitem__(self, i):
        return self.lines[i]


def _parse_block(stream, i: int, indent: int):
    """Parse a block starting at line ``i`` with the given indent."""
    if i >= len(stream):
        return None, i
    line_indent, content, _ = stream[i]
    if content.startswith("- ") or content == "-":
        return _parse_list(stream, i, line_indent)
    return _parse_mapping(stream, i, line_indent)


def _parse_list(stream, i: int, indent: int):
    items = []
    while i < len(stream):
        line_indent, content, lineno = stream[i]
        if line_indent < indent or not (content.startswith("- ") or content == "-"):
            break
        if line_indent != indent:
            break
        rest = content[2:].strip() if content.startswith("- ") else ""
        if not rest:
            # Nested block on following lines.
            if i + 1 < len(stream) and stream[i + 1][0] > indent:
                value, i = _parse_block(stream, i + 1, stream[i + 1][0])
            else:
                value, i = None, i + 1
            items.append(value)
            continue
        key_match = _KEY_RE.match(rest)
        if key_match and not rest.startswith(("\"", "'")):
            # Mapping whose first key sits on the dash line.
            item_indent = indent + (len(content) - len(rest))
            # Rebuild the stream as if the mapping started on its own line.
            stream.lines[i] = (item_indent, rest, lineno)
            value, i = _parse_mapping(stream, i, item_indent)
            items.append(value)
        else:
            items.append(_scalar(rest))
            i += 1
    return items, i


def _parse_mapping(stream, i: int, indent: int):
    result: dict = {}
    while i < len(stream):
        line_indent, content, lineno = stream[i]
        if line_indent != indent:
            if line_indent < indent:
                break
            raise YAMLiteError(f"line {lineno}: unexpected indent")
        if content.startswith("- ") or content == "-":
            break
        match = _KEY_RE.match(content)
        if not match:
            raise YAMLiteError(f"line {lineno}: expected 'key: value', got {content!r}")
        key_raw, rest = match.group(1), match.group(2).strip()
        key = key_raw.strip().strip("\"'")
        i += 1
        if rest in ("|", "|-", "|+"):
            value, i = _parse_block_scalar(stream, i, indent, chomp=rest)
        elif rest:
            value = _scalar(rest)
        else:
            # Value on following lines: nested block, list, or empty.
            if i < len(stream):
                next_indent, next_content, _ = stream[i]
                if next_indent > indent:
                    value, i = _parse_block(stream, i, next_indent)
                elif next_indent == indent and (next_content.startswith("- ") or next_content == "-"):
                    value, i = _parse_list(stream, i, indent)
                else:
                    value = None
            else:
                value = None
        result[key] = value
    return result, i


def _parse_block_scalar(stream, i: int, parent_indent: int, chomp: str):
    lines: list[str] = []
    base = None
    while i < len(stream):
        line_indent, content, _ = stream[i]
        if line_indent <= parent_indent:
            break
        if base is None:
            base = line_indent
        # Reconstruct with original spacing relative to the block indent.
        raw = " " * max(0, line_indent - base) + content
        lines.append(raw)
        i += 1
    text = "\n".join(lines)
    if chomp == "|-":
        text = text.rstrip("\n")
    elif chomp == "|":
        text = text + "\n" if text else text
    return text, i
