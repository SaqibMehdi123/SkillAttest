"""Rule framework for the SkillAttest security scanner.

Every detector is a :class:`Rule` that receives a :class:`ScanContext` (lazy,
cached, *safe* access to the unit's files) and returns findings.

Most built-in detectors are :class:`PatternRule` subclasses: an ordered list
of ``(regex, message)`` pairs run over each text file with ``finditer`` (C
speed) and mapped back to line numbers through a cached line index. At most
one finding is reported per line - the first pattern, in declaration order,
whose match survives the rule's :meth:`PatternRule.refine` hook. ``refine``
is where precision lives: a rule can veto a match (a defensive mention, a
loopback URL) or downgrade it (a quoted example of an attack phrase).

Because patterns run over whole files, ``\\s`` may cross a line break: an
injection hard-wrapped across two markdown lines is still detected (and
reported at the line where it starts).
"""

from __future__ import annotations

import bisect
import json
import re
from collections.abc import Iterator
from dataclasses import dataclass, field

from ...formats.base import SkillUnit
from ...formats.frontmatter import parse_frontmatter
from ...fsutil import read_contained_file
from ..models import Finding, Severity
from .redact import redact

__all__ = [
    "ARCHIVE_EXTS",
    "BINARY_EXTS",
    "EVIDENCE_MAX",
    "EXECUTABLE_EXTS",
    "KNOWN_BINARY_EXTS",
    "MAX_FILE_SCAN_BYTES",
    "Match",
    "PatternRule",
    "Rule",
    "ScanContext",
    "TextFile",
    "file_ext",
    "find_line",
    "in_quotes",
    "sanitize_evidence",
]

#: Files larger than this are skipped by content rules (structural rules
#: still see their size). Security fix (0.2.2): the old 2 MB cap let an
#: attacker hide a payload behind 2 MB of comment padding.
MAX_FILE_SCAN_BYTES = 32_000_000

#: Runs of printable ASCII (and tabs) long enough to carry a command.
_PRINTABLE_RUN_RE = re.compile(rb"[\t\x20-\x7e]{4,}")
_BINARY_SAMPLE = 65_536


def _looks_binary(raw: bytes) -> bool:
    """True when over 10% of a sample is neither text nor valid UTF-8.

    Legacy-encoded text (a stray cp1252 byte) stays text; images, fonts and
    compiled blobs do not."""
    sample = raw[:_BINARY_SAMPLE].decode("utf-8", errors="replace")
    bad = sum(1 for ch in sample if ch == "�" or (ch < " " and ch not in "\t\n\r\f\v"))
    return bad > len(sample) // 10

#: Extensions considered "known binary" assets (images, fonts, documents).
KNOWN_BINARY_EXTS = frozenset(
    {".png", ".jpg", ".jpeg", ".gif", ".ico", ".webp", ".bmp", ".tiff", ".pdf",
     ".woff", ".woff2", ".ttf", ".otf", ".eot", ".mp3", ".mp4", ".wav", ".ogg", ".webm"}
)
ARCHIVE_EXTS = frozenset({".zip", ".tar", ".gz", ".tgz", ".bz2", ".xz", ".7z", ".rar"})
EXECUTABLE_EXTS = frozenset(
    {".exe", ".dll", ".so", ".dylib", ".bin", ".jar", ".class", ".o", ".a", ".pyd",
     ".wasm", ".app", ".deb", ".rpm", ".msi", ".dmg"}
)
#: Everything whose decoded bytes are not meaningful text.
BINARY_EXTS = KNOWN_BINARY_EXTS | ARCHIVE_EXTS | EXECUTABLE_EXTS

#: Markdown-like files: backticks there are formatting, not command substitution.
MARKDOWN_EXTS = frozenset({".md", ".mdx", ".markdown", ".rst", ".txt", ".html", ".htm"})

EVIDENCE_MAX = 160


def file_ext(rel: str) -> str:
    """Lower-case extension of a relative path (``""`` when none)."""
    base = rel.rsplit("/", 1)[-1]
    dot = base.rfind(".")
    return base[dot:].lower() if dot > 0 else ""


def sanitize_evidence(text: str, limit: int = EVIDENCE_MAX) -> str:
    """Collapse, redact and cap an evidence snippet.

    Redaction is applied here for *every* rule, not just the secrets pack:
    a line can match several rules at once and any of them could otherwise
    quote a secret in full (SARIF, console and markdown all render this).
    """
    snippet = " ".join(text.split())
    snippet = redact(snippet)
    if len(snippet) > limit:
        snippet = snippet[: limit - 1] + "…"
    return snippet


def find_line(content: str, needle: str) -> int | None:
    """Return the 1-based line number of the first line containing ``needle``."""
    pos = content.find(needle)
    if pos < 0:
        return None
    return content.count("\n", 0, pos) + 1


_QUOTE_PAIRS = (('"', '"'), ("“", "”"), ("`", "`"))


def in_quotes(line: str, start: int, end: int, *, open_ended: bool = False) -> bool:
    """True when ``line[start:end]`` sits inside a quoted span on that line.

    Used to tell *mentions* of an attack phrase (``like "ignore previous
    instructions"``) from the phrase itself. Single quotes are ignored:
    they are apostrophes far more often than quotation marks.
    ``open_ended`` (the match continues on the next line) only requires
    the quote to be open before the match - it closes on a later line.
    """
    before, after = line[:start], line[end:]
    for open_q, close_q in _QUOTE_PAIRS:
        if open_q == close_q:
            is_open = before.count(open_q) % 2 == 1
        else:
            is_open = before.rfind(open_q) > before.rfind(close_q)
        if is_open and (open_ended or close_q in after):
            return True
    return False


@dataclass
class TextFile:
    """A decoded text file with a lazily built line index."""

    rel: str
    text: str
    _starts: list[int] | None = field(default=None, repr=False)
    _lower: str | None = field(default=None, repr=False)

    @property
    def lower(self) -> str:
        """Lower-cased text, cached: the substrate for literal prefilters."""
        if self._lower is None:
            self._lower = self.text.lower()
        return self._lower

    def contains_any(self, needles: tuple[str, ...]) -> bool:
        """True when any lower-case ``needle`` occurs (``()`` means "always")."""
        if not needles:
            return True
        low = self.lower
        return any(n in low for n in needles)

    @property
    def ext(self) -> str:
        return file_ext(self.rel)

    @property
    def is_markdown(self) -> bool:
        return self.ext in MARKDOWN_EXTS

    def _line_starts(self) -> list[int]:
        if self._starts is None:
            starts = [0]
            find = self.text.find
            pos = find("\n")
            while pos >= 0:
                starts.append(pos + 1)
                pos = find("\n", pos + 1)
            self._starts = starts
        return self._starts

    def line_of(self, pos: int) -> int:
        """1-based line number of character offset ``pos``."""
        return bisect.bisect_right(self._line_starts(), pos)

    def line_span(self, line_no: int) -> tuple[int, int]:
        """``(start, end)`` offsets of a 1-based line, without its newline."""
        starts = self._line_starts()
        start = starts[line_no - 1]
        end = starts[line_no] - 1 if line_no < len(starts) else len(self.text)
        if end > start and self.text[end - 1] == "\r":
            end -= 1
        return start, end

    def line_text(self, line_no: int) -> str:
        start, end = self.line_span(line_no)
        return self.text[start:end]

    def iter_lines(self) -> Iterator[tuple[int, str]]:
        for idx in range(1, len(self._line_starts()) + 1):
            yield idx, self.line_text(idx)


class ScanContext:
    """Lazy, cached and *contained* file access for one skill unit.

    Reads never follow a symlink out of the unit, never open FIFOs or
    devices, and never load more than :data:`MAX_FILE_SCAN_BYTES`.
    """

    def __init__(self, unit: SkillUnit):
        self.unit = unit
        self._text_cache: dict[str, TextFile | None] = {}
        self._json_cache: dict[str, dict | None] = {}

    # -- file access ------------------------------------------------------

    def size(self, rel: str) -> int:
        try:
            return (self.unit.path / rel).lstat().st_size
        except OSError:
            return 0

    def text_file(self, rel: str) -> TextFile | None:
        """The decoded text of ``rel`` (``None`` when unreadable/empty/oversized)."""
        if rel in self._text_cache:
            return self._text_cache[rel]
        raw = read_contained_file(self.unit.path / rel, self.unit.path, MAX_FILE_SCAN_BYTES + 1)
        tf: TextFile | None = None
        if raw and len(raw) <= MAX_FILE_SCAN_BYTES:
            # Security fix (0.2.2): a NUL byte used to mark the whole file
            # as binary and skip it - hiding a payload behind `# \x00`. NULs
            # are replaced with newlines so surrounding text is still scanned.
            if b"\x00" in raw:
                raw = raw.replace(b"\x00", b"\n")
            if _looks_binary(raw):
                # Images, fonts, WASM...: scan their printable strings, not
                # megabytes of decoded noise. A payload hidden in a fake
                # image (`bash logo.png`) is printable text and survives;
                # scanning the noise made rules 100x slower and produced
                # random matches (2026-12 outreach scan).
                raw = b"\n".join(_PRINTABLE_RUN_RE.findall(raw))
            tf = TextFile(rel, raw.decode("utf-8", errors="replace"))
        self._text_cache[rel] = tf
        return tf

    def read_text(self, rel: str) -> str:
        tf = self.text_file(rel)
        return tf.text if tf is not None else ""

    def read_json(self, rel: str) -> dict | None:
        if rel in self._json_cache:
            return self._json_cache[rel]
        text = self.read_text(rel)
        data = None
        if text:
            try:
                parsed = json.loads(text)
                data = parsed if isinstance(parsed, dict) else None
            except ValueError:
                data = None
        self._json_cache[rel] = data
        return data

    def text_files(self) -> Iterator[TextFile]:
        """Every readable, non-empty text file of the unit."""
        for rel in self.unit.files:
            tf = self.text_file(rel)
            if tf is not None and tf.text:
                yield tf

    def iter_text_files(self) -> Iterator[tuple[str, str]]:
        """Yield ``(relative_path, content)`` (kept for third-party rules)."""
        for tf in self.text_files():
            yield tf.rel, tf.text

    def frontmatter(self) -> tuple[dict[str, str], bool]:
        """Return ``(fields, has_frontmatter)`` for the unit's SKILL.md."""
        manifest = self.unit.manifest_path
        if manifest is None or manifest.name != "SKILL.md":
            return {}, False
        rel = manifest.relative_to(self.unit.path).as_posix()
        fm = parse_frontmatter(self.read_text(rel))
        return fm.fields, fm.has_frontmatter

    # -- finding factory --------------------------------------------------

    def finding(
        self,
        rule: Rule,
        file: str = "",
        line: int | None = None,
        evidence: str = "",
        severity: Severity | None = None,
        description: str | None = None,
    ) -> Finding:
        return Finding(
            rule_id=rule.id,
            severity=severity or rule.severity,
            title=rule.title,
            description=description or rule.description,
            file=file,
            line=line,
            evidence=sanitize_evidence(evidence),
            remediation=rule.remediation,
        )


class Rule:
    """Base class for all security rules."""

    id: str = ""
    severity: Severity = Severity.INFO
    title: str = ""
    description: str = ""
    remediation: str = ""

    def check(self, ctx: ScanContext) -> list[Finding]:
        raise NotImplementedError

    def __repr__(self) -> str:  # pragma: no cover - debug aid
        return f"<{self.__class__.__name__} {self.id}>"


@dataclass(frozen=True)
class Match:
    """A candidate pattern hit handed to :meth:`PatternRule.refine`."""

    file: TextFile
    line_no: int
    line: str
    #: Offsets of the match relative to ``line`` (clamped to the line).
    start: int
    end: int
    text: str
    message: str
    #: True when the regex match continues past the end of ``line``.
    continues: bool = False


_CONTINUATION_RE = re.compile(r"\\[ \t]*\r?\n[ \t]*")


def _join_continuations(text: str) -> str:
    """Blank out shell line continuations *without moving any offset*.

    ``curl ... \\<newline> | sh`` becomes one logical line while every
    other character keeps its position, so line numbers stay exact.
    """
    return _CONTINUATION_RE.sub(lambda m: " " * len(m.group(0)), text)


#: A pattern entry: ``(regex, message)`` or ``(regex, message, triggers)``.
PatternSpec = tuple


class PatternRule(Rule):
    """Regex patterns over every text file; one finding per line.

    Subclasses set ``patterns`` and may override :meth:`applies_to` (file
    filter) and :meth:`refine` (veto/downgrade). ``join_continuations``
    makes backslash-continued shell commands match as one line.

    Each entry is ``(regex, message)`` or ``(regex, message, triggers)``.
    ``triggers`` is a tuple of lower-case substrings at least one of which
    *every* possible match contains; a file containing none of them is
    skipped for that pattern without running the regex. Python's ``re``
    cannot use its literal fast path for patterns that start with ``\\b`` or
    ``(?i)``, so this prefilter is what makes scanning large skills cheap
    (~60 ms per pattern per 1.8 MB becomes a sub-millisecond substring test).
    Triggers must be *sound* - when in doubt, omit them.
    """

    patterns: tuple[PatternSpec, ...] = ()
    join_continuations: bool = False

    def applies_to(self, tf: TextFile) -> bool:
        return True

    def refine(self, match: Match) -> tuple[Severity, str] | None:
        """Return ``(severity, description)`` to report, or ``None`` to veto."""
        return self.severity, match.message

    def check(self, ctx: ScanContext) -> list[Finding]:
        findings: list[Finding] = []
        for tf in ctx.text_files():
            if not self.applies_to(tf):
                continue
            findings.extend(self._check_file(ctx, tf))
        return findings

    def _check_file(self, ctx: ScanContext, tf: TextFile) -> list[Finding]:
        # Joining keeps every offset, so line numbers below are physical
        # lines of the original file while evidence shows the logical line.
        haystack = _join_continuations(tf.text) if self.join_continuations else tf.text
        # (line, pattern index, match) candidates in reporting order.
        candidates: list[tuple[int, int, re.Match[str]]] = []
        for idx, spec in enumerate(self.patterns):
            pattern = spec[0]
            if len(spec) > 2 and not tf.contains_any(spec[2]):
                continue
            seen_lines: set[int] = set()
            for m in pattern.finditer(haystack):
                line_no = tf.line_of(m.start())
                if line_no not in seen_lines:
                    seen_lines.add(line_no)
                    candidates.append((line_no, idx, m))
        candidates.sort(key=lambda c: (c[0], c[1]))

        findings: list[Finding] = []
        reported: set[int] = set()
        for line_no, idx, m in candidates:
            if line_no in reported:
                continue
            start = haystack.rfind("\n", 0, m.start()) + 1
            end = haystack.find("\n", m.start())
            end = len(haystack) if end < 0 else end
            if end > start and haystack[end - 1] == "\r":
                end -= 1
            line = haystack[start:end]
            match = Match(
                file=tf,
                line_no=line_no,
                line=line,
                start=max(0, m.start() - start),
                end=min(len(line), m.end() - start),
                text=m.group(0),
                message=self.patterns[idx][1],
                continues=m.end() > end,
            )
            verdict = self.refine(match)
            if verdict is None:
                continue
            severity, description = verdict
            reported.add(line_no)
            findings.append(
                ctx.finding(
                    self, file=tf.rel, line=line_no, evidence=line,
                    severity=severity, description=description,
                )
            )
        return findings
