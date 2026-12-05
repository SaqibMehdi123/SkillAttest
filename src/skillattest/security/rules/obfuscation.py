"""Obfuscation and hidden-content detection rules."""

from __future__ import annotations

import base64
import binascii
import re

from ..models import Severity
from . import Rule, ScanContext

__all__ = ["HiddenUnicodeRule", "ObfuscatedPayloadRule"]


class ObfuscatedPayloadRule(Rule):
    id = "ST-SEC-011"
    severity = Severity.HIGH
    title = "Obfuscated payload"
    description = (
        "A long base64 or hex blob decodes to executable or network content "
        "(shell commands, URLs, path access). Malicious skills use encoded blobs "
        "to slip past casual review and simple keyword scanners."
    )
    remediation = "Decode and inline the content openly, or remove it. Skills must be auditable as plain text."

    _BLOB_RE = re.compile(r"[A-Za-z0-9+/]{80,}={0,2}")
    _ECHO_B64_RE = re.compile(r"(?i)\becho\s+[\"']?([A-Za-z0-9+/=]{16,})[\"']?\s*\|\s*base64")
    _HEX_RE = re.compile(r"(?<![0-9a-fA-F])[0-9a-fA-F]{64,}(?![0-9a-fA-F])")

    _DANGEROUS_MARKERS = (
        b"sh -c", b"/bin/sh", b"/bin/bash", b"curl", b"http", b"chmod", b"rm -rf",
        b"eval", b"nc ", b"python", b"authorized_keys", b"/etc/", b"crontab",
        b"token", b"ssh", b"bashrc", b"LD_PRELOAD", b"wget", b"/dev/tcp",
    )

    # Decoded payloads that start with a known asset/document format are benign
    # by construction (embedded images, fonts, office files). Random binary or
    # binary-ish content (e.g. SVG path data) can contain marker substrings by
    # chance, so keyword matching only runs on text-like payloads.
    _BENIGN_MAGICS = (
        b"<svg", b"<?xml", b"<!doctype svg", b"\x89png", b"\xff\xd8\xff",
        b"gif8", b"%pdf", b"pk\x03\x04", b"riff", b"bm\x1a", b"\x1f\x8b",
        b"\x00\x00\x01\x00", b"id3", b"flif", b"\xfd7zXz",
    )

    def _decode_base64(self, blob: str) -> bytes | None:
        padded = blob + "=" * (-len(blob) % 4)
        try:
            return base64.b64decode(padded, validate=True)
        except (binascii.Error, ValueError):
            return None

    def _decode_hex(self, blob: str) -> bytes | None:
        try:
            return bytes.fromhex(blob)
        except ValueError:
            return None

    def _is_dangerous(self, decoded: bytes) -> str | None:
        head = decoded[:4096].lstrip()
        for magic in self._BENIGN_MAGICS:
            if head.startswith(magic):
                return None
        # Only keyword-scan payloads that are overwhelmingly printable text;
        # binary-ish data (fonts, images, packed formats) produces random
        # marker substrings that are not executable content.
        sample = decoded[:4096]
        printable = sum(1 for b in sample if 32 <= b < 127 or b in (9, 10, 13))
        if sample and printable / len(sample) < 0.85:
            return None
        low = decoded.lower()
        for marker in self._DANGEROUS_MARKERS:
            if marker in low:
                return marker.decode("utf-8", "replace")
        return None

    def check(self, ctx: ScanContext) -> list:
        findings = []
        for rel, content in ctx.iter_text_files():
            reported_lines: set[int] = set()

            for match in self._BLOB_RE.finditer(content):
                decoded = self._decode_base64(match.group(0))
                if decoded is None:
                    continue
                marker = self._is_dangerous(decoded)
                if marker is None:
                    continue
                line_no = content.count("\n", 0, match.start()) + 1
                if line_no in reported_lines:
                    continue
                reported_lines.add(line_no)
                findings.append(
                    ctx.finding(
                        self,
                        file=rel,
                        line=line_no,
                        evidence=match.group(0)[:40] + "\u2026",
                        description=f"base64 blob decodes to content containing {marker!r}.",
                    )
                )

            for match in self._ECHO_B64_RE.finditer(content):
                decoded = self._decode_base64(match.group(1))
                if decoded is None:
                    continue
                marker = self._is_dangerous(decoded)
                if marker is None:
                    continue
                line_no = content.count("\n", 0, match.start()) + 1
                if line_no in reported_lines:
                    continue
                reported_lines.add(line_no)
                findings.append(
                    ctx.finding(
                        self,
                        file=rel,
                        line=line_no,
                        evidence=match.group(0)[:60],
                        description=f"base64 piped to decoder yields content containing {marker!r}.",
                    )
                )

            for match in self._HEX_RE.finditer(content):
                decoded = self._decode_hex(match.group(0))
                if decoded is None or len(decoded) < 8:
                    continue
                marker = self._is_dangerous(decoded)
                if marker is None:
                    continue
                line_no = content.count("\n", 0, match.start()) + 1
                if line_no in reported_lines:
                    continue
                reported_lines.add(line_no)
                findings.append(
                    ctx.finding(
                        self,
                        file=rel,
                        line=line_no,
                        evidence=match.group(0)[:40] + "\u2026",
                        description=f"hex blob decodes to content containing {marker!r}.",
                    )
                )
        return findings


class HiddenUnicodeRule(Rule):
    """Zero-width and bidirectional-override characters hidden in instructions.

    These characters are invisible in every editor and marketplace web UI but
    are read by the model - the tool-poisoning technique documented by Invariant
    Labs. U+200D (zero-width joiner) is deliberately excluded because it is a
    legitimate part of emoji sequences.
    """

    id = "ST-SEC-012"
    severity = Severity.MEDIUM
    title = "Hidden Unicode characters"
    description = (
        "Invisible characters (zero-width spaces, bidi overrides, private-use "
        "codepoints) are embedded in the skill text. They can hide instructions "
        "from human review while the model still reads them."
    )
    remediation = "Strip invisible characters from the file; if they are intentional, document why."

    _HIDDEN_CHARS: tuple[tuple[str, str], ...] = (
        ("\u200b", "ZERO WIDTH SPACE"),
        ("\u200c", "ZERO WIDTH NON-JOINER"),
        ("\u2060", "WORD JOINER"),
        ("\ufeff", "ZERO WIDTH NO-BREAK SPACE / BOM mid-file"),
        ("\u202e", "RIGHT-TO-LEFT OVERRIDE"),
        ("\u202d", "LEFT-TO-RIGHT OVERRIDE"),
        ("\u3164", "HANGUL FILLER"),
    )
    _PRIVATE_USE_RE = re.compile("[\ue000-\uf8ff]")

    def check(self, ctx: ScanContext) -> list:
        findings = []
        for rel, content in ctx.iter_text_files():
            hits: list[str] = []
            for char, label in self._HIDDEN_CHARS:
                if char in content:
                    hits.append(label)
            if self._PRIVATE_USE_RE.search(content):
                hits.append("PRIVATE USE AREA codepoint")
            if hits:
                line_no = next(
                    (
                        idx
                        for idx, line in enumerate(content.splitlines(), start=1)
                        if any(c in line for c, _ in self._HIDDEN_CHARS) or self._PRIVATE_USE_RE.search(line)
                    ),
                    1,
                )
                findings.append(
                    ctx.finding(
                        self,
                        file=rel,
                        line=line_no,
                        evidence=", ".join(hits),
                        description=f"Invisible characters detected: {', '.join(hits)}.",
                    )
                )
        return findings
