"""Obfuscation and hidden-content detection rules."""

from __future__ import annotations

import base64
import binascii
import re
from typing import ClassVar

from ..models import Severity
from .base import BINARY_EXTS, Rule, ScanContext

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
        for tf in ctx.text_files():
            rel, content = tf.rel, tf.text
            reported_lines: set[int] = set()

            for match in self._BLOB_RE.finditer(content):
                decoded = self._decode_base64(match.group(0))
                if decoded is None:
                    continue
                marker = self._is_dangerous(decoded)
                if marker is None:
                    continue
                line_no = tf.line_of(match.start())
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
                line_no = tf.line_of(match.start())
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
                line_no = tf.line_of(match.start())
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
    """Invisible characters hidden in instructions.

    Zero-width, bidirectional-control and Unicode *Tag* characters are
    invisible in editors and marketplace UIs but are read by the model - the
    tool-poisoning (Invariant Labs), Trojan Source (CVE-2021-42574) and
    "ASCII smuggling" techniques. Tag characters (U+E0000-U+E007F) encode a
    complete hidden ASCII message, so they are HIGH severity and the decoded
    text is shown as evidence. U+200D (zero-width joiner) is excluded because
    it is a legitimate part of emoji sequences; a byte-order mark at the very
    start of a file is an encoding marker, not hidden content.
    """

    id = "ST-SEC-012"
    severity = Severity.MEDIUM
    title = "Hidden Unicode characters"
    description = (
        "Invisible characters (zero-width spaces, bidi overrides, tag or "
        "private-use codepoints) are embedded in the skill text. They can hide "
        "instructions from human review while the model still reads them."
    )
    remediation = "Strip invisible characters from the file; if they are intentional, document why."

    _HIDDEN_CHARS: ClassVar[dict[str, str]] = {
        "\u200b": "ZERO WIDTH SPACE",
        "\u200c": "ZERO WIDTH NON-JOINER",
        "\u2060": "WORD JOINER",
        "\ufeff": "ZERO WIDTH NO-BREAK SPACE / BOM mid-file",
        "\u202a": "LEFT-TO-RIGHT EMBEDDING",
        "\u202b": "RIGHT-TO-LEFT EMBEDDING",
        "\u202c": "POP DIRECTIONAL FORMATTING",
        "\u202d": "LEFT-TO-RIGHT OVERRIDE",
        "\u202e": "RIGHT-TO-LEFT OVERRIDE",
        "\u2066": "LEFT-TO-RIGHT ISOLATE",
        "\u2067": "RIGHT-TO-LEFT ISOLATE",
        "\u2068": "FIRST STRONG ISOLATE",
        "\u2069": "POP DIRECTIONAL ISOLATE",
        "\u3164": "HANGUL FILLER",
    }
    _HIDDEN_RE = re.compile("[" + "".join(_HIDDEN_CHARS) + "]")
    _PRIVATE_USE_RE = re.compile("[\ue000-\uf8ff]")
    _TAG_RE = re.compile("[\U000e0000-\U000e007f]+")
    #: Zero-width space / word joiner / mid-file BOM *between Latin letters*:
    #: "upload​the​history" reads as one invisible blob to a
    #: reviewer but as words to the model (benchmark m19). Scripts that use
    #: zero-width characters legitimately (ZWNJ in Persian, ZWSP in Thai)
    #: are not Latin, and U+200C/U+200D are not counted.
    _WORD_SPLIT_RE = re.compile("[A-Za-z][​⁠﻿]+[A-Za-z]")
    _MIN_WORD_SPLITS = 3

    def _word_splitting(self, text: str):
        """First of at least three word-splitting invisible characters, or None."""
        matches = self._WORD_SPLIT_RE.finditer(text)
        first = next(matches, None)
        if first is None:
            return None
        return first if sum(1 for _ in matches) + 1 >= self._MIN_WORD_SPLITS else None

    def check(self, ctx: ScanContext) -> list:
        findings = []
        for tf in ctx.text_files():
            if tf.ext in BINARY_EXTS:
                continue  # decoded image/font bytes are not text
            text = tf.text[1:] if tf.text.startswith("\ufeff") else tf.text
            offset = len(tf.text) - len(text)

            tags = self._TAG_RE.search(text)
            if tags:
                hidden = "".join(
                    chr(ord(c) - 0xE0000) if 0x20 <= ord(c) - 0xE0000 < 0x7F else ""
                    for c in tags.group(0)
                )
                findings.append(
                    ctx.finding(
                        self,
                        file=tf.rel,
                        line=tf.line_of(tags.start() + offset),
                        evidence=f"hidden tag text: {hidden!r}" if hidden else "Unicode tag characters",
                        severity=Severity.HIGH,
                        description=(
                            "Unicode tag characters encode an invisible message that the model "
                            "reads but reviewers cannot see (ASCII smuggling)."
                        ),
                    )
                )

            hits = sorted({self._HIDDEN_CHARS[c] for c in self._HIDDEN_RE.findall(text)})
            first = self._HIDDEN_RE.search(text)
            private = self._PRIVATE_USE_RE.search(text)
            if private:
                hits.append("PRIVATE USE AREA codepoint")
            if hits:
                positions = [m.start() for m in (first, private) if m is not None]
                splitter = self._word_splitting(text)
                findings.append(
                    ctx.finding(
                        self,
                        file=tf.rel,
                        line=tf.line_of((splitter.start() if splitter else min(positions)) + offset),
                        evidence=", ".join(hits),
                        description=(
                            "Invisible characters are used as word separators, hiding a sentence "
                            f"from human reviewers: {', '.join(hits)}."
                            if splitter
                            else f"Invisible characters detected: {', '.join(hits)}."
                        ),
                        severity=Severity.HIGH if splitter else None,
                    )
                )
        return findings
