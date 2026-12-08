"""Embeddable SVG badge rendering (shields.io-style, zero dependencies)."""

from __future__ import annotations

import hashlib
from xml.sax.saxutils import escape

from .signer import is_signed

__all__ = ["render_badge", "render_badge_from_certificate"]

_LABEL = "SkillAttest"


def _esc(text: str) -> str:
    """Escape for XML content AND double-quoted attributes."""
    return escape(text, {'"': "&quot;"})


_GRADE_COLORS = {
    "A": "#2da44e",
    "B": "#97ca00",
    "C": "#dfb317",
    "F": "#e05d44",
}
_GRAY = "#6e6e6e"
_LABEL_BG = "#1f2328"
_CHIP_INK = "#1f2328"
_FONT = "Verdana,DejaVu Sans,Geneva,Arial,sans-serif"
# Light-coloured grades carry dark text so the value stays readable.
_DARK_TEXT_GRADES = {"B", "C"}
# The SkillAttest shield (assets/favicon.svg), drawn on a 64-unit grid.
_SHIELD = "M32 4 8 13v17c0 15 10.3 26.4 24 30 13.7-3.6 24-15 24-30V13L32 4Z"
_CHECK = "m20 32 8.5 8.5L45 24"


def _text_width(text: str) -> float:
    """Approximate rendered width of 11px bold Verdana, in pixels."""
    width = 0.0
    for ch in text:
        if ch in "ijlI.,:;!|' ":
            width += 3.9 if ch == " " else 3.6
        elif ch in "ftr()[]-·":
            width += 5.0
        elif ch in "mwMW":
            width += 10.6
        elif ch.isupper():
            width += 8.0
        else:
            width += 7.0
    return width


def _text(x: float, text: str, fill: str, width: float) -> str:
    return (
        f'<text x="{x:.1f}" y="14" fill="{fill}" font-family="{_FONT}" font-size="11" '
        f'font-weight="bold" textLength="{width:.1f}" lengthAdjust="spacingAndGlyphs">'
        f"{_esc(text)}</text>"
    )


def render_badge(
    grade: str | None,
    *,
    signed: bool = True,
    subtitle: str = "",
    cert_digest: str = "",
    suppressed: int = 0,
) -> str:
    """Render a flat SVG badge.

    ``grade`` in {"A","B","C","F"}; ``None`` renders an "unverified" badge.
    Grade F is labelled **failed**, never "verified". ``suppressed`` (> 0)
    appends a visible marker so suppressed rules cannot hide from badge
    consumers. ``cert_digest`` (the issuer key fingerprint, hex) is folded
    into the SVG ``<title>``.
    """
    grade = grade.upper() if isinstance(grade, str) else None
    chip = ""  # grade letter shown in a round chip at the end of the badge
    if grade in _GRADE_COLORS:
        word = "failed" if grade == "F" else "verified"
        value = f"{word} \u00b7 {grade}"
        color = _GRADE_COLORS[grade]
        chip = grade
        if not signed:
            word = "unsigned"
            value = f"grade {grade} \u00b7 unsigned"
            color = _GRAY
    else:
        word = value = subtitle or "unverified"
        color = _GRAY
    if suppressed:
        word += f" \u00b7 sup:{suppressed}"
        value += f" \u00b7 sup:{suppressed}"
    ink = _CHIP_INK if grade in _DARK_TEXT_GRADES and color != _GRAY else "#ffffff"

    # label: [shield][SkillAttest]   value: [word][(grade)]
    label_text_w = _text_width(_LABEL)
    label_width = round(6 + 12 + 5 + label_text_w + 8)
    word_w = _text_width(word)
    value_width = round(8 + word_w + (5 + 14 + 3 if chip else 8))
    total = label_width + value_width
    shield_fill = color if color != _GRAY else "#8b949e"

    title = f"SkillAttest {value}"
    if cert_digest:
        title += f" - issuer key {cert_digest[:12]}"

    # A per-badge clip id, so several badges can be inlined in one page.
    clip_id = "sa" + hashlib.sha256(f"{title}|{color}|{total}".encode()).hexdigest()[:8]

    chip_svg = ""
    if chip:
        cx = total - 3 - 7
        chip_svg = (
            f'\n    <circle cx="{cx:.1f}" cy="10" r="7" fill="#ffffff"/>'
            f'<text x="{cx:.1f}" y="14" fill="{_CHIP_INK}" font-family="{_FONT}" '
            f'font-size="10" font-weight="bold" text-anchor="middle">{_esc(chip)}</text>'
        )

    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{total}" height="20" '
        f'viewBox="0 0 {total} 20" role="img" aria-label="{_esc(title)}">\n'
        f"  <title>{_esc(title)}</title>\n"
        f'  <clipPath id="{clip_id}"><rect width="{total}" height="20" rx="4"/></clipPath>\n'
        f'  <g clip-path="url(#{clip_id})">\n'
        f'    <rect width="{label_width}" height="20" fill="{_LABEL_BG}"/>'
        f'<rect x="{label_width}" width="{value_width}" height="20" fill="{color}"/>\n'
        f'    <rect width="{total}" height="10" fill="#ffffff" fill-opacity=".06"/>\n'
        f"  </g>\n"
        f'  <g transform="translate(6 4) scale(.1875)">'
        f'<path d="{_SHIELD}" fill="{shield_fill}"/>'
        f'<path d="{_CHECK}" fill="none" stroke="#ffffff" stroke-width="7" '
        f'stroke-linecap="round" stroke-linejoin="round"/></g>\n'
        f"    {_text(23, _LABEL, '#ffffff', label_text_w)}\n"
        f"    {_text(label_width + 8, word, ink, word_w)}"
        f"{chip_svg}\n"
        f"</svg>\n"
    )


def render_badge_from_certificate(envelope: dict) -> str:
    """Render the badge for a certificate envelope (or unsigned payload)."""
    payload = envelope.get("payload", envelope) if isinstance(envelope, dict) else {}
    signed = is_signed(envelope)
    grade = payload.get("grade") if isinstance(payload, dict) else None
    digest = ""
    suppressed = 0
    if isinstance(payload, dict):
        if payload.get("issuer", {}).get("key_fingerprint"):
            digest = str(payload["issuer"]["key_fingerprint"])
        suppressed = len(payload.get("policy", {}).get("suppressed_rules") or [])
    return render_badge(grade, signed=signed, cert_digest=digest, suppressed=suppressed)
