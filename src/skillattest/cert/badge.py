"""Embeddable SVG badge rendering (shields.io-style, zero dependencies)."""

from __future__ import annotations

from xml.sax.saxutils import escape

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
_TEXT = "#ffffff"
_FONT = "Verdana,DejaVu Sans,Geneva,Arial,sans-serif"
_CHAR_WIDTH = 7.1  # 11px Verdana average
_PADDING = 10


def _segment(x: float, width: float, fill: str, text: str, font_weight: str = "bold") -> str:
    cx = x + width / 2
    return (
        f'<rect x="{x:.0f}" y="0" width="{width:.0f}" height="20" fill="{fill}"/>'
        f'<text x="{cx:.0f}" y="14" width="{width:.0f}" fill="{_TEXT}" '
        f'font-family="{_FONT}" font-size="11" font-weight="{font_weight}" '
        f'text-anchor="middle">{_esc(text)}</text>'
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
    if grade in _GRADE_COLORS:
        if grade == "F":
            value = "failed \u00b7 F"
        else:
            value = f"verified \u00b7 {grade}"
        color = _GRADE_COLORS[grade]
        if not signed:
            value = f"grade {grade} \u00b7 unsigned"
            color = _GRAY
    else:
        value = subtitle or "unverified"
        color = _GRAY
    if suppressed:
        value += f" \u00b7 sup:{suppressed}"

    label_width = round(len(_LABEL) * _CHAR_WIDTH + 2 * _PADDING)
    value_width = round(len(value) * _CHAR_WIDTH + 2 * _PADDING)
    total = label_width + value_width

    title = f"SkillAttest {value}"
    if cert_digest:
        title += f" - issuer key {cert_digest[:12]}"

    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{total}" height="20" '
        f'role="img" aria-label="{_esc(title)}">\n'
        f"  <title>{_esc(title)}</title>\n"
        f'  <linearGradient id="s" x2="0" y2="100%">'
        f'<stop offset="0" stop-color="#bbb" stop-opacity=".1"/>'
        f'<stop offset="1" stop-opacity=".1"/></linearGradient>\n'
        f'  <clipPath id="r"><rect width="{total}" height="20" rx="3" fill="#000"/></clipPath>\n'
        f'  <g clip-path="url(#r)">\n'
        f"    {_segment(0, label_width, _GRAY, _LABEL)}\n"
        f"    {_segment(label_width, value_width, color, value)}\n"
        f'    <rect width="{total}" height="20" fill="url(#s)"/>\n'
        f"  </g>\n"
        f"</svg>\n"
    )


def render_badge_from_certificate(envelope: dict) -> str:
    """Render the badge for a certificate envelope (or unsigned payload)."""
    payload = envelope.get("payload", envelope) if isinstance(envelope, dict) else {}
    signed = envelope.get("signature") is not None if isinstance(envelope, dict) else False
    grade = payload.get("grade") if isinstance(payload, dict) else None
    digest = ""
    suppressed = 0
    if isinstance(payload, dict):
        if payload.get("issuer", {}).get("key_fingerprint"):
            digest = str(payload["issuer"]["key_fingerprint"])
        suppressed = len(payload.get("policy", {}).get("suppressed_rules") or [])
    return render_badge(grade, signed=signed, cert_digest=digest, suppressed=suppressed)
