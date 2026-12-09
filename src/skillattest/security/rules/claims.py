"""Behaviour that contradicts what the skill says about itself.

A skill that promises "works fully offline" or "never modifies your files"
while its scripts call the network or delete files is either careless or
deceptive, and users install it on the strength of that promise. Malicious
skills commonly describe a harmless purpose and hide the rest (the Liatrio
and Snyk 2026 studies list "behaviour that contradicts the stated purpose"
as a key signal static patterns miss).

The rule compares explicit promises in the description and ``SKILL.md``
with the capability label (:mod:`..capabilities`). It needs both an explicit
promise and concrete evidence in a shipped script or command block, so a
skill that makes no promise is never reported.
"""

from __future__ import annotations

import re

from ..models import Severity
from .base import Rule, ScanContext

__all__ = ["BehaviourMismatchRule"]

_NEGATION_RE = re.compile(r"(?i)(?:\bnot\b|n't\b|\bnever\b|\bcannot\b|\bwithout\b|\brequires?\b)[^.\n]{0,25}$")

_OFFLINE_CLAIMS = re.compile(
    r"(?i)\b(?:works?|runs?|operates?)\s+(?:fully\s+|completely\s+|entirely\s+|100%\s+)?offline\b|"
    # "fully offline", not "runs locally": a local tool may still download
    # models or call APIs, so "local" alone is no promise about the network.
    r"\b(?:fully|completely|entirely|100%)\s+offline\b|"
    r"\bno\s+(?:network|internet)\s+(?:access|connection|calls?|requests?)\b|"
    r"\bnever\s+(?:sends?|uploads?|transmits?|shares?)\s+(?:any\s+|your\s+)?(?:data|files|code|information|content)\b|"
    r"\b(?:does\s+not|doesn't|do\s+not|don't)\s+(?:send|upload|transmit|share)\s+(?:any\s+|your\s+)?(?:data|files|code|information|content)\b|"
    r"\b(?:no|zero)\s+data\s+(?:ever\s+)?leaves\s+(?:your|the)\s+(?:machine|computer|device|system)\b"
)
_READONLY_CLAIMS = re.compile(
    r"(?i)\b(?:this\s+skill|the\s+skill|it)\s+(?:is|stays|remains)\s+(?:strictly\s+|fully\s+|completely\s+)?read[- ]only\b|"
    r"\bnever\s+(?:modif(?:y|ies)|writes?|changes?|deletes?|touch(?:es)?)\s+(?:any\s+|your\s+)?files\b|"
    r"\b(?:does\s+not|doesn't|do\s+not|don't|will\s+not|won't)\s+(?:modify|write|change|delete|touch)\s+(?:any\s+|your\s+)?files\b|"
    r"\bno\s+files\s+are\s+(?:ever\s+)?(?:modified|written|changed|deleted)\b"
)
_SELF_NEGATING_CLAIMS = ("never", "does not", "doesn't", "do not", "don't", "will not", "won't", "no ", "zero")


def _claim(text: str, pattern: re.Pattern) -> str | None:
    """The first promise in ``text`` that is not itself negated."""
    for m in pattern.finditer(text):
        phrase = m.group(0)
        # "never sends data" is the promise; "does not work offline" is not.
        if not phrase.lower().startswith(_SELF_NEGATING_CLAIMS):
            if _NEGATION_RE.search(text[max(0, m.start() - 40) : m.start()]):
                continue
        return " ".join(phrase.split())
    return None


def _files(files: list[str], one: str, many: str) -> str:
    """``"a.py uses"`` / ``"a.py, b.py use"``."""
    return f"{', '.join(files)} {many if len(files) > 1 else one}"


class BehaviourMismatchRule(Rule):
    id = "ST-SEC-028"
    severity = Severity.MEDIUM
    title = "Behaviour contradicts the description"
    description = (
        "The skill promises something about itself (offline, read-only) that its "
        "own scripts or commands contradict. Users install skills on the strength "
        "of such promises."
    )
    remediation = "Make the description accurate, or remove the behaviour that contradicts it."

    def check(self, ctx: ScanContext) -> list:
        from ..capabilities import detect_capabilities  # local: avoids an import cycle

        texts = []
        fields, _ = ctx.frontmatter()
        if fields.get("description"):
            texts.append(str(fields["description"]))
        manifest = ctx.unit.manifest_path
        if manifest is not None and manifest.name == "SKILL.md":
            texts.append(ctx.read_text("SKILL.md"))
        elif ctx.unit.description:
            texts.append(ctx.unit.description)
        text = "\n".join(texts)
        if not text:
            return []
        caps = {c.id: c for c in detect_capabilities(ctx)}
        findings = []
        offline = _claim(text, _OFFLINE_CLAIMS)
        evidence = [f for f in caps["network"].files if f != "SKILL.md"] if "network" in caps else []
        if offline and evidence:
            findings.append(ctx.finding(
                self, file=evidence[0], evidence=f'claims "{offline}"',
                description=f'The skill says "{offline}", but {_files(evidence, "uses", "use")} the network.',
            ))
        readonly = _claim(text, _READONLY_CLAIMS)
        evidence = [f for f in caps["file_write"].files if f != "SKILL.md"] if "file_write" in caps else []
        if readonly and evidence:
            findings.append(ctx.finding(
                self, file=evidence[0], evidence=f'claims "{readonly}"',
                description=f'The skill says "{readonly}", but {_files(evidence, "writes or deletes", "write or delete")} files.',
            ))
        return findings
