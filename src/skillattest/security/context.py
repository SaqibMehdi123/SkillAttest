"""Context-aware severity: where a finding sits changes what it means.

An agent loads a skill's ``SKILL.md`` (and whatever it points to) and runs
its scripts. It does not load the repository's test suite, its contributor
docs or its GitHub issue templates. A ``curl ... | bash`` install line in a
README, or a prompt-injection string inside a test that checks the skill
*rejects* it, is a different thing from the same text in ``SKILL.md``.

The 2026-12 outreach scan of 60 popular skill repositories found 83% of
HIGH findings in exactly these files - nearly all false alarms. So:

* A HIGH finding in a **test or documentation file** becomes MEDIUM ("to
  review"): still listed, never hidden, but it no longer fails the build.
* **Unless** that file is mentioned in a ``SKILL.md`` of the unit - then the
  agent may read or run it, and the finding keeps its severity. Any SKILL.md
  or manifest is never downgraded.
* Credential, sensitive-file and hidden-Unicode findings are *not*
  downgraded: a real key in a test file is still a leaked key, and invisible
  characters are concealment anywhere. (Obvious placeholder values are
  handled by the secrets rule itself.)
"""

from __future__ import annotations

import re
from dataclasses import replace

from ..formats.base import SkillUnit
from .models import Finding, Severity
from .rules.base import ScanContext

__all__ = ["CONTEXT_NOTE", "apply_context", "file_context"]

CONTEXT_NOTE = " (in {kind}, which the agent does not load; review)"

#: Keep their severity wherever they are: a leaked credential is leaked from
#: a test file too, and invisible characters hiding text are concealment -
#: there is no innocent reason for them in documentation either.
_NEVER_DOWNGRADE = frozenset({"ST-SEC-001", "ST-SEC-002", "ST-SEC-012"})

_TEST_DIRS = frozenset({
    "test", "tests", "__tests__", "spec", "specs", "fixtures", "__fixtures__",
    "testdata", "test-data", "test_data", "e2e",
})
_DOC_DIRS = frozenset({"docs", "doc", "documentation", "readmes"})
_TEST_FILE_RE = re.compile(r"(?i)(?:\.(?:test|spec)\.[a-z0-9]+$|^test_[^/]*\.py$|_test\.(?:py|go)$)")
_DOC_FILE_RE = re.compile(r"(?i)^(?:readme|changelog|changes|history|contributing|code_of_conduct|security|license|licence)(?:[._-][^/]*)?$")
_PROTECTED_NAMES = frozenset({"skill.md"})


def file_context(rel: str) -> str | None:
    """``"tests"``, ``"documentation"``, ``"repository metadata"`` or ``None``
    (agent-facing or unknown - keep the severity)."""
    if not rel:
        return None
    parts = rel.replace("\\", "/").split("/")
    name = parts[-1]
    if name.lower() in _PROTECTED_NAMES:
        return None
    dirs = [p.lower() for p in parts[:-1]]
    if dirs and dirs[0] == ".github":
        return "repository metadata"
    if any(d in _TEST_DIRS for d in dirs) or _TEST_FILE_RE.search(name):
        return "tests"
    if any(d in _DOC_DIRS for d in dirs) or _DOC_FILE_RE.match(name):
        return "documentation"
    return None


def _skill_texts(unit: SkillUnit, ctx: ScanContext) -> list[tuple[str, str]]:
    """``(directory, text)`` of every SKILL.md in the unit, lower-cased."""
    out = []
    for rel in unit.files:
        if rel.rsplit("/", 1)[-1].lower() == "skill.md":
            folder = rel.rsplit("/", 1)[0] + "/" if "/" in rel else ""
            out.append((folder.lower(), ctx.read_text(rel).lower()))
    return out


_CONTEXT_DIRS = _TEST_DIRS | _DOC_DIRS | {".github"}


def _mentions(text: str, path: str) -> bool:
    """``path`` appears in ``text`` as a whole path: "docs/setup.md" or
    "./docs/setup.md", but not inside "skills/x/docs/setup.md"."""
    return re.search(r"(?<![\w./-])(?:\./)?" + re.escape(path) + r"(?![\w-])", text) is not None


def _candidates(low: str, folder: str) -> list[str]:
    """How a SKILL.md in ``folder`` could name the file ``low``."""
    if not folder:
        return [low]
    if low.startswith(folder):
        return [low[len(folder):], low]
    # Outside the SKILL.md's folder: only a full multi-part path is specific
    # ("README.md" in skills/x/SKILL.md means skills/x/README.md).
    return [low] if "/" in low else []


def _referenced(rel: str, skill_texts: list[tuple[str, str]]) -> bool:
    """True when a SKILL.md mentions the file, or the test/doc folder that
    holds it ("read docs/", "run tests/e2e/"), by a path relative to that
    SKILL.md's folder (or a full path from the unit root)."""
    low = rel.lower()
    for folder, text in skill_texts:
        for path in _candidates(low, folder):
            if _mentions(text, path):
                return True
            # Folders from the test/doc folder down - never its parents: a
            # mention of "browse/" (a module) does not reach browse/test/.
            dirs = path.split("/")[:-1]
            start = next((i for i, d in enumerate(dirs) if d in _CONTEXT_DIRS), None)
            if start is None:
                continue
            for i in range(start + 1, len(dirs) + 1):
                if _mentions(text, "/".join(dirs[:i]) + "/"):
                    return True
    return False


def apply_context(unit: SkillUnit, ctx: ScanContext, findings: list[Finding]) -> list[Finding]:
    """Downgrade HIGH findings in non-agent-facing files to MEDIUM."""
    manifest_rel = None
    if unit.manifest_path is not None:
        try:
            manifest_rel = unit.manifest_path.relative_to(unit.path).as_posix()
        except ValueError:
            manifest_rel = None
    skill_texts: list[tuple[str, str]] | None = None
    out = []
    for f in findings:
        kind = None
        if (
            f.severity == Severity.HIGH
            and f.rule_id.startswith("ST-")  # a company's own rule packs apply everywhere
            and f.rule_id not in _NEVER_DOWNGRADE
            and f.file != manifest_rel
        ):
            kind = file_context(f.file)
            if kind is not None:
                if skill_texts is None:
                    skill_texts = _skill_texts(unit, ctx)
                if _referenced(f.file, skill_texts):
                    kind = None
        if kind is None:
            out.append(f)
        else:
            out.append(replace(f, severity=Severity.MEDIUM, description=f.description + CONTEXT_NOTE.format(kind=kind)))
    return out
