"""Manifest-quality, structure and hygiene rules."""

from __future__ import annotations

import re

from ...formats.base import SKILL_NAME_RE
from ...formats.frontmatter import as_list, parse_frontmatter
from ...fsutil import is_within
from ..models import Severity
from .base import ARCHIVE_EXTS, EXECUTABLE_EXTS, Rule, ScanContext, file_ext

__all__ = [
    "BroadToolAccessRule",
    "DescriptionQualityRule",
    "ManifestValidityRule",
    "OversizedSkillRule",
    "SymlinkEscapeRule",
    "UnexpectedBinaryRule",
]

_SKILL_FORMATS = frozenset({"agent-skills", "vercel-skills"})


class ManifestValidityRule(Rule):
    id = "ST-SEC-015"
    severity = Severity.MEDIUM
    title = "Invalid or incomplete skill manifest"
    description = (
        "The SKILL.md frontmatter is missing, malformed, or missing required "
        "fields. Per the Agent Skills specification, ``name`` and ``description`` "
        "are required, and ``name`` must match the folder name in lowercase "
        "letters, digits and hyphens. Broken manifests break discovery and "
        "routing in every consuming agent."
    )
    remediation = "Add YAML frontmatter with a valid name and description matching the folder name."

    def check(self, ctx: ScanContext) -> list:
        if ctx.unit.format_id not in _SKILL_FORMATS:
            return []
        findings = []
        fields, has_fm = ctx.frontmatter()
        if not has_fm:
            findings.append(
                ctx.finding(self, file="SKILL.md", evidence="no frontmatter block", description="SKILL.md has no YAML frontmatter.")
            )
            return findings
        name = fields.get("name", "")
        if not name:
            findings.append(ctx.finding(self, file="SKILL.md", evidence="name field missing", description="Required 'name' field is missing."))
        else:
            if not re.fullmatch(SKILL_NAME_RE, name):
                findings.append(
                    ctx.finding(
                        self,
                        file="SKILL.md",
                        evidence=f"name: {name}",
                        description="Skill name must be lowercase letters, digits and hyphens (spec requirement).",
                    )
                )
            if name != ctx.unit.path.name:
                findings.append(
                    ctx.finding(
                        self,
                        file="SKILL.md",
                        evidence=f"name: {name} (folder: {ctx.unit.path.name})",
                        description="Skill name must match its parent folder name (spec requirement).",
                    )
                )
        if not fields.get("description"):
            findings.append(ctx.finding(self, file="SKILL.md", evidence="description field missing", description="Required 'description' field is missing."))
        return findings


class DescriptionQualityRule(Rule):
    id = "ST-SEC-016"
    severity = Severity.LOW
    title = "Description quality issue"
    description = (
        "The description is what agents use to decide whether to activate a "
        "skill (progressive disclosure). Descriptions that are too short to "
        "route on, or too long for the context window, degrade reliability."
    )
    remediation = "Describe what the skill does and when to use it in 50-500 characters."

    def check(self, ctx: ScanContext) -> list:
        if ctx.unit.format_id not in _SKILL_FORMATS:
            return []
        findings = []
        fields, has_fm = ctx.frontmatter()
        if not has_fm:
            return findings
        description = fields.get("description", "")
        if description and len(description) > 1024:
            findings.append(
                ctx.finding(
                    self,
                    file="SKILL.md",
                    evidence=f"{len(description)} characters",
                    description="Description exceeds 1024 characters; trim it so discovery stays cheap.",
                )
            )
        elif description and len(description) < 15:
            findings.append(
                ctx.finding(
                    self,
                    file="SKILL.md",
                    evidence=description,
                    description="Description is very short; agents may fail to trigger the skill reliably.",
                )
            )
        body = ctx.read_text("SKILL.md")
        if body:
            fm = parse_frontmatter(body)
            instruction_body = fm.body if fm.has_frontmatter else body
            stripped = instruction_body.strip()
            if 0 < len(stripped) < 60:
                findings.append(
                    ctx.finding(
                        self,
                        file="SKILL.md",
                        evidence=f"{len(stripped)} characters of instructions",
                        description="Instruction body is nearly empty; the skill does not tell the agent what to do.",
                    )
                )
        return findings


class SymlinkEscapeRule(Rule):
    id = "ST-SEC-017"
    severity = Severity.MEDIUM
    title = "Symlink points outside the skill"
    description = (
        "A symlink inside the skill resolves to a path outside the skill folder, "
        "pulling foreign content into the package (or breaking entirely on other "
        "machines)."
    )
    remediation = "Vendor the file into the skill or remove the symlink."

    def check(self, ctx: ScanContext) -> list:
        findings = []
        root = ctx.unit.path.resolve()
        for rel in ctx.unit.symlinks:
            try:
                target = (root / rel).resolve()
            except OSError:
                continue
            if not is_within(target, root):  # component-wise: /a/foo is not inside /a/fo
                findings.append(
                    ctx.finding(
                        self,
                        file=rel,
                        evidence=f"-> {target}",
                        description="Symlink escapes the skill directory.",
                    )
                )
        return findings


class UnexpectedBinaryRule(Rule):
    id = "ST-SEC-018"
    severity = Severity.LOW
    title = "Unexpected binary or archive content"
    description = (
        "The skill ships an executable, library or archive. Binaries cannot be "
        "audited by reading them and enlarge the attack surface of the supply "
        "chain."
    )
    remediation = "Replace the binary with auditable script code, or document the binary's provenance and checksum."

    def check(self, ctx: ScanContext) -> list:
        findings = []
        for rel in ctx.unit.files:
            ext = file_ext(rel)
            low = rel.lower()
            if ext in EXECUTABLE_EXTS:
                kind = "executable/library"
            elif ext in ARCHIVE_EXTS or low.endswith((".tar.gz", ".tar.bz2")):
                kind = "archive"
            else:
                continue
            findings.append(
                ctx.finding(self, file=rel, evidence=f"{kind} file ({ctx.size(rel)} bytes)", description=f"{rel} is a {kind} bundled into the skill.")
            )
        return findings


class OversizedSkillRule(Rule):
    id = "ST-SEC-019"
    severity = Severity.INFO
    title = "Oversized skill"
    description = (
        "The skill contains many files or a large total payload. Large skills "
        "slow agent context loading and rarely justify their size."
    )
    remediation = "Move bulky references to progressive-disclosure files or trim unused assets."

    _MAX_FILES = 200
    _MAX_TOTAL_BYTES = 10 * 1024 * 1024

    def check(self, ctx: ScanContext) -> list:
        findings = []
        if ctx.unit.file_count > self._MAX_FILES:
            findings.append(
                ctx.finding(
                    self,
                    evidence=f"{ctx.unit.file_count} files",
                    description=f"Skill bundles {ctx.unit.file_count} files (threshold {self._MAX_FILES}).",
                )
            )
        total = sum(ctx.size(rel) for rel in ctx.unit.files)
        if total > self._MAX_TOTAL_BYTES:
            findings.append(
                ctx.finding(
                    self,
                    evidence=f"{total / 1024 / 1024:.1f} MiB",
                    description=f"Skill totals {total / 1024 / 1024:.1f} MiB (threshold 10 MiB).",
                )
            )
        return findings


class BroadToolAccessRule(Rule):
    id = "ST-SEC-023"
    severity = Severity.INFO
    title = "Broad tool access requested"
    description = (
        "The manifest requests specific tool access (allowed-tools). Not a "
        "vulnerability, but reviewers should check the request matches what the "
        "skill's instructions actually do."
    )
    remediation = "Request the narrowest tool set that implements the skill."

    def check(self, ctx: ScanContext) -> list:
        if ctx.unit.format_id not in _SKILL_FORMATS:
            return []
        fields, has_fm = ctx.frontmatter()
        if not has_fm:
            return []
        tools = fields.get("allowed-tools", "")
        if not tools:
            return []
        tool_list = as_list(tools)
        return [
            ctx.finding(
                self,
                file="SKILL.md",
                evidence="allowed-tools: " + (", ".join(tool_list) if tool_list else tools),
                description=f"Skill requests tools: {', '.join(tool_list) if tool_list else tools}.",
            )
        ]
