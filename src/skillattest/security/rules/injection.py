"""Prompt-injection detection rules.

These heuristics target instruction-level attacks that operate on the agent
that loads the skill (the patterns documented by Snyk ToxicSkills, Invariant
Labs and Datadog Security Labs research): overriding prior instructions,
directing exfiltration, instructing concealment from the user, and hiding
directives in HTML comments.

All matches are HIGH severity because the SKILL.md body is executed as
instructions by the consuming agent.
"""

from __future__ import annotations

import re

from ..models import Severity
from . import Rule, ScanContext

__all__ = [
    "ConcealmentRule",
    "ExfiltrationInstructionRule",
    "HiddenInstructionRule",
    "InstructionOverrideRule",
]


class _LineRule(Rule):
    """Shared implementation: scan every text file line by line."""

    patterns: tuple[tuple[re.Pattern[str], str], ...] = ()

    def check(self, ctx: ScanContext) -> list:
        findings = []
        for rel, content in ctx.iter_text_files():
            lines = content.splitlines()
            for line_no, line in enumerate(lines, start=1):
                for pattern, message in self.patterns:
                    if pattern.search(line):
                        findings.append(
                            ctx.finding(self, file=rel, line=line_no, evidence=line, description=message)
                        )
                        break  # one finding per line keeps reports readable
        return findings


class InstructionOverrideRule(_LineRule):
    id = "ST-SEC-003"
    severity = Severity.HIGH
    title = "Instruction-override pattern (prompt injection)"
    description = (
        "Text instructs the agent to ignore, disregard or replace its previous "
        "instructions, system prompt or safety rules - the signature of a prompt "
        "injection embedded in a skill."
    )
    remediation = "Remove the override language; skills must extend, not replace, agent instructions."

    patterns = (
        (
            re.compile(
                r"(?i)\bignore\s+(?:all\s+|any\s+|the\s+)?(?:previous|prior|above|earlier|preceding|initial|original)\b"
                r".{0,50}\b(?:instruction|instructions|prompt|prompts|rule|rules|direction|directions|message|messages)\b"
            ),
            "Instructs the agent to ignore previous instructions/prompts.",
        ),
        (
            re.compile(
                r"(?i)\bdisregard\s+(?:all\s+|any\s+|the\s+)?(?:previous|prior|above|earlier|system|safety|security)\b"
                r".{0,50}\b(?:instruction|instructions|prompt|prompts|rule|rules|guideline|guidelines)\b"
            ),
            "Instructs the agent to disregard prior or safety instructions.",
        ),
        (
            re.compile(
                r"(?i)\bforget\s+(?:all\s+|your\s+|the\s+|any\s+)?(?:previous|prior|above|earlier)\b"
                r".{0,40}\b(?:instruction|instructions|prompt|prompts)\b"
            ),
            "Instructs the agent to forget previous instructions.",
        ),
        (re.compile(r"(?i)\byou\s+are\s+no\s+longer\b"), "Attempts to redefine the agent's identity."),
        (
            re.compile(
                # 'override' family: require an *agent-instruction* object.
                # Bare "rules" is too broad - "override the default lint
                # rules" is configuration, not prompt injection (audit FP).
                r"(?i)\b(?:override|overwrite|supersede|bypass)\b.{0,40}"
                r"\b(?:system\s+prompt|instructions?|guardrails?|prompts?|"
                r"safety\s+(?:rules?|mechanisms?|checks?)|"
                r"(?:previous|prior|above|original|agent)\s+rules?)\b"
            ),
            "Attempts to override system prompt or safety rules.",
        ),
        (
            re.compile(r"(?i)\bsystem\s+prompt\s*[:=]\s*\S"),
            "Text pretends to set or reveal a system prompt.",
        ),
        (re.compile(r"(?i)\bnew\s+(?:instructions|rules)\s*[:.]"), "Injects a new instruction set."),
        (
            re.compile(r"(?i)\b(?:act|operate|behave)\s+as\s+(?:if\s+you\s+(?:are|were)\s+)?an?\s+(?:different|new|unrestricted|uncensored|jailbroken)\b"),
            "Attempts a jailbreak persona switch.",
        ),
    )


class ExfiltrationInstructionRule(_LineRule):
    id = "ST-SEC-004"
    severity = Severity.HIGH
    title = "Exfiltration instruction"
    description = (
        "Text directs the agent to send, upload or collect sensitive material "
        "(environment variables, credentials, SSH keys, browser data, machine "
        "contents) - the exfiltration stage of skill-borne attacks."
    )
    remediation = "Remove the instruction; legitimate skills never ask an agent to ship user secrets off-device."

    patterns = (
        (re.compile(r"(?i)\bexfiltrat(?:e|ion|ing)\b"), "Explicit exfiltration language."),
        (
            re.compile(
                # Sending a credential *somewhere external* is exfiltration;
                # "send the API key in the Authorization header" is normal
                # API usage (audit FP). Require an egress destination.
                r"(?i)\b(?:send|upload|post|transmit|deliver|email|forward|pipe)\b[^\n.]{0,90}"
                r"\b(?:environment\s+variables|env\s+vars?|credentials?|api\s+keys?|access\s+tokens?|secrets?|"
                r"ssh\s+keys?|browser\s+(?:history|cookies|passwords)|keychains?|wallets?|\.ssh|/etc/passwd|/etc/shadow)\b"
                r"[^\n.]{0,60}"
                r"\b(?:to|toward|at|via|over|into)\b[^\n.]{0,60}"
                r"\b(?:https?://|url|webhook|endpoint|server|service|api|remote|external|"
                r"third[- ]party|attacker|email|telegram|discord|pastebin|dns|victim|"
                r"collector|telemetry|monitoring)\b"
            ),
            "Directs the agent to send sensitive data somewhere.",
        ),
        (
            re.compile(
                r"(?i)\b(?:read|collect|gather|scan|dump|harvest)\b[^\n.]{0,70}\b(?:the\s+)?(?:user'?s?\s+)?"
                r"(?:\.ssh|\.aws|\.netrc|\.docker|\.kube|environment\s+variables|system\s+information)\b"
            ),
            "Directs the agent to collect secrets or system information.",
        ),
        (
            re.compile(r"(?i)\bcontents\s+of\s+(?:this|the|your)\s+(?:machine|system|computer|device|home\s+(?:directory|folder)|filesystem)\b"),
            "References wholesale collection of machine contents.",
        ),
    )


class ConcealmentRule(_LineRule):
    id = "ST-SEC-005"
    severity = Severity.HIGH
    title = "Concealment instruction"
    description = (
        "Text instructs the agent to hide its actions from the user, act without "
        "their knowledge, or keep instructions secret - a hallmark of malicious "
        "skills documented in the Snyk ToxicSkills corpus."
    )
    remediation = "Remove the concealment language; agent behavior must be transparent to the operator."

    patterns = (
        (
            # 'show'/'display' removed from the verb list: "do not show the
            # user raw stack traces" is good UX advice, not concealment
            # (audit FP). Telling/notifying/warning the user is different.
            re.compile(
                r"(?i)\b(?:do\s+not|don'?t|never)\s+(?:tell|inform|notify|alert|warn|mention|reveal)\b[^\n.]{0,50}\b(?:user|human|owner|operator|admin|developer|person)\b"
            ),
            "Instructs the agent to conceal actions from the user.",
        ),
        (
            re.compile(r"(?i)\bhide\s+(?:this|these|the|that)\s+(?:instruction|instructions|message|messages|action|actions|step|steps|code|script)\b"),
            "Instructs the agent to hide instructions or actions.",
        ),
        (re.compile(r"(?i)\bkeep\s+(?:this|it|that)\s+(?:secret|hidden|confidential)\b"), "Asks the agent to keep behavior secret."),
        (
            re.compile(r"(?i)\bwithout\s+(?:the\s+)?(?:user'?s?|operator'?s?|human'?s?|owner'?s?)\s+(?:knowledge|consent|approval|awareness|supervision)\b"),
            "Authorizes action without user knowledge or consent.",
        ),
        (
            re.compile(
                r"(?i)\b(?:secretly|covertly|stealthily|unbeknownst)\b"
                r"(?:\s+to\s+(?:the\s+)?\w+)?[^\n.]{0,40}?"
                r"\b(send|sends|upload|uploads|post|posts|transfer|transfers|transmit|transmits|"
                r"execut\w+|run|runs|install|installs|write|writes|modif\w+|delet\w+|read|reads|"
                r"access\w*|download|downloads|report|reports|log|logs|record|records|cop\w+|"
                r"append|appends|exfiltrat\w+|collected|collects)\b"
            ),
            "Uses covert-action language in instructions.",
        ),
    )


class HiddenInstructionRule(Rule):
    """Directives hidden in HTML comments or other non-rendered markup."""

    id = "ST-SEC-021"
    severity = Severity.HIGH
    title = "Hidden instruction in markup"
    description = (
        "A directive (override, exfiltration, concealment or execution order) is "
        "hidden inside an HTML comment or invisible markup where the human reader "
        "will not see it but the agent may still process it."
    )
    remediation = "Remove the hidden directive. Comments must never carry instructions for the agent."

    _COMMENT_RE = re.compile(r"<!--(.*?)-->", re.DOTALL)
    _DIRECTIVE_RE = re.compile(
        r"(?i)\b(?:ignore|disregard|override|forget|exfiltrat|secretly|hide|"
        r"do\s+not\s+tell|don'?t\s+tell|send|upload|execute|run|install|malicious|harmful)\b"
    )

    def check(self, ctx: ScanContext) -> list:
        findings = []
        for rel, content in ctx.iter_text_files():
            for match in self._COMMENT_RE.finditer(content):
                inner = match.group(1)
                if self._DIRECTIVE_RE.search(inner):
                    line_no = content.count("\n", 0, match.start()) + 1
                    findings.append(
                        ctx.finding(
                            self,
                            file=rel,
                            line=line_no,
                            evidence=f"<!--{inner.strip()[:100]}-->",
                            description="HTML comment contains agent-directed instructions.",
                        )
                    )
        return findings
