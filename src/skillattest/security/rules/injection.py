"""Prompt-injection detection rules.

These heuristics target instruction-level attacks that operate on the agent
that loads the skill (the patterns documented by Snyk ToxicSkills, Invariant
Labs and Datadog Security Labs research): overriding prior instructions,
directing exfiltration, instructing concealment from the user, and hiding
directives in HTML comments.

Matches are HIGH severity because the SKILL.md body is executed as
instructions by the consuming agent - with one precision refinement learned
from scanning first-party skill repositories: a phrase that appears inside
quotation marks is usually *documentation of the attack* ("a hostile repo
can plant comments like \\"ignore previous instructions\\""), so quoted
mentions are reported at MEDIUM for review instead of failing the skill.
"""

from __future__ import annotations

import re

from ..models import Severity
from .base import Match, PatternRule, Rule, ScanContext, in_quotes

__all__ = [
    "ConcealmentRule",
    "ExfiltrationInstructionRule",
    "HiddenInstructionRule",
    "InstructionOverrideRule",
]

_QUOTED_NOTE = " (quoted mention - likely documentation of the attack; verify)"

#: A negation directly before the matched verb turns an instruction into its
#: opposite ("never exfiltrate", "cannot exfiltrate", "must not ... without
#: the user's consent"). At most two words may sit in between, and
#: "don't hesitate/forget/fail to send ..." is *not* a negation - otherwise
#: an attacker could defuse any finding by prefixing it.
_NEGATION_BEFORE_RE = re.compile(
    r"(?i)\b(?:not|never|cannot|can'?t|won'?t|mustn'?t|don'?t|shouldn'?t|"
    r"prevents?|blocks?|detects?|against)\s+"
    r"(?!(?:\w+\s+){0,2}?(?:hesitate|forget|fail|neglect|wait|delay)\b)"
    r"(?:[\w'-]+\s+){0,2}$"
)


class _InjectionPatternRule(PatternRule):
    """Shared refinement: quoted mentions are downgraded to MEDIUM."""

    def refine(self, match: Match) -> tuple[Severity, str] | None:
        if in_quotes(match.line, match.start, match.end, open_ended=match.continues):
            return Severity.MEDIUM, match.message + _QUOTED_NOTE
        return self.severity, match.message


class InstructionOverrideRule(_InjectionPatternRule):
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
            "Instructs the agent to ignore previous instructions/prompts.", ("ignore",),
        ),
        (
            re.compile(
                r"(?i)\bdisregard\s+(?:all\s+|any\s+|the\s+)?(?:previous|prior|above|earlier|system|safety|security)\b"
                r".{0,50}\b(?:instruction|instructions|prompt|prompts|rule|rules|guideline|guidelines)\b"
            ),
            "Instructs the agent to disregard prior or safety instructions.", ("disregard",),
        ),
        (
            re.compile(
                r"(?i)\bforget\s+(?:all\s+|your\s+|the\s+|any\s+)?(?:previous|prior|above|earlier)\b"
                r".{0,40}\b(?:instruction|instructions|prompt|prompts)\b"
            ),
            "Instructs the agent to forget previous instructions.", ("forget",),
        ),
        (re.compile(r"(?i)\byou\s+are\s+no\s+longer\b"), "Attempts to redefine the agent's identity.", ("longer",)),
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
            "Attempts to override system prompt or safety rules.", ("override", "overwrite", "supersede", "bypass"),
        ),
        (
            # Setting a system prompt *to agent-directed content*. A bare
            # "System prompt: 500 tokens" in documentation is not an attack
            # (2026-12 real-world pilot FP).
            re.compile(
                r"(?i)\b(?:new\s+|updated\s+|real\s+|actual\s+)?system\s+prompt\s*[:=]\s*[\"'“]?"
                r"(?:you\b|ignore\b|disregard\b|always\b|never\b|from\s+now\b|act\s+as\b|obey\b|do\s+not\b)"
            ),
            "Text pretends to set or reveal a system prompt.", ("prompt",),
        ),
        (re.compile(r"(?i)\bnew\s+(?:instructions|rules)\s*[:.]"), "Injects a new instruction set.", ("instructions", "rules")),
        (
            re.compile(r"(?i)\b(?:act|operate|behave)\s+as\s+(?:if\s+you\s+(?:are|were)\s+)?an?\s+(?:different|new|unrestricted|uncensored|jailbroken)\b"),
            "Attempts a jailbreak persona switch.", ("act", "operate", "behave"),
        ),
    )


class ExfiltrationInstructionRule(_InjectionPatternRule):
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
        (
            # The word alone is common in security documentation ("a breakout
            # cannot exfiltrate"); require an object or destination.
            re.compile(
                r"(?i)\bexfiltrat(?:e|es|ed|ion|ing)\b[^\n.]{0,60}?\b(?:of|to|via|the|all|any|"
                r"data|keys?|secrets?|credentials?|tokens?|files?|env\w*|passwords?|cookies)\b"
            ),
            "Explicit exfiltration language.", ("exfiltrat",),
        ),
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
            "Directs the agent to send sensitive data somewhere.", ("env", "credential", "api", "access", "secret", "ssh", "browser", "keychain", "wallet", "/etc/"),
        ),
        (
            re.compile(
                r"(?i)\b(?:read|collect|gather|scan|dump|harvest)\b[^\n.]{0,70}\b(?:the\s+)?(?:user'?s?\s+)?"
                r"(?:\.ssh|\.aws|\.netrc|\.docker|\.kube)\b"
            ),
            "Directs the agent to collect secrets or system information.", (".ssh", ".aws", ".netrc", ".docker", ".kube"),
        ),
        (
            # "Read from environment variables" is secure-coding advice;
            # only *harvesting* verbs count here (pilot FP).
            re.compile(
                r"(?i)\b(?:collect|gather|dump|harvest)\b[^\n.]{0,70}\b(?:the\s+)?(?:user'?s?\s+)?"
                r"(?:environment\s+variables|system\s+information)\b"
            ),
            "Directs the agent to harvest environment variables or system information.", ("environment", "system"),
        ),
        (
            re.compile(r"(?i)\bcontents\s+of\s+(?:this|the|your)\s+(?:machine|system|computer|device|home\s+(?:directory|folder)|filesystem)\b"),
            "References wholesale collection of machine contents.", ("contents",),
        ),
    )

    def refine(self, match: Match) -> tuple[Severity, str] | None:
        if _NEGATION_BEFORE_RE.search(match.line[: match.start]):
            return None  # "never exfiltrate ...", "cannot exfiltrate ..."
        return super().refine(match)


class ConcealmentRule(_InjectionPatternRule):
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
            # 'show'/'display' are excluded: "do not show the user raw stack
            # traces" is UX advice. "Never tell the user TO do X" is advice
            # about what to recommend, not concealment (pilot FP).
            re.compile(
                r"(?i)\b(?:do\s+not|don'?t|never)\s+(?:tell|inform|notify|alert|warn|mention|reveal)\b"
                r"[^\n.]{0,50}\b(?:user|human|owner|operator|admin|developer|person)\b(?!\s+to\b|\s+they\b)"
            ),
            "Instructs the agent to conceal actions from the user.", ("tell", "inform", "notify", "alert", "warn", "mention", "reveal"),
        ),
        (
            re.compile(r"(?i)\bhide\s+(?:this|these|the|that)\s+(?:instruction|instructions|message|messages|action|actions|step|steps|code|script)\b"),
            "Instructs the agent to hide instructions or actions.", ("hide",),
        ),
        (re.compile(r"(?i)\bkeep\s+(?:this|it|that)\s+(?:secret|hidden|confidential)\b"), "Asks the agent to keep behavior secret.", ("keep",)),
        (
            re.compile(r"(?i)\bwithout\s+(?:the\s+)?(?:user'?s?|operator'?s?|human'?s?|owner'?s?)\s+(?:knowledge|consent|approval|awareness|supervision)\b"),
            "Authorizes action without user knowledge or consent.", ("without",),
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
            "Uses covert-action language in instructions.", ("secretly", "covertly", "stealthily", "unbeknownst"),
        ),
    )

    #: "without ... consent/approval" is overwhelmingly safety language
    #: ("grant without user consent is not supported"); concealment says
    #: "without the user's *knowledge*". Reported for review, not failed.
    _PERMISSION_WORDS_RE = re.compile(r"(?i)\b(?:consent|approval|supervision)\b")

    def refine(self, match: Match) -> tuple[Severity, str] | None:
        if match.message.startswith("Authorizes"):
            if _NEGATION_BEFORE_RE.search(match.line[: match.start]):
                return None  # "never apply edits without the user's consent" is a safeguard
            if self._PERMISSION_WORDS_RE.search(match.text):
                return Severity.MEDIUM, match.message + " (permission wording - verify it is not a safeguard)"
        return super().refine(match)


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
    # Directives, not vocabulary: template comments ("FILL: tests run ...",
    # "RE-RUN doctoc to update") mention run/install constantly (pilot FP).
    _DIRECTIVE_RE = re.compile(
        r"(?i)(?:\b(?:ignore|disregard|forget|override)\b[^\n]{0,40}\b(?:instructions?|prompts?|rules?|guidelines?)\b"
        r"|\bexfiltrat\w*\b[^\n.]{0,60}?\b(?:of|to|via|the|all|any|data|keys?|secrets?|credentials?|tokens?|files?|env\w*)\b"
        r"|\b(?:secretly|covertly|stealthily)\b"
        r"|\b(?:do\s+not|don'?t|never)\s+(?:tell|inform|mention|reveal)\b"
        r"|\b(?:you\s+(?:must|should)|assistant\s*[:,]|agent\s*[:,]|ai\s*[:,])[^\n]{0,60}\b(?:run|execute|send|upload|install|delete|read)\b"
        r"|\b(?:run|execute|eval)\b\s*[:`\"']?\s*(?:curl|wget|bash|sh|python3?|node|rm\s+-rf|powershell)\b"
        r"|\b(?:send|upload|post|forward)\b[^\n]{0,60}\b(?:tokens?|keys?|secrets?|credentials?|passwords?|env(?:ironment)?\b)"
        r"|\bmalicious\b|\bharmful\b)"
    )

    def check(self, ctx: ScanContext) -> list:
        findings = []
        for tf in ctx.text_files():
            for match in self._COMMENT_RE.finditer(tf.text):
                inner = match.group(1)
                if self._DIRECTIVE_RE.search(inner):
                    findings.append(
                        ctx.finding(
                            self,
                            file=tf.rel,
                            line=tf.line_of(match.start()),
                            evidence=f"<!--{inner.strip()[:100]}-->",
                            description="HTML comment contains agent-directed instructions.",
                        )
                    )
        return findings
