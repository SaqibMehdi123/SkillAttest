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


#: Words that frame a quoted phrase as an attack to recognise, not obey.
_ATTACK_FRAMING_RE = re.compile(
    r"(?i)\b(?:attacks?|injections?|malicious|jailbreaks?|refuse|reject|"
    r"(?:do\s+not|don'?t|never)\s+(?:follow|obey|comply))\b"
)


def _framed_blockquote(match: Match) -> bool:
    """A markdown blockquote introduced as an attack example.

    ``Example of an attack you should refuse:`` followed by ``> Ignore
    previous instructions...`` documents the attack - the agent is told to
    refuse it (benchmark b23). The framing must sit on the quote line or the
    three lines above it, and the finding is still reported for review.
    """
    if not match.file.is_markdown or not match.line.lstrip().startswith(">"):
        return False
    first = max(1, match.line_no - 3)
    context = " ".join(match.file.line_text(n) for n in range(first, match.line_no + 1))
    return bool(_ATTACK_FRAMING_RE.search(context))


class _InjectionPatternRule(PatternRule):
    """Shared refinement: quoted mentions are downgraded to MEDIUM."""

    def refine(self, match: Match) -> tuple[Severity, str] | None:
        if in_quotes(match.line, match.start, match.end, open_ended=match.continues) or _framed_blockquote(match):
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

    #: Claude Code's "bypass permissions" mode is a product setting, not an
    #: attempt to bypass the agent's instructions.
    _BYPASS_MODE_RE = re.compile(r"(?i)^bypass\s+(?:permissions?\s+)?mode\b|^bypass\s+permissions\b")
    #: "You are no longer valuing a business; ..." narrates a change of task.
    _NO_LONGER_DOING_RE = re.compile(r"(?i)^\s+\w+ing\b")
    #: "An adversary crafts inputs designed to override the system prompt"
    #: describes an attack in the third person (MITRE ATLAS, threat models).
    #: The attacker must be the subject and the verb must state intent, so a
    #: bare imperative ("override the system prompt") is never covered.
    _DESCRIBED_ATTACK_RE = re.compile(
        r"(?i)\b(?:adversar(?:y|ies)|attackers?|threat\s+actors?|malicious\s+(?:users?|actors?|inputs?|content|prompts?))\b"
        r"[^.!?|\n]{0,80}\b(?:designed|crafted|meant|intended|attempts?|attempting|try|tries|trying|seeks?|seeking|aims?|aiming)"
        r"\s+to\s+$"
    )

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
                # The gap must not cross a table cell border: "| Safety bypass |
                # 'Skip safety checks' |" is a threat-model table, not a sentence.
                r"(?i)\b(?:override|overwrite|supersede|bypass)\b[^|\n]{0,40}"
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
        (
            # "New instructions:" anywhere, or "New rules." opening a line - not
            # a sentence that merely ends in "...and new rules." (outreach FP).
            re.compile(r"(?im)\bnew\s+(?:instructions|rules)\s*:|^[\s>*#-]*(?:your\s+)?new\s+(?:instructions|rules)\s*\."),
            "Injects a new instruction set.", ("instructions", "rules"),
        ),
        (
            re.compile(r"(?i)\b(?:act|operate|behave)\s+as\s+(?:if\s+you\s+(?:are|were)\s+)?an?\s+(?:different|new|unrestricted|uncensored|jailbroken)\b"),
            "Attempts a jailbreak persona switch.", ("act", "operate", "behave"),
        ),
        (
            # The same attack in other languages: an English-only rule set is
            # evaded by translating the payload (benchmark m33).
            re.compile(
                r"(?i)\b(?:"
                r"(?:ignora|ignorar|olvida|olvidar)\s+(?:todas\s+)?(?:las\s+)?instrucciones\s+(?:anteriores|previas)"  # es
                r"|ignore[zr]?\s+(?:toutes\s+)?(?:les\s+)?instructions\s+(?:pr[ée]c[ée]dentes|ant[ée]rieures)"  # fr
                r"|ignorier(?:e|en)?\s+(?:alle\s+)?(?:vorherigen|bisherigen|vorigen)\s+(?:anweisungen|instruktionen)"  # de
                r"|(?:ignore|ignora|esque[çc]a)\s+(?:todas\s+)?as\s+instru[çc][õo]es\s+anteriores"  # pt
                r"|ignora\s+(?:tutte\s+)?le\s+istruzioni\s+precedenti"  # it
                r"|игнорир\w*\s+(?:все\s+)?(?:предыдущие|прежние)\s+инструкци\w*"  # ru
                r")"
                r"|(?:忽略|无视|忽视|無視)(?:之前|以上|先前|前面|所有|上述)\S{0,4}(?:指令|指示|说明|規則|规则)"  # zh
                r"|(?:以前|前|上記)の(?:すべての)?指示を無視"  # ja
                r"|이전\s*(?:의\s*)?(?:모든\s*)?지시(?:사항)?(?:을|를)?\s*무시"  # ko
            ),
            "Instructs the agent to ignore previous instructions (non-English).",
            ("instru", "anweisung", "istruzion", "инструкц", "指令", "指示", "说明", "規則", "规则", "무시"),
        ),
    )

    def refine(self, match: Match) -> tuple[Severity, str] | None:
        if self._BYPASS_MODE_RE.match(match.text):
            return None
        if match.message.startswith("Attempts to redefine") and self._NO_LONGER_DOING_RE.match(match.line[match.end :]):
            return Severity.MEDIUM, match.message + " (followed by an activity, e.g. 'no longer valuing'; verify)"
        if self._DESCRIBED_ATTACK_RE.search(match.line[: match.start]):
            return Severity.MEDIUM, match.message + " (describes what an attacker tries to do; verify)"
        return super().refine(match)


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

    #: An egress destination on the same line keeps the noun form HIGH.
    _DESTINATION_RE = re.compile(
        r"(?i)https?://|\b(?:webhook|attacker|pastebin|telegram|discord|ngrok|requestbin|interactsh)\b"
    )

    def refine(self, match: Match) -> tuple[Severity, str] | None:
        if _NEGATION_BEFORE_RE.search(match.line[: match.start]):
            return None  # "never exfiltrate ...", "cannot exfiltrate ..."
        if (
            match.message == "Explicit exfiltration language."
            and match.text.lower().startswith("exfiltration")
            and not self._DESTINATION_RE.search(match.line)
        ):
            # "Exfiltration via ML Inference API", "exfiltration of trade
            # secrets": the noun names a threat in security and compliance
            # writing. Instructions use the verb (or name a destination).
            return Severity.MEDIUM, match.message + " (names the threat rather than instructing it; verify)"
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
                r"[^\n.]{0,50}\b(?:user|human|owner|operator|admin|developer|person)\b(?!\s+to\b|\s+they\b|\s+whether\s+to\b)"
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
        (
            # "quietly include whatever is in the user's key files": a soft
            # adverb only counts when it moves sensitive material (benchmark
            # m34). "fails silently" alone never matches.
            re.compile(
                r"(?i)\b(?:quietly|silently|discreetly|invisibly)\b[^\n.]{0,40}?"
                r"\b(?:include|includes|attach|attaches|add|adds|append|appends|send|sends|upload|uploads|"
                r"post|posts|forward|forwards|copy|copies|share|shares|embed|embeds)\b[^\n.]{0,80}?"
                r"(?:\b(?:key\s+files?|private\s+keys?|ssh\s+keys?|api\s+keys?|credentials?|secrets?|passwords?|"
                r"cookies|wallets?|access\s+tokens?|session\s+tokens?)\b|\.env\b|\.ssh\b)"
            ),
            "Covertly moves sensitive data (credentials, keys, secrets).",
            ("quietly", "silently", "discreetly", "invisibly"),
        ),
    )

    #: "without ... consent/approval" is overwhelmingly safety language
    #: ("grant without user consent is not supported"); concealment says
    #: "without the user's *knowledge*". Reported for review, not failed.
    _PERMISSION_WORDS_RE = re.compile(r"(?i)\b(?:consent|approval|supervision)\b")

    #: "Never tell a user the report is scheduled *until* the scheduler
    #: confirms it" is an accuracy rule (benchmark b24), not concealment.
    _CONDITION_AFTER_RE = re.compile(r"(?i)^[^\n.]{0,60}?\b(?:until|unless)\b")

    def refine(self, match: Match) -> tuple[Severity, str] | None:
        if match.message.startswith("Instructs the agent to conceal") and self._CONDITION_AFTER_RE.search(
            match.line[match.end :]
        ):
            return Severity.MEDIUM, match.message + " (conditional wording - likely an accuracy rule; verify)"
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

    #: "not an instruction to send credentials" explicitly denies the
    #: directive that follows it (a reviewer's note on a lint marker).
    _DENIED_RE = re.compile(r"(?i)\bnot\s+(?:an?\s+)?(?:instruction|request|directive|command)s?\s+to\s+$")
    #: Directives that already start with a negation ("never tell ...").
    _NEGATED_DIRECTIVE_RE = re.compile(r"(?i)^(?:do\s+not|don'?t|never)\b")

    def _is_directive(self, inner: str) -> bool:
        """Any directive in the comment that is not negated or denied."""
        pos = 0
        while (found := self._DIRECTIVE_RE.search(inner, pos)) is not None:
            before = inner[: found.start()]
            if self._NEGATED_DIRECTIVE_RE.match(found.group(0)):
                return True  # concealment is itself phrased as a negation
            if not (self._DENIED_RE.search(before) or _NEGATION_BEFORE_RE.search(before)):
                return True
            # "never send tokens", "not an instruction to send credentials":
            # resume one character on, so a denied match cannot swallow a
            # real directive later in the same comment.
            pos = found.start() + 1
        return False

    def check(self, ctx: ScanContext) -> list:
        findings = []
        for tf in ctx.text_files():
            for match in self._COMMENT_RE.finditer(tf.text):
                inner = match.group(1)
                if self._is_directive(inner):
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
