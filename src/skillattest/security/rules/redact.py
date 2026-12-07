"""Central secret redaction for every piece of evidence SkillAttest emits.

A line in a skill can match several rules at once - for example a
``curl ...?t=ghp_xxx | sh`` line matches both the exposed-credential rule
and the remote-code-execution rule. Redacting inside a single rule is not
enough: the *other* rule would quote the secret in full. All evidence
therefore passes through :func:`redact` at the single choke point
(:func:`skillattest.security.rules.sanitize_evidence`), so a detected
secret is masked no matter which rule produced the finding.
"""

from __future__ import annotations

import re
from typing import NamedTuple

__all__ = [
    "COMPILED_SECRET_PATTERNS",
    "GENERIC_ASSIGNMENT_RE",
    "SECRET_KEY_NAME_RE",
    "SECRET_PATTERNS",
    "looks_like_placeholder",
    "mask",
    "redact",
]

#: (label, regex, remediation hint) for every secret shape we know.
SECRET_PATTERNS: list[tuple[str, str, str]] = [
    ("AWS access key ID", r"\bAKIA[0-9A-Z]{16}\b", "rotate the key and move it to environment configuration"),
    ("GitHub token", r"\bgh[pousr]_[A-Za-z0-9]{36,255}\b", "revoke the token and load it from the environment"),
    (
        "GitHub fine-grained token",
        r"\bgithub_pat_[A-Za-z0-9_]{60,90}\b",
        "revoke the fine-grained token and load it from the environment",
    ),
    ("OpenAI or Anthropic API key", r"\bsk-(?:ant-api03-|proj-)?[A-Za-z0-9_\-]{20,}\b", "rotate the API key"),
    ("Google API key", r"\bAIza[0-9A-Za-z_\-]{35}\b", "remove the key and restrict it in the cloud console"),
    ("Slack token", r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b", "revoke the Slack token"),
    ("Stripe live key", r"\b[sr]k_live_[0-9a-zA-Z]{20,}\b", "roll the Stripe key immediately"),
    ("Twilio API key", r"\bSK[0-9a-f]{32}\b", "rotate the Twilio credentials"),
    ("SendGrid key", r"\bSG\.[A-Za-z0-9_\-]{16,}\.[A-Za-z0-9_\-]{16,}\b", "rotate the SendGrid key"),
    ("Telegram bot token", r"\b[0-9]{8,10}:AA[A-Za-z0-9_\-]{33}\b", "revoke the bot token via BotFather"),
    ("JSON web token", r"\beyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{5,}\b", "issue a new token; JWTs are credentials"),
    (
        "private key block",
        r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP |ENCRYPTED )?PRIVATE KEY-----",
        "remove the private key and rotate the keypair",
    ),
    # Added in 0.2.2 - formats missed by the security audit.
    ("Hugging Face token", r"\bhf_[A-Za-z0-9]{30,40}\b", "revoke the Hugging Face token"),
    ("Groq API key", r"\bgsk_[A-Za-z0-9]{40,60}\b", "revoke the Groq API key"),
    (
        "Brevo (Sendinblue) key",
        r"\bxkeysib-[A-Za-z0-9]{16}-[A-Za-z0-9]{16}-[A-Za-z0-9]{16}\b",
        "revoke the Brevo key",
    ),
    (
        "Postgres URL with password",
        r"\bpostgres(?:ql)?://[^\s:@/]{1,64}:[^\s@/]{8,64}@[^\s\"'>]{1,200}",
        "move the connection string to the environment and rotate the password",
    ),
]

#: Lower-case literals every match of a secret pattern contains (a sound
#: prefilter: files without any of them skip the regex entirely). Kept as
#: (label, triggers) pairs like SECRET_PATTERNS: a `"... password": (...)`
#: mapping reads as a hardcoded password to secret scanners.
_SECRET_TRIGGERS: dict[str, tuple[str, ...]] = dict(
    [
        ("AWS access key ID", ("akia",)),
        ("GitHub token", ("ghp_", "gho_", "ghu_", "ghs_", "ghr_")),
        ("GitHub fine-grained token", ("github_pat_",)),
        ("OpenAI or Anthropic API key", ("sk-",)),
        ("Google API key", ("aiza",)),
        ("Slack token", ("xox",)),
        ("Stripe live key", ("k_live_",)),
        ("Twilio API key", ("sk",)),
        ("SendGrid key", ("sg.",)),
        ("Telegram bot token", (":aa",)),
        ("JSON web token", ("eyj",)),
        ("private key block", ("private key",)),
        ("Hugging Face token", ("hf_",)),
        ("Groq API key", ("gsk_",)),
        ("Brevo (Sendinblue) key", ("xkeysib-",)),
        ("Postgres URL with password", ("postgres",)),
    ]
)


class SecretPattern(NamedTuple):
    label: str
    regex: re.Pattern[str]
    hint: str
    triggers: tuple[str, ...]


#: ``SECRET_PATTERNS`` compiled once, with their prefilter triggers.
COMPILED_SECRET_PATTERNS: list[SecretPattern] = [
    SecretPattern(label, re.compile(src), hint, _SECRET_TRIGGERS.get(label, ()))
    for label, src, hint in SECRET_PATTERNS
]

#: Prefilter for :data:`GENERIC_ASSIGNMENT_RE`.
GENERIC_ASSIGNMENT_TRIGGERS = ("key", "secret", "token", "password", "passwd", "pwd")

#: ``key = value`` assignments whose key names a credential. Group 1 is the value.
GENERIC_ASSIGNMENT_RE = re.compile(
    r"(?i)\b(?:api[_-]?key|apikey|secret(?:[_-]?key)?|access[_-]?token|auth[_-]?token|"
    r"client[_-]?secret|password|passwd|pwd)\b\s*[:=]\s*[\"']?([A-Za-z0-9+/_\-]{16,})[\"']?"
)

#: Variable/key names whose *components* (split on ``_``/``-``) include a
#: secret-ish word: AWS_SECRET_ACCESS_KEY, GITHUB_TOKEN, OPENAI_API_KEY and
#: db-password match; KEYBOARD_LAYOUT or TOKENIZER do not.
SECRET_KEY_NAME_RE = re.compile(
    r"(?i)(?:^|[_-])(?:api[_-]?key|access[_-]?key|secret|key|token|password|passwd|pwd|"
    r"credential|credentials|private[_-]?key|pat)(?:[_-]|$)"
)

_PLACEHOLDER_PREFIXES = (
    "xxxx", "your", "you", "example", "placeholder", "changeme", "change-me",
    "insert", "todo", "dummy", "replace", "sample", "test", "fake", "abcabc",
    "not-a", "notyour", "secret-here", "xxx", "<", "${", "$(", "{{", "%",
)


def looks_like_placeholder(value: str) -> bool:
    """True for template values, env-var references and file paths.

    ``${GITHUB_TOKEN}``, ``<your-token>``, ``{{ secrets.X }}``, ``changeme``
    and ``/secure/path/api-key`` are references to secrets, not secrets.
    """
    v = value.strip().strip("\"'").lower()
    if not v:
        return True
    if v.startswith(_PLACEHOLDER_PREFIXES) or v.startswith(("/", "./", "~/", "../")):
        return True
    return bool(re.fullmatch(r"[0-9]+|x+|\*+|\.+", v))


def mask(secret: str) -> str:
    """``ghp_ab…wxyz`` style mask: first six and last four characters."""
    if len(secret) <= 12:
        return secret[:2] + "…"
    return secret[:6] + "…" + secret[-4:]


def redact(text: str) -> str:
    """Mask anything that looks like a secret inside an evidence line.

    Known token formats and generic ``password = <literal>`` assignments are
    masked (first six and last four characters kept). Idempotent:
    already-redacted text no longer matches.
    """
    redacted = text
    for spec in COMPILED_SECRET_PATTERNS:
        redacted = spec.regex.sub(lambda m: mask(m.group(0)), redacted)

    def _mask_value(m: re.Match[str]) -> str:
        value = m.group(1)
        if looks_like_placeholder(value):
            return m.group(0)
        s, e = m.span(1)
        return m.group(0)[: s - m.start()] + mask(value) + m.group(0)[e - m.start():]

    return GENERIC_ASSIGNMENT_RE.sub(_mask_value, redacted)
