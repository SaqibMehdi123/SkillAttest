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

__all__ = ["SECRET_PATTERNS", "redact"]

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

_REDACT_PATTERNS = [re.compile(src) for _, src, _ in SECRET_PATTERNS]


def redact(text: str) -> str:
    """Mask anything that looks like a secret inside an evidence line.

    Only the first six and last four characters of a detected secret are
    kept. Idempotent: already-redacted text no longer matches.
    """
    redacted = text
    for pattern in _REDACT_PATTERNS:
        redacted = pattern.sub(lambda m: m.group(0)[:6] + "…" + m.group(0)[-4:], redacted)
    return redacted
