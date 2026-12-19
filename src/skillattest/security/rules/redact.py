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
    "looks_like_dummy_secret",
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
    # Real keys are random: they contain a digit and an upper-case letter, and
    # never continue a hyphenated word or URL slug ("samsung-sk-hynix-sell-off").
    (
        "OpenAI or Anthropic API key",
        r"(?<![\w./-])sk-(?:ant-api03-|proj-)?(?=[A-Za-z0-9_\-]*[0-9])(?=[A-Za-z0-9_\-]*[A-Z])[A-Za-z0-9_\-]{20,}\b",
        "rotate the API key",
    ),
    ("Google API key", r"\bAIza[0-9A-Za-z_\-]{35}\b", "remove the key and restrict it in the cloud console"),
    # Real Slack tokens carry numeric workspace/user ids ("xoxb-from-keyring" is a label).
    ("Slack token", r"\bxox[baprs]-(?=[0-9A-Za-z-]*[0-9])[0-9A-Za-z-]{10,}\b", "revoke the Slack token"),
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


#: Markers no randomly generated credential realistically contains (a
#: 4-character run in a 40-character base62 key: ~1 in 400,000).
_DUMMY_MARKERS = (
    "example", "dummy", "fake", "test", "sample", "placeholder", "redacted",
    "your", "xxxx", "0000", "1234", "abcd", "wxyz", "....", "****",
)
_DUMMY_WORDS = ("example", "dummy", "fake", "test", "sample", "placeholder", "redacted", "your")
_DUMMY_HOSTS_RE = re.compile(r"@(?:localhost|127\.0\.0\.1|0\.0\.0\.0|db|postgres|host)(?:[:/]|$)", re.IGNORECASE)
_KEY_BODY_RE = re.compile(r"[A-Za-z0-9+/=]{40,}")


def looks_like_dummy_secret(label: str, value: str, text: str = "", end: int = 0) -> bool:
    """True when a credential-format match is evidently not a real secret.

    Test suites, redaction code and docs are full of ``sk-test-1234...``,
    ``AKIAIOSFODNN7EXAMPLE`` (AWS's documentation key) and bare
    ``-----BEGIN RSA PRIVATE KEY-----`` headers. Those are reported LOW for
    review instead of HIGH. A random credential has high character variety
    and none of the markers, so real keys keep their HIGH severity.
    """
    if label == "private key block":
        # A real key has a base64 body right after its header.
        return _KEY_BODY_RE.search(text[end:end + 400]) is None
    low = value.lower()
    if label == "Postgres URL with password":
        password = value.split("://", 1)[-1].split("@", 1)[0].split(":", 1)[-1].lower()
        return (
            any(m in password for m in _DUMMY_MARKERS)
            or password in {"password", "postgres", "secret", "changeme", "pass", "admin"}
            or (password.startswith(("{{", "${", "<", "%(")) and password.endswith(("}}", "}", ">", ")s")))
            or _DUMMY_HOSTS_RE.search(value) is not None
        )
    if label == "JSON web token":
        try:
            import base64
            import binascii

            payload = value.split(".")[1]
            low += base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)).decode("utf-8", "replace").lower()
        except (IndexError, ValueError, binascii.Error):
            pass
        # Words only: digit runs such as "1234" occur in real timestamps.
        return any(m in low for m in _DUMMY_WORDS) or "john doe" in low
    # Exact lower- or upper-case only: a random mixed-case key rarely
    # contains "test" or "ABCD" verbatim, while hand-written fakes do.
    if any(m in value or m.upper() in value for m in _DUMMY_MARKERS):
        return True
    body = re.sub(r"^(?:sk-(?:ant-api03-|proj-|or-v1-)?|akia|gh[pousr]_|github_pat_|aiza|xox[baprs]-|hf_|gsk_)", "", low)
    return len(body) >= 16 and len(set(body)) < 10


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
