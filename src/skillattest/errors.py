"""Exception hierarchy for SkillAttest.

Exit-code contract used by the CLI:

* 0 -- everything passed
* 1 -- completed, but findings/failures tripped the configured policy
* 2 -- operational error (bad path, unparsable input, missing key, ...)

Operational errors raise subclasses of :class:`SkillAttestError`; the CLI maps
them to exit code 2 with a readable message.
"""

from __future__ import annotations


class SkillAttestError(Exception):
    """Base class for all SkillAttest errors."""


class FormatError(SkillAttestError):
    """A path could not be interpreted as a skill of any known format."""


class SuiteError(SkillAttestError):
    """A test suite file is missing, unreadable or malformed."""


class SandboxError(SkillAttestError):
    """A sandboxed command could not be prepared or executed."""


class SigningError(SkillAttestError):
    """Key generation, signing or key loading failed."""


class VerificationError(SkillAttestError):
    """Certificate verification failed (signature, expiry, hash mismatch)."""


class ConfigError(SkillAttestError):
    """Invalid configuration or environment variables."""


class JudgeError(SkillAttestError):
    """The LLM judge could not be reached or returned an unusable response."""
