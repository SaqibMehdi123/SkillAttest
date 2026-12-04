"""Exception hierarchy for SkillCert.

Exit-code contract used by the CLI:

* 0 -- everything passed
* 1 -- completed, but findings/failures tripped the configured policy
* 2 -- operational error (bad path, unparsable input, missing key, ...)

Operational errors raise subclasses of :class:`SkillCertError`; the CLI maps
them to exit code 2 with a readable message.
"""

from __future__ import annotations


class SkillCertError(Exception):
    """Base class for all SkillCert errors."""


class FormatError(SkillCertError):
    """A path could not be interpreted as a skill of any known format."""


class SuiteError(SkillCertError):
    """A test suite file is missing, unreadable or malformed."""


class SandboxError(SkillCertError):
    """A sandboxed command could not be prepared or executed."""


class SigningError(SkillCertError):
    """Key generation, signing or key loading failed."""


class VerificationError(SkillCertError):
    """Certificate verification failed (signature, expiry, hash mismatch)."""


class ConfigError(SkillCertError):
    """Invalid configuration or environment variables."""


class JudgeError(SkillCertError):
    """The LLM judge could not be reached or returned an unusable response."""
