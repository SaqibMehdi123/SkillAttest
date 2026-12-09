"""Certificate revocation lists.

A certificate stays valid until it expires, even when its signing key leaks
or the certified skill turns out to be malicious. A revocation list closes
that gap: ``skillattest verify --revocations`` rejects a certificate whose
signing key, exact certificate or certified content is on the list.

The list is a JSON file anyone can publish (an issuer for its own keys, a
company for skills it bans). SkillAttest's own list is published with the
project website, so it is served from the repository over HTTPS and every
change to it is in the git history::

    https://saqibmehdi123.github.io/SkillAttest/revocations.json

Format (``skillattest-revocations/v1``)::

    {
      "schema": "skillattest-revocations/v1",
      "updated": "2026-12-09T00:00:00Z",
      "entries": [
        {"type": "key", "fingerprint": "<sha256 of the raw Ed25519 public key>",
         "reason": "key leaked", "revoked_at": "2026-12-09T00:00:00Z"},
        {"type": "certificate", "certificate": "<sha256 of the canonical payload>", ...},
        {"type": "content", "content_hash": "<skillattest-tree-sha256>", ...},
        {"type": "identity", "identity": "<keyless signer identity URL>", ...}
      ]
    }

Checking is opt-in (it needs the network for a URL) and fails closed: a
list that cannot be read is an error, never a silent pass.
"""

from __future__ import annotations

import hashlib
import json
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path

from .. import __version__
from ..errors import ConfigError
from .signer import canonical_json

__all__ = [
    "DEFAULT_REVOCATIONS_URL",
    "SCHEMA",
    "Revocation",
    "RevocationList",
    "certificate_id",
    "load_revocations",
]

SCHEMA = "skillattest-revocations/v1"
DEFAULT_REVOCATIONS_URL = "https://saqibmehdi123.github.io/SkillAttest/revocations.json"
MAX_BYTES = 5 * 1024 * 1024
TIMEOUT_SECONDS = 20
_TYPES = {"key": "fingerprint", "certificate": "certificate", "content": "content_hash", "identity": "identity"}


def certificate_id(payload: dict) -> str:
    """SHA-256 of the canonical payload: a stable id for one certificate."""
    return hashlib.sha256(canonical_json(payload)).hexdigest()


@dataclass(frozen=True)
class Revocation:
    type: str
    value: str
    reason: str = ""
    revoked_at: str = ""

    def describe(self) -> str:
        what = {
            "key": "the signing key",
            "certificate": "this certificate",
            "content": "the certified skill content",
            "identity": "the signer identity",
        }[self.type]
        text = f"{what} was revoked"
        if self.revoked_at:
            text += f" on {self.revoked_at[:10]}"
        if self.reason:
            text += f": {self.reason}"
        return text


@dataclass
class RevocationList:
    source: str
    updated: str = ""
    entries: list[Revocation] = field(default_factory=list)

    def check(self, envelope: dict, fingerprint: str | None = None, identity: str | None = None) -> list[Revocation]:
        """Entries that revoke ``envelope``.

        ``fingerprint`` and ``identity`` should come from signature
        verification (the key that actually verified, the identity Sigstore
        attested), not from unsigned envelope fields.
        """
        payload = envelope.get("payload") if isinstance(envelope.get("payload"), dict) else {}
        values = {
            "key": {fingerprint.lower()} if fingerprint else set(),
            "identity": {identity} if identity else set(),
            "certificate": {certificate_id(payload)} if payload else set(),
            "content": set(),
        }
        for skill in payload.get("skills") or []:
            if isinstance(skill, dict) and skill.get("content_hash"):
                values["content"].add(str(skill["content_hash"]).lower())
        if payload.get("collection_hash"):
            values["content"].add(str(payload["collection_hash"]).lower())
        return [e for e in self.entries if e.value in values[e.type]]


def _read_source(source: str) -> bytes:
    if source.startswith(("https://", "http://")):
        if source.startswith("http://"):
            raise ConfigError("revocation lists must be fetched over https")
        request = urllib.request.Request(source, headers={"User-Agent": f"skillattest/{__version__}"})  # noqa: S310 - https only
        try:
            with urllib.request.urlopen(request, timeout=TIMEOUT_SECONDS) as response:  # noqa: S310
                data = response.read(MAX_BYTES + 1)
        except urllib.error.HTTPError as exc:
            raise ConfigError(f"cannot fetch the revocation list {source}: HTTP {exc.code}") from None
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            raise ConfigError(f"cannot fetch the revocation list {source}: {getattr(exc, 'reason', exc)}") from None
    else:
        try:
            with open(Path(source), "rb") as fh:
                data = fh.read(MAX_BYTES + 1)
        except OSError as exc:
            raise ConfigError(f"cannot read the revocation list {source}: {exc}") from None
    if len(data) > MAX_BYTES:
        raise ConfigError(f"the revocation list {source} is larger than {MAX_BYTES // (1024 * 1024)} MB")
    return data


def parse_revocations(data: bytes | str, source: str = "") -> RevocationList:
    try:
        doc = json.loads(data)
    except ValueError as exc:
        raise ConfigError(f"the revocation list {source} is not valid JSON: {exc}") from None
    if not isinstance(doc, dict) or doc.get("schema") != SCHEMA:
        raise ConfigError(f"the revocation list {source} is not a {SCHEMA} document")
    raw_entries = doc.get("entries")
    if not isinstance(raw_entries, list):
        raise ConfigError(f"the revocation list {source} has no 'entries' list")
    entries = []
    for number, item in enumerate(raw_entries, start=1):
        kind = item.get("type") if isinstance(item, dict) else None
        if kind not in _TYPES or not isinstance(item.get(_TYPES[kind]), str) or not item[_TYPES[kind]].strip():
            raise ConfigError(
                f"the revocation list {source}: entry {number} needs a 'type' "
                f"({', '.join(_TYPES)}) and its value field"
            )
        value = item[_TYPES[kind]].strip()
        if kind != "identity":
            value = value.lower()
        entries.append(
            Revocation(kind, value, str(item.get("reason", ""))[:500], str(item.get("revoked_at", ""))[:40])
        )
    return RevocationList(source=source, updated=str(doc.get("updated", "")), entries=entries)


def load_revocations(source: str | None = None) -> RevocationList:
    """Load a list from an https URL or a file (default: SkillAttest's list)."""
    source = source or DEFAULT_REVOCATIONS_URL
    return parse_revocations(_read_source(source), source)
