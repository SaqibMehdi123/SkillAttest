"""Keyless certificate signing with Sigstore.

With keyless signing nobody manages a private key. In CI (GitHub Actions
with ``permissions: id-token: write``) the workflow's own OIDC identity is
exchanged for a short-lived signing certificate from Sigstore's Fulcio CA,
the payload is signed, and the signature is recorded in the public Rekor
transparency log. The resulting *bundle* is embedded in the SkillAttest
envelope (``algorithm: "sigstore"``).

What a verifier learns is stronger than with a key: not just "someone with
key X signed this" but "the workflow of repository OWNER/REPO signed this",
which ``skillattest verify --github-repo OWNER/REPO`` enforces.

The ``sigstore`` package is an optional extra (``pip install
skillattest[keyless]``, Python 3.11+); everything else in SkillAttest keeps
working without it. All Sigstore calls go through :class:`SigstoreBackend`
so the envelope logic is testable without network access or an identity.
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass

from ..errors import SigningError
from .signer import canonical_json

__all__ = [
    "GITHUB_ACTIONS_ISSUER",
    "SIGSTORE_ALGORITHM",
    "IdentityPin",
    "KeylessIdentity",
    "SigstoreBackend",
    "ambient_identity_available",
    "keyless_available",
    "sign_payload_keyless",
    "verify_keyless_envelope",
]

SIGSTORE_ALGORITHM = "sigstore"
GITHUB_ACTIONS_ISSUER = "https://token.actions.githubusercontent.com"

#: Fulcio certificate extensions (https://github.com/sigstore/fulcio/blob/main/docs/oid-info.md)
_OID_ISSUER_V1 = "1.3.6.1.4.1.57264.1.1"  # raw string
_OID_ISSUER_V2 = "1.3.6.1.4.1.57264.1.8"  # DER UTF8String
_OID_REPOSITORY_V1 = "1.3.6.1.4.1.57264.1.5"  # raw "owner/repo"

_INSTALL_HINT = "keyless signing needs the optional extra: pip install 'skillattest[keyless]' (Python 3.11+)"


@dataclass(frozen=True)
class KeylessIdentity:
    """Who signed, as attested by the Fulcio signing certificate."""

    identity: str  # SAN: workflow URI, or e-mail for interactive signing
    issuer: str  # OIDC issuer URL
    repository: str = ""  # "owner/repo" for GitHub Actions identities

    def describe(self) -> str:
        if self.repository:
            return f"GitHub repository {self.repository} ({self.identity})"
        return f"{self.identity} (issuer {self.issuer})"


@dataclass(frozen=True)
class IdentityPin:
    """What the verifier requires of the signer (empty = accept any, but show it)."""

    github_repo: str | None = None
    identity: str | None = None
    issuer: str | None = None

    @property
    def is_empty(self) -> bool:
        return not (self.github_repo or self.identity)


def keyless_available() -> bool:
    try:
        import sigstore  # noqa: F401
    except ImportError:
        return False
    return True


def ambient_identity_available() -> bool:
    """True inside CI that can mint an OIDC token (GitHub Actions with
    ``id-token: write``) or when a token is supplied explicitly."""
    return bool(os.environ.get("ACTIONS_ID_TOKEN_REQUEST_URL") or os.environ.get("SIGSTORE_ID_TOKEN"))


def _ext_text(cert, oid: str, der: bool) -> str:
    from cryptography import x509

    try:
        raw = cert.extensions.get_extension_for_oid(x509.ObjectIdentifier(oid)).value.value
    except (x509.ExtensionNotFound, AttributeError):
        return ""
    if der and len(raw) >= 2 and raw[0] == 0x0C:  # UTF8String, short-form length
        raw = raw[2 : 2 + raw[1]]
    return raw.decode("utf-8", errors="replace")


def identity_from_certificate(cert) -> KeylessIdentity:
    """Read signer identity from a Fulcio-issued X.509 certificate."""
    from cryptography import x509

    identity = ""
    try:
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        uris = san.get_values_for_type(x509.UniformResourceIdentifier)
        emails = san.get_values_for_type(x509.RFC822Name)
        identity = (uris or emails or [""])[0]
    except x509.ExtensionNotFound:
        pass
    issuer = _ext_text(cert, _OID_ISSUER_V2, der=True) or _ext_text(cert, _OID_ISSUER_V1, der=False)
    repository = _ext_text(cert, _OID_REPOSITORY_V1, der=False)
    return KeylessIdentity(identity=identity, issuer=issuer, repository=repository)


class SigstoreBackend:
    """Thin wrapper over the ``sigstore`` package (the only place it is used)."""

    def sign(self, data: bytes) -> tuple[str, KeylessIdentity]:
        try:
            from sigstore.models import ClientTrustConfig
            from sigstore.oidc import IdentityError, IdentityToken, detect_credential
            from sigstore.sign import SigningContext
        except ImportError:
            raise SigningError(_INSTALL_HINT) from None
        try:
            raw = os.environ.get("SIGSTORE_ID_TOKEN") or detect_credential()
        except IdentityError as exc:
            raise SigningError(f"could not obtain an OIDC identity for keyless signing: {exc}") from None
        if not raw:
            raise SigningError(
                "no OIDC identity available for keyless signing. In GitHub Actions add "
                "'permissions: id-token: write' to the job; elsewhere use --key instead."
            )
        try:
            context = SigningContext.from_trust_config(ClientTrustConfig.production())
            with context.signer(IdentityToken(raw)) as signer:
                bundle = signer.sign_artifact(data)
        except Exception as exc:  # network / Fulcio / Rekor failures
            raise SigningError(f"keyless signing failed: {type(exc).__name__}: {exc}") from None
        return bundle.to_json(), identity_from_certificate(bundle.signing_certificate)

    def verify(self, data: bytes, bundle_json: str, pin: IdentityPin) -> KeylessIdentity:
        """Raise ``ValueError`` when the bundle does not verify against ``pin``."""
        try:
            from sigstore.errors import VerificationError
            from sigstore.models import Bundle
            from sigstore.verify import policy as p
        except ImportError:
            raise SigningError(_INSTALL_HINT) from None
        checks = []
        if pin.github_repo:
            checks += [p.OIDCIssuer(GITHUB_ACTIONS_ISSUER), p.GitHubWorkflowRepository(pin.github_repo)]
        if pin.identity:
            checks.append(p.Identity(identity=pin.identity, issuer=pin.issuer))
        policy = p.AllOf(checks) if checks else p.UnsafeNoOp()
        try:
            bundle = Bundle.from_json(bundle_json)
        except Exception as exc:
            raise ValueError(f"malformed Sigstore bundle: {exc}") from None
        try:
            _verifier().verify_artifact(data, bundle, policy)
        except VerificationError as exc:
            raise ValueError(str(exc)) from None
        return identity_from_certificate(bundle.signing_certificate)


def _verifier():
    """Production verifier with the *current* Sigstore trust root.

    The trust root is refreshed over the network first: the copy embedded in
    the ``sigstore`` package can predate the log and CA keys that signed a
    fresh certificate, which would make valid signatures look invalid.
    Without network access the cached/embedded copy is used instead.
    """
    from sigstore.verify import Verifier

    try:
        return Verifier.production()
    except Exception:  # offline: fall back to the cached trust root
        return Verifier.production(offline=True)


#: Replaced in tests with a fake; production code always uses Sigstore.
_backend: SigstoreBackend = SigstoreBackend()


def sign_payload_keyless(payload: dict, issuer_name: str = "", tool_version: str = "") -> dict:
    """Sign ``payload`` with the ambient CI identity; return the envelope."""
    bundle_json, who = _backend.sign(canonical_json(payload))
    return {
        "payload": payload,
        "signature": None,
        "algorithm": SIGSTORE_ALGORITHM,
        "sigstore_bundle": json.loads(bundle_json),
        # Informational only - verify recomputes it from the bundle.
        "signer_identity": who.identity,
        "signer_issuer": who.issuer,
        "public_key": None,
        "public_key_fingerprint": None,
        "issuer_name": issuer_name,
        "tool_version": tool_version,
    }


def verify_keyless_envelope(envelope: dict, pin: IdentityPin):
    """Verify a ``sigstore`` envelope. Returns a :class:`~.signer.VerifyResult`."""
    from .signer import VerifyResult

    payload = envelope.get("payload")
    bundle = envelope.get("sigstore_bundle")
    if not isinstance(payload, dict) or not isinstance(bundle, dict):
        return VerifyResult(valid=False, errors=["malformed keyless envelope: payload or sigstore_bundle missing"])
    try:
        who = _backend.verify(canonical_json(payload), json.dumps(bundle), pin)
    except ValueError as exc:
        return VerifyResult(
            valid=False,
            payload=payload,
            errors=[f"keyless signature verification failed: {exc}"],
        )
    return VerifyResult(valid=True, payload=payload, fingerprint=None, identity=who.describe())
