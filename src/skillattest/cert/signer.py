"""Ed25519 signing and verification for certificates.

Key handling uses the ``cryptography`` package (the single runtime
dependency). Keys are stored as PEM files:

* private: PKCS#8 Ed25519, file mode 0600, named ``<name>.key``
* public:  SubjectPublicKeyInfo PEM, named ``<name>.pub``

Certificates are envelopes: a JSON ``payload`` plus a signature over the
canonical JSON encoding (sorted keys, compact separators, UTF-8). The raw
32-byte public key is embedded in the envelope, so a badge consumer can
verify a certificate without shipping key files; ``skillattest verify`` also
accepts an explicit trusted public key for third-party verification.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
from dataclasses import dataclass, field
from pathlib import Path

from ..errors import SigningError

__all__ = [
    "VerifyResult",
    "canonical_json",
    "fingerprint_of_public_bytes",
    "generate_keypair",
    "is_signed",
    "key_fingerprint",
    "load_private_key",
    "load_public_key",
    "sign_payload",
    "unsigned_envelope",
    "verify_envelope",
]


def _load_crypto():
    try:
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 import (
            Ed25519PrivateKey,
            Ed25519PublicKey,
        )
    except ImportError:  # pragma: no cover - depends on install
        raise SigningError(
            "the 'cryptography' package is required for certificate signing "
            "(pip install skillattest)"
        ) from None
    return serialization, Ed25519PrivateKey, Ed25519PublicKey


def canonical_json(payload: dict) -> bytes:
    """Canonical byte encoding of a payload (sorted keys, compact, UTF-8)."""
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def generate_keypair(out_dir: str | os.PathLike[str], name: str = "skillattest", force: bool = False) -> tuple[Path, Path]:
    """Generate an Ed25519 keypair as ``<name>.key`` / ``<name>.pub``."""
    serialization, Ed25519PrivateKey, _ = _load_crypto()
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    priv_path = out / f"{name}.key"
    pub_path = out / f"{name}.pub"
    if priv_path.exists() and not force:
        raise SigningError(f"refusing to overwrite existing key {priv_path} (use --force)")
    private_key = Ed25519PrivateKey.generate()
    priv_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    _write_private(priv_path, priv_pem)
    public_key = private_key.public_key()
    pub_pem = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    pub_path.write_bytes(pub_pem)
    return priv_path, pub_path


def _write_private(path: Path, data: bytes) -> None:
    """Write key material that is never readable by other users.

    The file is created with mode 0600 in a single ``open(2)`` call, so
    there is no window in which it exists with umask-default permissions
    (the old write-then-chmod sequence left one).
    """
    tmp = path.with_name(path.name + ".tmp")
    if tmp.exists():
        tmp.unlink()
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
    fd = os.open(tmp, flags, 0o600)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
        os.replace(tmp, path)
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise


def load_private_key(path: str | os.PathLike[str]):
    serialization, Ed25519PrivateKey, _ = _load_crypto()
    try:
        key = serialization.load_pem_private_key(Path(path).read_bytes(), password=None)
    except TypeError:
        # cryptography raises TypeError for passphrase-protected keys.
        raise SigningError(
            f"{path} is encrypted; SkillAttest needs an unencrypted Ed25519 key "
            "(protect it with file permissions or a CI secret instead)"
        ) from None
    except (OSError, ValueError) as exc:
        raise SigningError(f"cannot load private key {path}: {exc}") from None
    if not isinstance(key, Ed25519PrivateKey):
        raise SigningError(f"{path} is not an Ed25519 private key ({type(key).__name__})")
    return key


def load_public_key(path: str | os.PathLike[str]):
    serialization, _, Ed25519PublicKey = _load_crypto()
    try:
        key = serialization.load_pem_public_key(Path(path).read_bytes())
    except (OSError, ValueError) as exc:
        raise SigningError(f"cannot load public key {path}: {exc}") from None
    if not isinstance(key, Ed25519PublicKey):
        raise SigningError(f"{path} is not an Ed25519 public key")
    return key


def _public_raw_bytes(public_key) -> bytes:
    serialization, _, _ = _load_crypto()
    return public_key.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )


def key_fingerprint(public_key) -> str:
    return fingerprint_of_public_bytes(_public_raw_bytes(public_key))


def fingerprint_of_public_bytes(raw: bytes) -> str:
    """SHA-256 fingerprint of the raw public key bytes (hex)."""
    return hashlib.sha256(raw).hexdigest()


def sign_payload(payload: dict, private_key, issuer_name: str = "", tool_version: str = "") -> dict:
    """Sign ``payload`` and return the certificate envelope."""
    signature = private_key.sign(canonical_json(payload))
    raw_public = _public_raw_bytes(private_key.public_key())
    return {
        "payload": payload,
        "signature": base64.b64encode(signature).decode("ascii"),
        "algorithm": "Ed25519",
        "public_key": base64.b64encode(raw_public).decode("ascii"),
        "public_key_fingerprint": fingerprint_of_public_bytes(raw_public),
        "issuer_name": issuer_name,
        "tool_version": tool_version,
    }


def unsigned_envelope(payload: dict, issuer_name: str = "", tool_version: str = "") -> dict:
    """An envelope with no signature (``certify --unsigned``); never verifies."""
    return {
        "payload": payload,
        "signature": None,
        "algorithm": "Ed25519",
        "public_key": None,
        "public_key_fingerprint": None,
        "issuer_name": issuer_name,
        "tool_version": tool_version,
    }


def is_signed(envelope: object) -> bool:
    """True for a key-signed (Ed25519) or keyless (Sigstore) envelope."""
    if not isinstance(envelope, dict):
        return False
    return envelope.get("signature") is not None or bool(envelope.get("sigstore_bundle"))


@dataclass
class VerifyResult:
    valid: bool
    payload: dict | None = None
    fingerprint: str | None = None
    errors: list[str] = field(default_factory=list)
    #: Keyless certificates: who signed, as attested by Sigstore.
    identity: str | None = None


def verify_envelope(envelope: dict, public_key=None, pin=None) -> VerifyResult:
    """Verify an envelope's signature (and structural validity).

    ``public_key`` (a loaded Ed25519 public key) overrides the key embedded
    in the envelope - use it to pin a trusted issuer.

    The issuer fingerprint is always *computed from the key that actually
    verified the signature* (the pinned key, or the embedded key). If the
    fingerprint recorded in the envelope disagrees with the computed one,
    the certificate is rejected: the recorded field is unsigned data and
    must never be trusted for display.
    """
    errors: list[str] = []
    if not isinstance(envelope, dict):
        return VerifyResult(valid=False, errors=["envelope is not a JSON object"])
    if envelope.get("algorithm") == "sigstore":
        from .keyless import IdentityPin, verify_keyless_envelope

        if public_key is not None:
            return VerifyResult(
                valid=False,
                errors=["--pubkey applies to key-signed certificates; this one is keyless - use --github-repo"],
            )
        return verify_keyless_envelope(envelope, pin or IdentityPin())
    for key in ("payload", "signature", "algorithm"):
        if key not in envelope:
            errors.append(f"envelope missing required field '{key}'")
    if errors:
        return VerifyResult(valid=False, errors=errors)

    if envelope.get("algorithm") != "Ed25519":
        return VerifyResult(valid=False, errors=[f"unsupported algorithm {envelope.get('algorithm')!r}"])

    if envelope.get("signature") is None:
        return VerifyResult(
            valid=False,
            payload=envelope.get("payload"),
            fingerprint=None,
            errors=["certificate is unsigned (produced with --unsigned)"],
        )

    _, _, Ed25519PublicKey = _load_crypto()
    from cryptography.exceptions import InvalidSignature

    try:
        if public_key is not None:
            key_obj = public_key
            computed_fingerprint = key_fingerprint(public_key)
        else:
            raw = base64.b64decode(str(envelope["public_key"]), validate=True)
            key_obj = Ed25519PublicKey.from_public_bytes(raw)
            computed_fingerprint = fingerprint_of_public_bytes(raw)
        signature = base64.b64decode(str(envelope["signature"]), validate=True)
        key_obj.verify(signature, canonical_json(envelope["payload"]))
    except (KeyError, ValueError, TypeError) as exc:
        return VerifyResult(valid=False, errors=[f"malformed envelope: {exc}"])
    except InvalidSignature as exc:
        return VerifyResult(
            valid=False,
            payload=envelope.get("payload"),
            fingerprint=None,
            errors=[f"signature verification failed: {type(exc).__name__}"],
        )

    recorded = envelope.get("public_key_fingerprint")
    if recorded is not None and str(recorded) != computed_fingerprint:
        return VerifyResult(
            valid=False,
            payload=envelope.get("payload"),
            fingerprint=computed_fingerprint,
            errors=[
                "issuer fingerprint mismatch: envelope claims "
                f"{str(recorded)[:16]}... but the signature verifies with key "
                f"{computed_fingerprint[:16]}... - the recorded fingerprint was "
                "tampered with or copied from another certificate"
            ],
        )
    return VerifyResult(
        valid=True,
        payload=envelope["payload"],
        fingerprint=computed_fingerprint,
        errors=[],
    )
