"""Tests for Ed25519 certificate signing and verification."""

from __future__ import annotations

import base64
import os

import pytest

from skillattest.cert.signer import (
    canonical_json,
    fingerprint_of_public_bytes,
    generate_keypair,
    key_fingerprint,
    load_private_key,
    load_public_key,
    sign_payload,
    verify_envelope,
)
from skillattest.errors import SigningError


@pytest.fixture(scope="module")
def keypair(tmp_path_factory):
    d = tmp_path_factory.mktemp("keys")
    return generate_keypair(d, name="test-signer")


@pytest.fixture(scope="module")
def private_key(keypair):
    return load_private_key(keypair[0])


class TestKeypairGeneration:
    def test_files_created(self, keypair):
        priv, pub = keypair
        assert priv.is_file() and pub.is_file()
        assert priv.name == "test-signer.key"
        assert pub.name == "test-signer.pub"

    @pytest.mark.skipif(os.name != "posix", reason="POSIX permission bits")
    def test_private_key_permissions_0600(self, keypair):
        import stat

        mode = stat.S_IMODE(keypair[0].stat().st_mode)
        assert mode == 0o600

    def test_refuses_overwrite_without_force(self, tmp_path):
        generate_keypair(tmp_path, name="once")
        with pytest.raises(SigningError, match="refusing to overwrite"):
            generate_keypair(tmp_path, name="once")
        # force regenerates
        generate_keypair(tmp_path, name="once", force=True)

    def test_load_private_key_rejects_garbage(self, tmp_path):
        bad = tmp_path / "bad.key"
        bad.write_text("not a pem key at all")
        with pytest.raises(SigningError):
            load_private_key(bad)

    def test_load_public_key_rejects_private_pem(self, tmp_path, keypair):
        with pytest.raises(SigningError):
            load_public_key(keypair[0])

    def test_fingerprint_stable(self, private_key):
        pub = private_key.public_key()
        assert key_fingerprint(pub) == key_fingerprint(pub)
        assert len(key_fingerprint(pub)) == 64  # sha256 hex

    def test_fingerprint_of_raw_bytes(self):
        assert fingerprint_of_public_bytes(b"\x01" * 32) == fingerprint_of_public_bytes(b"\x01" * 32)
        assert fingerprint_of_public_bytes(b"\x01" * 32) != fingerprint_of_public_bytes(b"\x02" * 32)


class TestCanonicalJson:
    def test_sorted_compact_deterministic(self):
        a = canonical_json({"b": 1, "a": {"z": 2, "y": [3, 4]}})
        b = canonical_json({"a": {"y": [3, 4], "z": 2}, "b": 1})
        assert a == b
        assert b" " not in a

    def test_unicode_preserved(self):
        assert canonical_json({"k": "café"}) == b'{"k":"caf\xc3\xa9"}'

    def test_key_order_irrelevant(self):
        # the canonical encoding sorts keys, so insertion order never changes bytes
        assert canonical_json({"a": 1, "b": 2}) == canonical_json({"b": 2, "a": 1})


class TestSignAndVerify:
    def _payload(self):
        return {"schema": "skillattest-certificate/v1", "grade": "A", "score": 95.5}

    def test_roundtrip_with_embedded_key(self, private_key):
        envelope = sign_payload(self._payload(), private_key, issuer_name="tester", tool_version="0.1.0")
        result = verify_envelope(envelope)
        assert result.valid is True
        assert result.payload == self._payload()
        assert result.fingerprint == envelope["public_key_fingerprint"]
        assert result.errors == []
        assert envelope["algorithm"] == "Ed25519"
        assert envelope["issuer_name"] == "tester"
        assert envelope["tool_version"] == "0.1.0"

    def test_roundtrip_with_explicit_trusted_key(self, private_key):
        envelope = sign_payload(self._payload(), private_key)
        result = verify_envelope(envelope, public_key=private_key.public_key())
        assert result.valid is True

    def test_tampered_payload_invalid(self, private_key):
        envelope = sign_payload(self._payload(), private_key)
        envelope["payload"]["grade"] = "F"  # attacker downgrades/changes content
        result = verify_envelope(envelope)
        assert result.valid is False
        assert any("signature verification failed" in e for e in result.errors)

    def test_tampered_signature_invalid(self, private_key):
        envelope = sign_payload(self._payload(), private_key)
        raw = bytearray(base64.b64decode(envelope["signature"]))
        raw[0] ^= 0xFF
        envelope["signature"] = base64.b64encode(bytes(raw)).decode()
        assert verify_envelope(envelope).valid is False

    def test_swapped_public_key_invalid(self, tmp_path, private_key):
        from skillattest.cert.signer import _public_raw_bytes

        other = generate_keypair(tmp_path, name="other")
        other_key = load_private_key(other[0])
        envelope = sign_payload(self._payload(), private_key)
        # replace embedded key with a different one - signature no longer matches
        envelope["public_key"] = base64.b64encode(_public_raw_bytes(other_key.public_key())).decode()
        assert verify_envelope(envelope).valid is False

    def test_wrong_trusted_key_invalid(self, tmp_path, private_key):
        other = generate_keypair(tmp_path, name="impostor")
        envelope = sign_payload(self._payload(), private_key)
        result = verify_envelope(envelope, public_key=load_private_key(other[0]).public_key())
        assert result.valid is False

    def test_fingerprint_mismatch_detected(self, tmp_path, private_key):
        other = generate_keypair(tmp_path, name="mismatch")
        envelope = sign_payload(self._payload(), private_key)
        # valid signature, but envelope claims a different fingerprint than the trusted key
        result = verify_envelope(envelope, public_key=load_private_key(other[0]).public_key())
        # either signature or fingerprint check fails - both are invalid outcomes
        assert result.valid is False


class TestMalformedEnvelopes:
    def test_not_a_dict(self):
        assert verify_envelope([1, 2, 3]).valid is False

    def test_missing_fields(self):
        result = verify_envelope({"payload": {}})
        assert result.valid is False
        assert any("missing required field" in e for e in result.errors)

    def test_wrong_algorithm(self, private_key):
        envelope = sign_payload({"a": 1}, private_key)
        envelope["algorithm"] = "SHA1-MD5"
        assert verify_envelope(envelope).valid is False

    def test_unsigned_envelope(self):
        envelope = {
            "payload": {"a": 1},
            "signature": None,
            "algorithm": "Ed25519",
        }
        result = verify_envelope(envelope)
        assert result.valid is False
        assert "unsigned" in result.errors[0]
        assert result.payload == {"a": 1}

    def test_corrupt_base64(self, private_key):
        envelope = sign_payload({"a": 1}, private_key)
        envelope["signature"] = "!!!not base64!!!"
        assert verify_envelope(envelope).valid is False
