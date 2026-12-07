"""Keyless (Sigstore) signing: envelope logic with a fake backend.

The real Sigstore round trip needs a CI identity and the network, so it runs
as its own CI job (`keyless-roundtrip` in .github/workflows/ci.yml). These
tests pin everything SkillAttest itself decides: envelope shape, tamper
detection, identity pinning, CLI wiring and fail-fast errors.
"""

from __future__ import annotations

import hashlib
import json

import pytest

import skillattest.cert.keyless as keyless
from skillattest.cert.badge import render_badge_from_certificate
from skillattest.cert.keyless import IdentityPin, KeylessIdentity, sign_payload_keyless
from skillattest.cert.models import verify_certificate
from skillattest.cert.signer import generate_keypair, is_signed, load_public_key, verify_envelope
from skillattest.cli import main as cli
from skillattest.errors import SigningError
from tests.conftest import make_skill

REPO = "acme/skills"
WORKFLOW = f"https://github.com/{REPO}/.github/workflows/certify.yml@refs/heads/main"


class FakeBackend:
    """Signs by recording a digest; verifies digest + identity pin."""

    def __init__(self, repository: str = REPO):
        self.who = KeylessIdentity(identity=WORKFLOW, issuer=keyless.GITHUB_ACTIONS_ISSUER, repository=repository)

    def sign(self, data: bytes):
        bundle = {"fake": True, "digest": hashlib.sha256(data).hexdigest(), "repo": self.who.repository}
        return json.dumps(bundle), self.who

    def verify(self, data: bytes, bundle_json: str, pin: IdentityPin) -> KeylessIdentity:
        bundle = json.loads(bundle_json)
        if bundle["digest"] != hashlib.sha256(data).hexdigest():
            raise ValueError("signature does not match the payload")
        if pin.github_repo and pin.github_repo != bundle["repo"]:
            raise ValueError(f"signed by {bundle['repo']}, not {pin.github_repo}")
        if pin.identity and pin.identity != self.who.identity:
            raise ValueError("identity mismatch")
        return self.who


@pytest.fixture
def fake_sigstore(monkeypatch):
    backend = FakeBackend()
    monkeypatch.setattr(keyless, "_backend", backend)
    monkeypatch.setattr(keyless, "keyless_available", lambda: True)
    monkeypatch.setenv("SIGSTORE_ID_TOKEN", "fake-oidc-token")
    return backend


PAYLOAD = {"schema": "skillattest-certificate/v1", "grade": "B", "expires_at": "2099-01-01T00:00:00Z", "skills": []}


class TestEnvelope:
    def test_keyless_envelope_shape(self, fake_sigstore):
        env = sign_payload_keyless(PAYLOAD, issuer_name="ACME", tool_version="x")
        assert env["algorithm"] == "sigstore"
        assert env["signature"] is None and env["public_key"] is None
        assert env["sigstore_bundle"]["fake"] is True
        assert env["signer_identity"] == WORKFLOW
        assert is_signed(env)
        assert "verified" in render_badge_from_certificate(env)  # not "unsigned"

    def test_verifies_and_reports_identity(self, fake_sigstore):
        result = verify_envelope(sign_payload_keyless(PAYLOAD), pin=IdentityPin(github_repo=REPO))
        assert result.valid
        assert REPO in result.identity

    def test_tampered_payload_rejected(self, fake_sigstore):
        env = sign_payload_keyless(PAYLOAD)
        env["payload"]["grade"] = "A"
        result = verify_envelope(env)
        assert not result.valid
        assert "keyless signature verification failed" in result.errors[0]

    def test_wrong_repository_rejected(self, fake_sigstore):
        result = verify_envelope(sign_payload_keyless(PAYLOAD), pin=IdentityPin(github_repo="mallory/skills"))
        assert not result.valid

    def test_unsigned_fields_are_not_trusted(self, fake_sigstore):
        """The informational signer_identity can be edited; verify ignores it."""
        env = sign_payload_keyless(PAYLOAD)
        env["signer_identity"] = "https://github.com/trusted/org/.github/workflows/x.yml@refs/heads/main"
        result = verify_envelope(env)
        assert result.valid and "trusted/org" not in result.identity

    def test_pubkey_flag_refused_for_keyless(self, fake_sigstore, tmp_path):
        _, pub = generate_keypair(tmp_path)
        result = verify_envelope(sign_payload_keyless(PAYLOAD), public_key=load_public_key(pub))
        assert not result.valid and "--github-repo" in result.errors[0]

    def test_missing_bundle_is_malformed(self):
        result = verify_envelope({"payload": PAYLOAD, "algorithm": "sigstore", "signature": None})
        assert not result.valid and "malformed" in result.errors[0]


class TestCertifyAndVerifyCli:
    def test_round_trip_with_repository_pin(self, fake_sigstore, tmp_path, capsys):
        skill = make_skill(tmp_path / "s", name="keyless-skill")  # no tests: no sandbox needed
        assert cli(["certify", str(skill), "--keyless", "--no-color"]) == 0
        envelope = json.loads((skill / ".skillattest" / "skillattest.cert.json").read_text(encoding="utf-8"))
        assert envelope["algorithm"] == "sigstore"
        capsys.readouterr()
        assert cli(["verify", str(skill), "--github-repo", REPO, "--no-color"]) == 0
        assert "Signed by:" in capsys.readouterr().out
        assert cli(["verify", str(skill), "--github-repo", "mallory/skills", "--no-color"]) == 1

    def test_content_drift_still_detected(self, fake_sigstore, tmp_path):
        skill = make_skill(tmp_path / "s", name="keyless-skill")
        assert cli(["certify", str(skill), "--keyless"]) == 0
        (skill / "SKILL.md").write_text("changed\n", encoding="utf-8")
        result, _ = verify_certificate(
            json.loads((skill / ".skillattest" / "skillattest.cert.json").read_text(encoding="utf-8")),
            skill_path=skill,
        )
        assert not result.valid

    def test_keyless_without_ci_identity_fails_fast(self, monkeypatch, tmp_path, capsys):
        monkeypatch.setattr(keyless, "keyless_available", lambda: True)
        monkeypatch.delenv("SIGSTORE_ID_TOKEN", raising=False)
        monkeypatch.delenv("ACTIONS_ID_TOKEN_REQUEST_URL", raising=False)
        import skillattest.pipeline as pipeline

        monkeypatch.setattr(pipeline, "keyless_available", lambda: True)
        assert cli(["certify", str(make_skill(tmp_path)), "--keyless"]) == 2
        assert "id-token: write" in capsys.readouterr().err

    def test_keyless_and_key_are_exclusive(self, tmp_path):
        from skillattest.errors import ConfigError
        from skillattest.pipeline import certify

        with pytest.raises(ConfigError):
            certify(make_skill(tmp_path), keyless=True, key_path="x.key")


@pytest.mark.skipif(not keyless.keyless_available(), reason="sigstore extra not installed")
class TestRealSigstoreBackend:
    """No network: only behaviour that fails before contacting Sigstore."""

    def test_garbage_bundle_is_rejected(self):
        with pytest.raises(ValueError, match="malformed"):
            keyless.SigstoreBackend().verify(b"data", '{"not": "a bundle"}', IdentityPin(github_repo=REPO))

    def test_signing_without_identity_is_a_clean_error(self, monkeypatch):
        monkeypatch.delenv("SIGSTORE_ID_TOKEN", raising=False)
        monkeypatch.delenv("ACTIONS_ID_TOKEN_REQUEST_URL", raising=False)
        monkeypatch.delenv("ACTIONS_ID_TOKEN_REQUEST_TOKEN", raising=False)
        monkeypatch.setattr("sigstore.oidc.detect_credential", lambda *a, **k: None)
        with pytest.raises(SigningError, match="id-token: write"):
            keyless.SigstoreBackend().sign(b"data")
