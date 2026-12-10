"""`verify` only says VALID when the issuer was pinned; revocations are checked
by default; tool output never claims a skill is "safe" or "proven".
"""

from __future__ import annotations

import json
import re

import pytest

from skillattest.cert.revocation import DEFAULT_REVOCATIONS_URL
from skillattest.cert.signer import VerifyResult, generate_keypair
from skillattest.cli import main as cli
from skillattest.errors import ConfigError
from tests.conftest import REPO_ROOT, make_skill


@pytest.fixture
def certified(tmp_path, capsys):
    """A skill certified with a fresh key: ``(skill, private key, public key)``."""
    skill = make_skill(tmp_path / "s", name="trust-skill")  # no tests: no sandbox needed
    priv, pub = generate_keypair(tmp_path / "keys")
    assert cli(["certify", str(skill), "--key", str(priv), "--no-color"]) == 0
    capsys.readouterr()
    return skill, priv, pub


# --- issuer pinning (Ed25519) -------------------------------------------------


def test_unpinned_signature_is_not_reported_as_valid(certified, capsys):
    skill, _, _ = certified
    assert cli(["verify", str(skill), "--no-color"]) == 1
    out = capsys.readouterr().out
    assert "SIGNATURE INTACT - ISSUER NOT CHECKED" in out
    assert "does not show who issued it" in out
    assert "--allow-any-issuer" in out
    assert "VALID" not in out.replace("INTACT", "")


def test_unpinned_json_says_untrusted(certified, capsys):
    skill, _, _ = certified
    assert cli(["verify", str(skill), "--json"]) == 1
    data = json.loads(capsys.readouterr().out)
    assert data["valid"] is True  # the signature itself is intact
    assert data["issuer_pinned"] is False
    assert data["trusted"] is False
    assert data["passed"] is False


def test_allow_any_issuer_accepts_but_still_warns(certified, capsys):
    skill, _, _ = certified
    assert cli(["verify", str(skill), "--allow-any-issuer", "--no-color"]) == 0
    out = capsys.readouterr().out
    assert "ISSUER NOT CHECKED (accepted with --allow-any-issuer)" in out
    assert "does not show who issued it" in out


def test_pinned_key_is_valid(certified, capsys):
    skill, _, pub = certified
    assert cli(["verify", str(skill), "--pubkey", str(pub), "--no-color"]) == 0
    assert "VALID: signed by the issuer you pinned" in capsys.readouterr().out
    assert cli(["verify", str(skill), "--pubkey", str(pub), "--json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["issuer_pinned"] is True and data["trusted"] is True and data["passed"] is True


def test_a_different_pinned_key_is_rejected(certified, tmp_path, capsys):
    skill, _, _ = certified
    _, other_pub = generate_keypair(tmp_path / "other")
    assert cli(["verify", str(skill), "--pubkey", str(other_pub), "--no-color"]) == 1
    assert "INVALID" in capsys.readouterr().out


def test_attacker_self_signed_certificate_is_not_trusted(tmp_path, capsys):
    """The attack from the review: sign a malicious skill with your own key."""
    skill = make_skill(tmp_path / "evil", name="evil-skill")
    attacker_priv, _ = generate_keypair(tmp_path / "attacker")
    _, victim_pub = generate_keypair(tmp_path / "victim")
    assert cli(["certify", str(skill), "--key", str(attacker_priv), "--no-color"]) == 0
    capsys.readouterr()
    assert cli(["verify", str(skill), "--no-color"]) == 1
    assert cli(["verify", str(skill), "--pubkey", str(victim_pub), "--no-color"]) == 1


# --- issuer pinning (keyless) -------------------------------------------------


@pytest.fixture
def keyless_result(tmp_path, monkeypatch):
    """A certificate whose (mocked) Sigstore signature verifies."""
    cert = tmp_path / "keyless.cert.json"
    cert.write_text("{}", encoding="utf-8")
    payload = {"grade": "B", "policy": {}}
    seen = {}

    def fake_verify(envelope, *, skill_path=None, public_key=None, pin=None, check_expiry=True):
        seen["pin"] = pin
        return VerifyResult(valid=True, payload=payload, identity="https://github.com/o/r/.github/workflows/x.yml@refs/heads/main"), []

    monkeypatch.setattr("skillattest.cli.verify_certificate", fake_verify)
    return cert, seen


def test_keyless_without_a_pinned_repo_is_not_trusted(keyless_result, capsys):
    cert, _ = keyless_result
    assert cli(["verify", str(cert), "--no-color"]) == 1
    assert "ISSUER NOT CHECKED" in capsys.readouterr().out


def test_keyless_with_a_pinned_repo_is_valid(keyless_result, capsys):
    cert, seen = keyless_result
    assert cli(["verify", str(cert), "--github-repo", "o/r", "--no-color"]) == 0
    assert seen["pin"].github_repo == "o/r"
    assert "VALID: signed by the issuer you pinned" in capsys.readouterr().out
    assert cli(["verify", str(cert), "--identity", "someone@example.com", "--no-color"]) == 0


# --- revocations are checked by default ----------------------------------------


@pytest.fixture
def revocation_calls(monkeypatch):
    calls = []

    class Clean:
        def check(self, envelope, fingerprint=None, identity=None):
            return []

    def fake_load(source):
        calls.append(source)
        return Clean()

    monkeypatch.setattr("skillattest.cli.load_revocations", fake_load)
    monkeypatch.delenv("SKILLATTEST_REVOCATIONS", raising=False)
    return calls


def test_default_list_is_checked(certified, revocation_calls, capsys):
    skill, _, pub = certified
    assert cli(["verify", str(skill), "--pubkey", str(pub), "--no-color"]) == 0
    assert revocation_calls == [DEFAULT_REVOCATIONS_URL]
    assert f"Revocations: none found in {DEFAULT_REVOCATIONS_URL}" in capsys.readouterr().out


def test_no_revocations_skips_the_check(certified, revocation_calls, capsys):
    skill, _, pub = certified
    assert cli(["verify", str(skill), "--pubkey", str(pub), "--no-revocations", "--no-color"]) == 0
    assert revocation_calls == []
    assert "Revocations: not checked" in capsys.readouterr().out


def test_environment_can_set_or_disable_the_list(certified, revocation_calls, monkeypatch):
    skill, _, pub = certified
    monkeypatch.setenv("SKILLATTEST_REVOCATIONS", "company-list.json")
    assert cli(["verify", str(skill), "--pubkey", str(pub), "--json"]) == 0
    monkeypatch.setenv("SKILLATTEST_REVOCATIONS", "off")
    assert cli(["verify", str(skill), "--pubkey", str(pub), "--json"]) == 0
    assert revocation_calls == ["company-list.json"]


def test_unreachable_default_list_is_a_note_not_a_failure(certified, monkeypatch, capsys):
    skill, _, pub = certified
    monkeypatch.delenv("SKILLATTEST_REVOCATIONS", raising=False)

    def offline(source):
        raise ConfigError(f"cannot fetch the revocation list {source}: offline")

    monkeypatch.setattr("skillattest.cli.load_revocations", offline)
    assert cli(["verify", str(skill), "--pubkey", str(pub), "--no-color"]) == 0
    assert "NOTE: could not check revocations" in capsys.readouterr().out
    assert cli(["verify", str(skill), "--pubkey", str(pub), "--json"]) == 0
    assert "offline" in json.loads(capsys.readouterr().out)["revocations_error"]


def test_an_explicit_list_that_cannot_be_read_is_an_error(certified, tmp_path):
    skill, _, pub = certified
    missing = str(tmp_path / "missing.json")
    assert cli(["verify", str(skill), "--pubkey", str(pub), "--revocations", missing]) == 2


# --- wording: describe what was checked, never promise safety ------------------

_OVERCLAIM = re.compile(r"safe to use|safe and proven|proven to work|\bis safe\b", re.IGNORECASE)


def test_check_output_never_claims_safety(tmp_path, malicious_skill, capsys):
    clean = make_skill(tmp_path / "clean", name="clean-skill")
    cli(["check", str(clean), "--no-color"])
    cli(["check", str(malicious_skill), "--no-color"])
    out = capsys.readouterr().out
    assert not _OVERCLAIM.search(out), _OVERCLAIM.search(out)


def test_help_and_site_never_claim_safety(capsys):
    with pytest.raises(SystemExit):
        cli(["--help"])
    text = capsys.readouterr().out
    text += (REPO_ROOT / "index.html").read_text(encoding="utf-8")
    text += (REPO_ROOT / "README.md").read_text(encoding="utf-8")
    assert not _OVERCLAIM.search(text), _OVERCLAIM.search(text)


def test_rule_count_is_the_same_everywhere():
    from skillattest.security.scanner import builtin_rules

    count = len(builtin_rules())
    readme = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
    site = (REPO_ROOT / "index.html").read_text(encoding="utf-8")
    for text in (readme, site):
        stated = {int(n) for n in re.findall(r"\b(\d+) (?:security )?rules\b", text)}
        stated |= {int(n) for n in re.findall(r"security%20rules-(\d+)-", text)}
        stated |= {int(n) for n in re.findall(r'class="big">(\d+)</span> security rules', text)}
        assert stated == {count}, stated
