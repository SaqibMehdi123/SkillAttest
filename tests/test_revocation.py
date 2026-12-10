"""Revocation lists: parsing, matching, fail-closed loading, verify --revocations."""

from __future__ import annotations

import io
import json

import pytest

from skillattest.cert import revocation
from skillattest.cert.revocation import (
    DEFAULT_REVOCATIONS_URL,
    SCHEMA,
    certificate_id,
    load_revocations,
    parse_revocations,
)
from skillattest.errors import ConfigError

PAYLOAD = {
    "grade": "A",
    "score": 97.5,
    "skills": [{"name": "a", "content_hash": "AA" * 32}],
    "collection_hash": "bb" * 32,
}
ENVELOPE = {"payload": PAYLOAD, "signature": "x", "algorithm": "Ed25519"}


def doc(*entries) -> str:
    return json.dumps({"schema": SCHEMA, "updated": "2026-12-09T00:00:00Z", "entries": list(entries)})


def test_matches_each_type():
    lst = parse_revocations(
        doc(
            {"type": "key", "fingerprint": "CC" * 32, "reason": "leaked", "revoked_at": "2026-12-01T00:00:00Z"},
            {"type": "certificate", "certificate": certificate_id(PAYLOAD)},
            {"type": "content", "content_hash": "aa" * 32, "reason": "malicious update"},
            {"type": "identity", "identity": "https://github.com/evil/repo/.github/workflows/x.yml@refs/heads/main"},
        )
    )
    hits = lst.check(
        ENVELOPE,
        fingerprint="cc" * 32,
        identity="https://github.com/evil/repo/.github/workflows/x.yml@refs/heads/main",
    )
    assert [h.type for h in hits] == ["key", "certificate", "content", "identity"]
    assert hits[0].describe() == "the signing key was revoked on 2026-12-01: leaked"


def test_collection_hash_and_no_false_matches():
    lst = parse_revocations(doc({"type": "content", "content_hash": "bb" * 32}))
    assert len(lst.check(ENVELOPE)) == 1
    other = parse_revocations(doc({"type": "key", "fingerprint": "dd" * 32}))
    assert other.check(ENVELOPE, fingerprint="cc" * 32) == []


def test_unverified_fields_are_not_used():
    # The envelope's own (unsigned) fingerprint field must not be trusted:
    # only the fingerprint computed during signature verification counts.
    lst = parse_revocations(doc({"type": "key", "fingerprint": "cc" * 32}))
    envelope = dict(ENVELOPE, public_key_fingerprint="cc" * 32)
    assert lst.check(envelope, fingerprint=None) == []


@pytest.mark.parametrize(
    "text",
    [
        "not json",
        json.dumps({"schema": "other", "entries": []}),
        json.dumps({"schema": SCHEMA}),
        doc({"type": "key"}),
        doc({"type": "bogus", "fingerprint": "x"}),
        doc({"type": "content", "content_hash": "  "}),
    ],
)
def test_malformed_lists_fail_closed(text):
    with pytest.raises(ConfigError):
        parse_revocations(text, "list.json")


def test_load_from_file(tmp_path):
    path = tmp_path / "revocations.json"
    path.write_text(doc({"type": "key", "fingerprint": "cc" * 32}), encoding="utf-8")
    assert len(load_revocations(str(path)).entries) == 1
    with pytest.raises(ConfigError, match="cannot read"):
        load_revocations(str(tmp_path / "missing.json"))


def test_load_from_url_and_errors(monkeypatch):
    seen = []

    class Response(io.BytesIO):
        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

    def fake_urlopen(request, timeout=None):
        seen.append(request.full_url)
        return Response(doc().encode())

    monkeypatch.setattr(revocation.urllib.request, "urlopen", fake_urlopen)
    assert load_revocations().entries == []
    assert seen == [DEFAULT_REVOCATIONS_URL]
    with pytest.raises(ConfigError, match="https"):
        load_revocations("http://example.com/r.json")

    def failing(request, timeout=None):
        raise revocation.urllib.error.URLError("offline")

    monkeypatch.setattr(revocation.urllib.request, "urlopen", failing)
    with pytest.raises(ConfigError, match="offline"):
        load_revocations()


def test_size_limit(tmp_path, monkeypatch):
    monkeypatch.setattr(revocation, "MAX_BYTES", 10)
    path = tmp_path / "r.json"
    path.write_text(doc(), encoding="utf-8")
    with pytest.raises(ConfigError, match="larger than"):
        load_revocations(str(path))


def test_published_list_is_valid():
    from pathlib import Path

    published = Path(__file__).resolve().parents[1] / "revocations.json"
    lst = parse_revocations(published.read_text(encoding="utf-8"), str(published))
    assert lst.updated


def test_cli_verify_with_revocations(tmp_path, capsys):
    import shutil

    from skillattest.cert.signer import generate_keypair, key_fingerprint, load_private_key
    from skillattest.cli import main
    from tests.conftest import make_skill

    skill = make_skill(tmp_path / "skills")
    priv, _ = generate_keypair(tmp_path / "keys", name="k")
    assert main(["certify", str(skill), "--key", str(priv), "--json"]) in (0, 1)
    capsys.readouterr()
    fingerprint = key_fingerprint(load_private_key(priv).public_key())

    clean = tmp_path / "clean.json"
    clean.write_text(doc(), encoding="utf-8")
    assert main(["verify", "--allow-any-issuer", str(skill), "--revocations", str(clean), "--min-grade", "F", "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["revoked"] == []

    revoked = tmp_path / "revoked.json"
    revoked.write_text(doc({"type": "key", "fingerprint": fingerprint, "reason": "key leaked"}), encoding="utf-8")
    assert main(["verify", "--allow-any-issuer", str(skill), "--revocations", str(revoked), "--min-grade", "F", "--json"]) == 1
    assert json.loads(capsys.readouterr().out)["revoked"] == ["the signing key was revoked: key leaked"]

    assert main(["verify", "--allow-any-issuer", str(skill), "--revocations", str(revoked), "--min-grade", "F", "--no-color"]) == 1
    assert "REVOKED: the signing key was revoked: key leaked" in capsys.readouterr().out

    # Fail closed: an unreadable list is an error, not a pass.
    assert main(["verify", str(skill), "--revocations", str(tmp_path / "missing.json")]) == 2
    shutil.rmtree(tmp_path / "keys")
