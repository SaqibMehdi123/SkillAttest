"""The simple path: `check`, `verify <folder>` and automatic sandbox choice."""

from __future__ import annotations

import json

import pytest

from skillattest.cert.signer import generate_keypair
from skillattest.cli import main as cli
from skillattest.quickcheck import NO_ISOLATION_NOTE, check
from tests.conftest import make_skill


def _no_isolation(monkeypatch):
    """Simulate a laptop without Linux namespaces or Docker."""
    import skillattest.testing.sandbox as sandbox
    import skillattest.testing.sandbox.namespace as ns

    monkeypatch.setattr(ns, "_ns_support", False)
    monkeypatch.setattr(sandbox, "docker_available", lambda: False)


class TestCheckCommand:
    def test_clean_skill_without_tests_passes_and_suggests_init(self, tmp_path, capsys):
        skill = make_skill(tmp_path)
        assert cli(["check", str(skill), "--no-color"]) == 0
        out = capsys.readouterr().out
        assert "PASS" in out
        assert "skillattest init" in out  # tells the user how to reach grade A

    def test_malicious_skill_fails_with_fixes(self, malicious_skill, capsys):
        assert cli(["check", str(malicious_skill), "--no-color"]) == 1
        out = capsys.readouterr().out
        assert "FAIL - " in out and "serious problem" in out
        assert "How to fix:" in out

    def test_defaults_to_current_directory(self, tmp_path, monkeypatch, capsys):
        skill = make_skill(tmp_path, name="here-skill")
        monkeypatch.chdir(skill)
        assert cli(["check", "--no-color"]) == 0
        assert "here-skill" in capsys.readouterr().out

    def test_tests_skipped_cleanly_without_isolation(self, valid_skill, monkeypatch, capsys):
        """`check` stays useful on laptops: no isolation -> tests skipped, said plainly."""
        _no_isolation(monkeypatch)
        assert cli(["check", str(valid_skill), "--no-color"]) == 0
        out = capsys.readouterr().out
        assert NO_ISOLATION_NOTE in out
        assert "--sandbox docker" in out

    def test_json_output(self, malicious_skill, capsys):
        assert cli(["check", str(malicious_skill), "--json"]) == 1
        data = json.loads(capsys.readouterr().out)
        assert data["passed"] is False
        assert data["grade"] == "F"
        assert data["security"]["serious"] > 0
        assert data["problems"] and data["next_step"]

    def test_check_writes_no_files(self, tmp_path):
        skill = make_skill(tmp_path)
        before = sorted(p.name for p in skill.rglob("*"))
        check(skill)
        assert sorted(p.name for p in skill.rglob("*")) == before

    @pytest.mark.sandbox
    def test_tested_skill_reaches_grade_a(self, valid_skill):
        outcome = check(valid_skill)
        assert outcome.passed and outcome.grade.grade == "A"
        assert "certify" in outcome.next_step


class TestVerifyFolder:
    def _certified(self, tmp_path):
        skill = make_skill(tmp_path / "s", name="folder-skill")  # no tests: no sandbox needed
        priv, _ = generate_keypair(tmp_path / "keys")
        assert cli(["certify", str(skill), "--key", str(priv), "--no-color"]) == 0
        return skill

    def test_verify_accepts_skill_folder(self, tmp_path):
        skill = self._certified(tmp_path)
        pub = str(tmp_path / "keys" / "skillattest.pub")
        assert cli(["verify", str(skill), "--pubkey", pub, "--no-color"]) == 0

    def test_verify_accepts_artifact_folder(self, tmp_path):
        skill = self._certified(tmp_path)
        assert cli(["verify", "--allow-any-issuer", str(skill / ".skillattest"), "--no-color"]) == 0

    def test_folder_form_still_detects_tampering(self, tmp_path):
        skill = self._certified(tmp_path)
        (skill / "SKILL.md").write_text("tampered\n", encoding="utf-8")
        assert cli(["verify", "--allow-any-issuer", str(skill), "--no-color"]) == 1

    def test_folder_without_certificate_explains(self, tmp_path, capsys):
        skill = make_skill(tmp_path)
        assert cli(["verify", str(skill)]) == 2
        assert "skillattest certify" in capsys.readouterr().err


class TestAutoSandbox:
    def test_prefers_namespaces_then_docker(self, monkeypatch):
        import skillattest.testing.sandbox as sandbox

        monkeypatch.setattr(sandbox, "namespaces_supported", lambda: True)
        assert sandbox.choose_mode("auto") == "local"
        monkeypatch.setattr(sandbox, "namespaces_supported", lambda: False)
        monkeypatch.setattr(sandbox, "docker_available", lambda: True)
        assert sandbox.choose_mode("auto") == "docker"
        monkeypatch.setattr(sandbox, "docker_available", lambda: False)
        assert sandbox.choose_mode("auto") is None
        assert sandbox.choose_mode("docker") == "docker"  # explicit choice wins

    def test_certify_still_fails_closed_without_isolation(self, valid_skill, tmp_path, monkeypatch, capsys):
        _no_isolation(monkeypatch)
        rc = cli(["certify", str(valid_skill), "--unsigned", "--out", str(tmp_path / "o"), "--no-color"])
        assert rc == 2
        assert "cannot isolate" in capsys.readouterr().err


def test_no_arguments_shows_quick_start(capsys):
    assert cli([]) == 2
    assert "skillattest check" in capsys.readouterr().out
