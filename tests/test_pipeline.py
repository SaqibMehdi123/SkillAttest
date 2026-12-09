"""Tests for the end-to-end certification pipeline (discover->scan->test->grade->sign)."""

from __future__ import annotations

import json

import pytest

from skillattest.cert.models import verify_certificate
from skillattest.cert.signer import generate_keypair, load_public_key
from skillattest.errors import SigningError
from skillattest.pipeline import BADGE_FILE, CERT_FILE, REPORT_FILE, SARIF_FILE, certify
from skillattest.security.models import Severity
from tests.test_scanner import EXPECTED_RULES


@pytest.fixture(scope="module")
def signing_key(tmp_path_factory):
    d = tmp_path_factory.mktemp("pipeline-keys")
    priv, _ = generate_keypair(d, name="pipeline")
    return priv


class TestCertifyValidSkill:
    @pytest.mark.sandbox
    def test_full_pass(self, valid_skill, signing_key, tmp_path):
        out_dir = tmp_path / "artifacts"
        outcome = certify(
            valid_skill,
            key_path=str(signing_key),
            out_dir=str(out_dir),
            issuer_name="Pipeline Test",
            validity_days=30,
        )
        # grade A: clean scan + fully passing suite
        assert outcome.grade.grade == "A"
        assert outcome.passed is True
        assert outcome.signed is True
        assert outcome.report.passed is True
        assert [s.all_passed for s in outcome.summaries] == [True]

        # artifacts written
        assert (out_dir / CERT_FILE).is_file()
        assert (out_dir / BADGE_FILE).is_file()
        assert (out_dir / REPORT_FILE).is_file()
        assert (out_dir / SARIF_FILE).is_file()

        # certificate verifies and embeds issuer info
        envelope = json.loads((out_dir / CERT_FILE).read_text())
        assert envelope["issuer_name"] == "Pipeline Test"
        result, warnings = verify_certificate(envelope, skill_path=valid_skill)
        assert result.valid is True
        assert warnings == []
        assert result.payload["grade"] == "A"

    @pytest.mark.sandbox
    def test_default_out_dir_is_skillattest_folder(self, valid_skill, signing_key):
        outcome = certify(valid_skill, key_path=str(signing_key))
        try:
            expected = valid_skill / ".skillattest"
            assert outcome.cert_path == expected / CERT_FILE
            assert (expected / CERT_FILE).is_file()
        finally:
            import shutil

            shutil.rmtree(valid_skill / ".skillattest", ignore_errors=True)

    @pytest.mark.sandbox
    def test_unsigned_mode(self, valid_skill, tmp_path):
        outcome = certify(
            valid_skill, unsigned=True, out_dir=str(tmp_path / "out")
        )
        assert outcome.signed is False
        envelope = json.loads((tmp_path / "out" / CERT_FILE).read_text())
        assert envelope["signature"] is None
        result, _ = verify_certificate(envelope, skill_path=valid_skill)
        assert result.valid is False
        assert "unsigned" in result.errors[0]

    def test_missing_key_raises(self, valid_skill, tmp_path):
        with pytest.raises(SigningError, match="no signing key"):
            certify(valid_skill, key_path=str(tmp_path / "nope.key"))


class TestCertifyNegativeOutcomes:
    def test_malicious_skill_gets_F(self, malicious_skill, signing_key, tmp_path):
        outcome = certify(
            malicious_skill,
            key_path=str(signing_key),
            out_dir=str(tmp_path / "out"),
        )
        assert outcome.grade.grade == "F"
        assert outcome.passed is False
        assert outcome.report.passed is False
        # artifacts still written - the F certificate documents the failure
        assert (tmp_path / "out" / CERT_FILE).is_file()
        assert json.loads((tmp_path / "out" / CERT_FILE).read_text())["payload"]["grade"] == "F"

    @pytest.mark.sandbox
    def test_failing_tests_fail_outcome(self, fixtures, signing_key, tmp_path):
        """A clean scan but a fully failing suite: score halves to 50 -> F,
        and the outcome (CI verdict) is negative."""
        outcome = certify(
            fixtures / "broken-adder",
            key_path=str(signing_key),
            out_dir=str(tmp_path / "out"),
        )
        assert outcome.grade.grade == "F"  # 0% pass rate: (100 + 0) / 2 = 50
        assert outcome.report.passed is True  # security clean
        assert outcome.passed is False  # but tests failed
        assert any("failing" in r for r in outcome.grade.reasons)

    def test_no_suite_at_all(self, fixtures, signing_key, tmp_path):
        outcome = certify(
            fixtures / "collection-repo",
            key_path=str(signing_key),
            out_dir=str(tmp_path / "out"),
        )
        assert outcome.grade.grade == "B"  # capped
        assert outcome.passed is True  # still passable - just not A
        assert len(outcome.units) == 2
        # collection grade is the weakest
        assert outcome.payload["grade"] == "B"


class TestPolicyAndSuppression:
    @pytest.mark.sandbox
    def test_suppress_info_rule_changes_nothing_critical(self, valid_skill, signing_key, tmp_path):
        outcome = certify(
            valid_skill,
            key_path=str(signing_key),
            out_dir=str(tmp_path / "out"),
            suppress=["ST-SEC-014"],
        )
        assert outcome.passed is True
        assert "ST-SEC-014" in outcome.payload["policy"]["suppressed_rules"]

    def test_fail_on_medium_policy(self, fixtures, signing_key, tmp_path):
        """The malicious fixture has MEDIUM findings; a medium policy must fail it."""
        outcome = certify(
            malicious_skill_fixture(fixtures),
            key_path=str(signing_key),
            out_dir=str(tmp_path / "out"),
            fail_on=Severity.MEDIUM,
        )
        assert outcome.report.passed is False


def malicious_skill_fixture(fixtures):
    return fixtures / "malicious-skill"


class TestCustomRulesInPipeline:
    @pytest.mark.sandbox
    def test_custom_rule_pack_integrated(self, valid_skill, signing_key, tmp_path):
        rules_dir = tmp_path / "rules"
        rules_dir.mkdir()
        (rules_dir / "org.yaml").write_text(
            "- id: ORG-BAN-URL\n  severity: high\n  pattern: \"example-banned\\\\.dev\"\n"
            "  title: Banned domain\n"
        )
        out_dir = tmp_path / "out"
        outcome = certify(
            valid_skill, key_path=str(signing_key), out_dir=str(out_dir),
            custom_rules_dir=rules_dir,
        )
        assert outcome.passed is True  # valid-skill has no banned domain
        assert outcome.report.rules_run == EXPECTED_RULES + 1  # builtins + 1 custom


class TestSarifArtifacts:
    @pytest.mark.sandbox
    def test_sarif_written_by_certify(self, valid_skill, signing_key, tmp_path):
        out_dir = tmp_path / "out"
        certify(valid_skill, key_path=str(signing_key), out_dir=str(out_dir))
        sarif = json.loads((out_dir / SARIF_FILE).read_text())
        assert sarif["version"] == "2.1.0"
        assert sarif["$schema"].endswith("sarif-2.1.0.json")
        assert sarif["runs"][0]["tool"]["driver"]["name"] == "skillattest"


class TestTrustedKeyVerification:
    @pytest.mark.sandbox
    def test_verify_with_explicit_pubkey(self, valid_skill, signing_key, tmp_path):
        out_dir = tmp_path / "out"
        certify(valid_skill, key_path=str(signing_key), out_dir=str(out_dir))
        envelope = json.loads((out_dir / CERT_FILE).read_text())
        pub = load_public_key(str(signing_key).replace(".key", ".pub"))
        result, _ = verify_certificate(envelope, skill_path=valid_skill, public_key=pub)
        assert result.valid is True

    @pytest.mark.sandbox
    def test_verify_with_wrong_pubkey(self, valid_skill, signing_key, tmp_path):
        other = generate_keypair(tmp_path / "other", name="other")
        out_dir = tmp_path / "out"
        certify(valid_skill, key_path=str(signing_key), out_dir=str(out_dir))
        envelope = json.loads((out_dir / CERT_FILE).read_text())
        wrong_pub = load_public_key(str(other[1]))
        result, _ = verify_certificate(envelope, public_key=wrong_pub)
        assert result.valid is False


class TestParallelSuites:
    @pytest.mark.sandbox
    def test_jobs_matches_sequential_results_and_order(self, fixtures, tmp_path):
        import shutil

        from skillattest.formats import discover_skills
        from skillattest.pipeline import run_unit_suites
        from skillattest.testing.sandbox.policy import SandboxPolicy

        repo = tmp_path / "collection" / "skills"
        repo.mkdir(parents=True)
        for name in ("text-reverser", "broken-adder"):
            shutil.copytree(fixtures / name, repo / name)
        units = discover_skills(repo.parent)
        assert len(units) == 2
        sequential = run_unit_suites(units, base_policy=SandboxPolicy(), jobs=1)
        parallel = run_unit_suites(units, base_policy=SandboxPolicy(), jobs=2)
        assert [s.skill_dir for s in parallel] == [s.skill_dir for s in sequential]
        assert [(s.passed, s.total) for s in parallel] == [(s.passed, s.total) for s in sequential]


def test_jobs_option_rejects_zero():
    from skillattest.cli import build_parser

    with pytest.raises(SystemExit):
        build_parser().parse_args(["test", ".", "--jobs", "0"])
    assert build_parser().parse_args(["certify", ".", "-j", "3"]).jobs == 3
