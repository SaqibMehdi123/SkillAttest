"""Tests for the functional test runner: expectations, judges, summaries."""

from __future__ import annotations

import pytest

from skillattest.formats.base import discover_skills
from skillattest.testing.runner import run_suite
from skillattest.testing.sandbox import SandboxPolicy
from skillattest.testing.suite import load_suite


def run_skill_suite(skill_dir, **kwargs):
    units = discover_skills(skill_dir)
    suite = load_suite(skill_dir / "skillattest.yaml")
    assert units, f"no units discovered in {skill_dir}"
    return run_suite(suite, units[0], **kwargs)


def make_probe_skill(tmp_path, suite_text):
    """A spec-valid throwaway skill with the given suite content."""
    skill = tmp_path / "probe-skill"
    skill.mkdir()
    (skill / "SKILL.md").write_text(
        "---\nname: probe-skill\ndescription: Probe skill for runner tests.\n---\nbody\n"
    )
    (skill / "skillattest.yaml").write_text(suite_text)
    return skill


class TestValidSuitePasses:
    @pytest.mark.sandbox
    def test_all_cases_pass(self, valid_skill):
        summary = run_skill_suite(valid_skill)
        assert summary.total == 5
        assert summary.passed == 5
        assert summary.failed == 0
        assert summary.errored == 0
        assert summary.all_passed is True
        assert summary.pass_rate == 1.0

    @pytest.mark.sandbox
    def test_isolation_case_actually_verified(self, valid_skill):
        """The suite's 'secrets do not leak' case must genuinely pass."""
        summary = run_skill_suite(valid_skill)
        leak_case = next(r for r in summary.results if "secrets do not leak" in r.name)
        assert leak_case.status == "pass"

    @pytest.mark.sandbox
    def test_summary_serializes(self, valid_skill):
        data = run_skill_suite(valid_skill).to_dict()
        assert data["total"] == 5
        assert data["pass_rate"] == 1.0
        assert len(data["results"]) == 5


class TestFailingSuite:
    @pytest.mark.sandbox
    def test_buggy_skill_fails(self, fixtures):
        summary = run_skill_suite(fixtures / "broken-adder")
        assert summary.failed == 1
        assert summary.all_passed is False
        assert summary.pass_rate == 0.0
        result = summary.results[0]
        assert "stdout contains '5'" in result.failed_checks[0].name

    @pytest.mark.sandbox
    def test_missing_command_is_error_or_fail(self, fixtures, tmp_path):
        skill = make_probe_skill(
            tmp_path,
            "cases:\n  - name: runs missing binary\n    run: no-such-command-xyz --flag\n"
            "    expect:\n      exit_code: 0\n",
        )
        summary = run_skill_suite(skill)
        assert summary.results[0].status == "fail"
        assert any("exit_code" in c.name for c in summary.results[0].failed_checks)


class TestExpectationEvaluators:
    def _make_skill(self, tmp_path, suite_text):
        return make_probe_skill(tmp_path, suite_text)

    @pytest.mark.sandbox
    def test_stdout_regex_match(self, tmp_path):
        skill = make_probe_skill(
            tmp_path,
            "cases:\n  - name: r\n    run: echo 'code-12345 done'\n"
            "    expect:\n      stdout:\n        matches: 'code-\\d+'\n",
        )
        summary = run_skill_suite(skill)
        assert summary.results[0].status == "pass"

    @pytest.mark.sandbox
    def test_stdout_not_contains(self, tmp_path):
        skill = make_probe_skill(
            tmp_path,
            "cases:\n  - name: r\n    run: echo 'safe output'\n"
            "    expect:\n      stdout:\n        not_contains: secret\n",
        )
        summary = run_skill_suite(skill)
        assert summary.results[0].status == "pass"

    @pytest.mark.sandbox
    def test_file_created_with_content(self, tmp_path):
        skill = make_probe_skill(
            tmp_path,
            "cases:\n  - name: r\n    run: sh -c 'echo made > artifact.txt'\n"
            "    expect:\n      files:\n        artifact.txt:\n          contains: made\n",
        )
        summary = run_skill_suite(skill)
        assert summary.results[0].status == "pass"

    @pytest.mark.sandbox
    def test_file_expected_absent(self, tmp_path):
        skill = make_probe_skill(
            tmp_path,
            "cases:\n  - name: r\n    run: 'true'\n"
            "    expect:\n      files:\n        should-not-exist.txt:\n          exists: false\n",
        )
        summary = run_skill_suite(skill)
        assert summary.results[0].status == "pass"

    @pytest.mark.sandbox
    def test_case_fixture_files_provided(self, tmp_path):
        skill = make_probe_skill(
            tmp_path,
            "cases:\n  - name: r\n    run: cat input.txt\n"
            "    files:\n      input.txt: 'seed-data'\n"
            "    expect:\n      stdout:\n        contains: seed-data\n",
        )
        summary = run_skill_suite(skill)
        assert summary.results[0].status == "pass"

    @pytest.mark.sandbox
    def test_case_env_passed_to_command(self, tmp_path):
        skill = make_probe_skill(
            tmp_path,
            "cases:\n  - name: r\n    run: sh -c 'echo MODE=$MODE'\n"
            "    env:\n      MODE: casemode\n"
            "    expect:\n      stdout:\n        contains: casemode\n",
        )
        summary = run_skill_suite(skill)
        assert summary.results[0].status == "pass"

    def test_null_exit_code_without_assertions_rejected(self, tmp_path):
        # 0.2.2: a case that asserts nothing (exit_code: null, no stream,
        # file or judge checks) is an authoring error, not an auto-pass.
        from skillattest.errors import SuiteError

        skill = make_probe_skill(
            tmp_path,
            "cases:\n  - name: r\n    run: sh -c 'exit 3'\n"
            "    expect:\n      exit_code: null\n",
        )
        with pytest.raises(SuiteError, match="asserts nothing"):
            run_skill_suite(skill)

    @pytest.mark.sandbox
    def test_timeout_case_fails(self, tmp_path):
        skill = make_probe_skill(
            tmp_path,
            "cases:\n  - name: slow\n    run: sleep 20\n    timeout: 1\n"
            "    expect:\n      exit_code: 0\n",
        )
        summary = run_skill_suite(skill)
        result = summary.results[0]
        assert result.status == "fail"
        assert any("timed out" in c.detail for c in result.failed_checks)


class TestJudgeIntegration:
    @pytest.mark.sandbox
    def test_judge_skipped_without_config(self, tmp_path):
        skill = make_probe_skill(
            tmp_path,
            "cases:\n  - name: judged\n    run: echo 'a helpful answer'\n"
            "    expect:\n      judge:\n        criterion: Output is helpful\n",
        )
        summary = run_skill_suite(skill)
        assert summary.judge_skipped == 1
        assert summary.judge_used is False
        # 0.2.2: a judge-only case with no LLM is "skipped", not "pass":
        # nothing was actually verified.
        assert summary.results[0].status == "skipped"
        assert any("judge" in c.name for c in summary.results[0].checks)

    @pytest.mark.sandbox
    def test_judge_high_score_passes(self, tmp_path):
        class StubJudge:
            def evaluate(self, criterion, output, case_name=""):
                from skillattest.testing.judges import JudgeVerdict

                assert "helpful" in criterion.lower()
                return JudgeVerdict(score=0.95, reasoning="clearly helpful")

        skill = make_probe_skill(
            tmp_path,
            "cases:\n  - name: judged\n    run: echo 'a helpful answer'\n"
            "    expect:\n      judge:\n        criterion: Output is helpful\n        threshold: 0.8\n",
        )
        summary = run_skill_suite(skill, judge=StubJudge())
        assert summary.judge_used is True
        assert summary.judge_skipped == 0
        assert summary.results[0].status == "pass"
        assert summary.results[0].judge["score"] == 0.95

    @pytest.mark.sandbox
    def test_judge_low_score_fails(self, tmp_path):
        from skillattest.testing.judges import JudgeVerdict

        class StubJudge:
            def evaluate(self, criterion, output, case_name=""):
                return JudgeVerdict(score=0.3, reasoning="not helpful")

        skill = make_probe_skill(
            tmp_path,
            "cases:\n  - name: judged\n    run: echo 'garbage'\n"
            "    expect:\n      judge:\n        criterion: Output is helpful\n        threshold: 0.8\n",
        )
        summary = run_skill_suite(skill, judge=StubJudge())
        assert summary.results[0].status == "fail"

    @pytest.mark.sandbox
    def test_judge_error_recorded(self, tmp_path):
        from skillattest.errors import JudgeError

        class BrokenJudge:
            def evaluate(self, criterion, output, case_name=""):
                raise JudgeError("endpoint down")

        skill = make_probe_skill(
            tmp_path,
            "cases:\n  - name: judged\n    run: echo 'x'\n"
            "    expect:\n      judge:\n        criterion: Output is helpful\n",
        )
        summary = run_skill_suite(skill, judge=BrokenJudge())
        assert summary.results[0].status == "fail"
        assert "endpoint down" in summary.results[0].judge["error"]


class TestWorkrootReuse:
    def test_deterministic_sandbox_dirs(self, tmp_path, valid_skill):
        workroot = tmp_path / "work"
        workroot.mkdir()
        run_skill_suite(valid_skill, workroot=workroot)
        dirs1 = sorted(p.name for p in workroot.iterdir())
        run_skill_suite(valid_skill, workroot=workroot)
        dirs2 = sorted(p.name for p in workroot.iterdir())
        assert dirs1 == dirs2  # reused, not duplicated
        assert len(dirs1) == 5

    @pytest.mark.sandbox
    def test_base_policy_overrides(self, fixtures):
        policy = SandboxPolicy(timeout=5, network="block")
        summary = run_skill_suite(fixtures / "text-reverser", base_policy=policy)
        assert summary.all_passed
