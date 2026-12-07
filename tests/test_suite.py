"""Tests for test-suite model loading and validation."""

from __future__ import annotations

import json

import pytest

from skillattest.errors import SuiteError
from skillattest.testing.suite import find_suite, load_suite

VALID_SUITE = """\
suite: demo
description: Suite for parser tests.

cases:
  - name: first case
    run: echo hello
    expect:
      exit_code: 0
      stdout:
        contains: hello
"""


class TestFindSuite:
    def test_finds_root_yaml(self, tmp_path):
        (tmp_path / "skillattest.yaml").write_text(VALID_SUITE)
        assert find_suite(tmp_path) == tmp_path / "skillattest.yaml"

    def test_finds_tests_subfolder(self, tmp_path):
        (tmp_path / "tests").mkdir()
        (tmp_path / "tests" / "skillattest.yaml").write_text(VALID_SUITE)
        assert find_suite(tmp_path) == tmp_path / "tests" / "skillattest.yaml"

    def test_prefers_root_over_tests(self, tmp_path):
        (tmp_path / "skillattest.yaml").write_text(VALID_SUITE)
        (tmp_path / "tests").mkdir()
        (tmp_path / "tests" / "skillattest.yaml").write_text(VALID_SUITE)
        assert find_suite(tmp_path) == tmp_path / "skillattest.yaml"

    def test_no_suite(self, tmp_path):
        assert find_suite(tmp_path) is None

    def test_json_variant(self, tmp_path):
        (tmp_path / "skillattest.json").write_text(json.dumps({"suite": "x", "cases": []}))
        assert find_suite(tmp_path) == tmp_path / "skillattest.json"


class TestLoadSuite:
    def test_load_valid_yaml(self, tmp_path):
        path = tmp_path / "skillattest.yaml"
        path.write_text(VALID_SUITE)
        suite = load_suite(path)
        assert suite.name == "demo"
        assert len(suite.cases) == 1
        case = suite.cases[0]
        assert case.name == "first case"
        assert case.run == "echo hello"
        assert case.expect.exit_code == 0
        assert case.expect.stdout.contains == ("hello",)
        assert suite.skill_dir == tmp_path

    def test_skill_dir_when_suite_in_tests_folder(self, tmp_path):
        (tmp_path / "tests").mkdir()
        path = tmp_path / "tests" / "skillattest.yaml"
        path.write_text(VALID_SUITE)
        assert load_suite(path).skill_dir == tmp_path

    def test_full_expectation_surface(self, tmp_path):
        path = tmp_path / "skillattest.yaml"
        path.write_text(
            "cases:\n"
            "  - name: full\n"
            "    run: do --thing\n"
            "    timeout: 5\n"
            "    network: allow\n"
            "    env:\n"
            "      MODE: fast\n"
            "    files:\n"
            "      seed.txt: data\n"
            "    expect:\n"
            "      exit_code: null\n"
            "      stdout:\n"
            "        contains: [a, b]\n"
            "        not_contains: c\n"
            "        matches: 'x+'\n"
            "      stderr:\n"
            "        contains: warn\n"
            "      files:\n"
            "        out.txt:\n"
            "          contains: done\n"
            "        temp.log:\n"
            "          exists: false\n"
            "      judge:\n"
            "        criterion: The output is helpful\n"
            "        threshold: 0.9\n"
        )
        case = load_suite(path).cases[0]
        assert case.timeout == 5.0
        assert case.network == "allow"
        assert case.env == {"MODE": "fast"}
        assert case.files == {"seed.txt": "data"}
        assert case.expect.exit_code is None
        assert case.expect.stdout.contains == ("a", "b")
        assert case.expect.stdout.not_contains == ("c",)
        assert case.expect.stdout.matches == ("x+",)
        assert case.expect.files["out.txt"].contains == ("done",)
        assert case.expect.files["temp.log"].exists is False
        assert case.expect.judge.criterion == "The output is helpful"
        assert case.expect.judge.threshold == 0.9

    def test_json_suite_equivalent(self, tmp_path):
        path = tmp_path / "skillattest.json"
        path.write_text(
            json.dumps(
                {
                    "suite": "json-demo",
                    "cases": [
                        {"name": "n", "run": "echo x", "expect": {"exit_code": 0}}
                    ],
                }
            )
        )
        suite = load_suite(path)
        assert suite.name == "json-demo"
        assert suite.cases[0].expect.exit_code == 0

    def test_empty_cases_rejected(self, tmp_path):
        # An empty suite proves nothing; it is an authoring error, not a
        # silently "untested" skill.
        path = tmp_path / "skillattest.yaml"
        path.write_text("suite: empty\ncases: []\n")
        with pytest.raises(SuiteError, match="no cases"):
            load_suite(path)


class TestLoadSuiteErrors:
    def _write(self, tmp_path, text, name="skillattest.yaml"):
        path = tmp_path / name
        path.write_text(text)
        return path

    def test_missing_file(self, tmp_path):
        with pytest.raises(SuiteError, match="not found"):
            load_suite(tmp_path / "nope.yaml")

    def test_invalid_yaml(self, tmp_path):
        with pytest.raises(SuiteError, match="invalid YAML"):
            load_suite(self._write(tmp_path, "a: 1\n    b: 2\n"))

    def test_invalid_json(self, tmp_path):
        with pytest.raises(SuiteError, match="invalid JSON"):
            load_suite(self._write(tmp_path, "{oops", name="skillattest.json"))

    def test_top_level_not_mapping(self, tmp_path):
        with pytest.raises(SuiteError, match="mapping"):
            load_suite(self._write(tmp_path, "- a\n- b\n"))

    def test_cases_not_list(self, tmp_path):
        with pytest.raises(SuiteError, match="'cases' must be a list"):
            load_suite(self._write(tmp_path, "cases: oops\n"))

    def test_case_missing_name(self, tmp_path):
        with pytest.raises(SuiteError, match="'name' is required"):
            load_suite(self._write(tmp_path, "cases:\n  - run: x\n"))

    def test_case_missing_run(self, tmp_path):
        with pytest.raises(SuiteError, match="'run' is required"):
            load_suite(self._write(tmp_path, "cases:\n  - name: n\n"))

    def test_case_not_mapping(self, tmp_path):
        with pytest.raises(SuiteError, match="must be a mapping"):
            load_suite(self._write(tmp_path, "cases:\n  - just-a-string\n"))

    def test_bad_exit_code(self, tmp_path):
        with pytest.raises(SuiteError, match="exit_code"):
            load_suite(self._write(tmp_path, "cases:\n  - name: n\n    run: x\n    expect:\n      exit_code: zero\n"))

    def test_bad_network(self, tmp_path):
        with pytest.raises(SuiteError, match="network"):
            load_suite(self._write(tmp_path, "cases:\n  - name: n\n    run: x\n    network: maybe\n"))

    def test_bad_timeout(self, tmp_path):
        with pytest.raises(SuiteError, match="timeout"):
            load_suite(self._write(tmp_path, "cases:\n  - name: n\n    run: x\n    timeout: -3\n"))

    def test_judge_without_criterion(self, tmp_path):
        with pytest.raises(SuiteError, match="criterion"):
            load_suite(self._write(tmp_path, "cases:\n  - name: n\n    run: x\n    expect:\n      judge:\n        threshold: 0.5\n"))

    def test_judge_threshold_out_of_range(self, tmp_path):
        with pytest.raises(SuiteError, match="threshold"):
            load_suite(self._write(tmp_path, "cases:\n  - name: n\n    run: x\n    expect:\n      judge:\n        criterion: y\n        threshold: 1.5\n"))

    def test_env_not_mapping(self, tmp_path):
        with pytest.raises(SuiteError, match="'env'"):
            load_suite(self._write(tmp_path, "cases:\n  - name: n\n    run: x\n    env: oops\n"))

    def test_files_expectations_not_mapping(self, tmp_path):
        with pytest.raises(SuiteError, match="files"):
            load_suite(self._write(tmp_path, "cases:\n  - name: n\n    run: x\n    expect:\n      files: oops\n"))
