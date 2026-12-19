"""What a test case proves: runs the skill's own code, checks its output."""

from __future__ import annotations

from pathlib import Path

import pytest

from skillattest.testing.suite import TestCase as SuiteCase
from skillattest.testing.suite import case_checks_content, case_exercises_skill

FILES = ("SKILL.md", "scripts/reverse.py", "run.sh", "README.md", "skillattest.yaml", "references/guide.md")


def case(run: str, expect: dict | None = None) -> SuiteCase:
    return SuiteCase.from_mapping({"name": "c", "run": run, **({"expect": expect} if expect else {})}, 0, Path("s.yaml"))


class TestExercisesSkill:
    @pytest.mark.parametrize(
        "run",
        [
            "python3 scripts/reverse.py --text hello",
            "./run.sh --check",
            "sh run.sh",
            "echo hi | python3 scripts/reverse.py",
            "FOO=1 python3 ./scripts/reverse.py",
            "cd scripts && python3 reverse.py",
        ],
    )
    def test_running_own_code(self, run):
        assert case_exercises_skill(case(run), FILES)

    @pytest.mark.parametrize(
        "run",
        [
            "echo hello",
            "true",
            "cat scripts/reverse.py",
            "grep -q def scripts/reverse.py",
            "test -f run.sh",
            "cat SKILL.md",
            "python3 -c 'print(1)'",
            "ls references/guide.md",
        ],
    )
    def test_not_running_own_code(self, run):
        assert not case_exercises_skill(case(run), FILES)

    def test_instruction_only_skill_has_no_code(self):
        assert not case_exercises_skill(case("cat SKILL.md"), ("SKILL.md", "references/a.md"))


class TestChecksContent:
    @pytest.mark.parametrize(
        "expect",
        [
            {"stdout": {"contains": "olleh"}},
            {"stdout": "olleh"},
            {"stderr": {"matches": "error: .+"}},
            {"files": {"out.txt": {"contains": "x"}}},
            {"judge": {"criterion": "a haiku"}},
        ],
    )
    def test_content_checks(self, expect):
        assert case_checks_content(case("x", expect))

    @pytest.mark.parametrize(
        "expect",
        [
            None,
            {"exit_code": 0},
            {"stdout": {"not_contains": "error"}},
            {"stdout": {"matches": ".*"}},
            {"stdout": {"contains": "  "}},
            {"files": {"out.txt": True}},
        ],
    )
    def test_not_content_checks(self, expect):
        assert not case_checks_content(case("x", expect))

