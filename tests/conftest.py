"""Shared fixtures for the SkillAttest test suite.

Isolation rules for every test:
* ``HOME`` is redirected to a temp directory so nothing ever touches the
  developer's real ``~/.skillattest`` keys;
* all ``SKILLATTEST_LLM_*`` variables are cleared so tests run in offline-first
  mode unless a test explicitly configures a (local) judge;
* ``NO_COLOR`` is cleared so output tests are deterministic.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

TESTS_DIR = Path(__file__).resolve().parent
REPO_ROOT = TESTS_DIR.parent
FIXTURES = TESTS_DIR / "fixtures"

# Make "import skillattest" work even without the editable install.
SRC = REPO_ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))


@pytest.fixture(autouse=True)
def isolated_environment(tmp_path, monkeypatch):
    """Guarantee a hermetic environment for every test."""
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    monkeypatch.delenv("NO_COLOR", raising=False)
    monkeypatch.delenv("SKILLATTEST_SANDBOX", raising=False)
    for var in (
        "SKILLATTEST_LLM_BASE_URL",
        "SKILLATTEST_LLM_API_KEY",
        "SKILLATTEST_LLM_MODEL",
        "SKILLATTEST_LLM_TIMEOUT",
    ):
        monkeypatch.delenv(var, raising=False)
    yield home


@pytest.fixture
def fixtures() -> Path:
    return FIXTURES


@pytest.fixture
def valid_skill(fixtures) -> Path:
    return fixtures / "text-reverser"


@pytest.fixture
def malicious_skill(fixtures) -> Path:
    return fixtures / "malicious-skill"


def make_skill(
    root: Path,
    name: str = "demo-skill",
    description: str = "A demo skill used by the test suite. It demonstrates the format.",
    body: str | None = None,
) -> Path:
    """Create a minimal but spec-valid agent skill directory."""
    skill_dir = root / name
    skill_dir.mkdir(parents=True)
    skill_dir.joinpath("SKILL.md").write_text(
        "---\n"
        f"name: {name}\n"
        f"description: {description}\n"
        "---\n\n"
        "# Demo Skill\n\n"
        + (body or "Follow the user's instructions carefully and reverse the text.\n"),
        encoding="utf-8",
    )
    return skill_dir
