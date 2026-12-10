"""Shared fixtures for the SkillAttest test suite.

Isolation rules for every test:
* ``HOME`` is redirected to a temp directory so nothing ever touches the
  developer's real ``~/.skillattest`` keys;
* all ``SKILLATTEST_LLM_*`` variables are cleared so tests run in offline-first
  mode unless a test explicitly configures a (local) judge;
* ``NO_COLOR`` is cleared so output tests are deterministic.

A module-level bootstrap below additionally relieves Ubuntu 24.04+'s AppArmor
restriction on unprivileged user namespaces when running inside CI - the
sandbox's namespace isolation is fail-closed and would otherwise refuse to
run on GitHub-hosted ubuntu-latest runners.
"""

from __future__ import annotations

import contextlib
import os
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

TESTS_DIR = Path(__file__).resolve().parent
REPO_ROOT = TESTS_DIR.parent
FIXTURES = TESTS_DIR / "fixtures"

# Make "import skillattest" work even without the editable install.
SRC = REPO_ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))


# --- CI bootstrap: unprivileged user namespaces ---------------------------------
#
# Ubuntu 24.04+ (kernel >= 6.8 with AppArmor) ships
# ``kernel.apparmor_restrict_unprivileged_userns = 1``, which denies
# ``unshare(CLONE_NEWUSER)`` to unprivileged processes. GitHub-hosted
# ubuntu-latest runners enable it, and skillattest's sandbox fails closed
# without user namespaces. Relaxing the sysctl is the standard workaround
# used by container/sandbox projects (podman, bubblewrap, systemd ...) on
# such runners. Best effort only:
#
# * runs only inside CI (``CI``/``GITHUB_ACTIONS`` set), never on a dev box;
# * ``sudo -n`` never prompts and is a no-op without passwordless sudo;
# * anything unexpected (missing sysctl, other value, failure) is ignored.

_USERNS_SYSCTL = "/proc/sys/kernel/apparmor_restrict_unprivileged_userns"


def _relieve_userns_restriction() -> None:
    if not (os.environ.get("CI") or os.environ.get("GITHUB_ACTIONS")):
        return
    if not sys.platform.startswith("linux"):
        return
    try:
        with open(_USERNS_SYSCTL, encoding="ascii") as fh:
            restricted = fh.read().strip() == "1"
    except OSError:
        return  # sysctl not present -> this kernel does not restrict userns
    if not restricted:
        return
    proc = subprocess.run(
        ["sudo", "-n", "sysctl", "-w", "kernel.apparmor_restrict_unprivileged_userns=0"],
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    if proc.returncode == 0:
        print(
            "conftest: relaxed kernel.apparmor_restrict_unprivileged_userns "
            "for this CI job (Ubuntu 24.04+ restricts unprivileged user "
            "namespaces; the sandbox needs them)"
        )
    else:
        print(
            "conftest: WARNING - user namespaces are restricted "
            "(apparmor_restrict_unprivileged_userns=1) and sudo is not "
            "available; sandbox-dependent tests will fail"
        )


_relieve_userns_restriction()


# --- capability markers -----------------------------------------------------------
#
# ``@pytest.mark.sandbox``  - executes test commands in the local namespace
#   sandbox. Fail-closed isolation needs Linux, so these are skipped on other
#   platforms (developer laptops); on Linux - including CI - they always run
#   and must pass.
# ``@pytest.mark.symlinks`` - creates symlinks, which Windows only allows with
#   Developer Mode / admin rights; skipped where the OS refuses.

IS_LINUX = sys.platform.startswith("linux")


def _symlinks_supported() -> bool:
    import tempfile

    with tempfile.TemporaryDirectory() as tmp:
        target = Path(tmp) / "target"
        target.write_text("x", encoding="utf-8")
        try:
            (Path(tmp) / "link").symlink_to(target)
        except (OSError, NotImplementedError):
            return False
    return True


def pytest_configure(config):
    config.addinivalue_line("markers", "sandbox: needs Linux namespace sandbox isolation")
    config.addinivalue_line("markers", "symlinks: needs permission to create symlinks")


def pytest_collection_modifyitems(config, items):
    skip_sandbox = pytest.mark.skip(reason="local sandbox isolation requires Linux namespaces")
    skip_symlinks = pytest.mark.skip(reason="this OS refuses symlink creation for the current user")
    symlinks_ok = None
    for item in items:
        if not IS_LINUX and item.get_closest_marker("sandbox"):
            item.add_marker(skip_sandbox)
        if item.get_closest_marker("symlinks"):
            if symlinks_ok is None:
                symlinks_ok = _symlinks_supported()
            if not symlinks_ok:
                item.add_marker(skip_symlinks)


@contextlib.contextmanager
def certificates_issued_days_ago(days: int):
    """Certificates built inside this block are dated ``days`` in the past.

    The honest way to fabricate an old (e.g. expired) certificate: move the
    issuing clock back. A negative ``--validity-days`` is rejected by design
    (a certificate expired at issuance is always an operator mistake). The
    patch is scoped to the block, so ``verify`` afterwards sees the real time.
    """
    import skillattest.cert.models as models

    past = datetime.now(timezone.utc) - timedelta(days=days)
    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(models, "_now", lambda: past)
        yield


@pytest.fixture(autouse=True)
def isolated_environment(tmp_path, monkeypatch):
    """Guarantee a hermetic environment for every test."""
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    monkeypatch.delenv("NO_COLOR", raising=False)
    monkeypatch.delenv("SKILLATTEST_SANDBOX", raising=False)
    # `verify` checks the public revocation list by default; tests stay offline.
    monkeypatch.setenv("SKILLATTEST_REVOCATIONS", "off")
    # Keyless signing must never see the CI runner's real OIDC identity.
    monkeypatch.delenv("ACTIONS_ID_TOKEN_REQUEST_URL", raising=False)
    monkeypatch.delenv("SIGSTORE_ID_TOKEN", raising=False)
    # `--sandbox auto` must never silently pick a real Docker daemon (CI
    # runners have one), and a cached "daemon OK" from one test must not leak
    # into the next. Tests that exercise Docker selection patch these back.
    import skillattest.testing.sandbox as sandbox
    import skillattest.testing.sandbox.docker as docker_mode

    monkeypatch.setattr(docker_mode, "_daemon_ok", False)
    monkeypatch.setattr(sandbox, "docker_available", lambda: False)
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
