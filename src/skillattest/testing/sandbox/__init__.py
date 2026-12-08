"""Sandboxed command execution for functional tests.

Threat model and honest limits (full discussion in docs/SECURITY.md):

* Every test case runs in a fresh temporary copy of the skill
  (:mod:`.workspace` - symlinks are never followed out of the skill), with
  the working directory confined to that copy. The original skill is never
  touched.
* On Linux, commands run inside user + mount + PID (+ network) namespaces
  (:mod:`.namespace`): private ``/tmp``, hidden ``/proc`` and ``/dev/shm``,
  masked ``$HOME`` secrets, kernel-level egress blocking, and every
  leftover process killed with the namespace.
* The child environment is rebuilt from an allowlist (:mod:`.policy`): API
  keys, CI tokens and cloud credentials are NOT passed through.
* Output is size-capped *while being read* (bounded memory); wall-clock
  timeouts and CPU/AS/NOFILE/FSIZE rlimits are enforced.
* **Fail closed:** when the kernel refuses the namespaces, nothing runs
  (:func:`preflight` raises, exit code 2) unless the operator explicitly
  opted into the proxy-only fallback (:mod:`.unsafe`) or chose
  ``mode="docker"`` (:mod:`.docker`).

A skill's own output can never weaken isolation: the "retry outside the
namespace" fallback of skillattest <= 0.2.1 is gone for good.
"""

from __future__ import annotations

import sys
from pathlib import Path

from ...errors import SandboxError
from . import namespace
from .docker import assert_docker_daemon, run_docker
from .policy import DEFAULT_MAX_CASE_TIMEOUT, CommandResult, SandboxPolicy
from .unsafe import run_unsafe
from .workspace import SANDBOX_DIRNAME, make_scratch, prepare_workspace, validate_case_file_path

__all__ = [
    "DEFAULT_MAX_CASE_TIMEOUT",
    "SANDBOX_DIRNAME",
    "CommandResult",
    "SandboxPolicy",
    "assert_docker_daemon",
    "choose_mode",
    "docker_available",
    "make_scratch",
    "namespaces_supported",
    "preflight",
    "prepare_workspace",
    "run_command",
    "validate_case_file_path",
]

_NAMESPACES_REFUSED = (
    "cannot isolate test command: user namespaces are unavailable on "
    "this kernel/runner (unshare(2) refused). Options: (a) run on a "
    "Linux host with unprivileged user namespaces enabled - on "
    "Ubuntu 24.04+ (including GitHub-hosted runners) that means "
    "`sudo sysctl -w kernel.apparmor_restrict_unprivileged_userns=0`, "
    "(b) use --sandbox docker, or (c) pass --allow-unsafe-local (or set "
    "SKILLATTEST_ALLOW_UNSAFE=1) to explicitly accept proxy-only "
    "network blocking with NO filesystem or process isolation."
)
_NOT_LINUX = (
    "cannot isolate test command: namespace isolation requires Linux "
    f"(this is {sys.platform}). Use --sandbox docker, or pass "
    "--allow-unsafe-local to explicitly accept proxy-only network blocking "
    "with NO filesystem or process isolation."
)


def namespaces_supported() -> bool:
    """True when local-mode namespace isolation is available here."""
    return namespace.UNSHARE_AVAILABLE and namespace.namespaces_supported()


def docker_available() -> bool:
    """True when the docker CLI and daemon are usable (never raises)."""
    try:
        assert_docker_daemon()
    except SandboxError:
        return False
    return True


def choose_mode(requested: str = "auto") -> str | None:
    """Resolve ``--sandbox auto`` to a concrete mode.

    Prefers Linux namespace isolation (fast, no dependencies), then Docker
    (works on macOS and Windows). Returns ``None`` when neither is available;
    explicit ``local``/``docker`` requests are returned unchanged.
    """
    if requested != "auto":
        return requested
    if namespaces_supported():
        return "local"
    if docker_available():
        return "docker"
    return None


def _isolation_refusal() -> str:
    return _NAMESPACES_REFUSED if namespace.UNSHARE_AVAILABLE else _NOT_LINUX


def preflight(policy: SandboxPolicy) -> None:
    """Operational checks that must pass BEFORE any case runs.

    Raises :class:`SandboxError` (CLI exit code 2) when the requested
    isolation cannot be provided: no docker daemon in docker mode, or no
    namespaces in local mode without the explicit unsafe opt-in.
    """
    if policy.mode == "docker":
        assert_docker_daemon()
    elif not policy.allow_unsafe and not namespaces_supported():
        raise SandboxError(_isolation_refusal())


def run_command(
    command: str,
    cwd: Path,
    policy: SandboxPolicy,
    *,
    scratch: Path | None = None,
    ns_cwd: str | None = None,
) -> CommandResult:
    """Execute ``command`` inside the sandbox rooted at ``cwd``.

    ``scratch`` (optional) is a private directory bind-mounted over ``/tmp``
    inside the namespace; the sandbox must live at ``scratch/sbx`` and
    ``ns_cwd`` should be its in-namespace path (``/tmp/sbx``). When given,
    the host's real ``/tmp`` is completely hidden from the command.

    Fails closed: refuses to run when namespaces are unavailable and the
    caller has not opted into the unsafe proxy fallback.
    """
    cwd = Path(cwd)
    if policy.mode == "docker":
        return run_docker(command, cwd, policy)
    if namespaces_supported():
        return namespace.run_namespaced(command, cwd, policy, scratch, ns_cwd)
    if not policy.allow_unsafe:
        raise SandboxError(_isolation_refusal())
    return run_unsafe(command, cwd, policy)
