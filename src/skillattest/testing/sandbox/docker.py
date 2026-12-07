"""Docker sandbox mode: a locked-down, throwaway container per command."""

from __future__ import annotations

import shutil
import subprocess
import time
from pathlib import Path

from ...errors import SandboxError
from .policy import CommandResult, SandboxPolicy
from .streams import capture

__all__ = ["assert_docker_daemon", "run_docker"]

#: Seconds allowed on top of the command timeout for container start/stop.
_CONTAINER_OVERHEAD = 25.0
_daemon_ok = False


def assert_docker_daemon() -> None:
    """Raise :class:`SandboxError` when the docker CLI/daemon is unusable.

    Called *before* any test case runs so a missing daemon is an
    operational error (exit 2), never a failing test. A successful check
    is cached for the life of the process.
    """
    global _daemon_ok  # noqa: PLW0603 - per-process success cache
    if _daemon_ok:
        return
    if shutil.which("docker") is None:
        raise SandboxError("docker mode requested but the docker CLI is not available on PATH")
    try:
        result = subprocess.run(
            ["docker", "version", "--format", "{{.Server.Version}}"],
            capture_output=True,
            text=True,
            timeout=20,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise SandboxError(f"docker daemon not reachable: {exc}") from None
    if result.returncode != 0:
        detail = (result.stderr or result.stdout or "").strip().splitlines()
        hint = detail[0] if detail else "unknown error"
        raise SandboxError(f"docker daemon not reachable (is it installed and running?): {hint}")
    _daemon_ok = True


def _docker_argv(command: str, cwd: Path, policy: SandboxPolicy) -> list[str]:
    argv = ["docker", "run", "--rm"]
    if policy.network == "block":
        argv += ["--network", "none"]
    argv += [
        "--read-only",
        "--tmpfs", "/tmp:rw,size=64m",  # noqa: S108 - docker mount spec
        "--cap-drop", "ALL",
        "--security-opt", "no-new-privileges",
        "--pids-limit", "64",
        "--memory", "512m",
        "-v", f"{cwd}:/work",
        "-w", "/work",
    ]
    # Only the sandbox markers and the case's own env reach the container;
    # the host environment (and its secrets) never does.
    env = {"HOME": "/work", "TMPDIR": "/work", "SKILLATTEST_SANDBOX": "1"}
    env.update({str(k): str(v) for k, v in policy.extra_env.items()})
    for key, value in env.items():
        argv += ["-e", f"{key}={value}"]
    inner_timeout = max(1, round(policy.timeout))
    argv += [policy.docker_image, "timeout", str(inner_timeout), "sh", "-c", command]
    return argv


def run_docker(command: str, cwd: Path, policy: SandboxPolicy) -> CommandResult:
    """Run ``command`` in a locked-down throwaway container."""
    assert_docker_daemon()
    started = time.perf_counter()
    proc = subprocess.Popen(
        _docker_argv(command, cwd, policy),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        stdin=subprocess.DEVNULL,
        cwd=str(cwd),
    )

    def _kill() -> None:
        if proc.poll() is None:
            proc.kill()

    out = capture(
        proc,
        limit=policy.max_output_bytes,
        timeout=policy.timeout + _CONTAINER_OVERHEAD,
        kill=_kill,
    )
    return CommandResult(
        command=command,
        exit_code=out.returncode,
        stdout=out.stdout.decode("utf-8", errors="replace"),
        stderr=out.stderr.decode("utf-8", errors="replace"),
        duration_ms=int((time.perf_counter() - started) * 1000),
        timed_out=out.timed_out or out.returncode == 124,  # 124: coreutils timeout
        truncated=out.truncated,
        network_enforcement="docker" if policy.network == "block" else "allowed",
        filesystem_enforcement="docker",
        sandbox=str(cwd),
    )
