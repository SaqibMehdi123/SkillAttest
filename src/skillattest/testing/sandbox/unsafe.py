"""Explicit opt-in fallback: proxy-only network blocking, NO isolation.

Only reachable when the operator passed ``--allow-unsafe-local`` /
``SKILLATTEST_ALLOW_UNSAFE=1`` (``SandboxPolicy(allow_unsafe=True)``). The
enforcement actually applied (``proxy`` / ``none``) is recorded in every
result so certificates and reports never overstate isolation.
"""

from __future__ import annotations

import os
import signal
import subprocess
import time
from pathlib import Path

from ...errors import SandboxError
from .namespace import apply_rlimits
from .policy import CommandResult, SandboxPolicy, build_env
from .streams import capture

__all__ = ["run_unsafe"]

_IS_POSIX = os.name == "posix"


def run_unsafe(command: str, cwd: Path, policy: SandboxPolicy) -> CommandResult:
    """Run ``command`` with an allowlisted env and sink proxies only."""
    env = build_env(policy, cwd, ns_cwd=None, proxy_fallback=policy.network == "block")
    argv = ["sh", "-c", command] if _IS_POSIX else ["cmd", "/c", command]
    popen_kwargs: dict = {
        "stdout": subprocess.PIPE,
        "stderr": subprocess.PIPE,
        "stdin": subprocess.DEVNULL,
        "env": env,
        "cwd": str(cwd),
    }
    if _IS_POSIX:
        popen_kwargs["preexec_fn"] = apply_rlimits
        popen_kwargs["start_new_session"] = True  # own process group -> killpg

    started = time.perf_counter()
    try:
        proc = subprocess.Popen(argv, **popen_kwargs)
    except (FileNotFoundError, OSError) as exc:
        raise SandboxError(f"cannot launch sandboxed command: {exc}") from None

    def _kill() -> None:
        if _IS_POSIX:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
                return
            except OSError:
                pass
        if proc.poll() is None:
            proc.kill()

    out = capture(proc, limit=policy.max_output_bytes, timeout=policy.timeout, kill=_kill)
    return CommandResult(
        command=command,
        exit_code=out.returncode,
        stdout=out.stdout.decode("utf-8", errors="replace"),
        stderr=out.stderr.decode("utf-8", errors="replace"),
        duration_ms=int((time.perf_counter() - started) * 1000),
        timed_out=out.timed_out,
        truncated=out.truncated,
        network_enforcement="proxy" if policy.network == "block" else "allowed",
        filesystem_enforcement="none",
        sandbox=str(cwd),
    )
