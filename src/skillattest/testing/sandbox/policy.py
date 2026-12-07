"""Sandbox execution policy, command results and the child environment."""

from __future__ import annotations

import os
import sys
from dataclasses import dataclass, field
from pathlib import Path

from ...config import DEFAULT_ENV_ALLOWLIST
from ...errors import SandboxError

__all__ = [
    "DEFAULT_MAX_CASE_TIMEOUT",
    "SINK_PROXY",
    "CommandResult",
    "SandboxPolicy",
    "build_env",
]

#: Sink proxy used to blackhole traffic in the explicitly-allowed unsafe
#: fallback mode (proxy variables only - NOT a hard boundary).
SINK_PROXY = "http://127.0.0.1:9"

#: Upper bound for any single case, including per-case ``timeout:`` values
#: set by the (untrusted) suite - a suite cannot hold a CI runner hostage.
DEFAULT_MAX_CASE_TIMEOUT = 300.0

_PROXY_VARS = (
    "http_proxy", "https_proxy", "all_proxy", "ftp_proxy",
    "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "FTP_PROXY",
)


@dataclass(frozen=True)
class SandboxPolicy:
    """Execution policy for one test-case run."""

    timeout: float = 10.0
    network: str = "block"  # "block" | "allow"
    env_allowlist: tuple[str, ...] = DEFAULT_ENV_ALLOWLIST
    extra_env: dict[str, str] = field(default_factory=dict)
    max_output_bytes: int = 1_000_000
    mode: str = "local"  # "local" | "docker"
    docker_image: str = "python:3.12-slim"
    allow_unsafe: bool = False  # opt in to the proxy-only fallback
    max_timeout: float = DEFAULT_MAX_CASE_TIMEOUT

    def __post_init__(self) -> None:
        if self.network not in ("block", "allow"):
            raise SandboxError(f"network policy must be 'block' or 'allow', got {self.network!r}")
        if self.mode not in ("local", "docker"):
            raise SandboxError(f"mode must be 'local' or 'docker', got {self.mode!r}")
        if self.timeout <= 0:
            raise SandboxError("timeout must be positive")
        if self.max_timeout <= 0:
            raise SandboxError("max_timeout must be positive")
        if self.max_output_bytes <= 0:
            raise SandboxError("max_output_bytes must be positive")


@dataclass(frozen=True)
class CommandResult:
    command: str
    exit_code: int
    stdout: str
    stderr: str
    duration_ms: int
    timed_out: bool = False
    truncated: bool = False
    network_enforcement: str = "none"  # namespace | proxy | docker | none | allowed
    filesystem_enforcement: str = "none"  # namespace | docker | none
    sandbox: str = ""  # path of the sandbox root (host view)

    @property
    def ok(self) -> bool:
        return self.exit_code == 0 and not self.timed_out


def build_env(
    policy: SandboxPolicy,
    sandbox: Path,
    ns_cwd: str | None,
    proxy_fallback: bool,
) -> dict[str, str]:
    """Rebuild the child environment from the allowlist (no ambient secrets)."""
    env = {key: os.environ[key] for key in policy.env_allowlist if key in os.environ}
    home = ns_cwd if ns_cwd is not None else str(sandbox)
    env["HOME"] = home
    env["TMPDIR"] = home
    env["SKILLATTEST_SANDBOX"] = "1"
    if sys.platform == "win32":  # pragma: no cover - windows
        env["SYSTEMROOT"] = os.environ.get("SYSTEMROOT", "")
    env.update({str(k): str(v) for k, v in policy.extra_env.items()})
    if policy.network == "block" and proxy_fallback:
        for key in _PROXY_VARS:
            env[key] = SINK_PROXY
        for key in ("no_proxy", "NO_PROXY"):
            env[key] = ""
    return env
