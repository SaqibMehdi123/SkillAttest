"""Sandboxed command execution for functional tests.

Threat model and honest limits (full discussion in SECURITY.md):

* Every test case runs in a fresh temporary copy of the skill, with the
  process working directory confined to that copy. The skill's original
  files are never touched.
* The child environment is rebuilt from an allowlist: API keys, CI tokens
  and cloud credentials in the parent environment are NOT passed through.
* Output is size-capped; wall-clock timeouts are enforced with process-group
  kills; CPU/AS/NOFILE/FSIZE rlimits are applied on POSIX.
* Network egress is blocked, best-effort, in three layers:
  a Linux network namespace via ``unshare -rn`` when the kernel allows it
  (enforcement="namespace"); otherwise (b) sink proxies plus (c) Docker's
  ``--network none`` in ``mode="docker"`` (enforcement="docker").
  The proxy fallback is defense-in-depth, NOT a hard boundary - use Docker
  mode when executing genuinely untrusted skills.

This sandbox is deliberately not marketed as a security boundary; it is a
test-isolation layer that raises the cost of careless damage.
"""

from __future__ import annotations

import os
import re
import shutil
import signal
import subprocess
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path

from ..config import DEFAULT_ENV_ALLOWLIST
from ..errors import SandboxError

__all__ = ["CommandResult", "SandboxPolicy", "prepare_workspace", "probe_unshare", "run_command"]

_IS_POSIX = os.name == "posix"

# Imported at module scope: preexec_fn runs in a forked child where imports
# can deadlock if another thread held the import lock at fork time.
try:
    import resource as _resource
except ImportError:  # pragma: no cover - non-POSIX
    _resource = None

_IGNORE_PATTERNS = shutil.ignore_patterns(
    ".git", "__pycache__", "node_modules", ".skillattest", ".venv", "*.pyc"
)

#: Sink proxy used to blackhole traffic when namespace isolation is unavailable.
_SINK_PROXY = "http://127.0.0.1:9"

#: Signature of the kernel refusing a new user/network namespace (the per-uid
#: namespace quota is exhausted - transient on shared machines).
_UNSHARE_FAIL_RE = re.compile(
    r"(?i)unshare\b.{0,80}(?:operation not permitted|EPERM|failed|error)"
)

_unshare_cache: list[str] | bool | None = None


def probe_unshare() -> list[str] | None:
    """Return the working ``unshare`` prefix (cached), or None."""
    # PLW0603: module-level probe cache; tests monkeypatch ``_unshare_cache``
    # directly, so the global pattern is load-bearing.
    global _unshare_cache  # noqa: PLW0603
    if _unshare_cache is not None:
        return _unshare_cache if isinstance(_unshare_cache, list) else None
    if not _IS_POSIX:
        _unshare_cache = False
        return None
    for prefix in (["unshare", "-rn", "--"], ["unshare", "-n", "--"]):
        try:
            result = subprocess.run(
                [*prefix, "true"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=5,
            )
            if result.returncode == 0:
                _unshare_cache = list(prefix)
                return list(prefix)
        except (OSError, subprocess.TimeoutExpired):
            continue
    _unshare_cache = False
    return None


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

    def __post_init__(self) -> None:
        if self.network not in ("block", "allow"):
            raise SandboxError(f"network policy must be 'block' or 'allow', got {self.network!r}")
        if self.mode not in ("local", "docker"):
            raise SandboxError(f"mode must be 'local' or 'docker', got {self.mode!r}")
        if self.timeout <= 0:
            raise SandboxError("timeout must be positive")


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
    sandbox: str = ""  # path of the sandbox root

    @property
    def ok(self) -> bool:
        return self.exit_code == 0 and not self.timed_out


def _apply_rlimits():
    """Best-effort resource limits in the child process (POSIX only)."""
    if _resource is None:
        return
    try:
        _resource.setrlimit(_resource.RLIMIT_NOFILE, (256, 256))
        _resource.setrlimit(_resource.RLIMIT_FSIZE, (32 * 1024 * 1024, 32 * 1024 * 1024))
        # Keep RLIMIT_AS generous: modern interpreters reserve lots of virtual memory.
        _resource.setrlimit(_resource.RLIMIT_AS, (2 * 1024 * 1024 * 1024, 2 * 1024 * 1024 * 1024))
    except Exception:
        pass


def _build_env(policy: SandboxPolicy, sandbox: Path, proxy_fallback: bool) -> dict[str, str]:
    env = {key: os.environ[key] for key in policy.env_allowlist if key in os.environ}
    env["HOME"] = str(sandbox)
    env["TMPDIR"] = str(sandbox)
    env["SKILLATTEST_SANDBOX"] = "1"
    if sys.platform == "win32":
        env["SYSTEMROOT"] = os.environ.get("SYSTEMROOT", "")
    env.update({str(k): str(v) for k, v in policy.extra_env.items()})
    if policy.network == "block" and proxy_fallback:
        for key in (
            "http_proxy", "https_proxy", "all_proxy", "ftp_proxy",
            "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "FTP_PROXY",
        ):
            env[key] = _SINK_PROXY
        for key in ("no_proxy", "NO_PROXY"):
            env[key] = ""
    return env


def _wrap_argv(command: str, policy: SandboxPolicy, sandbox: Path) -> tuple[list[str], str]:
    """Build the final argv plus a network-enforcement label."""
    if policy.mode == "docker":
        if shutil.which("docker") is None:
            raise SandboxError(
                "docker mode requested but the docker CLI is not available on PATH"
            )
        inner_timeout = max(1, int(policy.timeout))
        argv = ["docker", "run", "--rm"]
        if policy.network == "block":
            argv += ["--network", "none"]
        argv += [
            "--read-only",
            # S108: this is a Docker tmpfs *mount spec*, not a file path.
            "--tmpfs", "/tmp:rw,size=64m",  # noqa: S108
            "--cap-drop", "ALL",
            "--security-opt", "no-new-privileges",
            "--pids-limit", "64",
            "--memory", "512m",
            "-v", f"{sandbox}:/work",
            "-w", "/work",
        ]
        for key, value in policy.extra_env.items():
            argv += ["-e", f"{key}={value}"]
        argv += [policy.docker_image, "timeout", str(inner_timeout), "sh", "-c", command]
        return argv, "docker"
    if _IS_POSIX:
        prefix = probe_unshare()
        if policy.network == "block" and prefix:
            return [*prefix, "sh", "-c", command], "namespace"
        return ["sh", "-c", command], ("proxy" if policy.network == "block" else "none")
    # Windows: no namespace isolation, proxy env-vars only.
    return ["cmd", "/c", command], ("proxy" if policy.network == "block" else "none")


def _execute(
    argv: list[str],
    command: str,
    policy: SandboxPolicy,
    cwd: Path,
    enforcement: str,
) -> CommandResult:
    """Launch one sandboxed attempt and collect its result."""
    popen_kwargs: dict = {
        "stdout": subprocess.PIPE,
        "stderr": subprocess.PIPE,
        "stdin": subprocess.DEVNULL,
        "env": _build_env(policy, cwd, proxy_fallback=policy.network == "block" and enforcement in ("proxy", "none")),
        "cwd": str(cwd),
    }
    if _IS_POSIX and policy.mode == "local":
        popen_kwargs["preexec_fn"] = _apply_rlimits
        popen_kwargs["start_new_session"] = True

    started = time.perf_counter()
    try:
        proc = subprocess.Popen(argv, **popen_kwargs)
    except FileNotFoundError as exc:
        raise SandboxError(f"cannot launch sandboxed command: {exc}") from None

    timed_out = False
    try:
        out, err = proc.communicate(timeout=policy.timeout + (5 if policy.mode == "docker" else 0))
    except subprocess.TimeoutExpired:
        timed_out = True
        if _IS_POSIX and policy.mode == "local":
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except OSError:
                proc.kill()
        else:
            proc.kill()
        try:
            out, err = proc.communicate(timeout=10)
        except subprocess.TimeoutExpired:  # pragma: no cover - stubborn children
            out, err = b"", b""
    duration_ms = int((time.perf_counter() - started) * 1000)

    limit = policy.max_output_bytes
    truncated = len(out) > limit or len(err) > limit
    stdout = out[:limit].decode("utf-8", errors="replace")
    stderr = err[:limit].decode("utf-8", errors="replace")

    return CommandResult(
        command=command,
        exit_code=proc.returncode if not timed_out else -1,
        stdout=stdout,
        stderr=stderr,
        duration_ms=duration_ms,
        timed_out=timed_out,
        truncated=truncated,
        network_enforcement=enforcement,
        sandbox=str(cwd),
    )


def run_command(command: str, cwd: Path, policy: SandboxPolicy) -> CommandResult:
    """Execute ``command`` inside the sandbox rooted at ``cwd``.

    If the kernel refuses the network namespace (a per-uid namespace quota
    that transiently exhausts on shared machines), the attempt is retried
    once with the proxy sandbox and the result reports the enforcement that
    actually applied.
    """
    argv, enforcement = _wrap_argv(command, policy, cwd)
    if policy.network == "allow":
        enforcement = "allowed"

    result = _execute(argv, command, policy, cwd, enforcement)

    if (
        enforcement == "namespace"
        and result.exit_code != 0
        and not result.timed_out
        and result.duration_ms <= 250
        and _UNSHARE_FAIL_RE.search(result.stderr)
    ):
        argv = (["cmd", "/c", command] if not _IS_POSIX else ["sh", "-c", command])
        result = _execute(argv, command, policy, cwd, "proxy")
    return result


def prepare_workspace(skill_dir: Path, dest: Path, case_files: dict[str, str] | None = None) -> None:
    """Materialize a sandbox: copy the skill and write per-case fixture files.

    The original skill directory is never modified; tests only ever see the
    copy under ``dest``.
    """
    dest.mkdir(parents=True, exist_ok=True)
    shutil.copytree(
        skill_dir,
        dest,
        dirs_exist_ok=True,
        ignore=_IGNORE_PATTERNS,
        symlinks=False,
    )
    for name, content in (case_files or {}).items():
        target = dest / name
        target.parent.mkdir(parents=True, exist_ok=True)
        if target.is_symlink() or target.exists():
            target.unlink() if target.is_file() or target.is_symlink() else shutil.rmtree(target)
        target.write_text(str(content), encoding="utf-8")
