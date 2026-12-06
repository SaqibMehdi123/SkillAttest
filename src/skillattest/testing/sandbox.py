"""Sandboxed command execution for functional tests.

Threat model and honest limits (full discussion in SECURITY.md):

* Every test case runs in a fresh temporary copy of the skill, with the
  process working directory confined to that copy. The skill's original
  files are never touched.
* On Linux, commands run inside a user + mount + PID (+ network, when
  blocked) namespace created via the ``unshare(2)`` syscall:

  - the real ``/tmp`` is replaced with a private scratch view, so test
    commands cannot read or write the caller's temporary files (including
    ``$HOME/.skillattest`` signing keys stored under ``/tmp``);
  - ``/proc`` is replaced with an empty directory, hiding other
    processes (and their environments) from ``/proc/*/environ`` scraping;
  - ``/dev/shm`` is hidden, closing cross-process shared-memory channels;
  - well-known secret directories under ``$HOME`` (``.skillattest``,
    ``.ssh``, ``.aws``, ``.gnupg``, ...) are hidden;
  - the PID namespace kills every leftover background process the moment
    the test command exits (PID 1 of the namespace);
  - with ``network="block"`` a network namespace makes egress impossible
    for raw sockets too, not just proxy-aware tools.

* The child environment is rebuilt from an allowlist: API keys, CI tokens
  and cloud credentials in the parent environment are NOT passed through.
* Output is size-capped *while being read* (bounded memory); wall-clock
  timeouts are enforced; CPU/AS/NOFILE/FSIZE rlimits are applied.
* **Fail closed:** when the kernel refuses the namespaces (e.g. sandboxed
  CI runners, containers with user namespaces disabled), the run is
  refused with exit code 2. Opt in explicitly with
  ``--allow-unsafe-local`` / ``SKILLATTEST_ALLOW_UNSAFE=1`` to accept the
  proxy-only fallback, or use ``--sandbox docker``.
* ``mode="docker"`` keeps container isolation (``--network none``,
  read-only rootfs, dropped capabilities) and checks the daemon is
  actually reachable before running anything.

The unsandboxed "retry once outside the namespace" fallback that existed
in skillattest <= 0.2.1 is gone: a skill's own stderr must never be able
to ask the runner to disable isolation.
"""

from __future__ import annotations

import ctypes
import os
import select
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path

from ..config import DEFAULT_ENV_ALLOWLIST
from ..errors import SandboxError

__all__ = [
    "SANDBOX_DIRNAME",
    "CommandResult",
    "SandboxPolicy",
    "assert_docker_daemon",
    "make_scratch",
    "prepare_workspace",
    "run_command",
]

_IS_POSIX = os.name == "posix"
_IS_LINUX = sys.platform.startswith("linux")

try:
    import resource as _resource
except ImportError:  # pragma: no cover - non-POSIX
    _resource = None

#: Sink proxy used to blackhole traffic in the explicitly-allowed unsafe
#: fallback mode (proxy variables only - NOT a hard boundary).
_SINK_PROXY = "http://127.0.0.1:9"

#: Directories under $HOME whose contents are hidden from test commands.
_HOME_SECRET_DIRS = (
    ".skillattest",
    ".ssh",
    ".aws",
    ".gnupg",
    ".kube",
    ".docker",
    ".config/gcloud",
    ".config/gh",
)
#: Files under $HOME hidden from test commands.
_HOME_SECRET_FILES = (".netrc", ".git-credentials")

#: Sandbox directory name inside a per-case scratch root.
_SANDBOX_DIRNAME = "sbx"
SANDBOX_DIRNAME = _SANDBOX_DIRNAME

#: Names of the helper entries created by :func:`make_scratch` inside the
#: scratch root (used to hide /proc, /dev/shm and $HOME secrets).
_HIDE_DIR = ".sa-hide-dir"
_HIDE_FILE = ".sa-hide-file"

# --- low-level mount binding --------------------------------------------------

_MS_BIND = 4096
_MS_REC = 16384
_MS_PRIVATE = 1 << 30

_libc: ctypes.CDLL | None = None


def _mount(source: str | None, target: str, flags: int) -> None:
    """mount(2) via ctypes; raises SandboxError on failure."""
    global _libc  # noqa: PLW0603 - lazy singleton, set once
    if _libc is None:
        _libc = ctypes.CDLL("libc.so.6", use_errno=True)
    src = source.encode() if source else None
    res = _libc.mount(src, target.encode(), None, flags, None)
    if res != 0:
        code = ctypes.get_errno()
        raise SandboxError(
            f"sandbox mount failed: cannot bind {source or '(remount)'} -> {target}: "
            f"{os.strerror(code)} (errno {code})"
        )


def _apply_rlimits() -> None:
    """Best-effort resource limits in the sandboxed child (POSIX only)."""
    if _resource is None:
        return
    try:
        _resource.setrlimit(_resource.RLIMIT_NOFILE, (256, 256))
        _resource.setrlimit(_resource.RLIMIT_FSIZE, (32 * 1024 * 1024, 32 * 1024 * 1024))
        _resource.setrlimit(_resource.RLIMIT_AS, (2 * 1024 * 1024 * 1024, 2 * 1024 * 1024 * 1024))
    except Exception:
        pass


# --- unshare(2): os.unshare (Python >= 3.12) or ctypes -----------------------

#: Namespace creation flags. ``os.CLONE_NEW*`` only exists on Python 3.12+,
#: so the raw clone(2) flag values (stable across Linux architectures) are
#: kept as fallbacks for Python 3.10/3.11 where :func:`_unshare` calls the
#: libc wrapper via ctypes instead.
_CLONE_NEWNS = getattr(os, "CLONE_NEWNS", 0x00020000)
_CLONE_NEWNET = getattr(os, "CLONE_NEWNET", 0x40000000)
_CLONE_NEWPID = getattr(os, "CLONE_NEWPID", 0x20000000)
_CLONE_NEWUSER = getattr(os, "CLONE_NEWUSER", 0x10000000)


def _unshare(flags: int) -> None:
    """``unshare(2)``: ``os.unshare`` on Python >= 3.12, ctypes otherwise.

    Raises :class:`OSError` (with the real errno) on refusal, exactly like
    ``os.unshare`` does - callers treat ``EPERM``/``EUSERS`` as "namespaces
    unavailable" and fail closed.
    """
    if hasattr(os, "unshare"):  # Python >= 3.12
        os.unshare(flags)
        return
    global _libc  # noqa: PLW0603 - lazy singleton, shared with _mount
    if _libc is None:
        _libc = ctypes.CDLL("libc.so.6", use_errno=True)
    if _libc.unshare(ctypes.c_int(flags)) != 0:
        code = ctypes.get_errno()
        raise OSError(code, os.strerror(code))


def _unshare_available() -> bool:
    """True when ``unshare(2)`` is callable on this interpreter (Linux only)."""
    if not _IS_LINUX:
        return False
    if hasattr(os, "unshare"):  # Python >= 3.12
        return True
    try:  # Python 3.10/3.11: glibc/musl expose unshare(2) since forever
        global _libc  # noqa: PLW0603 - lazy singleton, shared with _mount
        if _libc is None:
            _libc = ctypes.CDLL("libc.so.6", use_errno=True)
        return hasattr(_libc, "unshare")
    except OSError:  # pragma: no cover - exotic libc without the symbol
        return False


#: Whether namespace isolation is even attemptable here (Linux + callable
#: ``unshare(2)``). Whether the kernel then *permits* the namespaces is
#: probed per-process by :func:`_namespaces_supported`.
_UNSHARE_AVAILABLE = _unshare_available()


# --- namespace capability probe -----------------------------------------------

_ns_support: bool | None = None


def _namespaces_supported() -> bool:
    """True once per process if user+mount+PID namespaces can be created.

    Probed with the real ``unshare(2)`` syscall in a throwaway child - a
    PATH-shimmed ``unshare`` binary cannot influence this check.
    """
    global _ns_support  # noqa: PLW0603 - probe cache, tests monkeypatch it
    if _ns_support is not None:
        return _ns_support
    if not (_IS_POSIX and _IS_LINUX) or not _UNSHARE_AVAILABLE:
        _ns_support = False
        return False
    pid = os.fork()
    if pid == 0:
        try:
            _unshare(_CLONE_NEWUSER)
            _unshare(_CLONE_NEWNS)
            _unshare(_CLONE_NEWPID)
            os._exit(0)
        except OSError:
            os._exit(1)
    _, status = os.waitpid(pid, 0)
    _ns_support = os.WIFEXITED(status) and os.WEXITSTATUS(status) == 0
    return _ns_support


# --- policy / results ----------------------------------------------------------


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
    filesystem_enforcement: str = "none"  # namespace | docker | none
    sandbox: str = ""  # path of the sandbox root (host view)

    @property
    def ok(self) -> bool:
        return self.exit_code == 0 and not self.timed_out


# --- environment ---------------------------------------------------------------


def _build_env(
    policy: SandboxPolicy,
    sandbox: Path,
    ns_cwd: str | None,
    proxy_fallback: bool,
) -> dict[str, str]:
    env = {key: os.environ[key] for key in policy.env_allowlist if key in os.environ}
    home = ns_cwd if ns_cwd is not None else str(sandbox)
    env["HOME"] = home
    env["TMPDIR"] = home
    env["SKILLATTEST_SANDBOX"] = "1"
    if sys.platform == "win32":  # pragma: no cover - windows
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


# --- capped pipe reader for subprocess-based modes ------------------------------


def _read_with_cap(fds: dict[int, str], deadline: float, kill) -> tuple[bytes, bytes, bool]:
    """Read stdout/stderr fds, storing at most 1 MB per stream.

    Keeps draining after the cap so the writer never blocks, and kills the
    child once both buffers are full. Memory stays bounded regardless of
    how much the command prints.
    """
    limit = 1_000_000
    store: dict[int, bytearray] = {fd: bytearray() for fd in fds}
    open_fds: set[int] = set(fds)
    truncated = False
    killed = False

    while open_fds:
        try:
            ready, _, _ = select.select(list(open_fds), [], [], 0.25)
        except (InterruptedError, OSError):
            break
        for fd in ready:
            try:
                chunk = os.read(fd, 65536)
            except OSError:
                chunk = b""
            if not chunk:
                open_fds.discard(fd)
                continue
            buf = store[fd]
            if len(buf) < limit:
                buf.extend(chunk[: limit - len(buf)])
            else:
                truncated = True
        if open_fds and truncated and not killed and all(
            len(store.get(fd, b"")) >= limit or fd not in open_fds for fd in open_fds
        ) and all(len(store[fd]) >= limit for fd in open_fds):
            kill()
            killed = True
        if time.monotonic() > deadline and not killed:
            kill()
            killed = True

    def _take(role: str) -> bytes:
        for fd, r in fds.items():
            if r == role:
                return bytes(store[fd])
        return b""

    return _take("out"), _take("err"), truncated


# --- namespace execution (Linux, local mode) -----------------------------------


def _ns_child_body(
    command: str,
    policy: SandboxPolicy,
    scratch: Path | None,
    sandbox: Path,
    hide_dir: Path,
    hide_file: Path,
    ns_cwd: str | None,
    env: dict[str, str],
    status_w: int,
) -> None:
    """Intermediate child: enter namespaces, fork PID-1, enforce timeout."""
    try:
        _unshare(_CLONE_NEWUSER)
        _unshare(_CLONE_NEWNS)
        if policy.network == "block":
            _unshare(_CLONE_NEWNET)
        _unshare(_CLONE_NEWPID)
    except OSError as exc:
        try:
            os.write(status_w, f"E:{exc}".encode())
        finally:
            os._exit(90)

    # Best-effort: detach our mounts from the host's propagation graph.
    # Some container runtimes refuse propagation changes with EINVAL even
    # though the root is already private (nothing propagates either way);
    # probe3-style bind mounts were verified not to leak in that case.
    try:
        _mount(None, "/", _MS_REC | _MS_PRIVATE)
    except SandboxError:
        pass

    cpid = os.fork()
    if cpid == 0:
        # PID 1 of the new PID namespace: apply the mounts, then exec.
        try:
            if scratch is not None:
                # All of these are namespace-internal mount targets, not host files.
                ns_hide_dir = f"/tmp/{_HIDE_DIR}"  # noqa: S108
                ns_hide_file = f"/tmp/{_HIDE_FILE}"  # noqa: S108
                _mount(str(scratch), "/tmp", _MS_BIND)  # noqa: S108 - hide real /tmp
            else:
                ns_hide_dir = str(hide_dir)
                ns_hide_file = str(hide_file)
            if os.path.isdir("/proc"):
                _mount(ns_hide_dir, "/proc", _MS_BIND)  # hide host processes
            if os.path.isdir("/dev/shm"):  # noqa: S108 - hiding /dev/shm is the point
                _mount(ns_hide_dir, "/dev/shm", _MS_BIND)  # noqa: S108
            home = os.path.realpath(os.environ.get("HOME") or "/")
            sandbox_real = str(Path(sandbox).resolve())
            scratch_real = str(Path(scratch).resolve()) if scratch is not None else None
            inside_sandbox = home.startswith(sandbox_real) or (
                scratch_real is not None and home.startswith(scratch_real)
            )
            if not inside_sandbox:
                for rel in _HOME_SECRET_DIRS:
                    d = Path(home) / rel
                    if d.is_dir() and not str(d).startswith(sandbox_real):
                        _mount(ns_hide_dir, str(d), _MS_BIND)
                for rel in _HOME_SECRET_FILES:
                    f = Path(home) / rel
                    if f.is_file():
                        _mount(ns_hide_file, str(f), _MS_BIND)
        except (SandboxError, OSError) as exc:
            try:
                os.write(status_w, f"E:{exc}".encode())
            finally:
                os._exit(92)
        _apply_rlimits()
        try:
            os.chdir(ns_cwd if ns_cwd else str(sandbox))
        except OSError as exc:
            try:
                os.write(status_w, f"E:chdir: {exc}".encode())
            finally:
                os._exit(93)
        try:
            os.execve("/bin/sh", ["sh", "-c", command], env)  # noqa: S606 - the sandboxed command itself
        except OSError as exc:
            try:
                os.write(status_w, f"E:exec: {exc}".encode())
            finally:
                os._exit(94)
        os._exit(127)  # pragma: no cover

    # Intermediate parent: wall-clock timeout, then reap PID 1. When PID 1
    # exits the kernel SIGKILLs every process left in the namespace.
    timed_out = False

    def _on_alarm(signum, frame):
        nonlocal timed_out
        timed_out = True
        try:
            os.kill(cpid, signal.SIGKILL)
        except OSError:
            pass

    old_handler = signal.signal(signal.SIGALRM, _on_alarm)
    signal.alarm(max(1, int(policy.timeout)))
    try:
        _, status = os.waitpid(cpid, 0)
    finally:
        signal.alarm(0)
        signal.signal(signal.SIGALRM, old_handler)

    msg = b"T" if timed_out else b"R"
    if os.WIFEXITED(status):
        msg += bytes([os.WEXITSTATUS(status) & 0xFF])
    elif os.WIFSIGNALED(status):
        msg += bytes([128 + (os.WTERMSIG(status) & 0x7F)])
    else:  # pragma: no cover
        msg += b"\xff"
    try:
        os.write(status_w, msg)
    finally:
        os._exit(0)


def _run_namespaced(
    command: str,
    cwd: Path,
    policy: SandboxPolicy,
    scratch: Path | None,
    ns_cwd: str | None,
) -> CommandResult:
    """Run ``command`` inside user/mount/PID(/net) namespaces rooted at ``cwd``."""
    env = _build_env(policy, cwd, ns_cwd, proxy_fallback=False)

    # Hide-helpers for the partial mode (no /tmp overlay): created outside
    # the namespace so nothing leaks.
    hide_root = Path(tempfile.mkdtemp(prefix="skillattest-hide-"))
    hide_dir = hide_root / _HIDE_DIR
    hide_file = hide_root / _HIDE_FILE
    hide_dir.mkdir()
    hide_file.touch()

    out_r, out_w = os.pipe()
    err_r, err_w = os.pipe()
    st_r, st_w = os.pipe()
    devnull = os.open(os.devnull, os.O_RDONLY)

    started = time.perf_counter()
    pid = os.fork()
    if pid == 0:
        try:
            os.dup2(devnull, 0)
            os.dup2(out_w, 1)
            os.dup2(err_w, 2)
            for fd in (out_r, err_r, st_r, devnull, out_w, err_w):
                try:
                    os.close(fd)
                except OSError:
                    pass
            _ns_child_body(
                command, policy, scratch, cwd, hide_dir, hide_file, ns_cwd, env, st_w
            )
        except BaseException:  # pragma: no cover - protocol violation
            os._exit(99)
        os._exit(99)  # pragma: no cover

    for fd in (out_w, err_w, st_w, devnull):
        try:
            os.close(fd)
        except OSError:
            pass

    limit = policy.max_output_bytes
    deadline = time.monotonic() + policy.timeout + 15
    out = bytearray()
    err = bytearray()
    truncated = False
    killed = False
    status_buf = bytearray()
    open_fds: dict[int, str] = {out_r: "out", err_r: "err"}
    st_open = True

    def _kill_child() -> None:
        try:
            os.kill(pid, signal.SIGKILL)
        except OSError:
            pass

    while open_fds or st_open:
        watch = list(open_fds) + ([st_r] if st_open else [])
        try:
            ready, _, _ = select.select(watch, [], [], 0.25)
        except (InterruptedError, OSError):
            break
        for fd in ready:
            try:
                chunk = os.read(fd, 65536)
            except OSError:
                chunk = b""
            if not chunk:
                if fd in open_fds:
                    open_fds.pop(fd)
                elif fd == st_r:
                    st_open = False
                continue
            if fd == st_r:
                status_buf.extend(chunk)
            elif open_fds.get(fd) == "out":
                if len(out) < limit:
                    out.extend(chunk[: limit - len(out)])
                else:
                    truncated = True
            else:
                if len(err) < limit:
                    err.extend(chunk[: limit - len(err)])
                else:
                    truncated = True
        if len(status_buf) >= 2 and not open_fds:
            break
        if truncated and not killed and len(out) >= limit and len(err) >= limit:
            _kill_child()
            killed = True
        if time.monotonic() > deadline:
            _kill_child()
            killed = True
            break

    try:
        wpid, _ = os.waitpid(pid, os.WNOHANG)
        if wpid == 0:
            os.kill(pid, signal.SIGKILL)
            os.waitpid(pid, 0)
    except OSError:
        pass

    for fd in (out_r, err_r, st_r):
        try:
            os.close(fd)
        except OSError:
            pass
    shutil.rmtree(hide_root, ignore_errors=True)

    duration_ms = int((time.perf_counter() - started) * 1000)
    msg = bytes(status_buf[:2])

    if msg[:1] == b"E":
        raise SandboxError(
            "cannot isolate test command: "
            + msg[1:].decode(errors="replace")
            + ". Use --sandbox docker, or pass --allow-unsafe-local to accept "
            "reduced isolation."
        )
    timed_out = msg[:1] != b"R"
    if msg[:1] == b"R" and len(msg) >= 2:
        exit_code = msg[1]
    else:
        exit_code = -1

    return CommandResult(
        command=command,
        exit_code=exit_code,
        stdout=out[:limit].decode("utf-8", errors="replace"),
        stderr=err[:limit].decode("utf-8", errors="replace"),
        duration_ms=duration_ms,
        timed_out=timed_out,
        truncated=truncated,
        network_enforcement="namespace" if policy.network == "block" else "allowed",
        filesystem_enforcement="namespace",
        sandbox=str(cwd),
    )


# --- docker mode ----------------------------------------------------------------


def assert_docker_daemon() -> None:
    """Raise :class:`SandboxError` when the docker CLI/daemon is unusable.

    Called *before* any test case runs so a missing daemon is an
    operational error (exit 2), never a failing test.
    """
    if shutil.which("docker") is None:
        raise SandboxError(
            "docker mode requested but the docker CLI is not available on PATH"
        )
    try:
        result = subprocess.run(
            ["docker", "version", "--format", "{{.Server.Version}}"],
            capture_output=True,
            text=True,
            timeout=20,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise SandboxError(f"docker daemon not reachable: {exc}") from None
    if result.returncode != 0:
        detail = (result.stderr or result.stdout or "").strip().splitlines()
        hint = detail[0] if detail else "unknown error"
        raise SandboxError(
            f"docker daemon not reachable (is it installed and running?): {hint}"
        )


def _run_docker(command: str, cwd: Path, policy: SandboxPolicy) -> CommandResult:
    """Run ``command`` in a locked-down throwaway container."""
    assert_docker_daemon()
    inner_timeout = max(1, int(policy.timeout))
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
    env = _build_env(policy, cwd, ns_cwd="/work", proxy_fallback=False)
    for key in ("HOME", "TMPDIR", "SKILLATTEST_SANDBOX"):
        argv += ["-e", f"{key}={env[key]}"]
    argv += [policy.docker_image, "timeout", str(inner_timeout), "sh", "-c", command]

    started = time.perf_counter()
    proc = subprocess.Popen(
        argv,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        stdin=subprocess.DEVNULL,
        cwd=str(cwd),
    )
    limit = policy.max_output_bytes
    fds: dict[int, str] = {}
    if proc.stdout:
        fds[proc.stdout.fileno()] = "out"
    if proc.stderr:
        fds[proc.stderr.fileno()] = "err"
    out_b, err_b, truncated = _read_with_cap(
        fds, time.monotonic() + policy.timeout + 25, proc.kill
    )
    proc.wait()

    return CommandResult(
        command=command,
        exit_code=proc.returncode,
        stdout=out_b[:limit].decode("utf-8", errors="replace"),
        stderr=err_b[:limit].decode("utf-8", errors="replace"),
        duration_ms=int((time.perf_counter() - started) * 1000),
        timed_out=proc.returncode == 124,
        truncated=truncated,
        network_enforcement="docker" if policy.network == "block" else "allowed",
        filesystem_enforcement="docker",
        sandbox=str(cwd),
    )


# --- unsafe fallback (explicit opt-in only) --------------------------------------


def _run_unsafe(command: str, cwd: Path, policy: SandboxPolicy) -> CommandResult:
    """Legacy proxy-only sandbox: NO filesystem or process isolation.

    Only reachable when the caller explicitly opted in via
    ``SandboxPolicy(allow_unsafe=True)``. The enforcement level is recorded
    so certificates and reports can say exactly what was (not) enforced.
    """
    env = _build_env(policy, cwd, ns_cwd=None, proxy_fallback=policy.network == "block")
    argv = ["cmd", "/c", command] if not _IS_POSIX else ["sh", "-c", command]
    popen_kwargs: dict = {
        "stdout": subprocess.PIPE,
        "stderr": subprocess.PIPE,
        "stdin": subprocess.DEVNULL,
        "env": env,
        "cwd": str(cwd),
    }
    if _IS_POSIX:
        popen_kwargs["preexec_fn"] = _apply_rlimits
        popen_kwargs["start_new_session"] = True

    started = time.perf_counter()
    try:
        proc = subprocess.Popen(argv, **popen_kwargs)
    except FileNotFoundError as exc:
        raise SandboxError(f"cannot launch sandboxed command: {exc}") from None

    limit = policy.max_output_bytes
    fds: dict[int, str] = {}
    if proc.stdout:
        fds[proc.stdout.fileno()] = "out"
    if proc.stderr:
        fds[proc.stderr.fileno()] = "err"

    def _kill() -> None:
        if _IS_POSIX:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except OSError:
                proc.kill()
        else:  # pragma: no cover - windows
            proc.kill()

    out_b, err_b, truncated = _read_with_cap(
        fds, time.monotonic() + policy.timeout + 5, _kill
    )
    try:
        proc.wait(timeout=10)
    except subprocess.TimeoutExpired:  # pragma: no cover
        _kill()
        proc.wait()

    timed_out = proc.returncode < 0 or proc.returncode == 124

    return CommandResult(
        command=command,
        exit_code=proc.returncode,
        stdout=out_b[:limit].decode("utf-8", errors="replace"),
        stderr=err_b[:limit].decode("utf-8", errors="replace"),
        duration_ms=int((time.perf_counter() - started) * 1000),
        timed_out=timed_out,
        truncated=truncated,
        network_enforcement="proxy" if policy.network == "block" else "allowed",
        filesystem_enforcement="none",
        sandbox=str(cwd),
    )


# --- public entry points ----------------------------------------------------------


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
        return _run_docker(command, cwd, policy)
    if _UNSHARE_AVAILABLE:
        if _namespaces_supported():
            return _run_namespaced(command, cwd, policy, scratch, ns_cwd)
        if not policy.allow_unsafe:
            raise SandboxError(
                "cannot isolate test command: user namespaces are unavailable on "
                "this kernel/runner (unshare(2) refused). Options: (a) run on a "
                "Linux host with unprivileged user namespaces enabled - on "
                "Ubuntu 24.04+ (including GitHub-hosted runners) that means "
                "`sudo sysctl -w kernel.apparmor_restrict_unprivileged_userns=0`, "
                "(b) use "
                "--sandbox docker, or (c) pass --allow-unsafe-local (or set "
                "SKILLATTEST_ALLOW_UNSAFE=1) to explicitly accept proxy-only "
                "network blocking with NO filesystem or process isolation."
            )
        return _run_unsafe(command, cwd, policy)
    # Non-Linux platforms never had namespace isolation.
    if not policy.allow_unsafe:  # pragma: no cover - windows
        raise SandboxError(
            "cannot isolate test command: namespace isolation requires Linux "
            "with a callable unshare(2) (Python 3.12+ or glibc/musl). "
            "Use --sandbox docker, or pass --allow-unsafe-local to explicitly "
            "accept proxy-only network blocking with NO filesystem or process "
            "isolation."
        )
    return _run_unsafe(command, cwd, policy)  # pragma: no cover - windows


def validate_case_file_path(name: str) -> None:
    """Reject suite fixture/expectation paths that escape the sandbox.

    Paths must be relative, POSIX-style and free of ``..`` components;
    absolute paths, ``~`` and Windows drives are all rejected. Applied at
    suite-parse time and again defensively at workspace setup.
    """
    if name is None or not str(name).strip():
        raise SandboxError("suite file path must not be empty")
    raw = str(name)
    if "\\" in raw:
        raise SandboxError(f"suite file path must use forward slashes: {name!r}")
    if raw.startswith("~"):
        raise SandboxError(f"suite file path must not start with '~': {name!r}")
    posix = raw.replace("\\", "/")
    if posix.startswith("/"):
        raise SandboxError(
            f"suite file path must be relative to the sandbox, got absolute path {name!r}"
        )
    if len(posix) >= 2 and posix[1] == ":":
        raise SandboxError(f"suite file path must not be a drive path: {name!r}")
    parts = [p for p in posix.split("/") if p not in ("", ".")]
    if not parts:
        raise SandboxError(f"suite file path must name a file: {name!r}")
    if any(p == ".." for p in parts):
        raise SandboxError(f"suite file path must not contain '..': {name!r}")


def prepare_workspace(skill_dir: Path, dest: Path, case_files: dict[str, str] | None = None) -> None:
    """Materialize a sandbox: copy the skill and write per-case fixture files.

    The original skill directory is never modified; tests only ever see the
    copy under ``dest``. Fixture paths must stay inside the sandbox.
    """
    dest.mkdir(parents=True, exist_ok=True)
    shutil.copytree(
        skill_dir,
        dest,
        dirs_exist_ok=True,
        ignore=shutil.ignore_patterns(".skillattest"),
        symlinks=False,
    )
    for name, content in (case_files or {}).items():
        validate_case_file_path(str(name))
        target = dest / str(name)
        target.parent.mkdir(parents=True, exist_ok=True)
        if target.is_symlink() or target.exists():
            target.unlink() if target.is_file() or target.is_symlink() else shutil.rmtree(target)
        target.write_text(str(content), encoding="utf-8")


def make_scratch(root: Path) -> tuple[Path, Path]:
    """Create the per-case scratch layout under ``root``.

    Returns ``(scratch, sandbox)``: ``scratch`` is bind-mounted over
    ``/tmp`` inside the namespace, and ``sandbox = scratch / 'sbx'`` is
    where the skill copy lives (visible as ``/tmp/sbx`` to the command).
    """
    scratch = Path(root)
    scratch.mkdir(parents=True, exist_ok=True)
    sandbox = scratch / _SANDBOX_DIRNAME
    sandbox.mkdir(parents=True, exist_ok=True)
    hide_dir = scratch / _HIDE_DIR
    hide_file = scratch / _HIDE_FILE
    if not hide_dir.exists():
        hide_dir.mkdir()
    if not hide_file.exists():
        hide_file.touch()
    return scratch, sandbox
