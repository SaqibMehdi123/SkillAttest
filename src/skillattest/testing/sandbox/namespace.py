"""Linux namespace isolation for local-mode test commands.

Each command runs inside user + mount + PID (+ network, when blocked)
namespaces created with the ``unshare(2)`` *syscall* (``os.unshare`` on
Python >= 3.12, the libc wrapper via ctypes otherwise) - never the
PATH-resolvable ``unshare`` binary, which a hostile skill could shim.

Inside the namespace:

* the host's ``/tmp`` is replaced by a private scratch directory;
* ``/proc`` and ``/dev/shm`` are hidden (no ``/proc/*/environ`` scraping, no
  shared-memory side channels);
* well-known ``$HOME`` secret directories and files are masked;
* with ``network="block"`` a fresh network namespace makes egress impossible
  for raw sockets too;
* the command runs as PID 1's child; when PID 1 exits the kernel kills
  every leftover background process.

Failures to create the namespaces are reported, never silently degraded:
the caller fails closed (see :func:`skillattest.testing.sandbox.run_command`).
"""

from __future__ import annotations

import ctypes
import os
import select
import shutil
import signal
import sys
import tempfile
import time
from pathlib import Path

from ...errors import SandboxError
from .policy import CommandResult, SandboxPolicy, build_env

__all__ = ["UNSHARE_AVAILABLE", "apply_rlimits", "namespaces_supported", "run_namespaced"]

_IS_POSIX = os.name == "posix"
_IS_LINUX = sys.platform.startswith("linux")

try:
    import resource as _resource
except ImportError:  # pragma: no cover - non-POSIX
    _resource = None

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

#: Names of the helper entries created by ``make_scratch`` inside the
#: scratch root (used to hide /proc, /dev/shm and $HOME secrets).
HIDE_DIR = ".sa-hide-dir"
HIDE_FILE = ".sa-hide-file"

# --- low-level mount binding --------------------------------------------------

_MS_BIND = 4096
_MS_REC = 16384
_MS_PRIVATE = 1 << 30

_libc: ctypes.CDLL | None = None


def _get_libc() -> ctypes.CDLL:
    """The C library of this process (glibc *or* musl).

    ``dlopen(NULL)`` returns the global symbol namespace, which always
    contains the libc the interpreter is linked against - unlike a
    hard-coded ``libc.so.6``, which does not exist on musl (Alpine).
    """
    global _libc  # noqa: PLW0603 - lazy singleton, set once
    if _libc is None:
        _libc = ctypes.CDLL(None, use_errno=True)
    return _libc


def _mount(source: str | None, target: str, flags: int) -> None:
    """mount(2) via ctypes; raises SandboxError on failure."""
    src = source.encode() if source else None
    res = _get_libc().mount(src, target.encode(), None, flags, None)
    if res != 0:
        code = ctypes.get_errno()
        raise SandboxError(
            f"sandbox mount failed: cannot bind {source or '(remount)'} -> {target}: "
            f"{os.strerror(code)} (errno {code})"
        )


def apply_rlimits() -> None:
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
    if _get_libc().unshare(ctypes.c_int(flags)) != 0:
        code = ctypes.get_errno()
        raise OSError(code, os.strerror(code))


def _unshare_available() -> bool:
    """True when ``unshare(2)`` is callable on this interpreter (Linux only)."""
    if not _IS_LINUX:
        return False
    if hasattr(os, "unshare"):  # Python >= 3.12
        return True
    try:  # Python 3.10/3.11: glibc/musl expose unshare(2) since forever
        return hasattr(_get_libc(), "unshare")
    except OSError:  # pragma: no cover - exotic libc without the symbol
        return False


#: Whether namespace isolation is even attemptable here (Linux + callable
#: ``unshare(2)``). Whether the kernel then *permits* the namespaces is
#: probed per-process by :func:`namespaces_supported`.
UNSHARE_AVAILABLE = _unshare_available()


# --- namespace capability probe -----------------------------------------------

_ns_support: bool | None = None


def namespaces_supported() -> bool:
    """True once per process if user+mount+PID namespaces can be created.

    Probed with the real ``unshare(2)`` syscall in a throwaway child - a
    PATH-shimmed ``unshare`` binary cannot influence this check.
    """
    global _ns_support  # noqa: PLW0603 - probe cache, tests monkeypatch it
    if _ns_support is not None:
        return _ns_support
    if not (_IS_POSIX and _IS_LINUX) or not UNSHARE_AVAILABLE:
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
                ns_hide_dir = f"/tmp/{HIDE_DIR}"  # noqa: S108
                ns_hide_file = f"/tmp/{HIDE_FILE}"  # noqa: S108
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
        apply_rlimits()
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
    # setitimer keeps sub-second precision (alarm() truncated 2.7s to 2s).
    signal.setitimer(signal.ITIMER_REAL, policy.timeout)
    try:
        _, status = os.waitpid(cpid, 0)
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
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


def run_namespaced(
    command: str,
    cwd: Path,
    policy: SandboxPolicy,
    scratch: Path | None,
    ns_cwd: str | None,
) -> CommandResult:
    """Run ``command`` inside user/mount/PID(/net) namespaces rooted at ``cwd``."""
    env = build_env(policy, cwd, ns_cwd, proxy_fallback=False)

    # Hide-helpers for the partial mode (no /tmp overlay): created outside
    # the namespace so nothing leaks.
    hide_root = Path(tempfile.mkdtemp(prefix="skillattest-hide-"))
    hide_dir = hide_root / HIDE_DIR
    hide_file = hide_root / HIDE_FILE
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
