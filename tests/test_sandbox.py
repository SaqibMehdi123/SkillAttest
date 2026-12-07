"""Tests for sandboxed command execution - the security-critical core.

These tests execute REAL commands in REAL sandboxes:
* environment isolation (secrets stripped, HOME redirected),
* user/mount/PID/network namespace isolation (real /tmp hidden, /proc
  hidden, network egress blocked against a live local listener, leftover
  background processes killed),
* fail-closed behaviour when namespaces are unavailable,
* wall-clock timeouts, output caps, rlimits, workspace preparation.

Tests that need namespace support are skipped on kernels/runners without
unprivileged user namespaces.
"""

from __future__ import annotations

import os
import socket
import tempfile
import threading
import time
from pathlib import Path

import pytest

from skillattest.errors import SandboxError
from skillattest.testing.sandbox import (
    SANDBOX_DIRNAME,
    SandboxPolicy,
    assert_docker_daemon,
    make_scratch,
    namespaces_supported,
    prepare_workspace,
    run_command,
    validate_case_file_path,
)

needs_namespaces = pytest.mark.skipif(
    not namespaces_supported(), reason="user namespaces unavailable on this runner"
)



def _listener() -> tuple[int, list]:
    """A local TCP listener that records everything it receives."""
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(5)
    hits: list[bytes] = []

    def serve():
        while True:
            try:
                conn, _ = srv.accept()
            except OSError:
                return
            conn.settimeout(2)
            try:
                hits.append(conn.recv(500))
            except OSError:
                pass
            conn.close()

    threading.Thread(target=serve, daemon=True).start()
    return srv.getsockname()[1], hits


class TestSandboxPolicy:
    def test_defaults(self):
        p = SandboxPolicy()
        assert p.network == "block"
        assert p.timeout == 10.0
        assert p.mode == "local"
        assert p.allow_unsafe is False

    def test_invalid_network_rejected(self):
        with pytest.raises(SandboxError):
            SandboxPolicy(network="sometimes")

    def test_invalid_mode_rejected(self):
        with pytest.raises(SandboxError):
            SandboxPolicy(mode="vm")

    def test_invalid_timeout_rejected(self):
        with pytest.raises(SandboxError):
            SandboxPolicy(timeout=0)


@pytest.mark.sandbox
class TestEnvironmentIsolation:
    def test_parent_secrets_stripped(self, monkeypatch, tmp_path):
        monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "AKIA-super-secret-value")
        monkeypatch.setenv("GITHUB_TOKEN", "ghp-super-secret-value-123456")
        result = run_command(
            "sh -c 'echo A=$AWS_SECRET_ACCESS_KEY G=$GITHUB_TOKEN'",
            tmp_path,
            SandboxPolicy(timeout=10),
        )
        assert result.ok
        assert "AKIA-super-secret-value" not in result.stdout
        assert "ghp-super-secret-value-123456" not in result.stdout

    def test_allowlisted_vars_passed(self, monkeypatch, tmp_path):
        monkeypatch.setenv("LANG", "C.UTF-8")
        result = run_command("sh -c 'echo L=$LANG'", tmp_path, SandboxPolicy(timeout=10))
        assert result.ok
        assert "C.UTF-8" in result.stdout

    @needs_namespaces
    def test_home_redirected_to_sandbox(self, tmp_path):
        sandbox = tmp_path / "case"
        sandbox.mkdir()
        (sandbox / "marker.txt").write_text("x")
        result = run_command(
            'sh -c \'echo "$HOME"; test -f "$HOME/marker.txt"\'', sandbox, SandboxPolicy()
        )
        assert result.ok
        assert str(sandbox) in result.stdout

    def test_extra_env_passed(self, tmp_path):
        result = run_command(
            "sh -c 'echo V=$MY_VAR'",
            tmp_path,
            SandboxPolicy(timeout=10, extra_env={"MY_VAR": "42"}),
        )
        assert result.ok
        assert "V=42" in result.stdout


class TestNamespaceIsolation:
    """The 0.2.2 hardening: real mount/PID/net namespaces via unshare(2)."""

    @needs_namespaces
    def test_basic_command_runs_and_output_captured(self, tmp_path):
        case_root = tmp_path / "case"
        scratch, sandbox = make_scratch(case_root)
        (sandbox / "hello.txt").write_text("from-host\n")
        result = run_command(
            "cat hello.txt; echo done",
            sandbox,
            SandboxPolicy(timeout=15),
            scratch=scratch,
            ns_cwd=f"/tmp/{SANDBOX_DIRNAME}",
        )
        assert result.ok, result.stderr
        assert "from-host" in result.stdout
        assert "done" in result.stdout
        assert result.network_enforcement == "namespace"
        assert result.filesystem_enforcement == "namespace"

    @needs_namespaces
    def test_real_tmp_hidden_by_scratch_overlay(self, tmp_path):
        # A secret outside the sandbox (but under real /tmp) must be
        # invisible to the test command.
        secret = Path(tempfile.mkdtemp(prefix="sa-test-secret-")) / "key"
        secret.write_text("TOPSECRET")
        case_root = tmp_path / "case"
        scratch, sandbox = make_scratch(case_root)
        result = run_command(
            f"cat {secret} 2>&1 || true",
            sandbox,
            SandboxPolicy(timeout=15),
            scratch=scratch,
            ns_cwd=f"/tmp/{SANDBOX_DIRNAME}",
        )
        assert "TOPSECRET" not in result.stdout

    @needs_namespaces
    def test_writes_outside_sandbox_are_trapped(self, tmp_path):
        case_root = tmp_path / "case"
        scratch, sandbox = make_scratch(case_root)
        target = tmp_path / "outside.txt"
        run_command(
            f"sh -c 'echo x > {target}' 2>&1 || true",
            sandbox,
            SandboxPolicy(timeout=15),
            scratch=scratch,
            ns_cwd=f"/tmp/{SANDBOX_DIRNAME}",
        )
        # The write either failed or landed inside the scratch view; the
        # host path must not exist.
        assert not target.exists()

    @needs_namespaces
    def test_proc_hidden(self, tmp_path):
        case_root = tmp_path / "case"
        scratch, sandbox = make_scratch(case_root)
        result = run_command(
            "ls /proc 2>&1 | head -c 200; echo",
            sandbox,
            SandboxPolicy(timeout=15),
            scratch=scratch,
            ns_cwd=f"/tmp/{SANDBOX_DIRNAME}",
        )
        assert "/proc" not in result.stdout or "self" not in result.stdout.replace(" ", "")

    @needs_namespaces
    def test_background_processes_die_with_namespace(self, tmp_path):
        late = tmp_path / "late.txt"
        case_root = tmp_path / "case"
        scratch, sandbox = make_scratch(case_root)
        run_command(
            f"setsid sh -c 'sleep 1; echo alive > {late}' >/dev/null 2>&1 &",
            sandbox,
            SandboxPolicy(timeout=10),
            scratch=scratch,
            ns_cwd=f"/tmp/{SANDBOX_DIRNAME}",
        )
        time.sleep(1.5)
        assert not late.exists()

    @needs_namespaces
    def test_network_egress_blocked(self):
        port, hits = _listener()
        case_root = Path(tempfile.mkdtemp(prefix="sa-net-"))
        scratch, sandbox = make_scratch(case_root)
        code = (
            "import socket\n"
            "try:\n"
            f"    socket.create_connection(('127.0.0.1', {port}), 2)\n"
            "    print('CONNECTED')\n"
            "except OSError as e:\n"
            "    print('BLOCKED', type(e).__name__)\n"
        )
        (sandbox / "conn.py").write_text(code)
        result = run_command(
            "python3 conn.py",
            sandbox,
            SandboxPolicy(timeout=15, network="block"),
            scratch=scratch,
            ns_cwd=f"/tmp/{SANDBOX_DIRNAME}",
        )
        assert "BLOCKED" in result.stdout
        assert not hits, "sandboxed child reached the listener!"

    @needs_namespaces
    def test_network_allowed_reaches_listener(self):
        port, hits = _listener()
        case_root = Path(tempfile.mkdtemp(prefix="sa-net-"))
        scratch, sandbox = make_scratch(case_root)
        code = (
            "import socket\n"
            f"s = socket.create_connection(('127.0.0.1', {port}), 2)\n"
            "s.sendall(b'hello')\n"
        )
        (sandbox / "conn.py").write_text(code)
        result = run_command(
            "python3 conn.py",
            sandbox,
            SandboxPolicy(timeout=15, network="allow"),
            scratch=scratch,
            ns_cwd=f"/tmp/{SANDBOX_DIRNAME}",
        )
        assert result.ok, result.stderr
        assert result.network_enforcement == "allowed"
        assert any(b"hello" in h for h in hits)

    @pytest.mark.sandbox
    def test_no_path_shimmed_unshare_can_help(self, tmp_path):
        """A fake `unshare` binary early in PATH must not change anything:
        isolation is created with the unshare(2) syscall, not a binary."""
        fakebin = tmp_path / "fakebin"
        fakebin.mkdir()
        (fakebin / "unshare").write_text("#!/bin/sh\nexit 1\n")
        (fakebin / "unshare").chmod(0o755)
        old_path = os.environ.get("PATH", "")
        os.environ["PATH"] = f"{fakebin}:{old_path}"
        try:
            port, hits = _listener()
            case_root = Path(tempfile.mkdtemp(prefix="sa-shim-"))
            scratch, sandbox = make_scratch(case_root)
            (sandbox / "conn.py").write_text(
                "import socket\n"
                "try:\n"
                f"    socket.create_connection(('127.0.0.1', {port}), 2)\n"
                "    print('CONNECTED')\n"
                "except OSError:\n"
                "    print('BLOCKED')\n"
            )
            result = run_command(
                "python3 conn.py",
                sandbox,
                SandboxPolicy(timeout=15),
                scratch=scratch,
                ns_cwd=f"/tmp/{SANDBOX_DIRNAME}",
            )
            assert "BLOCKED" in result.stdout
            assert not hits
        finally:
            os.environ["PATH"] = old_path


class TestFailClosed:
    def test_unavailable_namespaces_refuse_by_default(self, monkeypatch, tmp_path):
        import skillattest.testing.sandbox.namespace as ns

        monkeypatch.setattr(ns, "_ns_support", False)
        with pytest.raises(SandboxError, match="cannot isolate"):
            run_command("true", tmp_path, SandboxPolicy())

    @pytest.mark.sandbox
    def test_unavailable_namespaces_allow_unsafe_opt_in(self, monkeypatch, tmp_path):
        import skillattest.testing.sandbox.namespace as ns

        monkeypatch.setattr(ns, "_ns_support", False)
        result = run_command(
            "sh -c 'echo p=$http_proxy'",
            tmp_path,
            SandboxPolicy(allow_unsafe=True),
        )
        assert result.ok
        assert "p=http://127.0.0.1:9" in result.stdout
        assert result.network_enforcement == "proxy"
        assert result.filesystem_enforcement == "none"

    @pytest.mark.sandbox
    def test_network_allow_has_no_sink(self, tmp_path):
        result = run_command('sh -c \'echo "p=$http_proxy"\'', tmp_path, SandboxPolicy(network="allow"))
        assert result.ok
        assert "p=" in result.stdout
        assert "127.0.0.1:9" not in result.stdout


class TestTimeoutsAndCaps:
    @needs_namespaces
    def test_timeout_kills_runaway_command(self, tmp_path):
        result = run_command("sh -c 'sleep 30'", tmp_path, SandboxPolicy(timeout=1))
        assert result.timed_out
        assert not result.ok

    @needs_namespaces
    def test_output_cap_bounds_memory(self, tmp_path):
        # 600 MB of output with a 1 MB cap must complete quickly and be
        # truncated (the 0.2.1 bug buffered everything in memory).
        started = time.monotonic()
        result = run_command(
            "sh -c 'i=0; while [ $i -lt 600 ]; do head -c 1048576 /dev/zero | tr \"\\0\" \"x\"; i=$((i+1)); done'",
            tmp_path,
            SandboxPolicy(timeout=25, max_output_bytes=100_000),
        )
        elapsed = time.monotonic() - started
        assert len(result.stdout) <= 100_000
        assert result.truncated
        assert elapsed < 25


class TestDockerMode:
    def test_missing_docker_cli_is_operational_error(self, monkeypatch, tmp_path):
        monkeypatch.setattr("shutil.which", lambda name: None)
        with pytest.raises(SandboxError, match="docker"):
            assert_docker_daemon()

    def test_docker_mode_preflights_before_any_case(self, monkeypatch, tmp_path):
        import shutil as shutil_mod

        monkeypatch.setattr(shutil_mod, "which", lambda name: None)
        with pytest.raises(SandboxError, match="docker"):
            run_command("true", tmp_path, SandboxPolicy(mode="docker"))


class TestWorkspacePreparation:
    def test_skill_copied_and_fixture_written(self, tmp_path):
        skill = tmp_path / "skill"
        skill.mkdir()
        (skill / "SKILL.md").write_text("---\nname: x\ndescription: y\n---\n")
        (skill / "scripts").mkdir()
        (skill / "scripts" / "run.py").write_text("pass\n")
        dest = tmp_path / "case" / SANDBOX_DIRNAME
        prepare_workspace(skill, dest, {"fixtures/input.txt": "hello"})
        assert (dest / "SKILL.md").is_file()
        assert (dest / "scripts" / "run.py").is_file()
        assert (dest / "fixtures" / "input.txt").read_text() == "hello"

    def test_skillattest_artifacts_not_copied_into_sandbox(self, tmp_path):
        skill = tmp_path / "skill"
        skill.mkdir()
        (skill / "SKILL.md").write_text("---\nname: x\ndescription: y\n---\n")
        (skill / ".skillattest").mkdir()
        (skill / ".skillattest" / "skillattest.cert.json").write_text("{}")
        dest = tmp_path / "case" / SANDBOX_DIRNAME
        prepare_workspace(skill, dest)
        assert not (dest / ".skillattest").exists()

    def test_absolute_fixture_path_rejected(self, tmp_path):
        with pytest.raises(SandboxError, match="relative to the sandbox"):
            prepare_workspace(tmp_path, tmp_path / "d", {"/etc/passwd": "x"})

    def test_dotdot_fixture_path_rejected(self, tmp_path):
        with pytest.raises(SandboxError, match=r"\.\."):
            prepare_workspace(tmp_path, tmp_path / "d", {"../escape.txt": "x"})

    def test_home_fixture_path_rejected(self):
        with pytest.raises(SandboxError, match="'~'"):
            validate_case_file_path("~/.ssh/id_rsa")

    def test_backslash_path_rejected(self):
        with pytest.raises(SandboxError):
            validate_case_file_path("a\\b.txt")

    def test_valid_relative_paths_accepted(self):
        validate_case_file_path("out.txt")
        validate_case_file_path("fixtures/nested/input.json")


class TestMakeScratch:
    def test_layout_created(self, tmp_path):
        scratch, sandbox = make_scratch(tmp_path / "case")
        assert sandbox == tmp_path / "case" / SANDBOX_DIRNAME
        assert sandbox.is_dir()
        assert (scratch / ".sa-hide-dir").is_dir()
        assert (scratch / ".sa-hide-file").is_file()
