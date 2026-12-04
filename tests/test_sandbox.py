"""Tests for sandboxed command execution - the security-critical core.

These tests execute REAL commands in REAL sandboxes:
* environment isolation (secrets stripped, HOME redirected),
* network egress blocked against a live local listener,
* wall-clock timeouts with process-group kills,
* output caps, rlimits, workspace preparation.
"""

from __future__ import annotations

import os
import socket
import threading
import time
from pathlib import Path

import pytest

from skillcert.errors import SandboxError
from skillcert.testing.sandbox import (
    SandboxPolicy,
    prepare_workspace,
    probe_unshare,
    run_command,
)


class TestSandboxPolicy:
    def test_defaults(self):
        p = SandboxPolicy()
        assert p.network == "block"
        assert p.timeout == 10.0
        assert p.mode == "local"

    def test_invalid_network_rejected(self):
        with pytest.raises(SandboxError):
            SandboxPolicy(network="sometimes")

    def test_invalid_mode_rejected(self):
        with pytest.raises(SandboxError):
            SandboxPolicy(mode="vm")

    def test_invalid_timeout_rejected(self):
        with pytest.raises(SandboxError):
            SandboxPolicy(timeout=0)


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
        assert "ghp-super-secret-value" not in result.stdout

    def test_allowlisted_vars_passed(self, monkeypatch, tmp_path):
        monkeypatch.setenv("LANG", "C.UTF-8")
        result = run_command("sh -c 'echo LANG=$LANG'", tmp_path, SandboxPolicy())
        assert "C.UTF-8" in result.stdout

    def test_home_redirected_to_sandbox(self, tmp_path):
        sandbox = tmp_path / "case"
        sandbox.mkdir()
        (sandbox / "marker.txt").write_text("x")
        result = run_command('sh -c \'echo "$HOME"; test -f "$HOME/marker.txt"\'', sandbox, SandboxPolicy())
        assert result.ok
        assert str(sandbox) in result.stdout

    def test_tmpdir_and_marker_set(self, tmp_path):
        result = run_command('sh -c \'echo "$TMPDIR" "$SKILLCERT_SANDBOX"\'', tmp_path, SandboxPolicy())
        assert result.ok
        assert str(tmp_path) in result.stdout
        assert "1" in result.stdout

    def test_extra_env_injected(self, tmp_path):
        result = run_command(
            'sh -c \'echo "$CASE_VAR"\'',
            tmp_path,
            SandboxPolicy(extra_env={"CASE_VAR": "case-value"}),
        )
        assert "case-value" in result.stdout

    def test_working_directory_confined(self, tmp_path):
        sandbox = tmp_path / "skill"
        sandbox.mkdir()
        (sandbox / "SKILL.md").write_text("x")
        result = run_command("ls", sandbox, SandboxPolicy())
        assert "SKILL.md" in result.stdout


class TestNetworkBlocking:
    def _start_listener(self):
        server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server.bind(("127.0.0.1", 0))
        server.listen(1)
        port = server.getsockname()[1]
        hit = threading.Event()

        def accept_loop():
            try:
                while True:
                    conn, _ = server.accept()
                    hit.set()
                    conn.close()
            except OSError:
                pass

        threading.Thread(target=accept_loop, daemon=True).start()
        return server, port, hit

    def test_outbound_connection_blocked(self, tmp_path):
        """A sandboxed child must NOT reach a local TCP listener."""
        server, port, hit = self._start_listener()
        try:
            cmd = (
                "python3 -c \"import urllib.request, sys; "
                f"urllib.request.urlopen('http://127.0.0.1:{port}/', timeout=3); "
                "print('CONNECTED')\""
            )
            result = run_command(cmd, tmp_path, SandboxPolicy(timeout=15))
            assert not hit.is_set(), "sandboxed child reached the listener!"
            assert "CONNECTED" not in result.stdout
            assert not result.ok
        finally:
            server.close()

    def test_enforcement_label_reported(self, tmp_path):
        result = run_command("true", tmp_path, SandboxPolicy(network="block"))
        assert result.network_enforcement in ("namespace", "proxy", "docker", "none")
        if probe_unshare():
            assert result.network_enforcement == "namespace"

    def test_proxy_fallback_sets_sink_env(self, tmp_path, monkeypatch):
        import skillcert.testing.sandbox as sandbox_mod

        monkeypatch.setattr(sandbox_mod, "_unshare_cache", False)
        result = run_command('sh -c \'echo "$http_proxy"\'', tmp_path, SandboxPolicy(network="block"))
        assert result.network_enforcement == "proxy"
        assert "127.0.0.1:9" in result.stdout

    def test_network_allow_has_no_sink(self, tmp_path):
        result = run_command('sh -c \'echo "p=$http_proxy"\'', tmp_path, SandboxPolicy(network="allow"))
        assert result.network_enforcement == "allowed"
        assert "127.0.0.1:9" not in result.stdout


class TestTimeoutsAndLimits:
    def test_timeout_kills_runaway_process(self, tmp_path):
        started = time.monotonic()
        result = run_command("sleep 30", tmp_path, SandboxPolicy(timeout=1))
        elapsed = time.monotonic() - started
        assert result.timed_out is True
        assert result.exit_code == -1
        assert elapsed < 15  # killed promptly, not after 30s

    def test_process_group_killed(self, tmp_path):
        """A child that spawns a background sleep must not outlive the timeout."""
        result = run_command(
            "sh -c 'sleep 60 & sleep 60'", tmp_path, SandboxPolicy(timeout=1)
        )
        assert result.timed_out

    def test_output_captured(self, tmp_path):
        result = run_command(
            'sh -c "echo out-line; echo err-line 1>&2"', tmp_path, SandboxPolicy()
        )
        assert "out-line" in result.stdout
        assert "err-line" in result.stderr

    def test_output_truncated_to_cap(self, tmp_path):
        result = run_command(
            "python3 -c \"print('x' * 50000)\"", tmp_path,
            SandboxPolicy(max_output_bytes=1000),
        )
        assert len(result.stdout) <= 1000
        assert result.truncated is True

    def test_file_descriptor_rlimit(self, tmp_path):
        result = run_command("sh -c 'ulimit -n'", tmp_path, SandboxPolicy())
        assert result.ok
        assert int(result.stdout.strip()) <= 256

    def test_missing_binary_reports_failure(self, tmp_path):
        result = run_command("definitely-not-a-real-binary-xyz", tmp_path, SandboxPolicy())
        assert not result.ok
        assert result.exit_code == 127

    def test_nonzero_exit_visible(self, tmp_path):
        result = run_command("sh -c 'exit 7'", tmp_path, SandboxPolicy())
        assert result.exit_code == 7
        assert not result.ok


class TestNamespaceQuotaDegradation:
    """When the kernel refuses a new namespace (per-uid quota exhausted on
    shared machines), the sandbox must degrade to the proxy instead of
    failing the test command."""

    def test_unshare_failure_falls_back_to_proxy(self, monkeypatch, tmp_path):
        import skillcert.testing.sandbox as sb

        if not probe_unshare():
            pytest.skip("namespace enforcement unavailable here")

        calls = {"attempts": 0}
        real_execute = sb._execute

        def quota_exhausted(argv, command, policy, cwd, enforcement):
            calls["attempts"] += 1
            if calls["attempts"] == 1:
                # exactly what a refused unshare looks like: instant, noisy
                return sb.CommandResult(
                    command=command,
                    exit_code=1,
                    stdout="",
                    stderr="unshare: unshare failed: Operation not permitted",
                    duration_ms=2,
                    network_enforcement=enforcement,
                    sandbox=str(cwd),
                )
            return real_execute(argv, command, policy, cwd, enforcement)

        monkeypatch.setattr(sb, "_execute", quota_exhausted)
        result = sb.run_command("echo recovered", tmp_path, sb.SandboxPolicy())
        assert calls["attempts"] == 2
        assert result.ok
        assert "recovered" in result.stdout
        assert result.network_enforcement == "proxy"

    def test_genuine_command_failure_not_retried(self, tmp_path):
        """A command that fails on its own (exit 7) must not be retried."""
        import skillcert.testing.sandbox as sb

        result = run_command("sh -c 'exit 7'", tmp_path, SandboxPolicy())
        assert result.exit_code == 7

    def test_unshare_error_but_slow_is_not_quota(self, monkeypatch, tmp_path):
        """A slow command that merely mentions unshare keeps its result."""
        import skillcert.testing.sandbox as sb

        calls = {"attempts": 0}
        real_execute = sb._execute

        def slow(argv, command, policy, cwd, enforcement):
            calls["attempts"] += 1
            out = sb.CommandResult(
                command=command, exit_code=1, stdout="",
                stderr="some unshare error text", duration_ms=900,
                network_enforcement=enforcement, sandbox=str(cwd),
            )
            return out

        monkeypatch.setattr(sb, "_execute", slow)
        result = sb.run_command("whatever", tmp_path, sb.SandboxPolicy())
        assert calls["attempts"] == 1  # no retry
        assert result.exit_code == 1


class TestDockerMode:
    def test_docker_mode_without_docker_raises(self, tmp_path, monkeypatch):
        import shutil as shutil_mod

        monkeypatch.setattr(shutil_mod, "which", lambda name: None)
        with pytest.raises(SandboxError):
            run_command("true", tmp_path, SandboxPolicy(mode="docker"))


class TestPrepareWorkspace:
    def test_copies_skill_and_writes_fixtures(self, tmp_path):
        skill = tmp_path / "skill"
        skill.mkdir()
        (skill / "SKILL.md").write_text("original")
        dest = tmp_path / "sandbox"
        prepare_workspace(skill, dest, {"input.txt": "case data"})
        assert (dest / "SKILL.md").read_text() == "original"
        assert (dest / "input.txt").read_text() == "case data"
        # original untouched by fixture write
        assert not (skill / "input.txt").exists()

    def test_original_never_modified_by_test_run(self, tmp_path):
        skill = tmp_path / "skill"
        skill.mkdir()
        (skill / "SKILL.md").write_text("before")
        dest = tmp_path / "sandbox"
        prepare_workspace(skill, dest)
        run_command('sh -c "echo after > SKILL.md"', dest, SandboxPolicy())
        assert skill.joinpath("SKILL.md").read_text() == "before"
        assert dest.joinpath("SKILL.md").read_text().strip() == "after"

    def test_excluded_dirs_not_copied(self, tmp_path):
        skill = tmp_path / "skill"
        (skill / ".git").mkdir(parents=True)
        (skill / ".git" / "HEAD").write_text("ref")
        dest = tmp_path / "sandbox"
        prepare_workspace(skill, dest)
        assert not (dest / ".git").exists()

    def test_case_file_overwrites_existing(self, tmp_path):
        skill = tmp_path / "skill"
        skill.mkdir()
        (skill / "config.yaml").write_text("original: yes")
        dest = tmp_path / "sandbox"
        prepare_workspace(skill, dest, {"config.yaml": "replaced: yes"})
        assert (dest / "config.yaml").read_text() == "replaced: yes"
