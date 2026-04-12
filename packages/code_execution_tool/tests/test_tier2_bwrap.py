"""Tests for Tier 2 Linux Bubblewrap backend."""

import shutil
import sys
from unittest.mock import patch

import pytest

from code_execution_tool.models import BwrapStatus, SandboxPolicy
from code_execution_tool.tier2_bwrap import build_bwrap_command, check_bwrap

IS_LINUX = sys.platform == "linux"
HAS_BWRAP = shutil.which("bwrap") is not None

skip_not_linux = pytest.mark.skipif(not IS_LINUX, reason="Linux only")
skip_no_bwrap = pytest.mark.skipif(not HAS_BWRAP, reason="bwrap not installed")


# ---------------------------------------------------------------------------
# check_bwrap() tests (run on all platforms via mocking)
# ---------------------------------------------------------------------------


class TestCheckBwrap:
    """Tests for check_bwrap()."""

    def test_not_found_when_which_returns_none(self):
        with patch("code_execution_tool.tier2_bwrap.shutil.which", return_value=None):
            status = check_bwrap()
        assert status.available is False
        assert status.path is None
        assert "not found" in status.error

    def test_available_with_unshare_net(self):
        mock_result = type("Result", (), {"returncode": 0, "stderr": b""})()
        with (
            patch("code_execution_tool.tier2_bwrap.shutil.which", return_value="/usr/bin/bwrap"),
            patch("code_execution_tool.tier2_bwrap.subprocess.run", return_value=mock_result),
        ):
            status = check_bwrap()
        assert status.available is True
        assert status.path == "/usr/bin/bwrap"
        assert status.supports_unshare_net is True

    def test_available_without_unshare_net(self):
        fail_result = type("Result", (), {"returncode": 1, "stderr": b"denied"})()
        ok_result = type("Result", (), {"returncode": 0, "stderr": b""})()
        call_count = 0

        def side_effect(*args, **kwargs):
            nonlocal call_count
            call_count += 1
            if call_count == 1:
                return fail_result
            return ok_result

        with (
            patch("code_execution_tool.tier2_bwrap.shutil.which", return_value="/usr/bin/bwrap"),
            patch("code_execution_tool.tier2_bwrap.subprocess.run", side_effect=side_effect),
        ):
            status = check_bwrap()
        assert status.available is True
        assert status.path == "/usr/bin/bwrap"
        assert status.supports_unshare_net is False

    def test_unavailable_when_both_tests_fail(self):
        fail_result = type("Result", (), {"returncode": 1, "stderr": b"namespace error"})()

        with (
            patch("code_execution_tool.tier2_bwrap.shutil.which", return_value="/usr/bin/bwrap"),
            patch("code_execution_tool.tier2_bwrap.subprocess.run", return_value=fail_result),
        ):
            status = check_bwrap()
        assert status.available is False
        assert "namespace test failed" in status.error

    def test_tests_unshare_user_and_unshare_net(self):
        """check_bwrap() tests namespace support by running bwrap with --unshare-user --unshare-net."""
        mock_result = type("Result", (), {"returncode": 0, "stderr": b""})()
        with (
            patch("code_execution_tool.tier2_bwrap.shutil.which", return_value="/usr/bin/bwrap"),
            patch("code_execution_tool.tier2_bwrap.subprocess.run", return_value=mock_result) as mock_run,
        ):
            check_bwrap()
        # First call should include --unshare-user and --unshare-net
        first_call_args = mock_run.call_args_list[0][0][0]
        assert "--unshare-user" in first_call_args
        assert "--unshare-net" in first_call_args

    def test_timeout_on_first_test_falls_through(self):
        """TimeoutExpired on first test falls through to second test."""
        import subprocess as sp

        ok_result = type("Result", (), {"returncode": 0, "stderr": b""})()
        call_count = 0

        def side_effect(*args, **kwargs):
            nonlocal call_count
            call_count += 1
            if call_count == 1:
                raise sp.TimeoutExpired(cmd="bwrap", timeout=5)
            return ok_result

        with (
            patch("code_execution_tool.tier2_bwrap.shutil.which", return_value="/usr/bin/bwrap"),
            patch("code_execution_tool.tier2_bwrap.subprocess.run", side_effect=side_effect),
        ):
            status = check_bwrap()
        assert status.available is True
        assert status.supports_unshare_net is False


# ---------------------------------------------------------------------------
# build_bwrap_command() tests (run on all platforms — pure logic)
# ---------------------------------------------------------------------------


class TestBuildBwrapCommand:
    """Tests for build_bwrap_command()."""

    def test_ro_bind_root(self):
        cmd = build_bwrap_command(
            ["echo", "hi"], SandboxPolicy(), "/work", "/tmp/sb",
            "/usr/bin/bwrap", True,
        )
        idx = cmd.index("--ro-bind")
        assert cmd[idx + 1] == "/"
        assert cmd[idx + 2] == "/"

    def test_writable_workspace(self):
        cmd = build_bwrap_command(
            ["echo"], SandboxPolicy(), "/my/workspace", "/tmp/sb",
            "/usr/bin/bwrap", True,
        )
        idx = cmd.index("--bind")
        assert cmd[idx + 1] == "/my/workspace"
        assert cmd[idx + 2] == "/my/workspace"

    def test_writable_tmpdir(self):
        cmd = build_bwrap_command(
            ["echo"], SandboxPolicy(), "/work", "/tmp/sb",
            "/usr/bin/bwrap", True,
        )
        # Find the --bind for tmpdir (second --bind after workspace)
        binds = [(i, cmd[i + 1], cmd[i + 2]) for i in range(len(cmd)) if cmd[i] == "--bind"]
        # One of the binds should map tmpdir to /tmp
        assert any(src == "/tmp/sb" and dst == "/tmp" for _, src, dst in binds)

    def test_unshare_net_when_network_disabled(self):
        cmd = build_bwrap_command(
            ["echo"], SandboxPolicy(allow_network=False), "/work", "/tmp/sb",
            "/usr/bin/bwrap", True,
        )
        assert "--unshare-net" in cmd

    def test_no_unshare_net_when_network_allowed(self):
        cmd = build_bwrap_command(
            ["echo"], SandboxPolicy(allow_network=True), "/work", "/tmp/sb",
            "/usr/bin/bwrap", True,
        )
        assert "--unshare-net" not in cmd

    def test_no_unshare_net_when_not_supported(self):
        cmd = build_bwrap_command(
            ["echo"], SandboxPolicy(allow_network=False), "/work", "/tmp/sb",
            "/usr/bin/bwrap", False,
        )
        assert "--unshare-net" not in cmd

    def test_die_with_parent(self):
        cmd = build_bwrap_command(
            ["echo"], SandboxPolicy(), "/work", "/tmp/sb",
            "/usr/bin/bwrap", True,
        )
        assert "--die-with-parent" in cmd

    def test_new_session(self):
        cmd = build_bwrap_command(
            ["echo"], SandboxPolicy(), "/work", "/tmp/sb",
            "/usr/bin/bwrap", True,
        )
        assert "--new-session" in cmd

    def test_command_separator(self):
        cmd = build_bwrap_command(
            ["python3", "script.py"], SandboxPolicy(), "/work", "/tmp/sb",
            "/usr/bin/bwrap", True,
        )
        sep_idx = cmd.index("--")
        assert cmd[sep_idx + 1:] == ["python3", "script.py"]

    def test_starts_with_bwrap_path(self):
        cmd = build_bwrap_command(
            ["echo"], SandboxPolicy(), "/work", "/tmp/sb",
            "/custom/path/bwrap", True,
        )
        assert cmd[0] == "/custom/path/bwrap"

    def test_dev_and_proc(self):
        cmd = build_bwrap_command(
            ["echo"], SandboxPolicy(), "/work", "/tmp/sb",
            "/usr/bin/bwrap", True,
        )
        assert "--dev" in cmd
        assert "--proc" in cmd
        dev_idx = cmd.index("--dev")
        assert cmd[dev_idx + 1] == "/dev"
        proc_idx = cmd.index("--proc")
        assert cmd[proc_idx + 1] == "/proc"

    def test_extra_write_paths(self):
        policy = SandboxPolicy(write_paths=["/extra/data"])
        cmd = build_bwrap_command(
            ["echo"], policy, "/work", "/tmp/sb",
            "/usr/bin/bwrap", True,
        )
        binds = [(i, cmd[i + 1], cmd[i + 2]) for i in range(len(cmd)) if cmd[i] == "--bind"]
        # realpath of /extra/data (on this system, likely the same)
        import os
        resolved = os.path.realpath("/extra/data")
        assert any(src == resolved and dst == resolved for _, src, dst in binds)

    def test_deny_read_paths_absolute_tmpfs(self):
        policy = SandboxPolicy(deny_read_paths=["/tmp/fake_secret_dir"])
        cmd = build_bwrap_command(
            ["echo"], policy, "/work", "/tmp/sb",
            "/usr/bin/bwrap", True,
        )
        tmpfs_targets = [
            cmd[i + 1] for i in range(len(cmd) - 1) if cmd[i] == "--tmpfs"
        ]
        assert "/tmp/fake_secret_dir" in tmpfs_targets

    def test_deny_read_paths_substring_expansion(self, tmp_path, monkeypatch):
        fake_home = tmp_path / "carol"
        (fake_home / ".ssh").mkdir(parents=True)
        monkeypatch.setattr(
            "code_execution_tool.path_security.SUBSTRING_SEARCH_ROOTS",
            (str(tmp_path / "*"),),
        )
        policy = SandboxPolicy(deny_read_paths=[".ssh"])
        cmd = build_bwrap_command(
            ["echo"], policy, "/work", "/tmp/sb",
            "/usr/bin/bwrap", True,
        )
        tmpfs_targets = [
            cmd[i + 1] for i in range(len(cmd) - 1) if cmd[i] == "--tmpfs"
        ]
        assert str(fake_home / ".ssh") in tmpfs_targets

    def test_full_command_structure(self):
        """Full command has expected structure."""
        cmd = build_bwrap_command(
            ["python3", "-c", "print(1)"], SandboxPolicy(), "/work", "/tmp/sb",
            "/usr/bin/bwrap", True,
        )
        assert cmd[0] == "/usr/bin/bwrap"
        assert "--ro-bind" in cmd
        assert "--bind" in cmd
        assert "--die-with-parent" in cmd
        assert "--new-session" in cmd
        assert "--unshare-net" in cmd
        assert "--" in cmd
        sep_idx = cmd.index("--")
        assert cmd[sep_idx + 1:] == ["python3", "-c", "print(1)"]


# ---------------------------------------------------------------------------
# Execution tests (Linux + bwrap only)
# ---------------------------------------------------------------------------


@skip_not_linux
@skip_no_bwrap
class TestBwrapExecution:
    """Tests that actually run bwrap on Linux."""

    @pytest.fixture
    def workspace(self, tmp_path):
        return str(tmp_path)

    def test_check_bwrap_real(self):
        status = check_bwrap()
        assert status.available is True
        assert status.path is not None

    def test_echo_in_sandbox(self, workspace):
        import subprocess
        import tempfile

        status = check_bwrap()
        assert status.available
        tmpdir = tempfile.mkdtemp()
        cmd = build_bwrap_command(
            ["echo", "hello"], SandboxPolicy(), workspace, tmpdir,
            status.path, status.supports_unshare_net,
        )
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
        assert result.returncode == 0
        assert result.stdout.strip() == "hello"

    def test_write_to_workspace_allowed(self, workspace):
        import subprocess
        import tempfile
        import os

        status = check_bwrap()
        tmpdir = tempfile.mkdtemp()
        target = os.path.join(workspace, "test.txt")
        cmd = build_bwrap_command(
            ["python3", "-c", f'open("{target}", "w").write("ok")'],
            SandboxPolicy(), workspace, tmpdir,
            status.path, status.supports_unshare_net,
        )
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
        assert result.returncode == 0
        assert os.path.exists(target)

    def test_write_outside_workspace_denied(self, workspace):
        import subprocess
        import tempfile

        status = check_bwrap()
        tmpdir = tempfile.mkdtemp()
        cmd = build_bwrap_command(
            ["python3", "-c", """
import sys
try:
    open("/etc/bwrap_test_deny", "w").write("bad")
    sys.exit(0)
except (PermissionError, OSError):
    sys.exit(42)
"""],
            SandboxPolicy(), workspace, tmpdir,
            status.path, status.supports_unshare_net,
        )
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
        assert result.returncode != 0
