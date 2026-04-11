"""Tests for Tier 2 macOS Seatbelt backend."""

import os
import sys
import tempfile

import pytest

from code_execution_tool.models import SandboxPolicy
from code_execution_tool.tier2_seatbelt import (
    SEATBELT_BASE_POLICY,
    SEATBELT_EXECUTABLE,
    build_seatbelt_command,
    build_seatbelt_policy,
)

IS_MACOS = sys.platform == "darwin"


# ---------------------------------------------------------------------------
# Policy generation tests (run on all platforms)
# ---------------------------------------------------------------------------


class TestSeatbeltConstants:
    """Verify module-level constants."""

    def test_executable_path(self):
        assert SEATBELT_EXECUTABLE == "/usr/bin/sandbox-exec"

    def test_base_policy_starts_with_version(self):
        assert SEATBELT_BASE_POLICY.startswith("(version 1)")

    def test_base_policy_contains_deny_default(self):
        assert "(deny default)" in SEATBELT_BASE_POLICY

    def test_base_policy_contains_workspace_param(self):
        assert '(param "WORKSPACE")' in SEATBELT_BASE_POLICY

    def test_base_policy_contains_tmpdir_param(self):
        assert '(param "TMPDIR")' in SEATBELT_BASE_POLICY

    def test_base_policy_contains_home_param(self):
        assert '(param "HOME")' in SEATBELT_BASE_POLICY


class TestBuildSeatbeltPolicy:
    """Tests for build_seatbelt_policy()."""

    def test_default_policy_params(self):
        policy = SandboxPolicy()
        policy_str, params = build_seatbelt_policy(policy, "/work", "/tmp/sb")

        assert "(version 1)" in policy_str
        assert "(deny default)" in policy_str
        assert "-D" in params
        assert "WORKSPACE=/work" in params
        assert "TMPDIR=/tmp/sb" in params
        home = os.path.expanduser("~")
        assert f"HOME={home}" in params

    def test_workspace_param(self):
        policy = SandboxPolicy()
        _, params = build_seatbelt_policy(policy, "/my/workspace", "/tmp/x")
        assert "WORKSPACE=/my/workspace" in params

    def test_tmpdir_param(self):
        policy = SandboxPolicy()
        _, params = build_seatbelt_policy(policy, "/work", "/tmp/custom")
        assert "TMPDIR=/tmp/custom" in params

    def test_home_param(self):
        policy = SandboxPolicy()
        _, params = build_seatbelt_policy(policy, "/work", "/tmp/x")
        home = os.path.expanduser("~")
        assert f"HOME={home}" in params

    def test_extra_write_paths(self):
        policy = SandboxPolicy(write_paths=["/extra/write1", "/extra/write2"])
        policy_str, params = build_seatbelt_policy(policy, "/work", "/tmp/x")

        # Policy should have WRITABLE_ROOT rules
        assert '(param "WRITABLE_ROOT_0")' in policy_str
        assert '(param "WRITABLE_ROOT_1")' in policy_str
        # Both read and write rules for each writable root
        assert '(allow file-read* (subpath (param "WRITABLE_ROOT_0")))' in policy_str
        assert '(allow file-write* (subpath (param "WRITABLE_ROOT_0")))' in policy_str
        assert '(allow file-read* (subpath (param "WRITABLE_ROOT_1")))' in policy_str
        assert '(allow file-write* (subpath (param "WRITABLE_ROOT_1")))' in policy_str
        # Params
        assert "WRITABLE_ROOT_0=/extra/write1" in params
        assert "WRITABLE_ROOT_1=/extra/write2" in params

    def test_extra_read_paths(self):
        policy = SandboxPolicy(read_paths=["/extra/read"])
        policy_str, params = build_seatbelt_policy(policy, "/work", "/tmp/x")

        assert '(allow file-read* (subpath (param "READABLE_ROOT_0")))' in policy_str
        assert "READABLE_ROOT_0=/extra/read" in params

    def test_network_disabled_by_default(self):
        policy = SandboxPolicy()
        policy_str, _ = build_seatbelt_policy(policy, "/work", "/tmp/x")
        assert "(allow network-outbound)" not in policy_str

    def test_network_enabled(self):
        policy = SandboxPolicy(allow_network=True)
        policy_str, _ = build_seatbelt_policy(policy, "/work", "/tmp/x")
        assert "(allow network-outbound)" in policy_str
        assert "(allow network-inbound)" in policy_str
        assert "(allow system-socket)" in policy_str

    def test_combined_extra_paths_and_network(self):
        policy = SandboxPolicy(
            write_paths=["/w"],
            read_paths=["/r"],
            allow_network=True,
        )
        policy_str, params = build_seatbelt_policy(policy, "/work", "/tmp/x")

        assert "WRITABLE_ROOT_0=/w" in params
        assert "READABLE_ROOT_0=/r" in params
        assert "(allow network-outbound)" in policy_str

    def test_no_extra_paths_no_extra_lines(self):
        policy = SandboxPolicy()
        policy_str, _ = build_seatbelt_policy(policy, "/work", "/tmp/x")
        assert "WRITABLE_ROOT" not in policy_str
        assert "READABLE_ROOT" not in policy_str


class TestSeatbeltDenyAllowReads:
    """Tests for deny_read_paths / allow_read_paths rule generation."""

    def test_absolute_deny_emits_subpath_rule(self):
        policy = SandboxPolicy(deny_read_paths=["/tmp/fake_secret_dir"])
        policy_str, _ = build_seatbelt_policy(policy, "/work", "/tmp/x")
        assert '(deny file-read* (subpath "/tmp/fake_secret_dir"))' in policy_str

    def test_allow_emitted_after_deny_for_last_match_wins(self):
        policy = SandboxPolicy(
            deny_read_paths=["/tmp/fake_deny"],
            allow_read_paths=["/tmp/fake_allow"],
        )
        policy_str, _ = build_seatbelt_policy(policy, "/work", "/tmp/x")
        deny_idx = policy_str.index('(deny file-read* (subpath "/tmp/fake_deny"))')
        allow_idx = policy_str.index(
            '(allow file-read* (subpath "/tmp/fake_allow"))'
        )
        # sandbox-exec is last-match-wins — allow must come after deny.
        assert deny_idx < allow_idx

    def test_deny_emitted_after_home_allow(self):
        policy = SandboxPolicy(deny_read_paths=["/tmp/fake_deny"])
        policy_str, _ = build_seatbelt_policy(policy, "/work", "/tmp/x")
        deny_idx = policy_str.index('(deny file-read* (subpath "/tmp/fake_deny"))')
        home_idx = policy_str.index('(allow file-read* (subpath (param "HOME")))')
        assert home_idx < deny_idx

    def test_substring_pattern_emits_regex_fallback(self):
        policy = SandboxPolicy(deny_read_paths=[".totally-unique-marker"])
        policy_str, _ = build_seatbelt_policy(policy, "/work", "/tmp/x")
        # Regex fallback must escape the dot
        assert 'regex' in policy_str
        assert '\\.totally-unique-marker' in policy_str

    def test_substring_pattern_glob_expansion(self, tmp_path, monkeypatch):
        fake_home = tmp_path / "alice"
        (fake_home / ".ssh").mkdir(parents=True)
        monkeypatch.setattr(
            "code_execution_tool.path_security.SUBSTRING_SEARCH_ROOTS",
            (str(tmp_path / "*"),),
        )
        policy = SandboxPolicy(deny_read_paths=[".ssh"])
        policy_str, _ = build_seatbelt_policy(policy, "/work", "/tmp/x")
        expected = str(fake_home / ".ssh")
        assert f'(deny file-read* (subpath "{expected}"))' in policy_str
        # Regex fallback for substring tokens
        assert '(deny file-read* (regex #".*/\\.ssh(/.*)?$"))' in policy_str

    def test_allow_read_paths_substring_expansion(self, tmp_path, monkeypatch):
        fake_home = tmp_path / "bob"
        (fake_home / ".ssh").mkdir(parents=True)
        monkeypatch.setattr(
            "code_execution_tool.path_security.SUBSTRING_SEARCH_ROOTS",
            (str(tmp_path / "*"),),
        )
        policy = SandboxPolicy(
            deny_read_paths=[".ssh"],
            allow_read_paths=[".ssh"],
        )
        policy_str, _ = build_seatbelt_policy(policy, "/work", "/tmp/x")
        expected = str(fake_home / ".ssh")
        assert f'(allow file-read* (subpath "{expected}"))' in policy_str
        # allow wins under last-match semantics — allow comes after deny.
        deny_idx = policy_str.index(f'(deny file-read* (subpath "{expected}"))')
        allow_idx = policy_str.index(f'(allow file-read* (subpath "{expected}"))')
        assert deny_idx < allow_idx

    def test_no_deny_rules_when_unset(self):
        policy = SandboxPolicy()
        policy_str, _ = build_seatbelt_policy(policy, "/work", "/tmp/x")
        assert '(deny file-read*' not in policy_str


class TestBuildSeatbeltCommand:
    """Tests for build_seatbelt_command()."""

    def test_basic_command(self):
        cmd = build_seatbelt_command(
            ["python3", "script.py"],
            "(version 1)(deny default)",
            ["-D", "WORKSPACE=/work"],
        )
        assert cmd == [
            "/usr/bin/sandbox-exec",
            "-p", "(version 1)(deny default)",
            "-D", "WORKSPACE=/work",
            "--",
            "python3", "script.py",
        ]

    def test_command_starts_with_sandbox_exec(self):
        cmd = build_seatbelt_command(["echo", "hi"], "policy", [])
        assert cmd[0] == "/usr/bin/sandbox-exec"

    def test_command_has_dash_p_flag(self):
        cmd = build_seatbelt_command(["echo"], "mypolicy", [])
        assert cmd[1] == "-p"
        assert cmd[2] == "mypolicy"

    def test_command_has_separator(self):
        cmd = build_seatbelt_command(["echo"], "p", ["-D", "X=1"])
        assert "--" in cmd
        # everything after -- is the user command
        sep_idx = cmd.index("--")
        assert cmd[sep_idx + 1:] == ["echo"]

    def test_multiple_params(self):
        params = ["-D", "A=1", "-D", "B=2"]
        cmd = build_seatbelt_command(["ls"], "p", params)
        assert cmd == ["/usr/bin/sandbox-exec", "-p", "p", "-D", "A=1", "-D", "B=2", "--", "ls"]

    def test_integration_with_build_policy(self):
        """build_seatbelt_command works with build_seatbelt_policy output."""
        policy = SandboxPolicy(write_paths=["/extra"])
        policy_str, params = build_seatbelt_policy(policy, "/work", "/tmp/x")
        cmd = build_seatbelt_command(["python3", "-c", "pass"], policy_str, params)

        assert cmd[0] == "/usr/bin/sandbox-exec"
        assert cmd[1] == "-p"
        assert "(version 1)" in cmd[2]
        assert "--" in cmd
        sep_idx = cmd.index("--")
        assert cmd[sep_idx + 1:] == ["python3", "-c", "pass"]


# ---------------------------------------------------------------------------
# Execution tests (macOS only)
# ---------------------------------------------------------------------------


@pytest.mark.skipif(not IS_MACOS, reason="sandbox-exec only available on macOS")
class TestSeatbeltExecution:
    """Tests that actually run sandbox-exec on macOS."""

    @pytest.fixture
    def workspace(self, tmp_path):
        return str(tmp_path)

    def test_echo_in_sandbox(self, workspace):
        """Basic command runs inside seatbelt sandbox."""
        import subprocess

        policy = SandboxPolicy()
        tmpdir = tempfile.mkdtemp()
        policy_str, params = build_seatbelt_policy(policy, workspace, tmpdir)
        cmd = build_seatbelt_command(["echo", "hello"], policy_str, params)

        result = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
        assert result.returncode == 0
        assert result.stdout.strip() == "hello"

    def test_python_in_sandbox(self, workspace):
        """Python interpreter runs inside seatbelt sandbox."""
        import subprocess

        policy = SandboxPolicy()
        tmpdir = tempfile.mkdtemp()
        policy_str, params = build_seatbelt_policy(policy, workspace, tmpdir)
        cmd = build_seatbelt_command(
            ["python3", "-c", 'print("sandboxed")'],
            policy_str, params,
        )

        result = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
        assert result.returncode == 0
        assert result.stdout.strip() == "sandboxed"

    def test_write_to_workspace_allowed(self, workspace):
        """Writing inside workspace is allowed."""
        import subprocess

        policy = SandboxPolicy()
        tmpdir = tempfile.mkdtemp()
        policy_str, params = build_seatbelt_policy(policy, workspace, tmpdir)
        target = os.path.join(workspace, "test.txt")
        cmd = build_seatbelt_command(
            ["python3", "-c", f'open("{target}", "w").write("ok")'],
            policy_str, params,
        )

        result = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
        assert result.returncode == 0
        assert os.path.exists(target)

    def test_write_outside_workspace_denied(self, workspace):
        """Writing outside workspace/tmpdir is denied by seatbelt."""
        import subprocess

        policy = SandboxPolicy()
        tmpdir = tempfile.mkdtemp()
        policy_str, params = build_seatbelt_policy(policy, workspace, tmpdir)
        # Attempt to write to a path outside workspace
        target = os.path.join(os.path.expanduser("~"), ".seatbelt_test_deny")
        cmd = build_seatbelt_command(
            ["python3", "-c", f"""
import sys
try:
    open("{target}", "w").write("bad")
    sys.exit(0)
except PermissionError:
    sys.exit(42)
except OSError:
    sys.exit(42)
"""],
            policy_str, params,
        )

        result = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
        # sandbox-exec should deny the write — either the Python gets
        # PermissionError (exit 42) or sandbox-exec itself kills the process
        assert result.returncode != 0 or not os.path.exists(target)

    def test_network_denied_by_default(self, workspace):
        """Network access is blocked when allow_network=False."""
        import subprocess

        policy = SandboxPolicy(allow_network=False)
        tmpdir = tempfile.mkdtemp()
        policy_str, params = build_seatbelt_policy(policy, workspace, tmpdir)
        cmd = build_seatbelt_command(
            ["python3", "-c", """
import socket, sys
try:
    s = socket.create_connection(("1.1.1.1", 53), timeout=2)
    s.close()
    sys.exit(0)
except Exception:
    sys.exit(42)
"""],
            policy_str, params,
        )

        result = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
        assert result.returncode != 0
