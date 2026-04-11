"""Tests for the service layer — sandbox selection, orchestration, truncation."""

import os
import sys
from unittest.mock import MagicMock, patch

import pytest

from code_execution_tool.errors import SandboxError
from code_execution_tool.models import (
    BwrapStatus,
    DockerStatus,
    SandboxAvailability,
    SandboxPolicy,
    SandboxResult,
    SandboxTier,
    SandboxType,
)
from code_execution_tool.service import (
    _command_matches_excluded,
    _truncate,
    check_availability,
    execute_sandboxed,
    select_sandbox,
)


# ---------------------------------------------------------------------------
# _truncate
# ---------------------------------------------------------------------------

class TestTruncate:
    """Tests for the _truncate helper."""

    def test_short_text_unchanged(self):
        text, was_truncated = _truncate("hello", 100)
        assert text == "hello"
        assert was_truncated is False

    def test_long_text_truncated(self):
        text = "A" * 10_000
        result, was_truncated = _truncate(text, 1000)
        assert was_truncated is True
        assert len(result) < 10_000

    def test_preserves_head_and_tail(self):
        text = "H" * 5000 + "T" * 5000
        result, was_truncated = _truncate(text, 1000)
        assert was_truncated is True
        assert result.startswith("H" * 800)
        assert result.endswith("T" * 150)

    def test_marker_present(self):
        text = "X" * 5000
        result, _ = _truncate(text, 1000)
        assert "[...truncated" in result
        assert "chars...]" in result

    def test_exact_boundary_not_truncated(self):
        text = "A" * 100
        result, was_truncated = _truncate(text, 100)
        assert was_truncated is False
        assert result == text

    def test_one_over_boundary_truncated(self):
        text = "A" * 101
        _, was_truncated = _truncate(text, 100)
        assert was_truncated is True

    def test_80_15_split(self):
        """Verify the 80%/15% split explicitly."""
        text = "A" * 2000
        result, was_truncated = _truncate(text, 1000)
        assert was_truncated is True
        # Head should be exactly 800 chars (80% of 1000)
        head = result.split("\n[...truncated")[0]
        assert len(head) == 800


# ---------------------------------------------------------------------------
# select_sandbox — fallback logic
# ---------------------------------------------------------------------------

class TestSelectSandbox:
    """Tests for select_sandbox() tier fallback."""

    def test_process_always_available(self):
        tier, stype = select_sandbox(SandboxTier.PROCESS, "/tmp")
        assert tier == SandboxTier.PROCESS
        assert stype == SandboxType.PROCESS

    @patch("code_execution_tool.service.check_docker")
    def test_docker_available(self, mock_docker):
        mock_docker.return_value = DockerStatus(
            available=True, path="/usr/bin/docker", version="24.0"
        )
        tier, stype = select_sandbox(SandboxTier.DOCKER, "/tmp")
        assert tier == SandboxTier.DOCKER
        assert stype == SandboxType.DOCKER

    @patch("code_execution_tool.service.check_docker")
    @patch("code_execution_tool.service.sys")
    def test_docker_unavailable_falls_back_to_os_darwin(self, mock_sys, mock_docker):
        mock_docker.return_value = DockerStatus(
            available=False, error="not installed"
        )
        mock_sys.platform = "darwin"
        mock_sys.stderr = sys.stderr
        with patch("code_execution_tool.service.os.path.isfile", return_value=True):
            tier, stype = select_sandbox(SandboxTier.DOCKER, "/tmp")
        assert tier == SandboxTier.OS
        assert stype == SandboxType.SEATBELT

    @patch("code_execution_tool.service.check_docker")
    @patch("code_execution_tool.service.check_bwrap")
    @patch("code_execution_tool.service.sys")
    def test_docker_unavailable_falls_back_to_os_linux(
        self, mock_sys, mock_bwrap, mock_docker
    ):
        mock_docker.return_value = DockerStatus(
            available=False, error="not installed"
        )
        mock_bwrap.return_value = BwrapStatus(
            available=True, path="/usr/bin/bwrap", supports_unshare_net=True
        )
        mock_sys.platform = "linux"
        mock_sys.stderr = sys.stderr
        tier, stype = select_sandbox(SandboxTier.DOCKER, "/tmp")
        assert tier == SandboxTier.OS
        assert stype == SandboxType.BWRAP

    @patch("code_execution_tool.service.check_docker")
    @patch("code_execution_tool.service.check_bwrap")
    @patch("code_execution_tool.service.sys")
    def test_docker_and_os_unavailable_falls_to_process(
        self, mock_sys, mock_bwrap, mock_docker
    ):
        mock_docker.return_value = DockerStatus(
            available=False, error="not installed"
        )
        mock_bwrap.return_value = BwrapStatus(
            available=False, error="not found"
        )
        mock_sys.platform = "linux"
        mock_sys.stderr = sys.stderr
        tier, stype = select_sandbox(SandboxTier.DOCKER, "/tmp")
        assert tier == SandboxTier.PROCESS
        assert stype == SandboxType.PROCESS

    @patch("code_execution_tool.service.sys")
    def test_os_tier_seatbelt_on_darwin(self, mock_sys):
        mock_sys.platform = "darwin"
        mock_sys.stderr = sys.stderr
        with patch("code_execution_tool.service.os.path.isfile", return_value=True):
            tier, stype = select_sandbox(SandboxTier.OS, "/tmp")
        assert tier == SandboxTier.OS
        assert stype == SandboxType.SEATBELT

    @patch("code_execution_tool.service.check_bwrap")
    @patch("code_execution_tool.service.sys")
    def test_os_tier_bwrap_on_linux(self, mock_sys, mock_bwrap):
        mock_sys.platform = "linux"
        mock_sys.stderr = sys.stderr
        mock_bwrap.return_value = BwrapStatus(
            available=True, path="/usr/bin/bwrap", supports_unshare_net=True
        )
        tier, stype = select_sandbox(SandboxTier.OS, "/tmp")
        assert tier == SandboxTier.OS
        assert stype == SandboxType.BWRAP

    @patch("code_execution_tool.service.sys")
    def test_os_tier_unsupported_platform(self, mock_sys):
        mock_sys.platform = "win32"
        mock_sys.stderr = sys.stderr
        tier, stype = select_sandbox(SandboxTier.OS, "/tmp")
        assert tier == SandboxTier.PROCESS
        assert stype == SandboxType.PROCESS

    @patch("code_execution_tool.service.check_docker")
    @patch("code_execution_tool.service.sys")
    def test_stderr_warning_on_docker_downgrade(self, mock_sys, mock_docker, capsys):
        mock_docker.return_value = DockerStatus(
            available=False, error="daemon not running"
        )
        mock_sys.platform = "win32"
        mock_sys.stderr = sys.stderr
        select_sandbox(SandboxTier.DOCKER, "/tmp")
        captured = capsys.readouterr()
        assert "Docker unavailable" in captured.err


# ---------------------------------------------------------------------------
# execute_sandboxed
# ---------------------------------------------------------------------------

class TestExecuteSandboxed:
    """Tests for execute_sandboxed() orchestration."""

    @pytest.fixture
    def workspace(self, tmp_path):
        return str(tmp_path)

    def test_workspace_not_found_raises(self):
        with pytest.raises(SandboxError) as exc_info:
            execute_sandboxed(
                ["echo", "hi"],
                SandboxPolicy(tier=SandboxTier.PROCESS),
                "/nonexistent/workspace/path",
            )
        assert exc_info.value.code == "WORKSPACE_NOT_FOUND"

    def test_denied_write_path_raises(self, workspace):
        with pytest.raises(SandboxError) as exc_info:
            execute_sandboxed(
                ["echo", "hi"],
                SandboxPolicy(
                    tier=SandboxTier.PROCESS,
                    write_paths=["~/.ssh/id_rsa"],
                ),
                workspace,
            )
        assert exc_info.value.code == "PATH_DENIED"

    def test_basic_process_execution(self, workspace):
        result = execute_sandboxed(
            ["python3", "-c", 'print("hello")'],
            SandboxPolicy(tier=SandboxTier.PROCESS),
            workspace,
        )
        assert result.success is True
        assert result.stdout == "hello\n"
        assert result.sandbox_type == SandboxType.PROCESS

    def test_timeout_applied(self, workspace):
        result = execute_sandboxed(
            ["python3", "-c", "while True: pass"],
            SandboxPolicy(tier=SandboxTier.PROCESS, timeout=1),
            workspace,
        )
        assert result.timed_out is True
        assert result.exit_code == -1
        assert result.success is False

    def test_output_truncation(self, workspace):
        result = execute_sandboxed(
            ["python3", "-c", "print('A' * 100_000)"],
            SandboxPolicy(
                tier=SandboxTier.PROCESS,
                max_output_bytes=1000,
            ),
            workspace,
        )
        assert result.truncated is True
        assert len(result.stdout.encode("utf-8")) < 100_000

    def test_temp_dir_cleaned_up(self, workspace):
        """Temp dir should be removed after execution."""
        import glob
        before = set(glob.glob(os.path.join(
            os.path.dirname(os.path.realpath(workspace)),
            "sandbox-*",
        )))
        execute_sandboxed(
            ["echo", "hi"],
            SandboxPolicy(tier=SandboxTier.PROCESS),
            workspace,
        )
        after = set(glob.glob(os.path.join(
            os.path.dirname(os.path.realpath(workspace)),
            "sandbox-*",
        )))
        # No new sandbox temp dirs should remain
        assert after - before == set()

    def test_path_resolution(self, workspace):
        """Relative paths in policy should be resolved to absolute."""
        subdir = os.path.join(workspace, "subdir")
        os.makedirs(subdir)
        result = execute_sandboxed(
            ["python3", "-c", 'print("ok")'],
            SandboxPolicy(
                tier=SandboxTier.PROCESS,
                write_paths=["subdir"],
            ),
            workspace,
        )
        assert result.success is True

    def test_workspace_canonicalized(self, workspace):
        """Workspace with symlinks should be resolved."""
        symlink_path = os.path.join(workspace, "link_to_self")
        os.symlink(workspace, symlink_path)
        result = execute_sandboxed(
            ["python3", "-c", "import os; print(os.getcwd())"],
            SandboxPolicy(tier=SandboxTier.PROCESS),
            symlink_path,
        )
        assert result.success is True
        # cwd should be the resolved real path
        assert result.stdout.strip() == os.path.realpath(workspace)


# ---------------------------------------------------------------------------
# check_availability
# ---------------------------------------------------------------------------

class TestCheckAvailability:
    """Tests for check_availability()."""

    @patch("code_execution_tool.service.check_docker")
    def test_returns_sandbox_availability(self, mock_docker):
        mock_docker.return_value = DockerStatus(
            available=False, error="not installed"
        )
        result = check_availability()
        assert isinstance(result, SandboxAvailability)
        assert result.platform == sys.platform
        assert SandboxTier.PROCESS in result.available_tiers
        assert result.sandbox_types["process"] is True

    @patch("code_execution_tool.service.check_docker")
    def test_docker_available_in_tiers(self, mock_docker):
        mock_docker.return_value = DockerStatus(
            available=True, path="/usr/bin/docker", version="24.0"
        )
        result = check_availability()
        assert SandboxTier.DOCKER in result.available_tiers
        assert result.sandbox_types["docker"] is True
        assert "24.0" in result.details["docker"]

    @patch("code_execution_tool.service.check_docker")
    def test_docker_unavailable(self, mock_docker):
        mock_docker.return_value = DockerStatus(
            available=False, error="daemon not running"
        )
        result = check_availability()
        assert SandboxTier.DOCKER not in result.available_tiers
        assert result.sandbox_types["docker"] is False

    @patch("code_execution_tool.service.check_docker")
    def test_default_tier_highest_available(self, mock_docker):
        mock_docker.return_value = DockerStatus(
            available=True, path="/usr/bin/docker", version="24.0"
        )
        result = check_availability()
        assert result.default_tier == SandboxTier.DOCKER

    @patch("code_execution_tool.service.check_docker")
    def test_details_populated(self, mock_docker):
        mock_docker.return_value = DockerStatus(
            available=False, error="not installed"
        )
        result = check_availability()
        assert "seatbelt" in result.details
        assert "bwrap" in result.details
        assert "docker" in result.details


# ---------------------------------------------------------------------------
# fail_if_unavailable
# ---------------------------------------------------------------------------

class TestFailIfUnavailable:
    """Tests for policy.fail_if_unavailable hard-fail behavior."""

    @pytest.fixture
    def workspace(self, tmp_path):
        return str(tmp_path)

    @patch("code_execution_tool.service.check_docker")
    @patch("code_execution_tool.service.check_bwrap")
    @patch("code_execution_tool.service.sys")
    def test_raises_when_docker_unavailable_and_flag_set(
        self, mock_sys, mock_bwrap, mock_docker, workspace
    ):
        mock_docker.return_value = DockerStatus(available=False, error="no daemon")
        mock_bwrap.return_value = BwrapStatus(available=False, error="no bwrap")
        mock_sys.platform = "linux"
        mock_sys.stderr = sys.stderr
        with pytest.raises(SandboxError) as exc_info:
            execute_sandboxed(
                ["echo", "hi"],
                SandboxPolicy(
                    tier=SandboxTier.DOCKER,
                    fail_if_unavailable=True,
                ),
                workspace,
            )
        assert exc_info.value.code == "SANDBOX_UNAVAILABLE"
        assert exc_info.value.details["requested_tier"] == "docker"
        assert exc_info.value.details["fallback_tier"] != "docker"

    @patch("code_execution_tool.service.check_docker")
    @patch("code_execution_tool.service.check_bwrap")
    @patch("code_execution_tool.service.sys")
    def test_silent_fallback_when_flag_false(
        self, mock_sys, mock_bwrap, mock_docker, workspace
    ):
        mock_docker.return_value = DockerStatus(available=False, error="no daemon")
        mock_bwrap.return_value = BwrapStatus(available=False, error="no bwrap")
        mock_sys.platform = "linux"
        mock_sys.stderr = sys.stderr
        # Should fall back to PROCESS without raising
        result = execute_sandboxed(
            ["echo", "hi"],
            SandboxPolicy(
                tier=SandboxTier.DOCKER,
                fail_if_unavailable=False,
            ),
            workspace,
        )
        assert result.sandbox_type == SandboxType.PROCESS
        assert result.success is True

    def test_no_raise_when_requested_tier_available(self, workspace):
        # PROCESS tier is always available
        result = execute_sandboxed(
            ["echo", "hi"],
            SandboxPolicy(
                tier=SandboxTier.PROCESS,
                fail_if_unavailable=True,
            ),
            workspace,
        )
        assert result.success is True


# ---------------------------------------------------------------------------
# excluded_commands
# ---------------------------------------------------------------------------

class TestExcludedCommands:
    """Tests for the excluded_commands glob-based escape hatch."""

    @pytest.fixture
    def workspace(self, tmp_path):
        return str(tmp_path)

    def test_match_argv0(self):
        assert _command_matches_excluded(["docker", "ps"], ["docker*"]) is True

    def test_match_joined(self):
        assert (
            _command_matches_excluded(["bash", "-c", "colima start"], ["*colima*"])
            is True
        )

    def test_negative_no_match(self):
        assert _command_matches_excluded(["echo", "hi"], ["docker*"]) is False

    def test_empty_patterns(self):
        assert _command_matches_excluded(["echo", "hi"], []) is False

    def test_empty_command(self):
        assert _command_matches_excluded([], ["echo*"]) is False

    def test_multiple_patterns_first_wins(self):
        assert (
            _command_matches_excluded(
                ["colima", "status"], ["docker*", "colima*"]
            )
            is True
        )

    def test_excluded_command_runs_unsandboxed(self, workspace):
        result = execute_sandboxed(
            ["echo", "excluded-path"],
            SandboxPolicy(
                tier=SandboxTier.OS,
                excluded_commands=["echo*"],
            ),
            workspace,
        )
        assert result.success is True
        assert result.sandbox_type == SandboxType.EXCLUDED
        assert "excluded-path" in result.stdout

    def test_non_excluded_still_sandboxed(self, workspace):
        result = execute_sandboxed(
            ["echo", "plain"],
            SandboxPolicy(
                tier=SandboxTier.PROCESS,
                excluded_commands=["docker*"],
            ),
            workspace,
        )
        assert result.sandbox_type == SandboxType.PROCESS

    def test_excluded_skips_path_validation(self, workspace):
        """An excluded command bypasses write-path validation."""
        result = execute_sandboxed(
            ["echo", "hi"],
            SandboxPolicy(
                tier=SandboxTier.PROCESS,
                excluded_commands=["echo*"],
                # This would normally raise PATH_DENIED
                write_paths=["~/.ssh/id_rsa"],
            ),
            workspace,
        )
        assert result.sandbox_type == SandboxType.EXCLUDED
        assert result.success is True
