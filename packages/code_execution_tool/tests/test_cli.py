"""Tests for CLI argument parsing, input modes, and JSON output format."""

import json
import os
import sys
from unittest.mock import MagicMock, patch

import pytest
from typer.testing import CliRunner

from code_execution_tool.cli import _resolve_command, _resolve_defaults, app

runner = CliRunner()


# ---------------------------------------------------------------------------
# _resolve_defaults — env var reading
# ---------------------------------------------------------------------------


class TestResolveDefaults:
    """Tests for _resolve_defaults()."""

    def test_builtin_defaults(self):
        """All built-in defaults match the spec."""
        with patch.dict(os.environ, {}, clear=True):
            d = _resolve_defaults()
        assert d["tier"] == "os"
        assert d["timeout"] == 30
        assert d["max_output_bytes"] == 50_000
        assert d["allow_network"] is False
        assert d["docker_image"] == "python:3.12-slim"
        assert d["docker_memory"] == "512m"
        assert d["docker_cpus"] == 1.0
        assert d["workspace"] == "."

    def test_env_var_overrides(self):
        env = {
            "SANDBOX_DEFAULT_TIER": "docker",
            "SANDBOX_TIMEOUT": "60",
            "SANDBOX_MAX_OUTPUT": "100000",
            "SANDBOX_ALLOW_NETWORK": "true",
            "SANDBOX_DOCKER_IMAGE": "node:20-slim",
            "SANDBOX_DOCKER_MEMORY": "1g",
            "SANDBOX_DOCKER_CPUS": "2.0",
            "SANDBOX_WORKSPACE": "/tmp/ws",
        }
        with patch.dict(os.environ, env, clear=True):
            d = _resolve_defaults()
        assert d["tier"] == "docker"
        assert d["timeout"] == 60
        assert d["max_output_bytes"] == 100_000
        assert d["allow_network"] is True
        assert d["docker_image"] == "node:20-slim"
        assert d["docker_memory"] == "1g"
        assert d["docker_cpus"] == 2.0
        assert d["workspace"] == "/tmp/ws"

    def test_allow_network_truthy_values(self):
        for val in ("1", "true", "yes", "True", "YES"):
            with patch.dict(os.environ, {"SANDBOX_ALLOW_NETWORK": val}, clear=True):
                d = _resolve_defaults()
            assert d["allow_network"] is True, f"Expected True for {val!r}"

    def test_allow_network_falsy_values(self):
        for val in ("0", "false", "no", ""):
            with patch.dict(os.environ, {"SANDBOX_ALLOW_NETWORK": val}, clear=True):
                d = _resolve_defaults()
            assert d["allow_network"] is False, f"Expected False for {val!r}"


# ---------------------------------------------------------------------------
# _resolve_command — input mode resolution
# ---------------------------------------------------------------------------


class TestResolveCommand:
    """Tests for _resolve_command()."""

    def test_file_mode(self, tmp_path):
        script = tmp_path / "test.py"
        script.write_text("print('hello')")
        cmd, stdin_content = _resolve_command(str(script), None, "python")
        assert cmd[0] == "python3"
        assert cmd[1] == os.path.realpath(str(script))
        assert stdin_content is None

    def test_file_mode_bash(self, tmp_path):
        script = tmp_path / "test.sh"
        script.write_text("echo hello")
        cmd, stdin_content = _resolve_command(str(script), None, "bash")
        assert cmd[0] == "bash"
        assert stdin_content is None

    def test_command_mode(self):
        cmd, stdin_content = _resolve_command(None, "echo hello", "python")
        assert cmd == ["bash", "-c", "echo hello"]
        assert stdin_content is None

    def test_command_mode_ignores_language(self):
        """--command always wraps in bash -c regardless of language."""
        cmd, stdin_content = _resolve_command(None, "echo hello", "bash")
        assert cmd == ["bash", "-c", "echo hello"]
        assert stdin_content is None

    def test_stdin_mode(self):
        """When no file or command, reads from stdin."""
        with patch("code_execution_tool.cli.sys") as mock_sys:
            mock_sys.stdin.read.return_value = "print('hi')"
            cmd, stdin_content = _resolve_command(None, None, "python")
        assert cmd[0] == "python3"
        assert os.path.isfile(cmd[1])
        assert stdin_content == "print('hi')"
        # Clean up temp file
        os.unlink(cmd[1])

    def test_stdin_empty_raises(self):
        """Empty stdin should raise SandboxError."""
        from code_execution_tool.errors import SandboxError

        with patch("code_execution_tool.cli.sys") as mock_sys:
            mock_sys.stdin.read.return_value = "  \n  "
            with pytest.raises(SandboxError) as exc_info:
                _resolve_command(None, None, "python")
            assert exc_info.value.code == "INVALID_INPUT"


# ---------------------------------------------------------------------------
# CLI 'run' command — argument parsing and output
# ---------------------------------------------------------------------------


class TestRunCommand:
    """Tests for the 'run' CLI command."""

    def test_invalid_tier_returns_error_json(self):
        result = runner.invoke(app, ["run", "--command", "echo hi", "--tier", "invalid"])
        assert result.exit_code == 1
        data = json.loads(result.output)
        assert data["ok"] is False
        assert data["error"]["code"] == "INVALID_INPUT"
        assert "invalid" in data["error"]["message"].lower()

    def test_invalid_language_returns_error_json(self):
        result = runner.invoke(
            app, ["run", "--command", "echo hi", "--language", "ruby"]
        )
        assert result.exit_code == 1
        data = json.loads(result.output)
        assert data["ok"] is False
        assert data["error"]["code"] == "INVALID_INPUT"

    @patch("code_execution_tool.cli.execute_sandboxed")
    def test_command_mode_success_json(self, mock_exec):
        from code_execution_tool.models import SandboxResult, SandboxType

        mock_exec.return_value = SandboxResult(
            success=True,
            stdout="hi\n",
            stderr="",
            exit_code=0,
            sandbox_type=SandboxType.PROCESS,
        )
        result = runner.invoke(
            app, ["run", "--command", "echo hi", "--tier", "process"]
        )
        assert result.exit_code == 0
        data = json.loads(result.output)
        assert data["ok"] is True
        assert data["result"]["stdout"] == "hi\n"
        assert data["result"]["success"] is True

    @patch("code_execution_tool.cli.execute_sandboxed")
    def test_sandbox_error_returns_error_json(self, mock_exec):
        from code_execution_tool.errors import SandboxError

        mock_exec.side_effect = SandboxError(
            code="WORKSPACE_NOT_FOUND",
            message="Workspace not found",
        )
        result = runner.invoke(
            app, ["run", "--command", "echo hi", "--workspace", "/nonexistent"]
        )
        assert result.exit_code == 1
        data = json.loads(result.output)
        assert data["ok"] is False
        assert data["error"]["code"] == "WORKSPACE_NOT_FOUND"

    @patch("code_execution_tool.cli.execute_sandboxed")
    def test_flags_passed_to_policy(self, mock_exec):
        """CLI flags should be passed through to the SandboxPolicy."""
        from code_execution_tool.models import SandboxResult, SandboxType

        mock_exec.return_value = SandboxResult(
            success=True,
            stdout="",
            stderr="",
            exit_code=0,
            sandbox_type=SandboxType.PROCESS,
        )
        runner.invoke(
            app,
            [
                "run",
                "--command",
                "echo hi",
                "--tier",
                "process",
                "--timeout",
                "60",
                "--allow-network",
                "--max-output",
                "1000",
                "--image",
                "node:20",
                "--memory",
                "1g",
                "--cpus",
                "2.0",
            ],
        )
        assert mock_exec.called
        _, kwargs = mock_exec.call_args
        # positional args: cmd, policy, workspace
        cmd, policy, workspace = mock_exec.call_args[0]
        assert policy.timeout == 60
        assert policy.allow_network is True
        assert policy.max_output_bytes == 1000
        assert policy.docker_image == "node:20"
        assert policy.docker_memory == "1g"
        assert policy.docker_cpus == 2.0

    @patch("code_execution_tool.cli.execute_sandboxed")
    def test_writable_path_passed(self, mock_exec):
        from code_execution_tool.models import SandboxResult, SandboxType

        mock_exec.return_value = SandboxResult(
            success=True,
            stdout="",
            stderr="",
            exit_code=0,
            sandbox_type=SandboxType.PROCESS,
        )
        runner.invoke(
            app,
            [
                "run",
                "--command",
                "echo hi",
                "--tier",
                "process",
                "--writable-path",
                "/tmp/a",
                "--writable-path",
                "/tmp/b",
            ],
        )
        cmd, policy, workspace = mock_exec.call_args[0]
        assert "/tmp/a" in policy.write_paths
        assert "/tmp/b" in policy.write_paths

    @patch("code_execution_tool.cli.execute_sandboxed")
    def test_readable_path_passed(self, mock_exec):
        from code_execution_tool.models import SandboxResult, SandboxType

        mock_exec.return_value = SandboxResult(
            success=True,
            stdout="",
            stderr="",
            exit_code=0,
            sandbox_type=SandboxType.PROCESS,
        )
        runner.invoke(
            app,
            [
                "run",
                "--command",
                "echo hi",
                "--tier",
                "process",
                "--readable-path",
                "/usr/share/data",
            ],
        )
        cmd, policy, workspace = mock_exec.call_args[0]
        assert "/usr/share/data" in policy.read_paths


# ---------------------------------------------------------------------------
# CLI 'check' command
# ---------------------------------------------------------------------------


class TestCheckCommand:
    """Tests for the 'check' CLI command."""

    @patch("code_execution_tool.cli.check_availability")
    def test_check_returns_json(self, mock_check):
        from code_execution_tool.models import (
            SandboxAvailability,
            SandboxTier,
        )

        mock_check.return_value = SandboxAvailability(
            platform="darwin",
            available_tiers=[SandboxTier.PROCESS, SandboxTier.OS],
            default_tier=SandboxTier.OS,
            sandbox_types={"process": True, "seatbelt": True, "bwrap": False, "docker": False},
            details={"seatbelt": "available", "bwrap": "not Linux", "docker": "not installed"},
        )
        result = runner.invoke(app, ["check"])
        assert result.exit_code == 0
        data = json.loads(result.output)
        assert data["ok"] is True
        assert data["result"]["platform"] == "darwin"
        assert "process" in data["result"]["available_tiers"]
