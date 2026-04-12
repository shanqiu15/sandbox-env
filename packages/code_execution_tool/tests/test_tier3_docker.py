"""Tests for Tier 3 Docker backend."""

import os
import shutil
import subprocess
import sys
from unittest.mock import patch

import pytest

from code_execution_tool.models import DockerStatus, SandboxPolicy
from code_execution_tool.tier3_docker import (
    DOCKER_SEARCH_PATHS,
    build_docker_command,
    check_docker,
)

HAS_DOCKER = shutil.which("docker") is not None

skip_no_docker = pytest.mark.skipif(not HAS_DOCKER, reason="Docker not available")


# ---------------------------------------------------------------------------
# DOCKER_SEARCH_PATHS
# ---------------------------------------------------------------------------


class TestDockerSearchPaths:
    """Tests for DOCKER_SEARCH_PATHS constant."""

    def test_is_list(self):
        assert isinstance(DOCKER_SEARCH_PATHS, list)

    def test_contains_expected_paths(self):
        assert "/usr/local/bin/docker" in DOCKER_SEARCH_PATHS
        assert "/opt/homebrew/bin/docker" in DOCKER_SEARCH_PATHS

    def test_all_absolute(self):
        for p in DOCKER_SEARCH_PATHS:
            assert os.path.isabs(p)


# ---------------------------------------------------------------------------
# check_docker() tests (run on all platforms via mocking)
# ---------------------------------------------------------------------------


class TestCheckDocker:
    """Tests for check_docker()."""

    def test_not_found_when_which_returns_none_and_no_fallback(self):
        with (
            patch("code_execution_tool.tier3_docker.shutil.which", return_value=None),
            patch("code_execution_tool.tier3_docker.os.path.isfile", return_value=False),
        ):
            status = check_docker()
        assert status.available is False
        assert status.path is None
        assert "not found" in status.error

    def test_found_via_shutil_which(self):
        mock_result = type("Result", (), {"returncode": 0, "stdout": "24.0.7", "stderr": ""})()
        with (
            patch("code_execution_tool.tier3_docker.shutil.which", return_value="/usr/bin/docker"),
            patch("code_execution_tool.tier3_docker.subprocess.run", return_value=mock_result),
        ):
            status = check_docker()
        assert status.available is True
        assert status.path == "/usr/bin/docker"
        assert status.version == "24.0.7"

    def test_fallback_to_search_paths(self):
        mock_result = type("Result", (), {"returncode": 0, "stdout": "25.0.0", "stderr": ""})()
        with (
            patch("code_execution_tool.tier3_docker.shutil.which", return_value=None),
            patch("code_execution_tool.tier3_docker.os.path.isfile", side_effect=lambda p: p == "/usr/local/bin/docker"),
            patch("code_execution_tool.tier3_docker.os.access", return_value=True),
            patch("code_execution_tool.tier3_docker.subprocess.run", return_value=mock_result),
        ):
            status = check_docker()
        assert status.available is True
        assert status.path == "/usr/local/bin/docker"

    def test_daemon_not_running(self):
        mock_result = type("Result", (), {"returncode": 1, "stdout": "", "stderr": "Cannot connect"})()
        with (
            patch("code_execution_tool.tier3_docker.shutil.which", return_value="/usr/bin/docker"),
            patch("code_execution_tool.tier3_docker.subprocess.run", return_value=mock_result),
        ):
            status = check_docker()
        assert status.available is False
        assert status.path == "/usr/bin/docker"
        assert "daemon not running" in status.error

    def test_daemon_timeout(self):
        with (
            patch("code_execution_tool.tier3_docker.shutil.which", return_value="/usr/bin/docker"),
            patch("code_execution_tool.tier3_docker.subprocess.run",
                  side_effect=subprocess.TimeoutExpired(cmd="docker", timeout=5)),
        ):
            status = check_docker()
        assert status.available is False
        assert "not responding" in status.error

    def test_verifies_daemon_via_version_format(self):
        """check_docker() runs 'docker version --format' to verify daemon."""
        mock_result = type("Result", (), {"returncode": 0, "stdout": "24.0.7", "stderr": ""})()
        with (
            patch("code_execution_tool.tier3_docker.shutil.which", return_value="/usr/bin/docker"),
            patch("code_execution_tool.tier3_docker.subprocess.run", return_value=mock_result) as mock_run,
        ):
            check_docker()
        call_args = mock_run.call_args[0][0]
        assert "version" in call_args
        assert "--format" in call_args


# ---------------------------------------------------------------------------
# build_docker_command() tests (run on all platforms — pure logic)
# ---------------------------------------------------------------------------


class TestBuildDockerCommand:
    """Tests for build_docker_command()."""

    def _default_cmd(self, **policy_kwargs):
        return build_docker_command(
            ["python3", "-c", "print('hi')"],
            SandboxPolicy(**policy_kwargs),
            "/work",
            "/usr/bin/docker",
        )

    def test_starts_with_docker_run_rm(self):
        cmd = self._default_cmd()
        assert cmd[:3] == ["/usr/bin/docker", "run", "--rm"]

    def test_cap_drop_all(self):
        cmd = self._default_cmd()
        idx = cmd.index("--cap-drop")
        assert cmd[idx + 1] == "ALL"

    def test_cap_add_dac_override(self):
        cmd = self._default_cmd()
        cap_adds = [cmd[i + 1] for i in range(len(cmd)) if cmd[i] == "--cap-add"]
        assert "DAC_OVERRIDE" in cap_adds

    def test_cap_add_chown(self):
        cmd = self._default_cmd()
        cap_adds = [cmd[i + 1] for i in range(len(cmd)) if cmd[i] == "--cap-add"]
        assert "CHOWN" in cap_adds

    def test_cap_add_fowner(self):
        cmd = self._default_cmd()
        cap_adds = [cmd[i + 1] for i in range(len(cmd)) if cmd[i] == "--cap-add"]
        assert "FOWNER" in cap_adds

    def test_security_opt_no_new_privileges(self):
        cmd = self._default_cmd()
        idx = cmd.index("--security-opt")
        assert cmd[idx + 1] == "no-new-privileges"

    def test_pids_limit(self):
        cmd = self._default_cmd()
        idx = cmd.index("--pids-limit")
        assert cmd[idx + 1] == "256"

    def test_network_none_when_disabled(self):
        cmd = self._default_cmd(allow_network=False)
        assert "--network=none" in cmd

    def test_no_network_none_when_enabled(self):
        cmd = self._default_cmd(allow_network=True)
        assert "--network=none" not in cmd

    def test_memory_limit(self):
        cmd = self._default_cmd(docker_memory="1g")
        idx = cmd.index("--memory")
        assert cmd[idx + 1] == "1g"

    def test_cpus_limit(self):
        cmd = self._default_cmd(docker_cpus=2.0)
        idx = cmd.index("--cpus")
        assert cmd[idx + 1] == "2.0"

    def test_workspace_bind_mount(self):
        cmd = build_docker_command(
            ["echo"], SandboxPolicy(), "/my/workspace", "/usr/bin/docker",
        )
        resolved = os.path.realpath("/my/workspace")
        assert "-v" in cmd
        # Find the -v for workspace
        v_args = [cmd[i + 1] for i in range(len(cmd)) if cmd[i] == "-v"]
        assert f"{resolved}:/workspace:rw" in v_args

    def test_working_dir_workspace(self):
        cmd = self._default_cmd()
        idx = cmd.index("-w")
        assert cmd[idx + 1] == "/workspace"

    def test_deny_read_paths_absolute_tmpfs(self):
        cmd = self._default_cmd(deny_read_paths=["/tmp/fake_secret_dir"])
        tmpfs_args = [cmd[i + 1] for i in range(len(cmd) - 1) if cmd[i] == "--tmpfs"]
        assert any(arg.startswith("/tmp/fake_secret_dir:") for arg in tmpfs_args)

    def test_deny_read_paths_substring_expansion(self, tmp_path, monkeypatch):
        fake_home = tmp_path / "dave"
        (fake_home / ".ssh").mkdir(parents=True)
        monkeypatch.setattr(
            "code_execution_tool.path_security.SUBSTRING_SEARCH_ROOTS",
            (str(tmp_path / "*"),),
        )
        cmd = self._default_cmd(deny_read_paths=[".ssh"])
        tmpfs_args = [cmd[i + 1] for i in range(len(cmd) - 1) if cmd[i] == "--tmpfs"]
        target = str(fake_home / ".ssh")
        assert any(arg.startswith(f"{target}:") for arg in tmpfs_args)

    def test_tmpfs_mounts(self):
        cmd = self._default_cmd()
        tmpfs_args = [cmd[i + 1] for i in range(len(cmd)) if cmd[i] == "--tmpfs"]
        assert any("/tmp:" in t for t in tmpfs_args)
        assert any("/var/tmp:" in t for t in tmpfs_args)

    def test_image_name(self):
        cmd = self._default_cmd(docker_image="node:20-slim")
        # Image comes before the command
        assert "node:20-slim" in cmd

    def test_command_at_end(self):
        cmd = self._default_cmd()
        assert cmd[-3:] == ["python3", "-c", "print('hi')"]

    def test_extra_write_paths(self):
        cmd = build_docker_command(
            ["echo"], SandboxPolicy(write_paths=["/data/out"]),
            "/work", "/usr/bin/docker",
        )
        resolved = os.path.realpath("/data/out")
        v_args = [cmd[i + 1] for i in range(len(cmd)) if cmd[i] == "-v"]
        assert f"{resolved}:{resolved}:rw" in v_args

    def test_extra_read_paths(self):
        cmd = build_docker_command(
            ["echo"], SandboxPolicy(read_paths=["/data/in"]),
            "/work", "/usr/bin/docker",
        )
        resolved = os.path.realpath("/data/in")
        v_args = [cmd[i + 1] for i in range(len(cmd)) if cmd[i] == "-v"]
        assert f"{resolved}:{resolved}:ro" in v_args

    def test_default_policy_full_structure(self):
        """Full command with default policy has expected structure."""
        cmd = self._default_cmd()
        assert cmd[0] == "/usr/bin/docker"
        assert "run" in cmd
        assert "--rm" in cmd
        assert "--cap-drop" in cmd
        assert "--security-opt" in cmd
        assert "--pids-limit" in cmd
        assert "--network=none" in cmd
        assert "-v" in cmd
        assert "-w" in cmd


# ---------------------------------------------------------------------------
# Execution tests (Docker only)
# ---------------------------------------------------------------------------


@skip_no_docker
class TestDockerExecution:
    """Tests that actually run Docker."""

    def test_check_docker_real(self):
        status = check_docker()
        # If Docker is installed but daemon isn't running, skip
        if not status.available:
            pytest.skip("Docker daemon not running")
        assert status.version is not None

    def test_echo_in_container(self, tmp_path):
        status = check_docker()
        if not status.available:
            pytest.skip("Docker daemon not running")
        cmd = build_docker_command(
            ["echo", "hello"],
            SandboxPolicy(),
            str(tmp_path),
            status.path,
        )
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
        assert result.stdout.strip() == "hello"

    def test_workspace_writable(self, tmp_path):
        status = check_docker()
        if not status.available:
            pytest.skip("Docker daemon not running")
        cmd = build_docker_command(
            ["python3", "-c", "open('/workspace/test.txt', 'w').write('ok')"],
            SandboxPolicy(),
            str(tmp_path),
            status.path,
        )
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
        assert result.returncode == 0
        assert (tmp_path / "test.txt").exists()

    def test_network_isolated(self, tmp_path):
        status = check_docker()
        if not status.available:
            pytest.skip("Docker daemon not running")
        cmd = build_docker_command(
            ["python3", "-c", "import urllib.request; urllib.request.urlopen('http://example.com')"],
            SandboxPolicy(allow_network=False),
            str(tmp_path),
            status.path,
        )
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
        assert result.returncode != 0
