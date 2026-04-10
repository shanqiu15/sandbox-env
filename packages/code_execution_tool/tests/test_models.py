"""Tests for data models."""

import pytest
from pydantic import ValidationError

from code_execution_tool.models import (
    BwrapStatus,
    DockerStatus,
    SandboxAvailability,
    SandboxPolicy,
    SandboxResult,
    SandboxTier,
    SandboxType,
)


class TestSandboxTier:
    def test_enum_values(self):
        assert SandboxTier.PROCESS == "process"
        assert SandboxTier.OS == "os"
        assert SandboxTier.DOCKER == "docker"

    def test_from_string(self):
        assert SandboxTier("process") is SandboxTier.PROCESS
        assert SandboxTier("os") is SandboxTier.OS
        assert SandboxTier("docker") is SandboxTier.DOCKER

    def test_invalid_value(self):
        with pytest.raises(ValueError):
            SandboxTier("invalid")


class TestSandboxType:
    def test_enum_values(self):
        assert SandboxType.PROCESS == "process"
        assert SandboxType.SEATBELT == "seatbelt"
        assert SandboxType.BWRAP == "bwrap"
        assert SandboxType.DOCKER == "docker"


class TestSandboxPolicy:
    def test_defaults(self):
        policy = SandboxPolicy()
        assert policy.tier == SandboxTier.OS
        assert policy.timeout == 30
        assert policy.max_output_bytes == 50_000
        assert policy.allow_network is False
        assert policy.docker_image == "python:3.12-slim"
        assert policy.docker_memory == "512m"
        assert policy.docker_cpus == 1.0
        assert policy.read_paths == []
        assert policy.write_paths == []

    def test_timeout_must_be_positive(self):
        with pytest.raises(ValidationError):
            SandboxPolicy(timeout=0)

    def test_timeout_must_not_exceed_600(self):
        with pytest.raises(ValidationError):
            SandboxPolicy(timeout=601)

    def test_timeout_boundary_valid(self):
        policy = SandboxPolicy(timeout=1)
        assert policy.timeout == 1
        policy = SandboxPolicy(timeout=600)
        assert policy.timeout == 600

    def test_max_output_bytes_must_be_positive(self):
        with pytest.raises(ValidationError):
            SandboxPolicy(max_output_bytes=0)

    def test_docker_cpus_must_be_positive(self):
        with pytest.raises(ValidationError):
            SandboxPolicy(docker_cpus=0)

    def test_custom_values(self):
        policy = SandboxPolicy(
            tier=SandboxTier.DOCKER,
            timeout=120,
            max_output_bytes=100_000,
            allow_network=True,
            docker_image="node:20-slim",
            read_paths=["/data"],
            write_paths=["/output"],
        )
        assert policy.tier == SandboxTier.DOCKER
        assert policy.timeout == 120
        assert policy.allow_network is True
        assert policy.docker_image == "node:20-slim"


class TestSandboxResult:
    def test_creation(self):
        result = SandboxResult(
            success=True,
            stdout="hello\n",
            stderr="",
            exit_code=0,
            sandbox_type=SandboxType.SEATBELT,
        )
        assert result.success is True
        assert result.timed_out is False
        assert result.truncated is False
        assert result.sandbox_type == SandboxType.SEATBELT

    def test_timed_out_result(self):
        result = SandboxResult(
            success=False,
            stdout="partial",
            stderr="",
            exit_code=-1,
            timed_out=True,
            sandbox_type=SandboxType.PROCESS,
        )
        assert result.timed_out is True
        assert result.exit_code == -1


class TestSandboxAvailability:
    def test_creation(self):
        avail = SandboxAvailability(
            platform="darwin",
            available_tiers=[SandboxTier.PROCESS, SandboxTier.OS],
            default_tier=SandboxTier.OS,
            sandbox_types={"process": True, "seatbelt": True, "bwrap": False, "docker": False},
        )
        assert avail.platform == "darwin"
        assert SandboxTier.OS in avail.available_tiers
        assert avail.details == {}


class TestBwrapStatus:
    def test_unavailable(self):
        status = BwrapStatus(available=False, error="not found")
        assert status.available is False
        assert status.path is None
        assert status.supports_unshare_net is False

    def test_available(self):
        status = BwrapStatus(available=True, path="/usr/bin/bwrap", supports_unshare_net=True)
        assert status.available is True


class TestDockerStatus:
    def test_unavailable(self):
        status = DockerStatus(available=False, error="daemon not running")
        assert status.available is False

    def test_available(self):
        status = DockerStatus(available=True, path="/usr/bin/docker", version="24.0.7")
        assert status.version == "24.0.7"
