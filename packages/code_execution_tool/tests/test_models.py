"""Tests for data models."""

import json

import pytest
from pydantic import ValidationError

from code_execution_tool.models import (
    BwrapStatus,
    DockerStatus,
    ProfileFile,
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
        assert policy.allowed_domains == []
        assert policy.deny_read_paths == []
        assert policy.allow_read_paths == []
        assert policy.extra_denied_paths == []
        assert policy.excluded_commands == []
        assert policy.fail_if_unavailable is False
        assert policy.content_scan_mode == "warn"
        assert policy.content_scan_allowlist == []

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


class TestSandboxPolicyNewFields:
    """Tests for new SandboxPolicy fields added for parity."""

    def test_allowed_domains(self):
        policy = SandboxPolicy(allowed_domains=["example.com", "*.npmjs.org"])
        assert policy.allowed_domains == ["example.com", "*.npmjs.org"]

    def test_deny_read_paths(self):
        policy = SandboxPolicy(deny_read_paths=[".ssh", ".aws"])
        assert policy.deny_read_paths == [".ssh", ".aws"]

    def test_allow_read_paths(self):
        policy = SandboxPolicy(allow_read_paths=["~/.ssh/known_hosts"])
        assert policy.allow_read_paths == ["~/.ssh/known_hosts"]

    def test_extra_denied_paths(self):
        policy = SandboxPolicy(extra_denied_paths=["/secret/vault"])
        assert policy.extra_denied_paths == ["/secret/vault"]

    def test_excluded_commands(self):
        policy = SandboxPolicy(excluded_commands=["docker *", "colima *"])
        assert policy.excluded_commands == ["docker *", "colima *"]

    def test_fail_if_unavailable(self):
        policy = SandboxPolicy(fail_if_unavailable=True)
        assert policy.fail_if_unavailable is True

    def test_content_scan_mode_off(self):
        policy = SandboxPolicy(content_scan_mode="off")
        assert policy.content_scan_mode == "off"

    def test_content_scan_mode_block(self):
        policy = SandboxPolicy(content_scan_mode="block")
        assert policy.content_scan_mode == "block"

    def test_content_scan_mode_invalid(self):
        with pytest.raises(ValidationError):
            SandboxPolicy(content_scan_mode="invalid")

    def test_content_scan_allowlist(self):
        policy = SandboxPolicy(content_scan_allowlist=["test_fixture_.*"])
        assert policy.content_scan_allowlist == ["test_fixture_.*"]

    def test_serialization_new_fields(self):
        policy = SandboxPolicy(
            allowed_domains=["a.com"],
            deny_read_paths=[".ssh"],
            fail_if_unavailable=True,
            content_scan_mode="block",
        )
        data = policy.model_dump()
        assert data["allowed_domains"] == ["a.com"]
        assert data["deny_read_paths"] == [".ssh"]
        assert data["fail_if_unavailable"] is True
        assert data["content_scan_mode"] == "block"

    def test_json_round_trip_new_fields(self):
        policy = SandboxPolicy(
            allowed_domains=["x.com"],
            allow_read_paths=["~/docs"],
            extra_denied_paths=["/secret"],
            excluded_commands=["docker *"],
            content_scan_allowlist=["pat1"],
        )
        json_str = policy.model_dump_json()
        restored = SandboxPolicy.model_validate_json(json_str)
        assert restored.allowed_domains == ["x.com"]
        assert restored.allow_read_paths == ["~/docs"]
        assert restored.extra_denied_paths == ["/secret"]
        assert restored.excluded_commands == ["docker *"]
        assert restored.content_scan_allowlist == ["pat1"]


class TestSandboxResultNewFields:
    """Tests for new SandboxResult envelope fields."""

    def test_defaults_empty(self):
        result = SandboxResult(
            success=True, stdout="", stderr="", exit_code=0,
            sandbox_type=SandboxType.SEATBELT,
        )
        assert result.warnings == []
        assert result.denials == []
        assert result.suggested_profile_patch == {}

    def test_with_warnings(self):
        result = SandboxResult(
            success=True, stdout="", stderr="", exit_code=0,
            sandbox_type=SandboxType.PROCESS,
            warnings=[{"pattern_id": "exfil_01", "severity": "high"}],
        )
        assert len(result.warnings) == 1
        assert result.warnings[0]["pattern_id"] == "exfil_01"

    def test_with_denials_and_patch(self):
        result = SandboxResult(
            success=False, stdout="", stderr="denied", exit_code=1,
            sandbox_type=SandboxType.SEATBELT,
            denials=[{"kind": "file-read", "path": "/home/.ssh/id_rsa"}],
            suggested_profile_patch={"allow_read_paths": ["~/.ssh/id_rsa"]},
        )
        assert len(result.denials) == 1
        assert result.suggested_profile_patch["allow_read_paths"] == ["~/.ssh/id_rsa"]

    def test_existing_fields_unchanged(self):
        result = SandboxResult(
            success=False, stdout="out", stderr="err", exit_code=1,
            timed_out=True, truncated=True,
            sandbox_type=SandboxType.BWRAP,
        )
        assert result.success is False
        assert result.stdout == "out"
        assert result.stderr == "err"
        assert result.exit_code == 1
        assert result.timed_out is True
        assert result.truncated is True

    def test_serialization_shape(self):
        result = SandboxResult(
            success=True, stdout="", stderr="", exit_code=0,
            sandbox_type=SandboxType.PROCESS,
            warnings=[{"msg": "w"}],
            denials=[{"msg": "d"}],
            suggested_profile_patch={"k": "v"},
        )
        data = result.model_dump()
        assert "warnings" in data
        assert "denials" in data
        assert "suggested_profile_patch" in data
        assert "success" in data
        assert "stdout" in data


class TestProfileFile:
    """Tests for the ProfileFile model."""

    def test_defaults(self):
        pf = ProfileFile()
        assert pf.name == "default"
        assert pf.tier is None
        assert pf.timeout is None
        assert pf.allowed_domains is None
        assert pf.fail_if_unavailable is None
        assert pf.content_scan_mode is None

    def test_from_json_minimal(self):
        data = '{"name": "myprofile"}'
        pf = ProfileFile.model_validate_json(data)
        assert pf.name == "myprofile"
        assert pf.tier is None

    def test_from_json_full(self):
        data = json.dumps({
            "name": "full",
            "tier": "os",
            "read_paths": ["/usr"],
            "write_paths": ["/tmp"],
            "allow_network": True,
            "timeout": 120,
            "max_output_bytes": 100000,
            "docker_image": "node:20",
            "docker_memory": "1g",
            "docker_cpus": 2.0,
            "allowed_domains": ["example.com"],
            "deny_read_paths": [".ssh"],
            "allow_read_paths": ["~/.ssh/known_hosts"],
            "extra_denied_paths": ["/secret"],
            "excluded_commands": ["docker *"],
            "fail_if_unavailable": True,
            "content_scan_mode": "block",
            "content_scan_allowlist": ["test_.*"],
        })
        pf = ProfileFile.model_validate_json(data)
        assert pf.name == "full"
        assert pf.tier == SandboxTier.OS
        assert pf.allowed_domains == ["example.com"]
        assert pf.fail_if_unavailable is True
        assert pf.content_scan_mode == "block"

    def test_round_trip(self):
        pf = ProfileFile(
            name="test",
            tier=SandboxTier.DOCKER,
            allowed_domains=["a.com", "b.com"],
            deny_read_paths=[".ssh"],
            content_scan_mode="warn",
        )
        json_str = pf.model_dump_json()
        restored = ProfileFile.model_validate_json(json_str)
        assert restored.name == "test"
        assert restored.tier == SandboxTier.DOCKER
        assert restored.allowed_domains == ["a.com", "b.com"]

    def test_invalid_timeout(self):
        with pytest.raises(ValidationError):
            ProfileFile(timeout=0)

    def test_invalid_content_scan_mode(self):
        with pytest.raises(ValidationError):
            ProfileFile(content_scan_mode="invalid")
