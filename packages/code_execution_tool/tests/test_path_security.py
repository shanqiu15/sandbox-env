"""Tests for path security module."""

import os
import tempfile

import pytest

from code_execution_tool.models import SandboxPolicy
from code_execution_tool.path_security import (
    DEFAULT_DENIED_PATHS,
    WRITE_DENIED_PATHS,
    WRITE_DENIED_PREFIXES,
    merge_denied_paths,
    resolve_policy_paths,
    substring_match,
    validate_write_path,
)


def _real(p: str) -> str:
    return os.path.realpath(os.path.expanduser(p))


class TestWriteDeniedPaths:
    """WRITE_DENIED_PATHS contains all required sensitive files."""

    def test_ssh_authorized_keys(self):
        assert _real("~/.ssh/authorized_keys") in WRITE_DENIED_PATHS

    def test_ssh_id_rsa(self):
        assert _real("~/.ssh/id_rsa") in WRITE_DENIED_PATHS

    def test_ssh_id_ed25519(self):
        assert _real("~/.ssh/id_ed25519") in WRITE_DENIED_PATHS

    def test_bashrc(self):
        assert _real("~/.bashrc") in WRITE_DENIED_PATHS

    def test_zshrc(self):
        assert _real("~/.zshrc") in WRITE_DENIED_PATHS

    def test_etc_passwd(self):
        assert _real("/etc/passwd") in WRITE_DENIED_PATHS

    def test_etc_shadow(self):
        assert _real("/etc/shadow") in WRITE_DENIED_PATHS

    def test_etc_sudoers(self):
        assert _real("/etc/sudoers") in WRITE_DENIED_PATHS


class TestWriteDeniedPrefixes:
    """WRITE_DENIED_PREFIXES contains all required directory prefixes."""

    def test_ssh_prefix(self):
        assert _real("~/.ssh") + os.sep in WRITE_DENIED_PREFIXES

    def test_gnupg_prefix(self):
        assert _real("~/.gnupg") + os.sep in WRITE_DENIED_PREFIXES

    def test_aws_prefix(self):
        assert _real("~/.aws") + os.sep in WRITE_DENIED_PREFIXES

    def test_kube_prefix(self):
        assert _real("~/.kube") + os.sep in WRITE_DENIED_PREFIXES

    def test_docker_prefix(self):
        assert _real("~/.docker") + os.sep in WRITE_DENIED_PREFIXES

    def test_sudoers_d_prefix(self):
        assert _real("/etc/sudoers.d") + os.sep in WRITE_DENIED_PREFIXES


class TestValidateWritePath:
    """validate_write_path blocks denied paths and allows safe ones."""

    def test_denied_ssh_id_rsa(self):
        result = validate_write_path("~/.ssh/id_rsa")
        assert result is not None
        assert "denied" in result.lower()

    def test_denied_etc_passwd(self):
        result = validate_write_path("/etc/passwd")
        assert result is not None

    def test_denied_ssh_prefix(self):
        result = validate_write_path("~/.ssh/some_other_key")
        assert result is not None
        assert "protected directory" in result

    def test_allowed_tmp(self):
        result = validate_write_path("/tmp/safe")
        assert result is None

    def test_allowed_workspace_path(self):
        result = validate_write_path("/home/user/project/output.txt")
        assert result is None

    def test_symlink_to_ssh_config(self):
        """A symlink pointing to ~/.ssh/config is caught after resolution."""
        ssh_config = os.path.expanduser("~/.ssh/config")
        with tempfile.TemporaryDirectory() as tmpdir:
            link = os.path.join(tmpdir, "sneaky_link")
            os.symlink(ssh_config, link)
            result = validate_write_path(link)
            assert result is not None
            assert "denied" in result.lower()

    def test_denied_gnupg_subpath(self):
        result = validate_write_path("~/.gnupg/private-keys-v1.d/key.gpg")
        assert result is not None

    def test_denied_aws_credentials(self):
        result = validate_write_path("~/.aws/credentials")
        assert result is not None


class TestResolvePolicyPaths:
    """resolve_policy_paths canonicalizes and deduplicates paths."""

    def test_expands_tilde(self):
        policy = SandboxPolicy(read_paths=["~/data"], write_paths=["~/output"])
        resolved = resolve_policy_paths(policy, "/workspace")
        home = os.path.expanduser("~")
        assert resolved.read_paths[0] == os.path.realpath(os.path.join(home, "data"))
        assert resolved.write_paths[0] == os.path.realpath(os.path.join(home, "output"))

    def test_resolves_relative_paths(self):
        policy = SandboxPolicy(read_paths=["data"], write_paths=["output"])
        resolved = resolve_policy_paths(policy, "/workspace")
        assert resolved.read_paths[0] == os.path.realpath("/workspace/data")
        assert resolved.write_paths[0] == os.path.realpath("/workspace/output")

    def test_absolute_paths_unchanged(self):
        policy = SandboxPolicy(read_paths=["/usr/lib"], write_paths=["/tmp/out"])
        resolved = resolve_policy_paths(policy, "/workspace")
        assert resolved.read_paths[0] == os.path.realpath("/usr/lib")
        assert resolved.write_paths[0] == os.path.realpath("/tmp/out")

    def test_deduplicates(self):
        policy = SandboxPolicy(read_paths=["/tmp", "/tmp"], write_paths=["/tmp", "/tmp"])
        resolved = resolve_policy_paths(policy, "/workspace")
        assert len(resolved.read_paths) == 1
        assert len(resolved.write_paths) == 1

    def test_resolves_symlinks(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            real = os.path.join(tmpdir, "real_dir")
            os.makedirs(real)
            link = os.path.join(tmpdir, "link_dir")
            os.symlink(real, link)
            policy = SandboxPolicy(read_paths=[link])
            resolved = resolve_policy_paths(policy, "/workspace")
            assert resolved.read_paths[0] == os.path.realpath(real)

    def test_preserves_other_fields(self):
        policy = SandboxPolicy(
            timeout=60,
            allow_network=True,
            read_paths=["~/data"],
        )
        resolved = resolve_policy_paths(policy, "/workspace")
        assert resolved.timeout == 60
        assert resolved.allow_network is True


class TestDefaultDeniedPaths:
    """DEFAULT_DENIED_PATHS contains the expected sensitive path patterns."""

    def test_is_tuple(self):
        assert isinstance(DEFAULT_DENIED_PATHS, tuple)

    def test_contains_ssh(self):
        assert ".ssh" in DEFAULT_DENIED_PATHS

    def test_contains_gnupg(self):
        assert ".gnupg" in DEFAULT_DENIED_PATHS

    def test_contains_aws(self):
        assert ".aws" in DEFAULT_DENIED_PATHS

    def test_contains_kube(self):
        assert ".kube" in DEFAULT_DENIED_PATHS

    def test_contains_docker(self):
        assert ".docker" in DEFAULT_DENIED_PATHS

    def test_contains_netrc(self):
        assert ".netrc" in DEFAULT_DENIED_PATHS

    def test_contains_config_gh(self):
        assert ".config/gh" in DEFAULT_DENIED_PATHS

    def test_contains_env(self):
        assert ".env" in DEFAULT_DENIED_PATHS

    def test_not_empty(self):
        assert len(DEFAULT_DENIED_PATHS) > 0


class TestSubstringMatch:
    """substring_match checks path-segment-bounded substring presence."""

    def test_ssh_matches_home_ssh(self):
        assert substring_match("/Users/alice/.ssh/id_rsa", [".ssh"]) is True

    def test_ssh_matches_etc_skel_ssh(self):
        assert substring_match("/etc/skel/.ssh/config", [".ssh"]) is True

    def test_ssh_does_not_match_nosshhere(self):
        assert substring_match("/tmp/nosshhere", [".ssh"]) is False

    def test_ssh_does_not_match_partial_name(self):
        assert substring_match("/tmp/my.sshstuff/file", [".ssh"]) is False

    def test_env_matches_dotenv(self):
        assert substring_match("/home/user/project/.env", [".env"]) is True

    def test_env_does_not_match_env_in_word(self):
        assert substring_match("/home/user/.environment/cfg", [".env"]) is False

    def test_nested_pattern(self):
        assert substring_match("/home/user/.config/gh/token", [".config/gh"]) is True

    def test_multiple_patterns(self):
        assert substring_match("/home/user/.aws/credentials", [".ssh", ".aws"]) is True

    def test_no_patterns_returns_false(self):
        assert substring_match("/any/path", []) is False

    def test_exact_match(self):
        assert substring_match(".ssh", [".ssh"]) is True

    def test_tilde_expanded(self):
        home = os.path.expanduser("~")
        assert substring_match(f"{home}/.ssh/key", [".ssh"]) is True


class TestMergeDeniedPaths:
    """merge_denied_paths combines DEFAULT_DENIED_PATHS with extras."""

    def test_no_extras(self):
        result = merge_denied_paths()
        assert result == list(DEFAULT_DENIED_PATHS)

    def test_empty_extras(self):
        result = merge_denied_paths([])
        assert result == list(DEFAULT_DENIED_PATHS)

    def test_adds_new_entries(self):
        result = merge_denied_paths(["/secret/vault"])
        assert "/secret/vault" in result
        assert len(result) == len(DEFAULT_DENIED_PATHS) + 1

    def test_deduplicates(self):
        result = merge_denied_paths([".ssh", "/new"])
        assert result.count(".ssh") == 1
        assert "/new" in result

    def test_preserves_default_order(self):
        result = merge_denied_paths(["/extra"])
        for i, p in enumerate(DEFAULT_DENIED_PATHS):
            assert result[i] == p
