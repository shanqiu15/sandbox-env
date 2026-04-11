"""Tests for profile.py loader and merge semantics."""

from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import patch

import pytest

from code_execution_tool import profile as profile_mod
from code_execution_tool.errors import SandboxError
from code_execution_tool.models import SandboxPolicy, SandboxTier
from code_execution_tool.profile import (
    PROJECT_PROFILE_REL,
    _load_bundled_default,
    install_default_profile,
    load_profile,
)


@pytest.fixture
def fake_home(tmp_path, monkeypatch):
    """Redirect USER_PROFILE_PATH to a temp location."""
    home = tmp_path / "home"
    home.mkdir()
    user_path = home / ".config" / "sandbox-env" / "profile.json"
    monkeypatch.setattr(profile_mod, "USER_PROFILE_PATH", user_path)
    return user_path


@pytest.fixture
def cwd(tmp_path):
    d = tmp_path / "proj"
    d.mkdir()
    return d


def write_json(path: Path, data: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data), encoding="utf-8")


class TestBundledDefault:
    def test_loads(self):
        pf = _load_bundled_default()
        assert pf.name == "default"
        assert pf.tier == SandboxTier.OS
        assert pf.allow_network is False
        assert ".ssh" in (pf.deny_read_paths or [])

    def test_used_as_fallback_when_nothing_else(self, fake_home, cwd):
        policy = load_profile(cwd, install_default=False)
        assert isinstance(policy, SandboxPolicy)
        assert policy.tier == SandboxTier.OS
        assert ".ssh" in policy.deny_read_paths


class TestFirstRunInstall:
    def test_installs_when_missing(self, fake_home, cwd, capsys):
        assert not fake_home.exists()
        load_profile(cwd)
        assert fake_home.exists()
        captured = capsys.readouterr()
        assert "installed default profile" in captured.err

    def test_does_not_overwrite(self, fake_home, cwd):
        write_json(fake_home, {"name": "user", "timeout": 120})
        load_profile(cwd)
        content = json.loads(fake_home.read_text())
        assert content == {"name": "user", "timeout": 120}


class TestMergePrecedence:
    def test_project_overrides_user_scalar(self, fake_home, cwd):
        write_json(fake_home, {"name": "user", "timeout": 60})
        write_json(cwd / PROJECT_PROFILE_REL, {"name": "proj", "timeout": 120})
        policy = load_profile(cwd, install_default=False)
        assert policy.timeout == 120

    def test_user_overrides_bundled_scalar(self, fake_home, cwd):
        write_json(fake_home, {"name": "user", "timeout": 45})
        policy = load_profile(cwd, install_default=False)
        assert policy.timeout == 45

    def test_array_union(self, fake_home, cwd):
        write_json(fake_home, {"allowed_domains": ["a.com"]})
        write_json(
            cwd / PROJECT_PROFILE_REL,
            {"allowed_domains": ["b.com", "a.com"]},
        )
        policy = load_profile(cwd, install_default=False)
        assert policy.allowed_domains == ["a.com", "b.com"]

    def test_array_dedup(self, fake_home, cwd):
        write_json(fake_home, {"deny_read_paths": [".ssh"]})
        write_json(cwd / PROJECT_PROFILE_REL, {"deny_read_paths": [".ssh", ".aws"]})
        policy = load_profile(cwd, install_default=False)
        assert policy.deny_read_paths.count(".ssh") == 1
        assert ".aws" in policy.deny_read_paths

    def test_explicit_profile_highest(self, fake_home, cwd, tmp_path):
        write_json(fake_home, {"timeout": 30})
        write_json(cwd / PROJECT_PROFILE_REL, {"timeout": 60})
        explicit = tmp_path / "explicit.json"
        write_json(explicit, {"timeout": 90})
        policy = load_profile(cwd, explicit_path=explicit, install_default=False)
        assert policy.timeout == 90

    def test_missing_explicit_raises(self, fake_home, cwd, tmp_path):
        with pytest.raises(SandboxError) as exc_info:
            load_profile(
                cwd,
                explicit_path=tmp_path / "nope.json",
                install_default=False,
            )
        assert exc_info.value.code == "NOT_FOUND"

    def test_missing_files_handled_gracefully(self, fake_home, cwd):
        # No user profile, no project profile. Should fall back to bundled.
        policy = load_profile(cwd, install_default=False)
        assert isinstance(policy, SandboxPolicy)
        assert policy.tier == SandboxTier.OS


class TestInstallDefaultProfile:
    def test_creates_when_missing(self, fake_home):
        target, wrote = install_default_profile()
        assert wrote is True
        assert target == fake_home
        assert fake_home.exists()

    def test_refuses_overwrite_without_force(self, fake_home):
        fake_home.parent.mkdir(parents=True, exist_ok=True)
        fake_home.write_text('{"name": "mine"}', encoding="utf-8")
        target, wrote = install_default_profile()
        assert wrote is False
        assert json.loads(fake_home.read_text())["name"] == "mine"

    def test_force_overwrites(self, fake_home):
        fake_home.parent.mkdir(parents=True, exist_ok=True)
        fake_home.write_text('{"name": "mine"}', encoding="utf-8")
        target, wrote = install_default_profile(force=True)
        assert wrote is True
        assert json.loads(fake_home.read_text())["name"] == "default"
