"""Tests for denial_parser: per-tier parsers, patch builder, audit log."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from code_execution_tool import denial_parser
from code_execution_tool.denial_parser import (
    append_denial_log,
    build_suggested_patch,
    log_observed_denials,
    parse_bwrap,
    parse_denials,
    parse_docker,
    parse_seatbelt,
)
from code_execution_tool.models import ProfileFile, SandboxType


# ---------------------------------------------------------------------------
# Seatbelt parser
# ---------------------------------------------------------------------------


def test_parse_seatbelt_file_read_from_unified_log():
    unified = (
        "2026-04-11 12:00:00.123 sandboxd "
        "deny(1) file-read-data /Users/alice/.ssh/id_rsa\n"
    )
    denials = parse_seatbelt("", unified_log=unified)
    assert len(denials) == 1
    d = denials[0]
    assert d["kind"] == "file-read"
    assert d["path"] == "/Users/alice/.ssh/id_rsa"
    assert d["profile_field"] == "allow_read_paths"
    assert "allow_read_paths" in d["note"]


def test_parse_seatbelt_file_write_from_unified_log():
    unified = "deny(1) file-write-create /private/etc/hosts\n"
    denials = parse_seatbelt("", unified_log=unified)
    assert len(denials) == 1
    assert denials[0]["kind"] == "file-write"
    assert denials[0]["path"] == "/private/etc/hosts"
    assert denials[0]["profile_field"] == "write_paths"


def test_parse_seatbelt_network_outbound():
    unified = (
        "deny(1) network-outbound "
        "remote=evil.example.com:443\n"
    )
    denials = parse_seatbelt("", unified_log=unified)
    assert len(denials) == 1
    d = denials[0]
    assert d["kind"] == "network"
    assert "evil.example.com" in d["host"]
    assert d["profile_field"] == "allowed_domains"


def test_parse_seatbelt_dedups_repeated_denials():
    unified = (
        "deny(1) file-read-data /Users/alice/.ssh/id_rsa\n"
        "deny(1) file-read-data /Users/alice/.ssh/id_rsa\n"
    )
    denials = parse_seatbelt("", unified_log=unified)
    assert len(denials) == 1


def test_parse_seatbelt_empty_blob_returns_empty():
    assert parse_seatbelt("", unified_log="") == []


def test_parse_seatbelt_skips_live_log_fetch_when_log_passed(monkeypatch):
    called = {"n": 0}

    def fake_fetch(*a, **kw):
        called["n"] += 1
        return "should not be used"

    monkeypatch.setattr(denial_parser, "fetch_seatbelt_unified_log", fake_fetch)
    parse_seatbelt("stderr only", unified_log="")
    assert called["n"] == 0


# ---------------------------------------------------------------------------
# bwrap parser
# ---------------------------------------------------------------------------


def test_parse_bwrap_cat_permission_denied():
    stderr = "cat: /home/alice/.ssh/id_rsa: Permission denied\n"
    denials = parse_bwrap(stderr)
    assert len(denials) == 1
    d = denials[0]
    assert d["kind"] == "file-read"
    assert d["path"] == "/home/alice/.ssh/id_rsa"
    assert d["profile_field"] == "allow_read_paths"


def test_parse_bwrap_native_error():
    stderr = "bwrap: Can't make symlink at /etc/shadow: Permission denied\n"
    denials = parse_bwrap(stderr)
    assert len(denials) == 1
    assert denials[0]["path"] == "/etc/shadow"


def test_parse_bwrap_no_match_returns_empty():
    assert parse_bwrap("hello world\n") == []


# ---------------------------------------------------------------------------
# Docker parser
# ---------------------------------------------------------------------------


def test_parse_docker_mount_permission_denied_exit_125():
    stderr = (
        "docker: Error response from daemon: error while mounting "
        "volume: mount /var/secret:/var/secret: permission denied.\n"
    )
    denials = parse_docker(stderr, exit_code=125)
    assert denials, denials
    assert denials[0]["kind"] == "mount"
    assert denials[0]["path"] == "/var/secret"
    assert denials[0]["profile_field"] == "write_paths"


def test_parse_docker_exit_126_generic_path():
    stderr = "exec /app/run.sh: permission denied\n"
    denials = parse_docker(stderr, exit_code=126)
    assert denials
    assert denials[0]["path"] == "/app/run.sh"


def test_parse_docker_no_denial_on_clean_stderr():
    assert parse_docker("ok\n", exit_code=0) == []


# ---------------------------------------------------------------------------
# Dispatcher
# ---------------------------------------------------------------------------


def test_parse_denials_dispatches_by_sandbox_type():
    bwrap_stderr = "cat: /etc/shadow: Permission denied"
    assert parse_denials(SandboxType.BWRAP, bwrap_stderr, 1)
    assert parse_denials(SandboxType.PROCESS, bwrap_stderr, 1) == []
    assert parse_denials(SandboxType.EXCLUDED, bwrap_stderr, 1) == []


def test_parse_denials_seatbelt_honors_passed_log():
    unified = "deny(1) file-read-data /Users/alice/.ssh/id_rsa\n"
    denials = parse_denials(
        SandboxType.SEATBELT,
        "",
        1,
        seatbelt_unified_log=unified,
    )
    assert len(denials) == 1
    assert denials[0]["path"] == "/Users/alice/.ssh/id_rsa"


# ---------------------------------------------------------------------------
# Patch builder  (must produce valid ProfileFile JSON)
# ---------------------------------------------------------------------------


def test_build_suggested_patch_groups_by_field():
    denials = [
        {
            "kind": "file-read",
            "path": "/Users/alice/.ssh/id_rsa",
            "profile_field": "allow_read_paths",
            "note": "",
        },
        {
            "kind": "network",
            "host": "evil.example.com",
            "profile_field": "allowed_domains",
            "note": "",
        },
    ]
    patch = build_suggested_patch(denials)
    assert patch == {
        "allow_read_paths": ["/Users/alice/.ssh/id_rsa"],
        "allowed_domains": ["evil.example.com"],
    }


def test_suggested_patch_parses_as_profile_file():
    denials = [
        {
            "kind": "file-read",
            "path": "/etc/shadow",
            "profile_field": "allow_read_paths",
            "note": "",
        },
        {
            "kind": "network",
            "host": "foo.example.com",
            "profile_field": "allowed_domains",
            "note": "",
        },
    ]
    patch = build_suggested_patch(denials)
    # Must be JSON-serializable.
    encoded = json.dumps(patch)
    decoded = json.loads(encoded)
    # And parse cleanly as a ProfileFile.
    profile = ProfileFile.model_validate(decoded)
    assert profile.allow_read_paths == ["/etc/shadow"]
    assert profile.allowed_domains == ["foo.example.com"]


def test_build_suggested_patch_dedups():
    denials = [
        {
            "kind": "file-read",
            "path": "/etc/shadow",
            "profile_field": "allow_read_paths",
            "note": "",
        },
        {
            "kind": "file-read",
            "path": "/etc/shadow",
            "profile_field": "allow_read_paths",
            "note": "",
        },
    ]
    assert build_suggested_patch(denials) == {
        "allow_read_paths": ["/etc/shadow"],
    }


# ---------------------------------------------------------------------------
# Audit log
# ---------------------------------------------------------------------------


def test_append_denial_log_creates_directory_and_lines(tmp_path: Path):
    log = tmp_path / "nested" / "denials.jsonl"
    denials = [
        {
            "kind": "file-read",
            "path": "/etc/shadow",
            "profile_field": "allow_read_paths",
            "note": "add",
        },
        {
            "kind": "network",
            "host": "x.example.com",
            "profile_field": "allowed_domains",
            "note": "add",
        },
    ]
    append_denial_log(denials, sandbox_type="bwrap", fatal=True, log_path=log)

    lines = log.read_text().strip().splitlines()
    assert len(lines) == 2
    first = json.loads(lines[0])
    assert first["sandbox_type"] == "bwrap"
    assert first["fatal"] is True
    assert first["path"] == "/etc/shadow"
    assert "ts" in first


def test_append_denial_log_appends(tmp_path: Path):
    log = tmp_path / "denials.jsonl"
    denial = [{"kind": "file-read", "path": "/a", "profile_field": "x", "note": ""}]
    append_denial_log(denial, sandbox_type="bwrap", fatal=False, log_path=log)
    append_denial_log(denial, sandbox_type="bwrap", fatal=True, log_path=log)
    lines = log.read_text().strip().splitlines()
    assert len(lines) == 2
    assert json.loads(lines[0])["fatal"] is False
    assert json.loads(lines[1])["fatal"] is True


def test_append_denial_log_noop_on_empty(tmp_path: Path):
    log = tmp_path / "denials.jsonl"
    append_denial_log([], sandbox_type="bwrap", fatal=False, log_path=log)
    assert not log.exists()


def test_log_observed_denials_writes_stderr_lines(capsys):
    denials = [
        {"kind": "file-read", "path": "/etc/shadow", "profile_field": "x", "note": ""},
        {"kind": "network", "host": "h.example.com", "profile_field": "y", "note": ""},
    ]
    log_observed_denials(denials)
    err = capsys.readouterr().err
    assert "code-exec: observed denial: file-read /etc/shadow" in err
    assert "code-exec: observed denial: network h.example.com" in err


# ---------------------------------------------------------------------------
# Service integration
# ---------------------------------------------------------------------------


def test_service_surfaces_denials_on_nonzero_exit(monkeypatch, tmp_path: Path):
    """On a non-zero exit with a denial-shaped stderr, execute_sandboxed
    must attach denials + suggested_profile_patch to the envelope."""
    from code_execution_tool import service as svc
    from code_execution_tool.models import SandboxPolicy, SandboxTier

    log = tmp_path / "denials.jsonl"
    monkeypatch.setattr(denial_parser, "DENIAL_LOG_PATH", log)

    class FakeCompleted:
        def __init__(self):
            self.stdout = ""
            self.stderr = "cat: /etc/shadow: Permission denied\n"
            self.returncode = 1

    monkeypatch.setattr(
        svc.subprocess, "run", lambda *a, **kw: FakeCompleted()
    )
    monkeypatch.setattr(
        svc, "select_sandbox",
        lambda tier, workspace: (SandboxTier.OS, SandboxType.BWRAP),
    )
    monkeypatch.setattr(
        svc, "build_wrapped_command",
        lambda *a, **kw: ["echo", "x"],
    )
    monkeypatch.setattr(
        svc, "resolve_policy_paths", lambda policy, workspace: policy,
    )
    monkeypatch.setattr(
        svc, "validate_write_path", lambda p: None,
    )

    policy = SandboxPolicy(content_scan_mode="off")
    result = svc.execute_sandboxed(["cat", "/etc/shadow"], policy, str(tmp_path))
    assert result.success is False
    assert result.denials, result.denials
    assert result.denials[0]["path"] == "/etc/shadow"
    assert result.suggested_profile_patch == {
        "allow_read_paths": ["/etc/shadow"],
    }
    # Fatal denial should be appended to the log.
    assert log.exists()
    entry = json.loads(log.read_text().splitlines()[0])
    assert entry["fatal"] is True


def test_service_logs_observed_denial_on_success(monkeypatch, tmp_path: Path, capsys):
    from code_execution_tool import service as svc
    from code_execution_tool.models import SandboxPolicy, SandboxTier

    log = tmp_path / "denials.jsonl"
    monkeypatch.setattr(denial_parser, "DENIAL_LOG_PATH", log)

    class FakeCompleted:
        def __init__(self):
            self.stdout = "ok\n"
            self.stderr = "cat: /etc/shadow: Permission denied\n"
            self.returncode = 0

    monkeypatch.setattr(
        svc.subprocess, "run", lambda *a, **kw: FakeCompleted()
    )
    monkeypatch.setattr(
        svc, "select_sandbox",
        lambda tier, workspace: (SandboxTier.OS, SandboxType.BWRAP),
    )
    monkeypatch.setattr(
        svc, "build_wrapped_command", lambda *a, **kw: ["echo", "x"],
    )
    monkeypatch.setattr(
        svc, "resolve_policy_paths", lambda policy, workspace: policy,
    )
    monkeypatch.setattr(
        svc, "validate_write_path", lambda p: None,
    )

    policy = SandboxPolicy(content_scan_mode="off")
    result = svc.execute_sandboxed(["true"], policy, str(tmp_path))

    assert result.success is True
    # Non-fatal denial should be in the stderr log line.
    err = capsys.readouterr().err
    assert "observed denial: file-read /etc/shadow" in err
    # And appended to denials.jsonl with fatal=False.
    assert log.exists()
    entry = json.loads(log.read_text().splitlines()[0])
    assert entry["fatal"] is False
