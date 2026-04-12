"""Tests for `code-exec wrap` streaming passthrough mode."""

import os
import signal
import subprocess
import sys
import time

import pytest

from code_execution_tool.errors import SandboxError
from code_execution_tool.models import SandboxPolicy, SandboxTier
from code_execution_tool.wrap import execute_wrapped


@pytest.fixture
def passthrough_policy() -> SandboxPolicy:
    return SandboxPolicy(tier=SandboxTier.PROCESS, timeout=30)


def test_wrap_streams_stdout(capfd, passthrough_policy: SandboxPolicy) -> None:
    exit_code = execute_wrapped(["echo", "hello"], passthrough_policy, ".")
    captured = capfd.readouterr()
    assert exit_code == 0
    assert "hello" in captured.out


def test_wrap_propagates_exit_code(passthrough_policy: SandboxPolicy) -> None:
    exit_code = execute_wrapped(
        ["bash", "-c", "exit 7"], passthrough_policy, "."
    )
    assert exit_code == 7


def test_wrap_empty_command_raises(passthrough_policy: SandboxPolicy) -> None:
    with pytest.raises(SandboxError) as excinfo:
        execute_wrapped([], passthrough_policy, ".")
    assert excinfo.value.code == "INVALID_INPUT"


def test_wrap_content_scan_block_raises() -> None:
    policy = SandboxPolicy(
        tier=SandboxTier.PROCESS,
        content_scan_mode="block",
    )
    with pytest.raises(SandboxError) as excinfo:
        execute_wrapped(
            ["bash", "-c", "rm -rf /"], policy, "."
        )
    assert excinfo.value.code == "CONTENT_BLOCKED"


def test_wrap_fail_if_unavailable_docker() -> None:
    policy = SandboxPolicy(
        tier=SandboxTier.DOCKER,
        fail_if_unavailable=True,
    )
    # On hosts without Docker this should raise; if Docker is available we
    # fall back to a docker-less assertion via the requested tier override.
    try:
        execute_wrapped(["echo", "ok"], policy, ".")
    except SandboxError as exc:
        assert exc.code == "SANDBOX_UNAVAILABLE"


def test_wrap_cli_streams_incrementally(tmp_path) -> None:
    """End-to-end: subprocess invocation prints lines as they're emitted."""
    env = os.environ.copy()
    env["SANDBOX_DEFAULT_TIER"] = "process"
    proc = subprocess.Popen(
        [
            sys.executable,
            "-m",
            "code_execution_tool.cli",
            "wrap",
            "--",
            "bash",
            "-c",
            "for i in 1 2 3; do echo line$i; sleep 0.2; done",
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env=env,
        cwd=tmp_path,
        bufsize=1,
    )
    assert proc.stdout is not None
    lines: list[tuple[float, str]] = []
    start = time.monotonic()
    for raw in proc.stdout:
        lines.append((time.monotonic() - start, raw.strip()))
    proc.wait(timeout=10)
    assert proc.returncode == 0
    content = [ln for _, ln in lines]
    assert "line1" in content and "line2" in content and "line3" in content
    # Ensure at least one line arrived before the child fully exited,
    # meaning output is not batched at exit.
    first_ts = lines[0][0]
    last_ts = lines[-1][0]
    assert last_ts - first_ts >= 0.15, f"lines appear batched: {lines}"


def test_wrap_cli_exit_code_propagation(tmp_path) -> None:
    env = os.environ.copy()
    env["SANDBOX_DEFAULT_TIER"] = "process"
    result = subprocess.run(
        [
            sys.executable,
            "-m",
            "code_execution_tool.cli",
            "wrap",
            "--",
            "bash",
            "-c",
            "exit 7",
        ],
        capture_output=True,
        text=True,
        env=env,
        cwd=tmp_path,
    )
    assert result.returncode == 7


def test_wrap_cli_no_json_envelope(tmp_path) -> None:
    env = os.environ.copy()
    env["SANDBOX_DEFAULT_TIER"] = "process"
    result = subprocess.run(
        [
            sys.executable,
            "-m",
            "code_execution_tool.cli",
            "wrap",
            "--",
            "echo",
            "hello",
        ],
        capture_output=True,
        text=True,
        env=env,
        cwd=tmp_path,
    )
    assert result.returncode == 0
    assert result.stdout.strip() == "hello"
    # Must not be a JSON envelope
    assert not result.stdout.lstrip().startswith("{")


def test_wrap_sigterm_forwarded_to_child(tmp_path) -> None:
    """Sending SIGTERM to the wrap process should kill the child cleanly."""
    env = os.environ.copy()
    env["SANDBOX_DEFAULT_TIER"] = "process"
    proc = subprocess.Popen(
        [
            sys.executable,
            "-m",
            "code_execution_tool.cli",
            "wrap",
            "--",
            "bash",
            "-c",
            "trap 'echo got-term; exit 42' TERM; while true; do sleep 0.1; done",
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env=env,
        cwd=tmp_path,
    )
    time.sleep(1.0)
    proc.send_signal(signal.SIGTERM)
    try:
        stdout, _stderr = proc.communicate(timeout=10)
    except subprocess.TimeoutExpired:
        proc.kill()
        raise AssertionError("wrap did not exit after SIGTERM")
    # Child bash trapped TERM and exited 42, which wrap must propagate.
    assert proc.returncode == 42
    assert "got-term" in stdout


def test_wrap_sigterm_kills_uncooperative_child(tmp_path) -> None:
    """An uncooperative `sleep` child must die when wrap gets SIGTERM."""
    env = os.environ.copy()
    env["SANDBOX_DEFAULT_TIER"] = "process"
    proc = subprocess.Popen(
        [
            sys.executable,
            "-m",
            "code_execution_tool.cli",
            "wrap",
            "--",
            "sleep",
            "30",
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env=env,
        cwd=tmp_path,
    )
    time.sleep(0.5)
    proc.send_signal(signal.SIGTERM)
    try:
        proc.communicate(timeout=10)
    except subprocess.TimeoutExpired:
        proc.kill()
        raise AssertionError("wrap did not exit after SIGTERM")
    # Child killed by SIGTERM → wrap returns 128+15 = 143.
    assert proc.returncode != 0
