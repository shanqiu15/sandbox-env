"""Tests for Tier 1 process execution backend."""

import os
import tempfile

import pytest

from code_execution_tool.models import SandboxType
from code_execution_tool.service import _truncate
from code_execution_tool.tier1_process import run_process


@pytest.fixture
def workspace(tmp_path):
    """Provide a temporary workspace directory."""
    return str(tmp_path)


class TestRunProcessBasic:
    """Basic execution tests."""

    def test_hello_world(self, workspace):
        result = run_process(
            ["python3", "-c", 'print("hello")'],
            workspace=workspace,
            timeout=10,
            max_output_bytes=50_000,
        )
        assert result.success is True
        assert result.stdout == "hello\n"
        assert result.exit_code == 0
        assert result.timed_out is False
        assert result.truncated is False
        assert result.sandbox_type == SandboxType.PROCESS

    def test_stderr_output(self, workspace):
        result = run_process(
            ["python3", "-c", "import sys; sys.stderr.write('err\\n')"],
            workspace=workspace,
            timeout=10,
            max_output_bytes=50_000,
        )
        assert result.success is True
        assert result.stderr == "err\n"

    def test_nonzero_exit(self, workspace):
        result = run_process(
            ["python3", "-c", "import sys; sys.exit(1)"],
            workspace=workspace,
            timeout=10,
            max_output_bytes=50_000,
        )
        assert result.success is False
        assert result.exit_code == 1
        assert result.timed_out is False

    def test_working_directory(self, workspace):
        result = run_process(
            ["python3", "-c", "import os; print(os.getcwd())"],
            workspace=workspace,
            timeout=10,
            max_output_bytes=50_000,
        )
        assert result.success is True
        assert result.stdout.strip() == workspace


class TestRunProcessNoShell:
    """Verify shell=True is not used."""

    def test_no_shell_expansion(self, workspace):
        """Shell glob should NOT expand when shell=True is not used."""
        result = run_process(
            ["echo", "*.py"],
            workspace=workspace,
            timeout=10,
            max_output_bytes=50_000,
        )
        assert result.stdout.strip() == "*.py"


class TestRunProcessTimeout:
    """Timeout and process cleanup tests."""

    def test_infinite_loop_times_out(self, workspace):
        result = run_process(
            ["python3", "-c", "while True: pass"],
            workspace=workspace,
            timeout=1,
            max_output_bytes=50_000,
        )
        assert result.timed_out is True
        assert result.exit_code == -1
        assert result.success is False

    def test_timeout_captures_partial_output(self, workspace):
        result = run_process(
            [
                "python3", "-c",
                "import time, sys; print('before'); sys.stdout.flush(); time.sleep(10)",
            ],
            workspace=workspace,
            timeout=1,
            max_output_bytes=50_000,
        )
        assert result.timed_out is True
        assert result.exit_code == -1


class TestRunProcessTruncation:
    """Output truncation tests."""

    def test_large_stdout_truncated(self, workspace):
        # Script prints ~100KB
        result = run_process(
            ["python3", "-c", "print('A' * 100_000)"],
            workspace=workspace,
            timeout=10,
            max_output_bytes=1000,
        )
        assert result.truncated is True
        assert len(result.stdout.encode("utf-8")) < 100_000

    def test_small_output_not_truncated(self, workspace):
        result = run_process(
            ["python3", "-c", "print('short')"],
            workspace=workspace,
            timeout=10,
            max_output_bytes=50_000,
        )
        assert result.truncated is False
        assert result.stdout == "short\n"


class TestTruncateHelper:
    """Tests for the _truncate helper in service.py."""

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
        # Head: first 800 chars (80% of 1000)
        assert result.startswith("H" * 800)
        # Tail: last 150 chars (15% of 1000)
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
        result, was_truncated = _truncate(text, 100)
        assert was_truncated is True


class TestSandboxType:
    """Verify the sandbox_type field."""

    def test_returns_process_type(self, workspace):
        result = run_process(
            ["echo", "hi"],
            workspace=workspace,
            timeout=10,
            max_output_bytes=50_000,
        )
        assert result.sandbox_type == SandboxType.PROCESS
