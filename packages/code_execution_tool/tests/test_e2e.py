"""End-to-end tests exercising the full CLI pipeline."""

import json
import subprocess
import sys

import pytest


def run_code_exec(*args: str, stdin_input: str | None = None) -> subprocess.CompletedProcess:
    """Run code-exec CLI via python -m and return the result."""
    cmd = [sys.executable, "-m", "code_execution_tool.cli"] + list(args)
    return subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        input=stdin_input,
        timeout=30,
    )


class TestCheckE2E:
    """E2E tests for 'code-exec check'."""

    def test_check_returns_valid_json(self):
        result = run_code_exec("check")
        assert result.returncode == 0
        data = json.loads(result.stdout)
        assert data["ok"] is True
        assert "platform" in data["result"]
        assert data["result"]["platform"] == sys.platform

    def test_check_has_process_tier(self):
        result = run_code_exec("check")
        data = json.loads(result.stdout)
        assert "process" in data["result"]["available_tiers"]

    def test_check_has_sandbox_types(self):
        result = run_code_exec("check")
        data = json.loads(result.stdout)
        assert "sandbox_types" in data["result"]
        assert data["result"]["sandbox_types"]["process"] is True


class TestRunE2E:
    """E2E tests for 'code-exec run'."""

    def test_command_echo(self):
        result = run_code_exec("run", "--command", "echo hi", "--tier", "process")
        assert result.returncode == 0
        data = json.loads(result.stdout)
        assert data["ok"] is True
        assert data["result"]["stdout"] == "hi\n"
        assert data["result"]["success"] is True
        assert data["result"]["exit_code"] == 0

    def test_command_failure(self):
        result = run_code_exec("run", "--command", "exit 1", "--tier", "process")
        assert result.returncode == 0  # tool-level ok, script failed
        data = json.loads(result.stdout)
        assert data["ok"] is True
        assert data["result"]["success"] is False
        assert data["result"]["exit_code"] == 1

    def test_file_mode(self, tmp_path):
        script = tmp_path / "hello.py"
        script.write_text("print('from file')")
        result = run_code_exec(
            "run", "--file", str(script), "--tier", "process"
        )
        assert result.returncode == 0
        data = json.loads(result.stdout)
        assert data["ok"] is True
        assert data["result"]["stdout"] == "from file\n"

    def test_file_mode_bash(self, tmp_path):
        script = tmp_path / "hello.sh"
        script.write_text("echo from bash")
        result = run_code_exec(
            "run", "--file", str(script), "--language", "bash", "--tier", "process"
        )
        assert result.returncode == 0
        data = json.loads(result.stdout)
        assert data["ok"] is True
        assert data["result"]["stdout"] == "from bash\n"

    def test_stdin_mode(self):
        result = run_code_exec(
            "run", "--tier", "process",
            stdin_input="print('from stdin')",
        )
        assert result.returncode == 0
        data = json.loads(result.stdout)
        assert data["ok"] is True
        assert data["result"]["stdout"] == "from stdin\n"

    def test_invalid_tier(self):
        result = run_code_exec("run", "--command", "echo hi", "--tier", "bogus")
        assert result.returncode == 1
        data = json.loads(result.stdout)
        assert data["ok"] is False
        assert data["error"]["code"] == "INVALID_INPUT"

    def test_timeout_flag(self):
        result = run_code_exec(
            "run",
            "--command",
            "python3 -c 'while True: pass'",
            "--tier",
            "process",
            "--timeout",
            "1",
        )
        assert result.returncode == 0
        data = json.loads(result.stdout)
        assert data["ok"] is True
        assert data["result"]["timed_out"] is True

    def test_json_output_format_success(self):
        """Verify the exact JSON structure for success."""
        result = run_code_exec("run", "--command", "echo ok", "--tier", "process")
        data = json.loads(result.stdout)
        assert set(data.keys()) == {"ok", "result"}
        assert data["ok"] is True
        result_keys = set(data["result"].keys())
        assert "success" in result_keys
        assert "stdout" in result_keys
        assert "stderr" in result_keys
        assert "exit_code" in result_keys
        assert "timed_out" in result_keys
        assert "truncated" in result_keys
        assert "sandbox_type" in result_keys

    def test_json_output_format_error(self):
        """Verify the exact JSON structure for errors."""
        result = run_code_exec("run", "--command", "echo hi", "--tier", "invalid")
        data = json.loads(result.stdout)
        assert set(data.keys()) == {"ok", "error"}
        assert data["ok"] is False
        assert "code" in data["error"]
        assert "message" in data["error"]
