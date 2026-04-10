"""Tier 1 process execution backend — subprocess with resource limits."""

import subprocess

from code_execution_tool.models import SandboxResult, SandboxType
from code_execution_tool.service import _truncate


def run_process(
    command: list[str],
    workspace: str,
    timeout: int,
    max_output_bytes: int,
) -> SandboxResult:
    """Execute command as a plain subprocess with resource limits.

    No OS-level isolation. Applies timeout and output truncation only.

    The command is NOT run through shell=True. The caller must provide
    a fully resolved command list (e.g. ["python3", "/tmp/script.py"]).
    """
    timed_out = False
    stdout = ""
    stderr = ""
    exit_code = 0

    try:
        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=timeout,
            cwd=workspace,
        )
        stdout = result.stdout
        stderr = result.stderr
        exit_code = result.returncode
    except subprocess.TimeoutExpired as exc:
        timed_out = True
        raw_stdout = exc.stdout or ""
        raw_stderr = exc.stderr or ""
        stdout = raw_stdout if isinstance(raw_stdout, str) else raw_stdout.decode("utf-8", errors="replace")
        stderr = raw_stderr if isinstance(raw_stderr, str) else raw_stderr.decode("utf-8", errors="replace")
        exit_code = -1

    stdout, stdout_truncated = _truncate(stdout, max_output_bytes)
    stderr, stderr_truncated = _truncate(stderr, max_output_bytes)
    truncated = stdout_truncated or stderr_truncated

    return SandboxResult(
        success=(exit_code == 0 and not timed_out),
        stdout=stdout,
        stderr=stderr,
        exit_code=exit_code,
        timed_out=timed_out,
        truncated=truncated,
        sandbox_type=SandboxType.PROCESS,
    )
