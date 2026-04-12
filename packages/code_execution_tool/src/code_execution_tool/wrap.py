"""Streaming passthrough mode for long-lived sandboxed processes.

`code-exec wrap` is the long-lived counterpart to `code-exec run`. Where
`run` captures output and returns a JSON envelope, `wrap` streams the
child's stdout/stderr straight to the parent's stdio and propagates the
exit code. SIGINT/SIGTERM delivered to the parent are forwarded to the
child so interactive tools (e.g. wrapping a `claude` session) exit
cleanly.
"""

import os
import shutil
import signal
import subprocess
import sys
import tempfile
from types import FrameType

from code_execution_tool.content_scanner import scan_text
from code_execution_tool.errors import SandboxError
from code_execution_tool.models import SandboxPolicy, SandboxType
from code_execution_tool.path_security import resolve_policy_paths, validate_write_path
from code_execution_tool.proxy import FilteringProxy, start_proxy
from code_execution_tool.service import (
    _command_matches_excluded,
    build_wrapped_command,
    select_sandbox,
)


_FORWARDED_SIGNALS: tuple[int, ...] = (signal.SIGINT, signal.SIGTERM)


def execute_wrapped(
    command: list[str],
    policy: SandboxPolicy,
    workspace: str,
) -> int:
    """Spawn ``command`` under the configured sandbox and stream output.

    Returns the child's exit code. stdout/stderr are inherited from the
    parent — no capture, no buffering, no JSON envelope.
    """
    if not command:
        raise SandboxError(
            code="INVALID_INPUT",
            message="wrap requires a command to execute",
        )

    workspace = os.path.realpath(workspace)
    if not os.path.isdir(workspace):
        raise SandboxError(
            code="WORKSPACE_NOT_FOUND",
            message=f"Workspace directory does not exist: {workspace}",
        )

    # Escape hatch: excluded commands run fully unsandboxed but still stream.
    if _command_matches_excluded(command, policy.excluded_commands):
        return _stream_child(command, os.environ.copy(), workspace)

    # Content scanner: screen argv before spawning. wrap has no stdin blob,
    # so only argv is scanned.
    if policy.content_scan_mode != "off":
        result = scan_text(
            " ".join(command),
            origin="argv",
            allowlist=policy.content_scan_allowlist,
        )
        if result.findings:
            for f in result.findings:
                print(
                    f"code-exec: content-scan {f.severity} {f.pattern_id}: "
                    f"{f.description}",
                    file=sys.stderr,
                )
        if policy.content_scan_mode == "block" and result.verdict == "dangerous":
            raise SandboxError(
                code="CONTENT_BLOCKED",
                message="argv blocked by content scanner",
                details={
                    "origin": "argv",
                    "verdict": result.verdict,
                    "findings": [f.to_dict() for f in result.findings],
                },
            )

    policy = resolve_policy_paths(policy, workspace)
    for path in policy.write_paths:
        error = validate_write_path(path)
        if error:
            raise SandboxError(code="PATH_DENIED", message=error)

    effective_tier, sandbox_type = select_sandbox(policy.tier, workspace)
    if policy.fail_if_unavailable and effective_tier != policy.tier:
        raise SandboxError(
            code="SANDBOX_UNAVAILABLE",
            message=(
                f"Requested sandbox tier {policy.tier.value!r} is unavailable "
                f"on this host (would fall back to {effective_tier.value!r}); "
                "fail_if_unavailable=true"
            ),
            details={
                "requested_tier": policy.tier.value,
                "fallback_tier": effective_tier.value,
            },
        )

    tmpdir = tempfile.mkdtemp(prefix="sandbox-wrap-")
    proxy: FilteringProxy | None = None
    if policy.allow_network and policy.allowed_domains:
        proxy = start_proxy(
            policy.allowed_domains,
            scan_mode=policy.content_scan_mode,
            scan_allowlist=policy.content_scan_allowlist,
        )
    elif policy.allow_network and not policy.allowed_domains:
        print(
            "Warning: allow_network=true with empty allowed_domains — "
            "network is wide open (no domain filtering)",
            file=sys.stderr,
        )

    try:
        wrapped_cmd = build_wrapped_command(
            command, policy, workspace, tmpdir, sandbox_type, proxy=proxy,
        )
        child_env = os.environ.copy()
        if proxy is not None:
            child_env.update(proxy.env)
        return _stream_child(wrapped_cmd, child_env, workspace)
    finally:
        if proxy is not None:
            proxy.stop()
        shutil.rmtree(tmpdir, ignore_errors=True)


def _stream_child(
    wrapped_cmd: list[str],
    env: dict[str, str],
    cwd: str,
) -> int:
    """Spawn ``wrapped_cmd`` with inherited stdio and forward signals.

    Returns the child's exit code. If the child is killed by a signal,
    returns ``128 + signum`` in the Unix convention.
    """
    proc = subprocess.Popen(
        wrapped_cmd,
        stdin=None,
        stdout=None,
        stderr=None,
        cwd=cwd,
        env=env,
    )

    previous_handlers: dict[int, object] = {}

    def _forward(signum: int, _frame: FrameType | None) -> None:
        try:
            proc.send_signal(signum)
        except ProcessLookupError:
            pass

    for sig in _FORWARDED_SIGNALS:
        try:
            previous_handlers[sig] = signal.signal(sig, _forward)
        except (ValueError, OSError):
            # Not on main thread, or signal unsupported on platform.
            pass

    try:
        returncode = proc.wait()
    finally:
        for sig, handler in previous_handlers.items():
            try:
                signal.signal(sig, handler)  # type: ignore[arg-type]
            except (ValueError, OSError):
                pass

    if returncode < 0:
        return 128 + (-returncode)
    return returncode
