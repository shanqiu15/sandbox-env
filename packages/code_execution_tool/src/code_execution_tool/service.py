"""Service layer for sandboxed code execution."""

import fnmatch
import os
import shutil
import subprocess
import sys
import tempfile

from code_execution_tool.content_scanner import scan_text
from code_execution_tool.denial_parser import (
    append_denial_log,
    build_suggested_patch,
    log_observed_denials,
    parse_denials,
)
from code_execution_tool.errors import SandboxError
from code_execution_tool.models import (
    BwrapStatus,
    DockerStatus,
    SandboxAvailability,
    SandboxPolicy,
    SandboxResult,
    SandboxTier,
    SandboxType,
)
from code_execution_tool.path_security import resolve_policy_paths, validate_write_path
from code_execution_tool.proxy import FilteringProxy, start_proxy
from code_execution_tool.tier2_seatbelt import (
    SEATBELT_EXECUTABLE,
    build_seatbelt_command,
    build_seatbelt_policy,
)
from code_execution_tool.tier2_bwrap import check_bwrap, build_bwrap_command
from code_execution_tool.tier3_docker import check_docker, build_docker_command


def _truncate(text: str, max_bytes: int) -> tuple[str, bool]:
    """Truncate text to max_bytes with a tail indicator.

    Keeps the first 80% and last 15% of allowed bytes with a
    "[...truncated N chars...]" marker in between. This preserves
    both the start (often imports/setup) and end (often the error)
    of long output.

    Returns:
        (truncated_text, was_truncated)
    """
    if len(text.encode("utf-8")) <= max_bytes:
        return text, False

    head_bytes = int(max_bytes * 0.8)
    tail_bytes = int(max_bytes * 0.15)
    # Reserve 5% for the marker
    total = len(text)
    head = text[:head_bytes]
    tail = text[-tail_bytes:] if tail_bytes > 0 else ""
    marker = f"\n[...truncated {total - head_bytes - tail_bytes} chars...]\n"
    return head + marker + tail, True


def select_sandbox(
    requested: SandboxTier,
    workspace: str,
) -> tuple[SandboxTier, SandboxType]:
    """Select the best available sandbox, falling back gracefully.

    Falls back from docker -> os -> process with stderr warnings on downgrade.
    """
    if requested == SandboxTier.DOCKER:
        docker_status = check_docker()
        if docker_status.available:
            return SandboxTier.DOCKER, SandboxType.DOCKER
        print(
            f"Warning: Docker unavailable ({docker_status.error}), "
            "falling back to OS sandbox",
            file=sys.stderr,
        )
        requested = SandboxTier.OS

    if requested == SandboxTier.OS:
        if sys.platform == "darwin":
            if os.path.isfile(SEATBELT_EXECUTABLE):
                return SandboxTier.OS, SandboxType.SEATBELT
            print(
                "Warning: Seatbelt unavailable, falling back to process sandbox",
                file=sys.stderr,
            )
        elif sys.platform == "linux":
            bwrap_status = check_bwrap()
            if bwrap_status.available:
                return SandboxTier.OS, SandboxType.BWRAP
            print(
                f"Warning: Bubblewrap unavailable ({bwrap_status.error}), "
                "falling back to process sandbox",
                file=sys.stderr,
            )
        else:
            print(
                f"Warning: No OS sandbox for platform {sys.platform}, "
                "falling back to process sandbox",
                file=sys.stderr,
            )

    return SandboxTier.PROCESS, SandboxType.PROCESS


def _command_matches_excluded(
    command: list[str],
    patterns: list[str],
) -> bool:
    """Return True if command matches any glob pattern in patterns.

    Patterns are matched against both argv[0] and the joined command string.
    """
    if not command or not patterns:
        return False
    argv0 = command[0]
    joined = " ".join(command)
    for pattern in patterns:
        if fnmatch.fnmatchcase(argv0, pattern) or fnmatch.fnmatchcase(joined, pattern):
            return True
    return False


def _run_unsandboxed(
    command: list[str],
    policy: SandboxPolicy,
    workspace: str,
) -> SandboxResult:
    """Run a command directly with no sandbox wrapping (excluded-commands path)."""
    timed_out = False
    stdout = ""
    stderr = ""
    exit_code = 0
    try:
        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=policy.timeout,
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

    stdout, stdout_truncated = _truncate(stdout, policy.max_output_bytes)
    stderr, stderr_truncated = _truncate(stderr, policy.max_output_bytes)
    return SandboxResult(
        success=(exit_code == 0 and not timed_out),
        stdout=stdout,
        stderr=stderr,
        exit_code=exit_code,
        timed_out=timed_out,
        truncated=stdout_truncated or stderr_truncated,
        sandbox_type=SandboxType.EXCLUDED,
    )


def build_wrapped_command(
    command: list[str],
    policy: SandboxPolicy,
    workspace: str,
    tmpdir: str,
    sandbox_type: SandboxType,
    *,
    proxy: FilteringProxy | None = None,
) -> list[str]:
    """Assemble the tier-specific wrapped argv for a resolved policy.

    Callers are responsible for path resolution, tier selection, tmpdir
    lifetime, and proxy lifetime. This function only translates the
    already-validated policy into a concrete subprocess argv.
    """
    if sandbox_type == SandboxType.SEATBELT:
        policy_str, params = build_seatbelt_policy(policy, workspace, tmpdir)
        return build_seatbelt_command(command, policy_str, params)
    if sandbox_type == SandboxType.BWRAP:
        bwrap_status = check_bwrap()
        return build_bwrap_command(
            command, policy, workspace, tmpdir,
            bwrap_path=bwrap_status.path,
            supports_unshare_net=bwrap_status.supports_unshare_net,
        )
    if sandbox_type == SandboxType.DOCKER:
        docker_status = check_docker()
        return build_docker_command(
            command, policy, workspace,
            docker_path=docker_status.path,
            proxy_address=proxy.address if proxy is not None else None,
        )
    return command


def execute_sandboxed(
    command: list[str],
    policy: SandboxPolicy,
    workspace: str,
    *,
    stdin_content: str | None = None,
) -> SandboxResult:
    """Execute a command inside a sandbox.

    This is the single entry point for all sandboxed execution.
    """
    # Validate workspace
    workspace = os.path.realpath(workspace)
    if not os.path.isdir(workspace):
        raise SandboxError(
            code="WORKSPACE_NOT_FOUND",
            message=f"Workspace directory does not exist: {workspace}",
        )

    # Escape hatch: commands matching excluded_commands run unsandboxed.
    if _command_matches_excluded(command, policy.excluded_commands):
        return _run_unsandboxed(command, policy, workspace)

    # Content scanner: screen the joined argv and any stdin content before
    # spawning. In 'block' mode, a 'dangerous' verdict raises CONTENT_BLOCKED.
    pre_spawn_findings: list[dict] = []
    if policy.content_scan_mode != "off":
        scan_inputs: list[tuple[str, str]] = [("argv", " ".join(command))]
        if stdin_content:
            scan_inputs.append(("stdin", stdin_content))
        for origin, blob in scan_inputs:
            result = scan_text(
                blob,
                origin=origin,
                allowlist=policy.content_scan_allowlist,
            )
            pre_spawn_findings.extend(f.to_dict() for f in result.findings)
            if policy.content_scan_mode == "block" and result.verdict == "dangerous":
                raise SandboxError(
                    code="CONTENT_BLOCKED",
                    message=f"{origin} blocked by content scanner",
                    details={
                        "origin": origin,
                        "verdict": result.verdict,
                        "findings": [f.to_dict() for f in result.findings],
                    },
                )

    # Resolve and validate paths
    policy = resolve_policy_paths(policy, workspace)

    for path in policy.write_paths:
        error = validate_write_path(path)
        if error:
            raise SandboxError(code="PATH_DENIED", message=error)

    # Select sandbox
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

    # Create temp directory
    tmpdir = tempfile.mkdtemp(prefix="sandbox-")

    # Start filtering proxy if domain allow-list is configured. The proxy
    # lives on the host for the lifetime of the child process.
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

        # Build child environment: inherit parent env and inject proxy vars.
        child_env = os.environ.copy()
        if proxy is not None:
            child_env.update(proxy.env)

        # Execute with Tier 1 limits
        timed_out = False
        stdout = ""
        stderr = ""
        exit_code = 0

        try:
            result = subprocess.run(
                wrapped_cmd,
                capture_output=True,
                text=True,
                timeout=policy.timeout,
                cwd=workspace,
                env=child_env,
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

        # Truncate output
        stdout, stdout_truncated = _truncate(stdout, policy.max_output_bytes)
        stderr, stderr_truncated = _truncate(stderr, policy.max_output_bytes)
        truncated = stdout_truncated or stderr_truncated

        warnings: list[dict] = list(pre_spawn_findings)
        if proxy is not None:
            warnings.extend(f.to_dict() for f in proxy.findings)

        denials: list[dict] = []
        suggested_patch: dict = {}
        success = (exit_code == 0 and not timed_out)
        if not success:
            denials = parse_denials(sandbox_type, stderr, exit_code)
            if denials:
                suggested_patch = build_suggested_patch(denials)
        else:
            observed = parse_denials(sandbox_type, stderr, exit_code)
            if observed:
                log_observed_denials(observed)
                append_denial_log(
                    observed,
                    sandbox_type=sandbox_type.value,
                    fatal=False,
                )

        if denials:
            append_denial_log(
                denials,
                sandbox_type=sandbox_type.value,
                fatal=True,
            )

        return SandboxResult(
            success=success,
            stdout=stdout,
            stderr=stderr,
            exit_code=exit_code,
            timed_out=timed_out,
            truncated=truncated,
            sandbox_type=sandbox_type,
            warnings=warnings,
            denials=denials,
            suggested_profile_patch=suggested_patch,
        )
    finally:
        if proxy is not None:
            proxy.stop()
        shutil.rmtree(tmpdir, ignore_errors=True)


def check_availability() -> SandboxAvailability:
    """Probe the system for available sandbox backends."""
    platform = sys.platform
    available_tiers = [SandboxTier.PROCESS]
    sandbox_types: dict[str, bool] = {"process": True}
    details: dict[str, str] = {}

    # Seatbelt (macOS)
    if platform == "darwin":
        seatbelt_available = os.path.isfile(SEATBELT_EXECUTABLE)
        sandbox_types["seatbelt"] = seatbelt_available
        if seatbelt_available:
            available_tiers.append(SandboxTier.OS)
            details["seatbelt"] = f"available at {SEATBELT_EXECUTABLE}"
        else:
            details["seatbelt"] = "sandbox-exec not found"
    else:
        sandbox_types["seatbelt"] = False
        details["seatbelt"] = "not macOS"

    # Bubblewrap (Linux)
    if platform == "linux":
        bwrap_status = check_bwrap()
        sandbox_types["bwrap"] = bwrap_status.available
        if bwrap_status.available:
            if SandboxTier.OS not in available_tiers:
                available_tiers.append(SandboxTier.OS)
            details["bwrap"] = f"available at {bwrap_status.path}"
        else:
            details["bwrap"] = bwrap_status.error or "unavailable"
    else:
        sandbox_types["bwrap"] = False
        details["bwrap"] = "not Linux"

    # Docker
    docker_status = check_docker()
    sandbox_types["docker"] = docker_status.available
    if docker_status.available:
        available_tiers.append(SandboxTier.DOCKER)
        details["docker"] = f"v{docker_status.version}"
    else:
        details["docker"] = docker_status.error or "unavailable"

    # Determine default tier (highest available)
    if SandboxTier.DOCKER in available_tiers:
        default_tier = SandboxTier.DOCKER
    elif SandboxTier.OS in available_tiers:
        default_tier = SandboxTier.OS
    else:
        default_tier = SandboxTier.PROCESS

    return SandboxAvailability(
        platform=platform,
        available_tiers=available_tiers,
        default_tier=default_tier,
        sandbox_types=sandbox_types,
        details=details,
    )
