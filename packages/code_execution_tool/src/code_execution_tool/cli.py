"""CLI interface for sandboxed code execution."""

import json
import os
import sys
import tempfile
from pathlib import Path
from typing import Annotated, Any

import typer

from cli_common import format_error, format_result
from code_execution_tool.errors import SandboxError
from code_execution_tool.models import SandboxPolicy, SandboxTier
from code_execution_tool.path_security import expand_read_patterns
from code_execution_tool.profile import install_default_profile, load_profile
from code_execution_tool.service import check_availability, execute_sandboxed
from code_execution_tool.wrap import execute_wrapped

app = typer.Typer(add_completion=False)


def _resolve_defaults() -> dict[str, Any]:
    """Read defaults from environment, falling back to built-in values."""
    return {
        "tier": os.getenv("SANDBOX_DEFAULT_TIER", "os"),
        "timeout": int(os.getenv("SANDBOX_TIMEOUT", "30")),
        "max_output_bytes": int(os.getenv("SANDBOX_MAX_OUTPUT", "50000")),
        "allow_network": os.getenv("SANDBOX_ALLOW_NETWORK", "").lower()
        in ("1", "true", "yes"),
        "fail_if_unavailable": os.getenv("SANDBOX_FAIL_IF_UNAVAILABLE", "").lower()
        in ("1", "true", "yes"),
        "docker_image": os.getenv("SANDBOX_DOCKER_IMAGE", "python:3.12-slim"),
        "docker_memory": os.getenv("SANDBOX_DOCKER_MEMORY", "512m"),
        "docker_cpus": float(os.getenv("SANDBOX_DOCKER_CPUS", "1.0")),
        "workspace": os.getenv("SANDBOX_WORKSPACE", "."),
    }


@app.command("run")
def run_cli(
    file: Annotated[
        str | None,
        typer.Option(help="Script file to execute. Reads from stdin if omitted."),
    ] = None,
    command: Annotated[
        str | None,
        typer.Option(help="Shell command to execute directly (alternative to --file)."),
    ] = None,
    language: Annotated[
        str, typer.Option(help="Language for stdin/file code: python or bash.")
    ] = "python",
    tier: Annotated[
        str, typer.Option(help="Sandbox tier: process, os, or docker.")
    ] = None,
    timeout: Annotated[
        int | None, typer.Option(help="Max execution time in seconds.")
    ] = None,
    allow_network: Annotated[
        bool | None, typer.Option(help="Allow outbound network access.")
    ] = None,
    writable_path: Annotated[
        list[str] | None,
        typer.Option(help="Additional writable path (repeatable)."),
    ] = None,
    readable_path: Annotated[
        list[str] | None,
        typer.Option(help="Additional readable path (repeatable)."),
    ] = None,
    workspace: Annotated[
        str | None, typer.Option(help="Working directory for execution.")
    ] = None,
    image: Annotated[
        str | None, typer.Option(help="Docker image (tier=docker only).")
    ] = None,
    memory: Annotated[
        str | None, typer.Option(help="Docker memory limit.")
    ] = None,
    cpus: Annotated[
        float | None, typer.Option(help="Docker CPU limit.")
    ] = None,
    max_output: Annotated[
        int | None, typer.Option(help="Max output bytes per stream.")
    ] = None,
    profile: Annotated[
        str | None,
        typer.Option(help="Path to a profile JSON file merged on top of defaults."),
    ] = None,
    fail_if_unavailable: Annotated[
        bool | None,
        typer.Option(help="Hard-fail if the requested tier is unavailable."),
    ] = None,
) -> None:
    """Execute code in a sandbox."""
    defaults = _resolve_defaults()

    # Resolve values: CLI flag > env var > built-in default
    effective_tier = tier if tier is not None else defaults["tier"]
    effective_timeout = timeout if timeout is not None else defaults["timeout"]
    effective_allow_network = (
        allow_network if allow_network is not None else defaults["allow_network"]
    )
    effective_workspace = workspace if workspace is not None else defaults["workspace"]
    effective_image = image if image is not None else defaults["docker_image"]
    effective_memory = memory if memory is not None else defaults["docker_memory"]
    effective_cpus = cpus if cpus is not None else defaults["docker_cpus"]
    effective_max_output = (
        max_output if max_output is not None else defaults["max_output_bytes"]
    )

    # Validate tier
    try:
        sandbox_tier = SandboxTier(effective_tier)
    except ValueError:
        error = SandboxError(
            code="INVALID_INPUT",
            message=f"Invalid tier: {effective_tier!r}. Must be one of: process, os, docker",
        )
        typer.echo(format_error(error))
        raise typer.Exit(1)

    # Validate language
    if language not in ("python", "bash"):
        error = SandboxError(
            code="INVALID_INPUT",
            message=f"Invalid language: {language!r}. Must be python or bash",
        )
        typer.echo(format_error(error))
        raise typer.Exit(1)

    # Resolve command
    try:
        cmd, stdin_content = _resolve_command(file, command, language)
    except SandboxError as exc:
        typer.echo(format_error(exc))
        raise typer.Exit(1)

    # Build policy: start from the merged profile, then apply CLI overrides.
    try:
        base_policy = load_profile(
            Path.cwd(),
            explicit_path=Path(profile) if profile else None,
        )
    except SandboxError as exc:
        typer.echo(format_error(exc))
        raise typer.Exit(1)

    policy_kwargs: dict[str, Any] = base_policy.model_dump()
    policy_kwargs.update(
        tier=sandbox_tier,
        timeout=effective_timeout,
        allow_network=effective_allow_network,
        max_output_bytes=effective_max_output,
        docker_image=effective_image,
        docker_memory=effective_memory,
        docker_cpus=effective_cpus,
    )
    # Union additional read/write paths from CLI flags onto the profile lists.
    if writable_path:
        merged_writes = list(base_policy.write_paths)
        for p in writable_path:
            if p not in merged_writes:
                merged_writes.append(p)
        policy_kwargs["write_paths"] = merged_writes
    if readable_path:
        merged_reads = list(base_policy.read_paths)
        for p in readable_path:
            if p not in merged_reads:
                merged_reads.append(p)
        policy_kwargs["read_paths"] = merged_reads
    if fail_if_unavailable is not None:
        policy_kwargs["fail_if_unavailable"] = fail_if_unavailable
    elif defaults["fail_if_unavailable"]:
        policy_kwargs["fail_if_unavailable"] = True
    policy = SandboxPolicy(**policy_kwargs)

    # Execute
    try:
        result = execute_sandboxed(
            cmd, policy, effective_workspace, stdin_content=stdin_content
        )
        typer.echo(format_result(result))
    except SandboxError as exc:
        typer.echo(format_error(exc))
        raise typer.Exit(1)


def _resolve_command(
    file: str | None,
    command: str | None,
    language: str,
) -> tuple[list[str], str | None]:
    """Resolve input mode to (argv, stdin_content) — the latter is the raw
    text piped on stdin (if any) so callers can scan it before spawning.
    """
    interpreter = {"python": "python3", "bash": "bash"}[language]

    if file:
        return [interpreter, os.path.realpath(file)], None
    elif command:
        return ["bash", "-c", command], None
    else:
        # Read from stdin
        code = sys.stdin.read()
        if not code.strip():
            raise SandboxError(
                code="INVALID_INPUT",
                message="No input provided: use --file, --command, or pipe code via stdin",
            )
        tmp = tempfile.NamedTemporaryFile(
            mode="w",
            suffix=".py" if language == "python" else ".sh",
            delete=False,
        )
        tmp.write(code)
        tmp.close()
        return [interpreter, tmp.name], code


@app.command("check")
def check_cli(
    profile: Annotated[
        str | None,
        typer.Option(help="Path to a profile JSON file to validate."),
    ] = None,
) -> None:
    """Check sandbox availability, and optionally validate+print a profile."""
    availability = check_availability()
    typer.echo(format_result(availability))
    if profile is not None:
        try:
            policy = load_profile(
                Path.cwd(),
                explicit_path=Path(profile),
                install_default=False,
            )
        except SandboxError as exc:
            typer.echo(format_error(exc))
            raise typer.Exit(1)
        typer.echo(json.dumps(policy.model_dump(mode="json"), indent=2, sort_keys=True))


@app.command("print-policy")
def print_policy_cli(
    profile: Annotated[
        str | None,
        typer.Option(help="Path to a profile JSON file to include in the merge."),
    ] = None,
) -> None:
    """Print the effective merged policy as JSON."""
    try:
        policy = load_profile(
            Path.cwd(),
            explicit_path=Path(profile) if profile else None,
            install_default=False,
        )
    except SandboxError as exc:
        typer.echo(format_error(exc))
        raise typer.Exit(1)
    payload = policy.model_dump(mode="json")
    if policy.deny_read_paths:
        payload["deny_read_paths_expanded"] = expand_read_patterns(
            policy.deny_read_paths
        )
    if policy.allow_read_paths:
        payload["allow_read_paths_expanded"] = expand_read_patterns(
            policy.allow_read_paths
        )
    typer.echo(json.dumps(payload, indent=2, sort_keys=True))


@app.command("init")
def init_cli(
    force: Annotated[
        bool,
        typer.Option("--force", help="Overwrite an existing user profile."),
    ] = False,
) -> None:
    """Install the bundled default profile to ~/.config/sandbox-env/profile.json."""
    try:
        target, wrote = install_default_profile(force=force)
    except OSError as exc:
        error = SandboxError(
            code="INTERNAL_ERROR",
            message=f"Failed to install default profile: {exc}",
        )
        typer.echo(format_error(error))
        raise typer.Exit(1)
    if wrote:
        typer.echo(f"installed default profile at {target}")
    else:
        typer.echo(
            f"profile already exists at {target} (use --force to overwrite)"
        )


@app.command(
    "wrap",
    context_settings={"allow_extra_args": True, "ignore_unknown_options": True},
)
def wrap_cli(
    ctx: typer.Context,
    profile: Annotated[
        str | None,
        typer.Option(help="Path to a profile JSON file merged on top of defaults."),
    ] = None,
    tier: Annotated[
        str | None,
        typer.Option(help="Sandbox tier: process, os, or docker."),
    ] = None,
    workspace: Annotated[
        str | None, typer.Option(help="Working directory for execution.")
    ] = None,
    fail_if_unavailable: Annotated[
        bool | None,
        typer.Option(help="Hard-fail if the requested tier is unavailable."),
    ] = None,
) -> None:
    """Run a long-lived command in the sandbox, streaming stdio passthrough.

    Usage: code-exec wrap [--profile PATH] [--tier TIER] -- <cmd> [args...]
    """
    command = list(ctx.args)
    if not command:
        error = SandboxError(
            code="INVALID_INPUT",
            message="wrap requires a command after '--', e.g. code-exec wrap -- bash",
        )
        typer.echo(format_error(error), err=True)
        raise typer.Exit(1)

    defaults = _resolve_defaults()
    effective_tier = tier if tier is not None else defaults["tier"]
    effective_workspace = workspace if workspace is not None else defaults["workspace"]

    try:
        sandbox_tier = SandboxTier(effective_tier)
    except ValueError:
        error = SandboxError(
            code="INVALID_INPUT",
            message=f"Invalid tier: {effective_tier!r}. Must be one of: process, os, docker",
        )
        typer.echo(format_error(error), err=True)
        raise typer.Exit(1)

    try:
        base_policy = load_profile(
            Path.cwd(),
            explicit_path=Path(profile) if profile else None,
        )
    except SandboxError as exc:
        typer.echo(format_error(exc), err=True)
        raise typer.Exit(1)

    policy_kwargs: dict[str, Any] = base_policy.model_dump()
    policy_kwargs["tier"] = sandbox_tier
    if fail_if_unavailable is not None:
        policy_kwargs["fail_if_unavailable"] = fail_if_unavailable
    elif defaults["fail_if_unavailable"]:
        policy_kwargs["fail_if_unavailable"] = True
    policy = SandboxPolicy(**policy_kwargs)

    try:
        exit_code = execute_wrapped(command, policy, effective_workspace)
    except SandboxError as exc:
        typer.echo(format_error(exc), err=True)
        raise typer.Exit(1)
    raise typer.Exit(exit_code)


if __name__ == "__main__":
    app()
