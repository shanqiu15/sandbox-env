"""CLI interface for sandboxed code execution."""

import os
import sys
import tempfile
from typing import Annotated, Any

import typer

from cli_common import format_error, format_result
from code_execution_tool.errors import SandboxError
from code_execution_tool.models import SandboxPolicy, SandboxTier
from code_execution_tool.service import check_availability, execute_sandboxed

app = typer.Typer(add_completion=False)


def _resolve_defaults() -> dict[str, Any]:
    """Read defaults from environment, falling back to built-in values."""
    return {
        "tier": os.getenv("SANDBOX_DEFAULT_TIER", "os"),
        "timeout": int(os.getenv("SANDBOX_TIMEOUT", "30")),
        "max_output_bytes": int(os.getenv("SANDBOX_MAX_OUTPUT", "50000")),
        "allow_network": os.getenv("SANDBOX_ALLOW_NETWORK", "").lower()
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
        cmd = _resolve_command(file, command, language)
    except SandboxError as exc:
        typer.echo(format_error(exc))
        raise typer.Exit(1)

    # Build policy
    policy = SandboxPolicy(
        tier=sandbox_tier,
        timeout=effective_timeout,
        allow_network=effective_allow_network,
        max_output_bytes=effective_max_output,
        docker_image=effective_image,
        docker_memory=effective_memory,
        docker_cpus=effective_cpus,
        write_paths=writable_path or [],
        read_paths=readable_path or [],
    )

    # Execute
    try:
        result = execute_sandboxed(cmd, policy, effective_workspace)
        typer.echo(format_result(result))
    except SandboxError as exc:
        typer.echo(format_error(exc))
        raise typer.Exit(1)


def _resolve_command(
    file: str | None,
    command: str | None,
    language: str,
) -> list[str]:
    """Resolve input mode to a command list."""
    interpreter = {"python": "python3", "bash": "bash"}[language]

    if file:
        return [interpreter, os.path.realpath(file)]
    elif command:
        return ["bash", "-c", command]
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
        return [interpreter, tmp.name]


@app.command("check")
def check_cli() -> None:
    """Check sandbox availability on this system."""
    availability = check_availability()
    typer.echo(format_result(availability))


if __name__ == "__main__":
    app()
