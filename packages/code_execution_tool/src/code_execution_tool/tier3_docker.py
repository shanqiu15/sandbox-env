"""Tier 3 Docker backend — hardened container isolation."""

import os
import shutil
import subprocess

from code_execution_tool.models import DockerStatus, SandboxPolicy
from code_execution_tool.path_security import expand_read_pattern

DOCKER_SEARCH_PATHS: list[str] = [
    "/usr/local/bin/docker",
    "/opt/homebrew/bin/docker",
    "/Applications/Docker.app/Contents/Resources/bin/docker",
]


def check_docker() -> DockerStatus:
    """Check Docker CLI and daemon availability.

    Returns DockerStatus with:
      available: bool
      path: str | None
      version: str | None
      error: str | None
    """
    # Check CLI
    path = shutil.which("docker")
    if not path:
        for candidate in DOCKER_SEARCH_PATHS:
            if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
                path = candidate
                break
    if not path:
        return DockerStatus(available=False, error="docker not found")

    # Check daemon
    try:
        result = subprocess.run(
            [path, "version", "--format", "{{.Server.Version}}"],
            capture_output=True, text=True, timeout=5,
        )
        if result.returncode != 0:
            return DockerStatus(available=False, path=path,
                                error="Docker daemon not running")
        return DockerStatus(available=True, path=path, version=result.stdout.strip())
    except subprocess.TimeoutExpired:
        return DockerStatus(available=False, path=path,
                            error="Docker daemon not responding")


def build_docker_command(
    command: list[str],
    policy: SandboxPolicy,
    workspace: str,
    docker_path: str,
    proxy_address: str | None = None,
) -> list[str]:
    """Assemble the full docker run command."""
    args = [docker_path, "run", "--rm"]

    # Security hardening
    args.extend([
        "--cap-drop", "ALL",
        "--cap-add", "DAC_OVERRIDE",
        "--cap-add", "CHOWN",
        "--cap-add", "FOWNER",
        "--security-opt", "no-new-privileges",
        "--pids-limit", "256",
    ])

    # Resource limits
    args.extend(["--memory", policy.docker_memory])
    args.extend(["--cpus", str(policy.docker_cpus)])

    # Temp filesystems
    args.extend(["--tmpfs", "/tmp:rw,nosuid,size=512m"])
    args.extend(["--tmpfs", "/var/tmp:rw,noexec,nosuid,size=256m"])

    # Network
    if policy.allow_network and policy.allowed_domains:
        # Domain filtering: join host bridge so child can reach the
        # filtering proxy running on host.docker.internal, and drop raw
        # sockets to prevent bypass.
        args.extend(["--network", "bridge"])
        args.extend(["--cap-drop", "NET_RAW"])
        args.extend(["--add-host", "host.docker.internal:host-gateway"])
        if proxy_address:
            _, _, port = proxy_address.rpartition(":")
            proxy_url = f"http://host.docker.internal:{port}"
            for var in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"):
                args.extend(["-e", f"{var}={proxy_url}"])
            args.extend(["-e", "NO_PROXY=localhost,127.0.0.1"])
            args.extend(["-e", "no_proxy=localhost,127.0.0.1"])
    elif not policy.allow_network:
        args.append("--network=none")

    # Workspace bind mount
    args.extend(["-v", f"{os.path.realpath(workspace)}:/workspace:rw"])
    args.extend(["-w", "/workspace"])

    # Additional writable paths
    for path in policy.write_paths:
        resolved = os.path.realpath(path)
        args.extend(["-v", f"{resolved}:{resolved}:rw"])

    # Additional readable paths
    for path in policy.read_paths:
        resolved = os.path.realpath(path)
        args.extend(["-v", f"{resolved}:{resolved}:ro"])

    # Deny read paths — overlay each expanded match with an in-container tmpfs.
    for pattern in policy.deny_read_paths:
        for match in expand_read_pattern(pattern):
            args.extend(["--tmpfs", f"{match}:rw,nosuid,nodev,size=16m"])

    # Image
    args.append(policy.docker_image)

    # Command
    args.extend(command)

    return args
