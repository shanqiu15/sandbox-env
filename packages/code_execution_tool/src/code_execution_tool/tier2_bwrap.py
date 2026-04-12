"""Tier 2 Linux Bubblewrap backend — bwrap with namespace isolation."""

import os
import shutil
import subprocess

from code_execution_tool.models import BwrapStatus, SandboxPolicy
from code_execution_tool.path_security import expand_read_pattern


def check_bwrap() -> BwrapStatus:
    """Probe bwrap availability and namespace support."""
    path = shutil.which("bwrap")
    if not path:
        return BwrapStatus(available=False, error="bwrap not found in PATH")

    # Test namespace support (may fail in containers without CAP_SYS_ADMIN)
    result = None
    try:
        result = subprocess.run(
            [path, "--unshare-user", "--unshare-net",
             "--ro-bind", "/", "/", "--", "/bin/true"],
            capture_output=True, timeout=5,
        )
        if result.returncode == 0:
            return BwrapStatus(available=True, path=path, supports_unshare_net=True)
    except (subprocess.TimeoutExpired, FileNotFoundError):
        pass

    # Fallback: try without --unshare-net (some kernels restrict it)
    try:
        result = subprocess.run(
            [path, "--unshare-user",
             "--ro-bind", "/", "/", "--", "/bin/true"],
            capture_output=True, timeout=5,
        )
        if result.returncode == 0:
            return BwrapStatus(available=True, path=path, supports_unshare_net=False)
    except (subprocess.TimeoutExpired, FileNotFoundError):
        pass

    stderr = result.stderr.decode(errors="replace") if result else ""
    return BwrapStatus(available=False, error=f"bwrap namespace test failed: {stderr[:200]}")


def build_bwrap_command(
    command: list[str],
    policy: SandboxPolicy,
    workspace: str,
    tmpdir: str,
    bwrap_path: str,
    supports_unshare_net: bool,
) -> list[str]:
    """Assemble the full bwrap command with mount bindings."""
    args = [bwrap_path]

    # Read-only root filesystem
    args.extend(["--ro-bind", "/", "/"])

    # Writable workspace
    args.extend(["--bind", workspace, workspace])

    # Writable temp
    args.extend(["--bind", tmpdir, "/tmp"])

    # Additional writable paths
    for path in policy.write_paths:
        resolved = os.path.realpath(path)
        args.extend(["--bind", resolved, resolved])

    # Deny read paths — mask each glob-expanded match with a tmpfs overlay.
    for pattern in policy.deny_read_paths:
        for match in expand_read_pattern(pattern):
            args.extend(["--tmpfs", match])

    # Device and proc
    args.extend(["--dev", "/dev"])
    args.extend(["--proc", "/proc"])

    # Network isolation. When domain filtering is requested we MUST keep
    # loopback reachable so the child can talk to the host proxy, so we
    # drop --unshare-net whenever allowed_domains is non-empty.
    if not policy.allow_network and supports_unshare_net:
        if not policy.allowed_domains:
            args.append("--unshare-net")

    # Process management
    args.append("--die-with-parent")
    args.append("--new-session")

    # User command
    args.append("--")
    args.extend(command)

    return args
