"""Path security: canonicalization, denied-path checks, symlink resolution."""

import os
from pathlib import Path

from code_execution_tool.models import SandboxPolicy

def _real(p: str) -> str:
    return os.path.realpath(os.path.expanduser(p))


WRITE_DENIED_PATHS: frozenset[str] = frozenset({
    _real("~/.ssh/authorized_keys"),
    _real("~/.ssh/id_rsa"),
    _real("~/.ssh/id_ed25519"),
    _real("~/.ssh/config"),
    _real("~/.bashrc"),
    _real("~/.zshrc"),
    _real("~/.profile"),
    _real("~/.netrc"),
    _real("~/.pgpass"),
    _real("/etc/passwd"),
    _real("/etc/shadow"),
    _real("/etc/sudoers"),
})

WRITE_DENIED_PREFIXES: list[str] = [
    _real("~/.ssh") + os.sep,
    _real("~/.gnupg") + os.sep,
    _real("~/.aws") + os.sep,
    _real("~/.kube") + os.sep,
    _real("~/.docker") + os.sep,
    _real("/etc/sudoers.d") + os.sep,
]


def validate_write_path(path: str) -> str | None:
    """Returns error message if the path is denied, None if allowed."""
    resolved = os.path.realpath(os.path.expanduser(path))
    if resolved in WRITE_DENIED_PATHS:
        return f"Write denied: {path} is a protected file"
    for prefix in WRITE_DENIED_PREFIXES:
        if resolved.startswith(prefix):
            return f"Write denied: {path} is under a protected directory"
    return None


def _resolve_path(p: str, workspace: str) -> str:
    """Expand ~, resolve symlinks, make absolute relative to workspace."""
    expanded = os.path.expanduser(p)
    if not os.path.isabs(expanded):
        expanded = os.path.join(workspace, expanded)
    return os.path.realpath(expanded)


def resolve_policy_paths(policy: SandboxPolicy, workspace: str) -> SandboxPolicy:
    """Canonicalize and validate all paths in the policy.

    - Expands ~ to home directory
    - Resolves symlinks via os.path.realpath()
    - Converts relative paths to absolute (relative to workspace)
    - Deduplicates
    """
    resolved_reads = list(dict.fromkeys(
        _resolve_path(p, workspace) for p in policy.read_paths
    ))
    resolved_writes = list(dict.fromkeys(
        _resolve_path(p, workspace) for p in policy.write_paths
    ))

    return policy.model_copy(update={
        "read_paths": resolved_reads,
        "write_paths": resolved_writes,
    })
