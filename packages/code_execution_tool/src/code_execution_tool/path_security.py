"""Path security: canonicalization, denied-path checks, symlink resolution."""

import glob
import os
from pathlib import Path

from code_execution_tool.models import SandboxPolicy

SUBSTRING_SEARCH_ROOTS: tuple[str, ...] = (
    "/Users/*",
    "/home/*",
    "/root",
    "/var/root",
    "/etc",
    "/private/etc",
    "/opt",
)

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

DEFAULT_DENIED_PATHS: tuple[str, ...] = (
    ".ssh",
    ".gnupg",
    ".aws",
    ".kube",
    ".docker",
    ".netrc",
    ".pgpass",
    ".config/gh",
    ".hermes/.env",
    ".env",
)


def substring_match(path: str, patterns: list[str]) -> bool:
    """Check if path contains any pattern as a path segment substring.

    A pattern matches when it appears in the normalized absolute path
    bounded by path separators (or string boundaries). For example,
    '.ssh' matches '/Users/alice/.ssh/id_rsa' but not '/tmp/nosshhere'.
    """
    normalized = os.path.normpath(os.path.expanduser(path))
    for pattern in patterns:
        token = os.path.normpath(pattern)
        if os.sep + token + os.sep in normalized:
            return True
        if normalized.endswith(os.sep + token):
            return True
        if normalized == token:
            return True
    return False


def merge_denied_paths(extra_denied_paths: list[str] | None = None) -> list[str]:
    """Return DEFAULT_DENIED_PATHS merged with extra_denied_paths (deduped)."""
    combined = list(DEFAULT_DENIED_PATHS)
    if extra_denied_paths:
        seen = set(combined)
        for p in extra_denied_paths:
            if p not in seen:
                combined.append(p)
                seen.add(p)
    return combined


def expand_read_pattern(pattern: str) -> list[str]:
    """Expand a deny_read_paths / allow_read_paths entry to absolute paths.

    - Absolute or ~-prefixed path: returned as a single normalized entry.
    - Substring token (e.g. '.ssh'): globbed against SUBSTRING_SEARCH_ROOTS.
    """
    if not pattern:
        return []
    expanded = os.path.expanduser(pattern)
    if os.path.isabs(expanded):
        return [os.path.normpath(expanded)]

    matches: list[str] = []
    seen: set[str] = set()
    for root in SUBSTRING_SEARCH_ROOTS:
        for hit in glob.glob(os.path.join(root, pattern)):
            normalized = os.path.normpath(hit)
            if normalized not in seen:
                seen.add(normalized)
                matches.append(normalized)
    return matches


def expand_read_patterns(patterns: list[str]) -> list[str]:
    """Expand a list of deny/allow read patterns, deduped in input order."""
    out: list[str] = []
    seen: set[str] = set()
    for pattern in patterns:
        for match in expand_read_pattern(pattern):
            if match not in seen:
                seen.add(match)
                out.append(match)
    return out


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
