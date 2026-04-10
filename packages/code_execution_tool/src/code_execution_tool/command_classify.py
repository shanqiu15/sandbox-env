"""Command classification for agent auto-approval decisions."""

import os
import shlex
from enum import Enum


class CommandRisk(str, Enum):
    """Risk level for a shell command."""
    SAFE = "safe"
    SANDBOXED = "sandboxed"
    DANGEROUS = "dangerous"
    BLOCKED = "blocked"


# Read-only commands that can't cause harm
SAFE_EXECUTABLES: frozenset[str] = frozenset({
    "ls", "cat", "head", "tail", "wc", "sort", "uniq", "grep", "find",
    "echo", "printf", "date", "whoami", "pwd", "env", "which", "file",
    "diff", "tree", "du", "df", "uname", "id", "true", "false",
    "basename", "dirname", "realpath", "readlink", "stat", "test",
    "seq", "yes", "tee", "xargs", "tr", "cut", "paste", "comm",
    "md5sum", "sha256sum", "sha1sum", "base64",
})

# Tools that can modify files but are safe inside a sandbox
SANDBOXED_EXECUTABLES: frozenset[str] = frozenset({
    # Interpreters
    "python", "python3", "node", "ruby", "perl", "php", "lua",
    # Package managers
    "pip", "pip3", "npm", "npx", "yarn", "pnpm", "cargo", "go",
    "gem", "bundle", "composer",
    # Build tools
    "make", "cmake", "gcc", "g++", "clang", "clang++", "rustc",
    "javac", "mvn", "gradle",
    # Version control
    "git",
    # Data processing
    "sed", "awk", "jq", "yq", "curl", "wget", "tar", "zip", "unzip",
    "gzip", "gunzip", "bzip2",
    # Editors (non-interactive, for scripted use)
    "patch",
    # Linters and formatters
    "ruff", "black", "prettier", "eslint", "mypy", "pylint", "flake8",
    # Testing
    "pytest", "jest", "mocha",
})

# Destructive or privilege-escalating commands
BLOCKED_PATTERNS: list[str] = [
    "sudo", "su",
    "rm -rf /",
    "mkfs", "fdisk", "parted",
    "dd if=",
    ":(){ :|:& };:",
    "> /dev/sda",
    "chmod 777 /",
    "chown root",
    "shutdown", "reboot", "halt", "poweroff",
    "kill -9 1", "kill -9 -1",
]


def _extract_executable(command: str) -> str | None:
    """Extract the base executable name from a command string.

    Handles:
    - Simple commands: "ls -la" -> "ls"
    - Env prefix: "ENV=val python3 foo.py" -> "python3"
    - Path prefix: "/usr/bin/python3 foo.py" -> "python3"
    - Piped commands: classifies based on first command

    Returns None for empty or unparseable commands.
    """
    # Handle pipes: only classify the first command
    command = command.split("|")[0].strip()

    try:
        tokens = shlex.split(command)
    except ValueError:
        return None

    for token in tokens:
        if "=" in token:
            continue  # skip env var assignments
        return os.path.basename(token)
    return None


def classify_command(command: str) -> CommandRisk:
    """Classify a shell command by risk level."""
    # Check blocked patterns first (against full command string)
    for pattern in BLOCKED_PATTERNS:
        if pattern in command:
            return CommandRisk.BLOCKED

    executable = _extract_executable(command)
    if executable is None:
        return CommandRisk.DANGEROUS

    if executable in SAFE_EXECUTABLES:
        return CommandRisk.SAFE

    if executable in SANDBOXED_EXECUTABLES:
        return CommandRisk.SANDBOXED

    return CommandRisk.DANGEROUS
