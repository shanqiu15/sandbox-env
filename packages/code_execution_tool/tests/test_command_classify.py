"""Tests for command classification module."""

import pytest

from code_execution_tool.command_classify import (
    BLOCKED_PATTERNS,
    SAFE_EXECUTABLES,
    SANDBOXED_EXECUTABLES,
    CommandRisk,
    _extract_executable,
    classify_command,
)


class TestCommandRisk:
    """CommandRisk enum has expected values."""

    def test_safe(self):
        assert CommandRisk.SAFE == "safe"

    def test_sandboxed(self):
        assert CommandRisk.SANDBOXED == "sandboxed"

    def test_dangerous(self):
        assert CommandRisk.DANGEROUS == "dangerous"

    def test_blocked(self):
        assert CommandRisk.BLOCKED == "blocked"


class TestSafeExecutables:
    """SAFE_EXECUTABLES is a frozenset with expected entries."""

    def test_is_frozenset(self):
        assert isinstance(SAFE_EXECUTABLES, frozenset)

    @pytest.mark.parametrize("exe", [
        "ls", "cat", "head", "tail", "grep", "echo", "date", "pwd",
        "wc", "sort", "uniq", "find", "diff", "tree",
    ])
    def test_contains(self, exe):
        assert exe in SAFE_EXECUTABLES


class TestSandboxedExecutables:
    """SANDBOXED_EXECUTABLES is a frozenset with expected entries."""

    def test_is_frozenset(self):
        assert isinstance(SANDBOXED_EXECUTABLES, frozenset)

    @pytest.mark.parametrize("exe", [
        "python", "python3", "node", "pip", "npm", "git",
        "make", "gcc", "pytest", "sed", "awk", "curl",
    ])
    def test_contains(self, exe):
        assert exe in SANDBOXED_EXECUTABLES


class TestBlockedPatterns:
    """BLOCKED_PATTERNS contains expected destructive patterns."""

    def test_is_list(self):
        assert isinstance(BLOCKED_PATTERNS, list)

    @pytest.mark.parametrize("pattern", [
        "sudo", "rm -rf /", "mkfs", ":(){ :|:& };:",
    ])
    def test_contains(self, pattern):
        assert pattern in BLOCKED_PATTERNS


class TestExtractExecutable:
    """_extract_executable handles various command formats."""

    def test_simple_command(self):
        assert _extract_executable("ls -la") == "ls"

    def test_env_prefix(self):
        assert _extract_executable("ENV=val python3 foo.py") == "python3"

    def test_multiple_env_vars(self):
        assert _extract_executable("A=1 B=2 node app.js") == "node"

    def test_path_prefix(self):
        assert _extract_executable("/usr/bin/python3 foo.py") == "python3"

    def test_relative_path(self):
        assert _extract_executable("./script.sh") == "script.sh"

    def test_empty_string(self):
        assert _extract_executable("") is None

    def test_only_env_vars(self):
        assert _extract_executable("A=1 B=2") is None

    def test_piped_command(self):
        assert _extract_executable("cat file.txt | grep foo") == "cat"

    def test_quoted_args(self):
        assert _extract_executable('echo "hello world"') == "echo"


class TestClassifyCommand:
    """classify_command returns correct risk levels."""

    def test_safe_ls(self):
        assert classify_command("ls -la") == CommandRisk.SAFE

    def test_safe_cat(self):
        assert classify_command("cat file.txt") == CommandRisk.SAFE

    def test_safe_grep(self):
        assert classify_command("grep -r pattern .") == CommandRisk.SAFE

    def test_sandboxed_python3(self):
        assert classify_command("python3 script.py") == CommandRisk.SANDBOXED

    def test_sandboxed_node(self):
        assert classify_command("node app.js") == CommandRisk.SANDBOXED

    def test_sandboxed_git(self):
        assert classify_command("git status") == CommandRisk.SANDBOXED

    def test_sandboxed_pip(self):
        assert classify_command("pip install requests") == CommandRisk.SANDBOXED

    def test_blocked_sudo(self):
        assert classify_command("sudo rm -rf /") == CommandRisk.BLOCKED

    def test_blocked_fork_bomb(self):
        assert classify_command(":(){ :|:& };:") == CommandRisk.BLOCKED

    def test_blocked_mkfs(self):
        assert classify_command("mkfs.ext4 /dev/sda") == CommandRisk.BLOCKED

    def test_blocked_shutdown(self):
        assert classify_command("shutdown -h now") == CommandRisk.BLOCKED

    def test_dangerous_unknown(self):
        assert classify_command("some_random_tool --flag") == CommandRisk.DANGEROUS

    def test_dangerous_empty(self):
        assert classify_command("") == CommandRisk.DANGEROUS

    def test_env_prefix_sandboxed(self):
        assert classify_command("PYTHONPATH=. python3 test.py") == CommandRisk.SANDBOXED

    def test_full_path_safe(self):
        assert classify_command("/usr/bin/ls -la") == CommandRisk.SAFE

    def test_full_path_sandboxed(self):
        assert classify_command("/usr/bin/python3 foo.py") == CommandRisk.SANDBOXED

    def test_piped_classifies_first(self):
        assert classify_command("cat file | grep pattern") == CommandRisk.SAFE

    def test_blocked_dd(self):
        assert classify_command("dd if=/dev/zero of=/dev/sda") == CommandRisk.BLOCKED

    def test_blocked_chmod_777_root(self):
        assert classify_command("chmod 777 /") == CommandRisk.BLOCKED
