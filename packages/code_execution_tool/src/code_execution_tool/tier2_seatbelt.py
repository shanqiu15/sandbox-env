"""Tier 2 macOS Seatbelt backend — sandbox-exec with parameterized policy."""

import os

from code_execution_tool.models import SandboxPolicy
from code_execution_tool.path_security import expand_read_pattern

SEATBELT_EXECUTABLE: str = "/usr/bin/sandbox-exec"

SEATBELT_BASE_POLICY: str = """\
(version 1)
(deny default)

;; --- Process ---
(allow process-exec)
(allow process-fork)
(allow signal (target same-sandbox))
(allow process-info* (target same-sandbox))

;; --- Dev nodes ---
(allow file-write-data (literal "/dev/null"))
(allow file-read* file-write* (literal "/dev/ptmx"))
(allow file-read* file-write* (regex #"/dev/ttys[0-9]+"))
(allow file-ioctl (regex #"/dev/ttys[0-9]+"))
(allow pseudo-tty)

;; --- Root-level symlinks (macOS: /etc->/private/etc, /var->/private/var, /tmp->/private/tmp) ---
(allow file-read* (literal "/"))
(allow file-read* (literal "/etc"))
(allow file-read* (literal "/var"))
(allow file-read* (literal "/tmp"))

;; --- System reads (always allowed) ---
(allow file-read* (subpath "/usr/lib"))
(allow file-read* (subpath "/usr/bin"))
(allow file-read* (subpath "/usr/local"))
(allow file-read* (subpath "/usr/share"))
(allow file-read* (subpath "/opt/homebrew"))
(allow file-read* (subpath "/System"))
(allow file-read* (subpath "/Library"))
(allow file-read* (subpath "/private/etc"))
(allow file-read* (subpath "/bin"))
(allow file-read* (subpath "/sbin"))
(allow file-read* (literal "/dev/urandom"))
(allow file-read* (literal "/dev/random"))
(allow file-read-data (literal "/dev/null"))

;; --- User home reads (Python, Node, Rust toolchains) ---
(allow file-read* (subpath (param "HOME")))

;; --- Workspace (read + write) ---
(allow file-read* (subpath (param "WORKSPACE")))
(allow file-write* (subpath (param "WORKSPACE")))

;; --- Temp (read + write) ---
(allow file-read* (subpath (param "TMPDIR")))
(allow file-write* (subpath (param "TMPDIR")))
(allow file-read* (subpath "/private/tmp"))
(allow file-write* (subpath "/private/tmp"))

;; --- Sysctl ---
(allow sysctl-read)

;; --- IPC (Python multiprocessing, NumPy/OpenMP) ---
(allow ipc-posix-sem)
(allow ipc-posix-shm-read-data ipc-posix-shm-write-create ipc-posix-shm-write-unlink)

;; --- Mach services (DNS, user prefs) ---
(allow mach-lookup (global-name "com.apple.system.opendirectoryd.libinfo"))
(allow mach-lookup (global-name "com.apple.cfprefsd.agent"))
(allow mach-lookup (global-name "com.apple.cfprefsd.daemon"))
(allow mach-lookup (global-name "com.apple.SecurityServer"))
(allow mach-lookup (global-name "com.apple.TrustEvaluationAgent"))

;; --- User preferences (Python/pip config) ---
(allow user-preference-read)

;; --- IOKit ---
(allow iokit-open (iokit-user-client-class "RootDomainUserClient"))
"""


def build_seatbelt_policy(
    policy: SandboxPolicy,
    workspace: str,
    tmpdir: str,
) -> tuple[str, list[str]]:
    """Build .sbpl policy string and -D parameter list.

    Returns:
        (policy_string, ["-D", "WORKSPACE=/path", "-D", "TMPDIR=/tmp/xxx", ...])
    """
    params: list[str] = [
        "-D", f"WORKSPACE={workspace}",
        "-D", f"TMPDIR={tmpdir}",
        "-D", f"HOME={__import__('os').path.expanduser('~')}",
    ]

    deny_read_lines: list[str] = []
    for pattern in policy.deny_read_paths:
        for match in expand_read_pattern(pattern):
            deny_read_lines.append(f'(deny file-read* (subpath "{match}"))')
        if not os.path.isabs(os.path.expanduser(pattern)):
            escaped = pattern.replace("\\", "\\\\").replace('"', '\\"').replace(".", "\\.")
            deny_read_lines.append(
                f'(deny file-read* (regex #".*/{escaped}(/.*)?$"))'
            )

    allow_read_lines: list[str] = []
    for pattern in policy.allow_read_paths:
        for match in expand_read_pattern(pattern):
            allow_read_lines.append(f'(allow file-read* (subpath "{match}"))')

    policy_lines: list[str] = []

    # Additional writable paths
    for i, path in enumerate(policy.write_paths):
        policy_lines.append(f'(allow file-read* (subpath (param "WRITABLE_ROOT_{i}")))')
        policy_lines.append(f'(allow file-write* (subpath (param "WRITABLE_ROOT_{i}")))')
        params.extend(["-D", f"WRITABLE_ROOT_{i}={path}"])

    # Additional readable paths
    for i, path in enumerate(policy.read_paths):
        policy_lines.append(f'(allow file-read* (subpath (param "READABLE_ROOT_{i}")))')
        params.extend(["-D", f"READABLE_ROOT_{i}={path}"])

    # Network
    if policy.allow_network:
        if policy.allowed_domains:
            # Domain filtering: only allow reaching the localhost proxy.
            policy_lines.append(
                '(allow network-outbound (remote ip "localhost:*"))'
            )
            policy_lines.append(
                '(allow network-outbound (remote unix-socket))'
            )
            policy_lines.append("(allow system-socket)")
        else:
            policy_lines.append("(allow network-outbound)")
            policy_lines.append("(allow network-inbound)")
            policy_lines.append("(allow system-socket)")

    policy_str = SEATBELT_BASE_POLICY

    if policy_lines:
        policy_str += "\n" + "\n".join(policy_lines) + "\n"

    # Deny-read and allow-read rules are appended AT THE END so they win
    # under sandbox-exec's last-match semantics — any broader HOME/workspace
    # allow earlier in the policy is overridden by these tail rules. The
    # allow_read_paths block comes AFTER deny_read_paths so an explicit
    # re-allow beats a deny for the same subtree.
    tail_rules: list[str] = deny_read_lines + allow_read_lines
    if tail_rules:
        policy_str += "\n" + "\n".join(tail_rules) + "\n"

    return policy_str, params


def build_seatbelt_command(
    command: list[str],
    policy_str: str,
    params: list[str],
) -> list[str]:
    """Assemble the full sandbox-exec command.

    Returns ["/usr/bin/sandbox-exec", "-p", policy, "-D", ..., "--", *command].
    """
    return [
        SEATBELT_EXECUTABLE,
        "-p", policy_str,
        *params,
        "--",
        *command,
    ]
