# Goal

# Sandbox Detailed Design -- code_execution_tool

OS-level process isolation for safe code execution by LLM agents.

**Design goal**: maximize automation (no permission prompts for safe ops) while keeping code execution safe. Support multiple isolation layers that can be mixed per use case.

---

## Table of Contents

1. [Prior Art Survey](#prior-art-survey)
2. [Architecture Overview](#architecture-overview)
3. [Tier 1: Process Limits](#tier-1-process-limits)
4. [Tier 2: OS Sandbox](#tier-2-os-sandbox)
5. [Tier 3: Docker Container](#tier-3-docker-container)
6. [Data Models](#data-models)
7. [Service Layer](#service-layer)
8. [CLI Interface](#cli-interface)
9. [Command Classification](#command-classification)
10. [Path Handling and Security](#path-handling-and-security)
11. [Error Taxonomy](#error-taxonomy)
12. [Configuration](#configuration)
13. [Package Layout](#package-layout)
14. [Module Specifications](#module-specifications)
15. [Testing Plan](#testing-plan)

---

## Prior Art Survey

### Hermes-agent
- `tools/code_execution_tool.py`: spawns Python scripts with resource limits (timeout=300s, stdout=50KB), RPC stubs for 7 tools via UDS or file transport
- `tools/environments/docker.py`: hardened containers -- `--cap-drop ALL`, `--cap-add DAC_OVERRIDE,CHOWN,FOWNER`, `--security-opt no-new-privileges`, `--pids-limit 256`, sized tmpfs for `/tmp` (512m), `/var/tmp` (256m), `/run` (64m)
- `tools/environments/docker.py` L217-340: resource limits (--cpus, --memory, --storage-opt), bind mounts, `--network=none` toggle

### Claude Code (`razakiau/claude-code`)
- `src/utils/sandbox/sandbox-adapter.ts`: wraps `@anthropic-ai/sandbox-runtime`, strategy pattern
- Lifecycle: `initialize()` → `wrapWithSandbox(command)` → `cleanupAfterCommand()` → `reset()`
- Settings file protection, bare-repo escape prevention, git worktree detection

### OpenAI Codex (`codex-rs/sandboxing/`)
- macOS Seatbelt: `(deny default)` + parameterized `(allow file-read* (subpath (param "READABLE_ROOT_0")))` via `-D` flags to `/usr/bin/sandbox-exec`
- Linux: bwrap (namespaces) → Landlock (fs ACL) → seccomp (syscall filter)
- `exec_policy.rs`: `is_known_safe_command()` for auto-approval, `AskForApproval` enum (Never, OnFailure, OnRequest, Granular)
- `policy_transforms.rs`: `merge_permission_profiles()` (union), `intersect_permission_profiles()` (least-privilege)

### Google nsjail
- Linux namespaces (8 types) + seccomp-bpf (Kafel DSL) + cgroups v1/v2
- Resource limits: wall-time, memory, CPU, FDs via rlimit

---

## Architecture Overview

### Three Sandbox Tiers

```
Tier 3: Docker Container    strongest, ~2s startup   untrusted code, CI, multi-user
Tier 2: OS Sandbox          strong, ~0ms startup     daily agent use (default)
Tier 1: Process Limits      basic, ~0ms startup      trusted code, fallback
```

### Selection and Fallback

```
User/agent requests a tier
        │
        ▼
┌─ Tier 3 requested? ──── Docker available? ──── yes → Tier 3 (docker)
│                                │
│                                no
│                                ▼
├─ Tier 2 requested? ──── macOS? ─────────────── yes → Tier 2 (seatbelt)
│   (or fallback)         │
│                         Linux + bwrap? ──────── yes → Tier 2 (bwrap)
│                                │
│                                no
│                                ▼
└──────────────────────────────────────────────── Tier 1 (process)
                                                   + warning if downgrade
```

Every tier includes Tier 1 limits (timeout, output cap) as a baseline. Tiers stack: Tier 2 = OS isolation + Tier 1 limits. Tier 3 = Docker + Tier 1 limits.

### Design Principles

1. **Sandbox is the permission system**: inside a sandbox, the agent auto-approves interpreters, package managers, compilers. The OS/Docker boundary is the safety net, not per-command prompts.
2. **Graceful degradation**: always runs, never blocks on missing dependencies. Falls back with a warning.
3. **Zero-delay default**: Tier 2 has no boot cost. Docker (Tier 3) only when explicitly requested or required.
4. **Stateless per invocation**: no persistent daemon, no long-lived container (Tier 3 uses `docker run --rm`). Each `code-exec run` is self-contained.

---

## Tier 1: Process Limits

**Module**: `tier1_process.py`

No OS-level isolation. Resource guardrails around `subprocess.run()`.

### What it enforces

| Control | Mechanism | Default |
|---------|-----------|---------|
| Timeout | `subprocess.run(timeout=N)` | 30s |
| Output cap | Truncate stdout/stderr post-capture | 50KB each |
| Working dir | `cwd=` parameter | workspace path |
| Process cleanup | `process.kill()` after `TimeoutExpired` | SIGKILL |

### Execution flow

```
1. Validate inputs (non-empty command, timeout > 0)
2. Create temp dir for scratch if needed
3. subprocess.run(command, shell=True, cwd=workspace,
                  capture_output=True, text=True, timeout=timeout)
4. On TimeoutExpired:
   a. proc.kill()
   b. proc.wait(timeout=5)  # reap zombie
   c. Collect partial stdout/stderr from exception
5. Truncate stdout/stderr if > max_output_bytes
6. Return SandboxResult
7. Cleanup temp dir
```

### What it does NOT do

- No filesystem isolation (process can read/write anything the user can)
- No network isolation
- No PID/IPC namespace isolation

### When to use

- Trusted code from the agent itself
- Quick one-liners (`ls`, `cat`, `echo`)
- When OS sandbox is unavailable and Docker is not installed

---

## Tier 2: OS Sandbox

**Modules**: `tier2_seatbelt.py` (macOS), `tier2_bwrap.py` (Linux)

Lightweight kernel-level enforcement. No boot delay. The sandbox wraps the command; the outer process applies Tier 1 limits on top.

### macOS: Seatbelt

Uses `/usr/bin/sandbox-exec` (ships with macOS, no install needed).

#### Policy generation

The policy is built from a base template plus dynamic path parameters. The base template is a string constant in `tier2_seatbelt.py` (not a separate file -- avoids package data issues).

```python
def build_seatbelt_policy(
    policy: SandboxPolicy,
    workspace: str,
    tmpdir: str,
) -> tuple[str, list[str]]:
    """Build .sbpl policy string and -D parameter list.

    Returns:
        (policy_string, ["-D", "WORKSPACE=/path", "-D", "TMPDIR=/tmp/xxx", ...])
    """
```

#### Base policy (string constant in tier2_seatbelt.py)

```scheme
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

;; --- Additional writable roots (injected per-invocation) ---
;; WRITABLE_ROOT_0 .. WRITABLE_ROOT_N appended dynamically

;; --- Additional readable roots (injected per-invocation) ---
;; READABLE_ROOT_0 .. READABLE_ROOT_N appended dynamically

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

;; --- Network (disabled by default, appended when allow_network=true) ---
;; (allow network-outbound)
;; (allow network-inbound)
;; (allow system-socket)
```

#### Dynamic policy injection

```python
# For each additional writable path:
policy_lines.append(f'(allow file-read* (subpath (param "WRITABLE_ROOT_{i}")))')
policy_lines.append(f'(allow file-write* (subpath (param "WRITABLE_ROOT_{i}")))')
params.extend(["-D", f"WRITABLE_ROOT_{i}={canonicalized_path}"])

# For each additional readable path:
policy_lines.append(f'(allow file-read* (subpath (param "READABLE_ROOT_{i}")))')
params.extend(["-D", f"READABLE_ROOT_{i}={canonicalized_path}"])

# When allow_network=True:
policy_lines.append("(allow network-outbound)")
policy_lines.append("(allow network-inbound)")
policy_lines.append("(allow system-socket)")
```

#### Command assembly

```python
def build_seatbelt_command(
    command: list[str],
    policy_str: str,
    params: list[str],
) -> list[str]:
    return [
        "/usr/bin/sandbox-exec",  # hard-coded, not from PATH
        "-p", policy_str,
        *params,
        "--",
        *command,
    ]
```

#### Key decisions

- **HOME is readable**: Python/pip/node/cargo all read config from `~`. Blocking home breaks too many dev tools. Home is read-only (not writable).
- **No write to home**: prevents the sandbox from modifying `~/.ssh`, `~/.bashrc`, etc.
- **System paths readable**: `/usr`, `/opt/homebrew`, `/System`, `/Library` are read-only. Required for interpreters, shared libs, certificates.
- **Network off by default**: must explicitly opt in.
- **Hard-coded sandbox-exec path**: prevents PATH injection attacks.

### Linux: Bubblewrap

Uses `bwrap` (bubblewrap). Must be installed separately (`apt install bubblewrap` or `dnf install bubblewrap`).

#### Availability check

```python
def check_bwrap() -> BwrapStatus:
    """Check if bwrap is available and functional.

    Returns BwrapStatus with:
      available: bool
      path: str | None          # absolute path to bwrap binary
      supports_unshare_net: bool
      error: str | None
    """
    path = shutil.which("bwrap")
    if not path:
        return BwrapStatus(available=False, error="bwrap not found in PATH")

    # Test namespace support (may fail in containers without CAP_SYS_ADMIN)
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
```

#### Command assembly

```python
def build_bwrap_command(
    command: list[str],
    policy: SandboxPolicy,
    workspace: str,
    tmpdir: str,
    bwrap_path: str,
    supports_unshare_net: bool,
) -> list[str]:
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

    # Additional readable paths (already covered by --ro-bind / /)
    # Only needed if we switch to a whitelist model later

    # Device and proc
    args.extend(["--dev", "/dev"])
    args.extend(["--proc", "/proc"])

    # Network isolation
    if not policy.allow_network and supports_unshare_net:
        args.append("--unshare-net")

    # Process management
    args.append("--die-with-parent")
    args.append("--new-session")

    # User command
    args.append("--")
    args.extend(command)

    return args
```

#### Key decisions

- **`--ro-bind / /`**: the entire host filesystem is visible read-only. This is intentionally permissive for reads -- it means Python, pip, node, cargo, system libs all work without whitelisting each path. Only writes are restricted.
- **Writable mounts**: only workspace, `/tmp`, and explicitly added `--writable-path` entries.
- **`--die-with-parent`**: if the parent process (our tool) dies, the sandboxed child dies too. Prevents orphaned processes.
- **`--new-session`**: new session ID prevents the child from sending signals to the parent's process group.
- **Network off by default**: `--unshare-net` creates a new empty network namespace.
- **No `--unshare-user` by default**: some container environments (Docker-in-Docker, rootless podman) don't support user namespaces. We only use `--unshare-net` and `--unshare-user` is optional based on the availability check.
- **No seccomp/Landlock**: keep it simple. Bwrap namespace + mount isolation is sufficient for our threat model. Seccomp adds complexity with marginal benefit for dev-tool sandboxing.

---

## Tier 3: Docker Container

**Module**: `tier3_docker.py`

Full container isolation. ~2s startup overhead.

### Docker availability check

```python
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
```

```python
DOCKER_SEARCH_PATHS = [
    "/usr/local/bin/docker",
    "/opt/homebrew/bin/docker",
    "/Applications/Docker.app/Contents/Resources/bin/docker",
]
```

### Command assembly

```python
def build_docker_command(
    command: list[str],
    policy: SandboxPolicy,
    workspace: str,
    docker_path: str,
) -> list[str]:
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
    if not policy.allow_network:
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

    # Image
    args.append(policy.docker_image)

    # Command
    args.extend(command)

    return args
```

### Security flags rationale

| Flag | Why |
|------|-----|
| `--cap-drop ALL` | Remove all Linux capabilities |
| `--cap-add DAC_OVERRIDE` | Root can write to bind-mounted dirs owned by host user |
| `--cap-add CHOWN, FOWNER` | Package managers (pip, npm, apt) need to set file ownership |
| `--security-opt no-new-privileges` | Block privilege escalation via setuid binaries |
| `--pids-limit 256` | Prevent fork bombs |
| `--memory 512m` | Prevent OOM on host |
| `--cpus 1.0` | Prevent CPU monopolization |
| `--tmpfs /tmp:size=512m` | Ephemeral temp with size limit |
| `--network=none` | No network by default |
| `--rm` | Auto-cleanup container on exit |

### Container lifecycle

```
1. build_docker_command() → list[str]
2. subprocess.run(args, capture_output=True, text=True, timeout=policy.timeout)
3. On TimeoutExpired: subprocess.run([docker_path, "kill", container_id])
4. Truncate output
5. Return SandboxResult
```

Note: `docker run --rm` handles cleanup. No persistent container state. No container ID tracking needed with `--rm` (Docker removes it on exit). For timeout, `subprocess.run` kills the `docker run` process, which triggers Docker to clean up the container.

### Image management

No image pull in the hot path. The tool assumes the image exists locally. If it doesn't, `docker run` pulls it (which is slow but happens once). The `check` subcommand reports whether the default image is available locally.

---

## Data Models

**Module**: `models.py`

```python
from enum import Enum
from pydantic import BaseModel, Field


class SandboxTier(str, Enum):
    """Isolation level for code execution."""
    PROCESS = "process"
    OS = "os"
    DOCKER = "docker"


class SandboxType(str, Enum):
    """Concrete sandbox implementation in use."""
    PROCESS = "process"
    SEATBELT = "seatbelt"
    BWRAP = "bwrap"
    DOCKER = "docker"


class SandboxPolicy(BaseModel):
    """Configuration for a sandboxed execution."""
    tier: SandboxTier = Field(default=SandboxTier.OS,
        description="Requested isolation tier")
    read_paths: list[str] = Field(default_factory=list,
        description="Additional readable paths beyond system defaults")
    write_paths: list[str] = Field(default_factory=list,
        description="Additional writable paths beyond workspace")
    allow_network: bool = Field(default=False,
        description="Allow outbound network access")
    timeout: int = Field(default=30, gt=0, le=600,
        description="Max execution time in seconds")
    max_output_bytes: int = Field(default=50_000, gt=0,
        description="Max bytes for stdout/stderr each")
    docker_image: str = Field(default="python:3.12-slim",
        description="Docker image (tier=docker only)")
    docker_memory: str = Field(default="512m",
        description="Docker memory limit")
    docker_cpus: float = Field(default=1.0, gt=0,
        description="Docker CPU limit")


class SandboxResult(BaseModel):
    """Result of a sandboxed code execution."""
    success: bool = Field(description="True if exit_code == 0 and no timeout")
    stdout: str = Field(description="Captured stdout (may be truncated)")
    stderr: str = Field(description="Captured stderr (may be truncated)")
    exit_code: int = Field(description="Process exit code (-1 if killed)")
    timed_out: bool = Field(default=False, description="Whether execution timed out")
    truncated: bool = Field(default=False, description="Whether output was truncated")
    sandbox_type: SandboxType = Field(description="Concrete sandbox used")


class SandboxAvailability(BaseModel):
    """Result of sandbox availability check."""
    platform: str = Field(description="OS platform (darwin, linux, etc.)")
    available_tiers: list[SandboxTier] = Field(
        description="Tiers available on this system")
    default_tier: SandboxTier = Field(
        description="Tier that would be used by default")
    sandbox_types: dict[str, bool] = Field(
        description="Map of sandbox type to availability")
    details: dict[str, str] = Field(default_factory=dict,
        description="Per-type status messages (errors, versions)")


class BwrapStatus(BaseModel):
    """Bubblewrap availability status."""
    available: bool
    path: str | None = None
    supports_unshare_net: bool = False
    error: str | None = None


class DockerStatus(BaseModel):
    """Docker availability status."""
    available: bool
    path: str | None = None
    version: str | None = None
    error: str | None = None
```

---

## Service Layer

**Module**: `service.py`

### Core functions

```python
def select_sandbox(
    requested: SandboxTier,
    workspace: str,
) -> tuple[SandboxTier, SandboxType]:
    """Select the best available sandbox, falling back gracefully.

    Args:
        requested: The tier the caller wants.
        workspace: Absolute path to the working directory.

    Returns:
        (effective_tier, sandbox_type). If the requested tier is unavailable,
        falls back to a lower tier and logs a warning to stderr.
    """


def execute_sandboxed(
    command: list[str],
    policy: SandboxPolicy,
    workspace: str,
) -> SandboxResult:
    """Execute a command inside a sandbox.

    This is the single entry point for all sandboxed execution. It:
    1. Selects the sandbox backend via select_sandbox()
    2. Resolves and validates all paths in the policy
    3. Creates a temp directory for scratch space
    4. Delegates to the tier-specific backend
    5. Applies Tier 1 limits (timeout, output cap) regardless of tier
    6. Cleans up temp directory
    7. Returns SandboxResult

    Args:
        command: The command to execute, e.g. ["python3", "script.py"]
        policy: Sandbox configuration.
        workspace: Absolute path to the working directory.

    Returns:
        SandboxResult with captured output and metadata.
    """


def check_availability() -> SandboxAvailability:
    """Probe the system for available sandbox backends.

    Checks:
    - Platform (darwin, linux, etc.)
    - Seatbelt (macOS: always available via /usr/bin/sandbox-exec)
    - Bubblewrap (Linux: check binary + namespace support)
    - Docker (check CLI + daemon)

    Returns:
        SandboxAvailability with all details.
    """
```

### Execution flow (execute_sandboxed)

```
execute_sandboxed(command, policy, workspace)
│
├── 1. select_sandbox(policy.tier, workspace)
│       → (effective_tier, sandbox_type)
│
├── 2. Validate paths
│       ├── workspace must exist and be a directory
│       ├── Canonicalize all read_paths and write_paths (os.path.realpath)
│       ├── Reject paths that don't exist (for read_paths)
│       └── Create write_paths dirs if they don't exist
│
├── 3. Create temp directory (tempfile.mkdtemp(prefix="sandbox-"))
│
├── 4. Build command
│       ├── PROCESS → raw command (no wrapping)
│       ├── SEATBELT → build_seatbelt_command(command, policy, workspace, tmpdir)
│       ├── BWRAP → build_bwrap_command(command, policy, workspace, tmpdir, ...)
│       └── DOCKER → build_docker_command(command, policy, workspace, ...)
│
├── 5. Execute with Tier 1 limits
│       ├── subprocess.run(wrapped_cmd, capture_output=True, text=True,
│       │                  timeout=policy.timeout, cwd=workspace)
│       ├── On TimeoutExpired:
│       │     ├── proc.kill()
│       │     ├── proc.wait(timeout=5)
│       │     └── Set timed_out=True
│       └── Truncate stdout/stderr to max_output_bytes
│
├── 6. Cleanup temp directory (shutil.rmtree, ignore_errors=True)
│
└── 7. Return SandboxResult(
            success=(exit_code == 0 and not timed_out),
            stdout=truncated_stdout,
            stderr=truncated_stderr,
            exit_code=exit_code,
            timed_out=timed_out,
            truncated=was_truncated,
            sandbox_type=sandbox_type,
        )
```

### Output truncation

```python
def _truncate(text: str, max_bytes: int) -> tuple[str, bool]:
    """Truncate text to max_bytes with a tail indicator.

    Keeps the first 80% and last 20% of allowed bytes with a
    "[...truncated N bytes...]" marker in between. This preserves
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
```

---

## CLI Interface

**Module**: `cli.py`

```python
app = typer.Typer(add_completion=False)


@app.command("run")
def run_cli(
    file: Annotated[str | None, typer.Option(
        help="Script file to execute. Reads from stdin if omitted."
    )] = None,
    command: Annotated[str | None, typer.Option(
        help="Shell command to execute directly (alternative to --file)."
    )] = None,
    language: Annotated[str, typer.Option(
        help="Language for stdin/file code: python or bash."
    )] = "python",
    tier: Annotated[str, typer.Option(
        help="Sandbox tier: process, os, or docker."
    )] = "os",
    timeout: Annotated[int, typer.Option(
        help="Max execution time in seconds."
    )] = 30,
    allow_network: Annotated[bool, typer.Option(
        help="Allow outbound network access."
    )] = False,
    writable_path: Annotated[list[str] | None, typer.Option(
        help="Additional writable path (repeatable)."
    )] = None,
    readable_path: Annotated[list[str] | None, typer.Option(
        help="Additional readable path (repeatable)."
    )] = None,
    workspace: Annotated[str, typer.Option(
        help="Working directory for execution."
    )] = ".",
    image: Annotated[str, typer.Option(
        help="Docker image (tier=docker only)."
    )] = "python:3.12-slim",
    memory: Annotated[str, typer.Option(
        help="Docker memory limit."
    )] = "512m",
    cpus: Annotated[float, typer.Option(
        help="Docker CPU limit."
    )] = 1.0,
    max_output: Annotated[int, typer.Option(
        help="Max output bytes per stream."
    )] = 50_000,
) -> None:
    """Execute code in a sandbox."""


@app.command("check")
def check_cli() -> None:
    """Check sandbox availability on this system."""
```

### Input modes

Three ways to provide code:

1. **`--file script.py`**: reads the file, executes with the appropriate interpreter
2. **`--command "echo hello"`**: executes the string as a shell command
3. **stdin** (default when neither `--file` nor `--command`): reads stdin, writes to a temp file, executes

The CLI resolves these to a `command: list[str]`:

```python
if file:
    interpreter = {"python": "python3", "bash": "bash"}[language]
    cmd = [interpreter, os.path.realpath(file)]
elif command:
    cmd = ["bash", "-c", command]
else:
    code = sys.stdin.read()
    tmp = write_temp_script(code, language)  # writes to sandbox tmpdir
    interpreter = {"python": "python3", "bash": "bash"}[language]
    cmd = [interpreter, tmp]
```

### Output format

Follows `cli_common` conventions:

```json
{
  "ok": true,
  "result": {
    "success": true,
    "stdout": "hello\n",
    "stderr": "",
    "exit_code": 0,
    "timed_out": false,
    "truncated": false,
    "sandbox_type": "seatbelt"
  }
}
```

```json
{
  "ok": true,
  "result": {
    "success": false,
    "stdout": "",
    "stderr": "Traceback ...\nNameError: name 'x' is not defined\n",
    "exit_code": 1,
    "timed_out": false,
    "truncated": false,
    "sandbox_type": "bwrap"
  }
}
```

Note: a script that fails (exit_code != 0) is still `"ok": true` at the tool level -- the tool successfully executed the script, the script itself failed. `"ok": false` is reserved for tool-level errors (sandbox unavailable, invalid input, etc.).

---

## Command Classification

**Module**: `command_classify.py`

Classifies shell commands for auto-approval decisions. This module is a utility consumed by agent frameworks, not by the sandbox itself. The sandbox doesn't gate based on classification -- it enforces isolation regardless. Classification helps agents decide whether to run without user confirmation.

```python
from enum import Enum


class CommandRisk(str, Enum):
    SAFE = "safe"              # Auto-approve, no sandbox needed
    SANDBOXED = "sandboxed"    # Auto-approve inside sandbox
    DANGEROUS = "dangerous"    # Needs explicit user approval
    BLOCKED = "blocked"        # Never allow


def classify_command(command: str) -> CommandRisk:
    """Classify a shell command by risk level.

    Extracts the base executable name from the command and checks
    against known-safe, sandboxed-auto-approve, and blocked lists.

    Args:
        command: Shell command string.

    Returns:
        CommandRisk classification.
    """
```

### Classification lists

```python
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
    ":(){ :|:& };:",     # fork bomb
    "> /dev/sda",
    "chmod 777 /",
    "chown root",
    "shutdown", "reboot", "halt", "poweroff",
    "kill -9 1", "kill -9 -1",
]
```

### Executable extraction

```python
def _extract_executable(command: str) -> str | None:
    """Extract the base executable name from a command string.

    Handles:
    - Simple commands: "ls -la" → "ls"
    - Env prefix: "ENV=val python3 foo.py" → "python3"
    - Path prefix: "/usr/bin/python3 foo.py" → "python3"
    - Piped commands: classifies based on first command

    Returns None for empty or unparseable commands.
    """
    import shlex
    try:
        tokens = shlex.split(command)
    except ValueError:
        return None

    for token in tokens:
        if "=" in token:
            continue  # skip env var assignments
        return os.path.basename(token)
    return None
```

---

## Path Handling and Security

### Path resolution

All paths in `SandboxPolicy` are resolved before use:

```python
def resolve_policy_paths(policy: SandboxPolicy, workspace: str) -> SandboxPolicy:
    """Canonicalize all paths in the policy.

    - Expands ~ to home directory
    - Resolves symlinks via os.path.realpath()
    - Converts relative paths to absolute (relative to workspace)
    - Deduplicates
    - Validates read_paths exist (warns if not)
    - Creates write_paths dirs if they don't exist
    """
```

### Blocked write targets

Even inside the sandbox, these paths are never added to `write_paths`:

```python
WRITE_DENIED_PATHS: frozenset[str] = frozenset({
    os.path.expanduser("~/.ssh/authorized_keys"),
    os.path.expanduser("~/.ssh/id_rsa"),
    os.path.expanduser("~/.ssh/id_ed25519"),
    os.path.expanduser("~/.ssh/config"),
    os.path.expanduser("~/.bashrc"),
    os.path.expanduser("~/.zshrc"),
    os.path.expanduser("~/.profile"),
    os.path.expanduser("~/.netrc"),
    os.path.expanduser("~/.pgpass"),
    "/etc/passwd",
    "/etc/shadow",
    "/etc/sudoers",
})

WRITE_DENIED_PREFIXES: list[str] = [
    os.path.expanduser("~/.ssh") + os.sep,
    os.path.expanduser("~/.gnupg") + os.sep,
    os.path.expanduser("~/.aws") + os.sep,
    os.path.expanduser("~/.kube") + os.sep,
    os.path.expanduser("~/.docker") + os.sep,
    "/etc/sudoers.d" + os.sep,
]
```

```python
def validate_write_path(path: str) -> str | None:
    """Returns error message if the path is denied, None if allowed."""
    resolved = os.path.realpath(os.path.expanduser(path))
    if resolved in WRITE_DENIED_PATHS:
        return f"Write denied: {path} is a protected file"
    for prefix in WRITE_DENIED_PREFIXES:
        if resolved.startswith(prefix):
            return f"Write denied: {path} is under a protected directory"
    return None
```

### Symlink handling

All paths are resolved via `os.path.realpath()` before being passed to the sandbox. This prevents symlink-based escapes where a symlink inside the workspace points to a sensitive path outside it.

---

## Error Taxonomy

**Module**: `errors.py`

```python
class SandboxError(ToolException):
    """Base exception for sandbox errors."""
    def __init__(self, code: str, message: str,
                 details: dict[str, Any] | None = None) -> None:
        super().__init__(code=code, message=message, details=details)
```

| Error Code | When | Example |
|------------|------|---------|
| `INVALID_INPUT` | Bad CLI arguments | Empty command, invalid tier name |
| `SANDBOX_UNAVAILABLE` | Requested tier not available | Docker not installed, bwrap missing |
| `WRITE_DENIED` | Write path is protected | `--writable-path ~/.ssh` |
| `PATH_NOT_FOUND` | Read path doesn't exist | `--readable-path /nonexistent` |
| `WORKSPACE_NOT_FOUND` | Workspace dir doesn't exist | `--workspace /bad/path` |
| `TIMEOUT` | Execution exceeded time limit | 30s default |
| `DOCKER_ERROR` | Docker-specific failure | Image pull failed, daemon not responding |
| `SANDBOX_VIOLATION` | Sandbox blocked an operation | Write outside workspace (from stderr) |
| `INTERNAL_ERROR` | Unexpected failure | Subprocess crash, policy generation bug |

---

## Configuration

All configuration via environment variables and CLI flags. No config files.

| Env Var | Purpose | Default |
|---------|---------|---------|
| `SANDBOX_DEFAULT_TIER` | Override default tier | `os` |
| `SANDBOX_TIMEOUT` | Override default timeout | `30` |
| `SANDBOX_MAX_OUTPUT` | Override max output bytes | `50000` |
| `SANDBOX_ALLOW_NETWORK` | Default network policy | `false` |
| `SANDBOX_DOCKER_IMAGE` | Default Docker image | `python:3.12-slim` |
| `SANDBOX_DOCKER_MEMORY` | Default Docker memory limit | `512m` |
| `SANDBOX_DOCKER_CPUS` | Default Docker CPU limit | `1.0` |
| `SANDBOX_WORKSPACE` | Default workspace directory | `.` (cwd) |

CLI flags override env vars. Env vars override built-in defaults.

```python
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
```

---

## Package Layout

```
packages/
  code_execution_tool/
    pyproject.toml
    src/code_execution_tool/
      __init__.py
      cli.py                 # typer CLI: run, check
      service.py             # execute_sandboxed(), select_sandbox(), check_availability()
      models.py              # SandboxTier, SandboxType, SandboxPolicy, SandboxResult, etc.
      errors.py              # SandboxError
      tier1_process.py       # run_process() -- subprocess with limits
      tier2_seatbelt.py      # build_seatbelt_policy(), build_seatbelt_command()
      tier2_bwrap.py         # check_bwrap(), build_bwrap_command()
      tier3_docker.py        # check_docker(), build_docker_command()
      command_classify.py    # classify_command(), CommandRisk
      path_security.py       # resolve_policy_paths(), validate_write_path()
    tests/
      __init__.py
      test_cli.py            # CLI smoke tests
      test_service.py        # service layer unit tests
      test_models.py         # model validation tests
      test_tier1.py          # process-only execution tests
      test_tier2_seatbelt.py # macOS-only (pytest.mark.skipif)
      test_tier2_bwrap.py    # Linux-only (pytest.mark.skipif)
      test_tier3_docker.py   # requires Docker (pytest.mark.skipif)
      test_command_classify.py
      test_path_security.py
      test_e2e.py            # cross-platform integration tests
```

### pyproject.toml

```toml
[project]
name = "code-execution-tool"
version = "0.1.0"
description = "Sandboxed code execution CLI tool with tiered isolation"
requires-python = ">=3.12"
dependencies = [
    "cli-common",
    "pydantic>=2.0",
    "typer>=0.9",
]

[project.scripts]
code-exec = "code_execution_tool.cli:app"

[tool.uv.sources]
cli-common = { workspace = true }

[build-system]
requires = ["hatchling"]
build-backend = "hatchling.build"

[tool.hatch.build.targets.wheel]
packages = ["src/code_execution_tool"]
```

No external dependencies beyond the standard stack. `bwrap` and `docker` are runtime tools detected via `shutil.which()`, not Python packages.

---

## Module Specifications

### `tier1_process.py`

```python
def run_process(
    command: list[str],
    workspace: str,
    timeout: int,
    max_output_bytes: int,
) -> SandboxResult:
    """Execute command as a plain subprocess with resource limits.

    No OS-level isolation. Applies timeout and output truncation only.

    The command is NOT run through shell=True. The caller must provide
    a fully resolved command list (e.g. ["python3", "/tmp/script.py"]).
    """
```

### `tier2_seatbelt.py`

```python
SEATBELT_EXECUTABLE: str = "/usr/bin/sandbox-exec"

SEATBELT_BASE_POLICY: str = """..."""  # full policy as string constant

def build_seatbelt_policy(
    policy: SandboxPolicy,
    workspace: str,
    tmpdir: str,
) -> tuple[str, list[str]]:
    """Build seatbelt .sbpl policy and -D parameter list.

    Returns (policy_string, param_list) where param_list is
    ["-D", "WORKSPACE=/path", "-D", "TMPDIR=/tmp/xxx", ...].
    """

def build_seatbelt_command(
    command: list[str],
    policy_str: str,
    params: list[str],
) -> list[str]:
    """Assemble the full sandbox-exec command.

    Returns ["/usr/bin/sandbox-exec", "-p", policy, "-D", ..., "--", *command].
    """
```

### `tier2_bwrap.py`

```python
def check_bwrap() -> BwrapStatus:
    """Probe bwrap availability and namespace support."""

def build_bwrap_command(
    command: list[str],
    policy: SandboxPolicy,
    workspace: str,
    tmpdir: str,
    bwrap_path: str,
    supports_unshare_net: bool,
) -> list[str]:
    """Assemble the full bwrap command with mount bindings."""
```

### `tier3_docker.py`

```python
DOCKER_SEARCH_PATHS: list[str] = [...]

def check_docker() -> DockerStatus:
    """Check Docker CLI and daemon availability."""

def build_docker_command(
    command: list[str],
    policy: SandboxPolicy,
    workspace: str,
    docker_path: str,
) -> list[str]:
    """Assemble the full docker run command."""
```

### `command_classify.py`

```python
SAFE_EXECUTABLES: frozenset[str] = frozenset({...})
SANDBOXED_EXECUTABLES: frozenset[str] = frozenset({...})
BLOCKED_PATTERNS: list[str] = [...]

def classify_command(command: str) -> CommandRisk:
    """Classify a shell command by risk level."""
```

### `path_security.py`

```python
WRITE_DENIED_PATHS: frozenset[str] = frozenset({...})
WRITE_DENIED_PREFIXES: list[str] = [...]

def resolve_policy_paths(policy: SandboxPolicy, workspace: str) -> SandboxPolicy:
    """Canonicalize and validate all paths."""

def validate_write_path(path: str) -> str | None:
    """Returns error message if denied, None if allowed."""
```

---

## Testing Plan

### Unit tests (no sandbox needed)

| Test file | What it covers |
|-----------|---------------|
| `test_models.py` | SandboxPolicy validation: timeout bounds, tier enum, path lists |
| `test_command_classify.py` | Classification of safe/sandboxed/dangerous/blocked commands, executable extraction from complex command strings |
| `test_path_security.py` | Write deny list, symlink resolution, path canonicalization, relative path handling |

### Tier 1 tests (all platforms)

| Test | Assert |
|------|--------|
| Run `print("hello")` | stdout="hello\n", exit_code=0, success=True |
| Run `sys.exit(1)` | exit_code=1, success=False |
| Run infinite loop | timed_out=True after timeout |
| Run script printing 100KB | truncated=True, output <= max_output_bytes |
| Empty command | SandboxError with code=INVALID_INPUT |
| Nonexistent workspace | SandboxError with code=WORKSPACE_NOT_FOUND |

### Tier 2 tests (platform-specific, skipif)

**macOS (seatbelt)**:

| Test | Assert |
|------|--------|
| `build_seatbelt_policy()` with defaults | Valid .sbpl string, contains `(deny default)`, workspace param |
| `build_seatbelt_policy()` with extra paths | WRITABLE_ROOT_0, READABLE_ROOT_0 in params |
| `build_seatbelt_policy()` with network | Contains `(allow network-outbound)` |
| Execute: write to workspace | Succeeds |
| Execute: write to `/tmp/outside` | Sandbox violation (stderr contains "deny") |
| Execute: write to home dir | Sandbox violation |
| Execute: read `/usr/lib/` file | Succeeds |
| Execute: network access (disabled) | Connection error |
| Execute: network access (enabled) | Succeeds (e.g., `curl -s http://example.com`) |
| Denied write path in policy | SandboxError with code=WRITE_DENIED |

**Linux (bwrap)**:

| Test | Assert |
|------|--------|
| `check_bwrap()` on system with bwrap | available=True, path set |
| `check_bwrap()` with mocked missing binary | available=False |
| `build_bwrap_command()` with defaults | Contains `--ro-bind / /`, workspace bind, `--unshare-net` |
| `build_bwrap_command()` without net support | No `--unshare-net` flag |
| `build_bwrap_command()` with network allowed | No `--unshare-net` flag |
| Execute: write to workspace | Succeeds |
| Execute: write to `/etc/` | Permission denied (read-only bind) |
| Execute: network access (disabled) | Network unreachable |
| Execute: `--writable-path /tmp/extra` | Write to /tmp/extra succeeds |

### Tier 3 tests (requires Docker, skipif)

| Test | Assert |
|------|--------|
| `check_docker()` with running daemon | available=True, version set |
| `check_docker()` without Docker | available=False |
| `build_docker_command()` with defaults | Contains `--cap-drop ALL`, `--network=none`, `--rm` |
| Execute: `print("hello")` | stdout="hello\n", sandbox_type="docker" |
| Execute: write to /workspace | File visible via bind mount on host |
| Execute: network access (disabled) | Network unreachable inside container |
| Execute: network access (enabled) | Succeeds |
| Execute: memory exceed (allocate > 512m) | Process killed, exit_code != 0 |
| Execute: custom image (`node:20-slim`) | Node.js script runs correctly |
| Container cleanup | No containers left after execution (`docker ps -a`) |

### Integration / E2E tests

| Test | Assert |
|------|--------|
| CLI `code-exec check` | Valid JSON, platform correct, at least process tier available |
| CLI `code-exec run --file script.py` | JSON output with ok=true, result.stdout present |
| CLI `code-exec run` with stdin | Reads from stdin, executes, returns result |
| CLI `code-exec run --command "echo hi"` | stdout="hi\n" |
| CLI `code-exec run --tier docker` when no Docker | Falls back to OS tier, stderr warning |
| CLI invalid tier name | ok=false, error.code=INVALID_INPUT |
| Fallback chain: mock all sandboxes unavailable | Falls to process, stderr warning |

### Test markers

```python
import sys
import shutil
import pytest

is_macos = sys.platform == "darwin"
is_linux = sys.platform == "linux"
has_bwrap = shutil.which("bwrap") is not None
has_docker = shutil.which("docker") is not None

skip_not_macos = pytest.mark.skipif(not is_macos, reason="macOS only")
skip_not_linux = pytest.mark.skipif(not is_linux, reason="Linux only")
skip_no_bwrap = pytest.mark.skipif(not has_bwrap, reason="bwrap not installed")
skip_no_docker = pytest.mark.skipif(not has_docker, reason="Docker not available")
```
