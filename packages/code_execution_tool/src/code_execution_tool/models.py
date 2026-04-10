"""Data models for sandboxed code execution."""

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
