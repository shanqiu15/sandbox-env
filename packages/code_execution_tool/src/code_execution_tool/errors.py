"""Error types for sandboxed code execution."""

from typing import Any

from cli_common import ToolException


class SandboxError(ToolException):
    """Base exception for sandbox errors."""

    def __init__(
        self,
        code: str,
        message: str,
        details: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(code=code, message=message, details=details)
