"""Base exception types for CLI tools."""

from typing import Any


class ToolException(Exception):
    """Base exception for tool errors with structured error info."""

    def __init__(
        self,
        code: str,
        message: str,
        details: dict[str, Any] | None = None,
    ) -> None:
        self.code = code
        self.message = message
        self.details = details or {}
        super().__init__(message)
