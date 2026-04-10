"""cli-common: Shared utilities for CLI tools."""

from cli_common.exceptions import ToolException
from cli_common.output import format_error, format_result

__all__ = ["ToolException", "format_error", "format_result"]
