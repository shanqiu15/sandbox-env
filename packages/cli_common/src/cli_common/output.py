"""JSON output formatting helpers."""

import json
from typing import Any


def format_result(result: Any) -> str:
    """Format a successful result as JSON."""
    if hasattr(result, "model_dump"):
        payload = result.model_dump()
    else:
        payload = result
    return json.dumps({"ok": True, "result": payload}, default=str)


def format_error(exc: Exception) -> str:
    """Format an error as JSON."""
    if hasattr(exc, "code"):
        payload = {
            "code": exc.code,
            "message": exc.message,
            "details": getattr(exc, "details", {}),
        }
    else:
        payload = {"code": "INTERNAL_ERROR", "message": str(exc), "details": {}}
    return json.dumps({"ok": False, "error": payload})
