"""Parse sandbox-permission denials from tier stderr / unified logs.

Each parser returns a list of denial dicts with stable keys:

    {
      "kind": "file-read" | "file-write" | "network" | "mount",
      "path": "<absolute path>",    # for file-*/mount
      "host": "<hostname[:port]>",  # for network
      "profile_field": "allow_read_paths" | "write_paths" | "allowed_domains",
      "note": "<human hint how to widen the profile>",
    }

The callers then combine the denials into a `suggested_profile_patch`
that would allow the attempted operations, and append each observation
to ``~/.local/state/code-exec/denials.jsonl`` for audit trailing.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

from code_execution_tool.models import SandboxType

DENIAL_LOG_PATH = Path.home() / ".local" / "state" / "code-exec" / "denials.jsonl"

_SEATBELT_FILE_RE = re.compile(
    r"deny(?:\(\d+\))?\s+(file-(?:read|write)[\w-]*)\s+(\S.*?)(?=$|\n)",
    re.MULTILINE,
)
_SEATBELT_NET_RE = re.compile(
    r"deny(?:\(\d+\))?\s+(network-(?:outbound|inbound)|system-socket)"
    r"[^\n]*?(?:remote|host|to)[\s=:]*([A-Za-z0-9_.:\-\[\]*/]+)",
    re.MULTILINE,
)

_BWRAP_PATH_RE = re.compile(
    r"(?:bwrap:\s*)?(?:Can't\s+[\w ]+\s+at\s+|cat:\s*|open\s+|stat\s+)?"
    r"(/[^\s:]+)\s*:\s*Permission denied",
)
_BWRAP_GENERIC_RE = re.compile(
    r"Permission denied.*?(/[^\s:'\"]+)",
)

_DOCKER_MOUNT_RE = re.compile(
    r"(?:mount|bind|mkdir|open)[^:]*:\s*(/[^\s:'\"]+)[^:]*:\s*permission denied",
    re.IGNORECASE,
)
_DOCKER_GENERIC_RE = re.compile(
    r"(/[^\s:'\"]+)[^:]*:\s*permission denied",
    re.IGNORECASE,
)


def _note_for_path(kind: str, path: str) -> str:
    if kind.startswith("file-read"):
        return f"add {path!r} to allow_read_paths to allow the read"
    if kind.startswith("file-write") or kind == "mount":
        return f"add {path!r} to write_paths to allow the write"
    return f"add {path!r} to the profile to allow access"


def _note_for_host(host: str) -> str:
    return f"add {host!r} to allowed_domains to allow the connection"


def _file_denial(kind: str, path: str) -> dict[str, Any]:
    profile_field = (
        "allow_read_paths" if kind.startswith("file-read") else "write_paths"
    )
    return {
        "kind": kind,
        "path": path,
        "profile_field": profile_field,
        "note": _note_for_path(kind, path),
    }


def _network_denial(host: str) -> dict[str, Any]:
    return {
        "kind": "network",
        "host": host,
        "profile_field": "allowed_domains",
        "note": _note_for_host(host),
    }


def _dedup(denials: list[dict[str, Any]]) -> list[dict[str, Any]]:
    seen: set[tuple[Any, ...]] = set()
    out: list[dict[str, Any]] = []
    for d in denials:
        key = (d.get("kind"), d.get("path"), d.get("host"))
        if key in seen:
            continue
        seen.add(key)
        out.append(d)
    return out


def fetch_seatbelt_unified_log(since_seconds: int = 30) -> str:
    """Best-effort read of macOS unified log for recent sandbox denials.

    Returns an empty string on any failure — denial parsing is advisory.
    """
    if sys.platform != "darwin":
        return ""
    try:
        result = subprocess.run(
            [
                "log",
                "show",
                "--last",
                f"{since_seconds}s",
                "--predicate",
                'subsystem == "com.apple.sandbox"',
                "--style",
                "compact",
            ],
            capture_output=True,
            text=True,
            timeout=3,
        )
    except (subprocess.SubprocessError, OSError, FileNotFoundError):
        return ""
    return result.stdout or ""


def parse_seatbelt(
    stderr: str,
    *,
    unified_log: str | None = None,
) -> list[dict[str, Any]]:
    """Extract Seatbelt denials from stderr + macOS unified log text.

    When ``unified_log`` is None, this function will attempt a best-effort
    fetch via ``log show`` (empty string on failure).
    """
    blob = stderr or ""
    if unified_log is None:
        unified_log = fetch_seatbelt_unified_log()
    if unified_log:
        blob = f"{blob}\n{unified_log}"

    denials: list[dict[str, Any]] = []
    for match in _SEATBELT_FILE_RE.finditer(blob):
        kind_raw = match.group(1)
        path = match.group(2).strip().strip("\"'")
        kind = "file-read" if kind_raw.startswith("file-read") else "file-write"
        if path:
            denials.append(_file_denial(kind, path))
    for match in _SEATBELT_NET_RE.finditer(blob):
        host = match.group(2).strip().strip("\"'")
        if host:
            denials.append(_network_denial(host))
    return _dedup(denials)


def parse_bwrap(stderr: str) -> list[dict[str, Any]]:
    """Extract bwrap denials (file/mount permission errors) from stderr."""
    blob = stderr or ""
    denials: list[dict[str, Any]] = []
    for match in _BWRAP_PATH_RE.finditer(blob):
        path = match.group(1).strip()
        if path:
            denials.append(_file_denial("file-read", path))
    if not denials:
        for match in _BWRAP_GENERIC_RE.finditer(blob):
            path = match.group(1).strip()
            if path:
                denials.append(_file_denial("file-read", path))
    return _dedup(denials)


def parse_docker(stderr: str, exit_code: int) -> list[dict[str, Any]]:
    """Extract Docker denials from stderr (typically on exit 125/126)."""
    blob = stderr or ""
    denials: list[dict[str, Any]] = []
    for match in _DOCKER_MOUNT_RE.finditer(blob):
        path = match.group(1).strip()
        if path:
            denials.append(_file_denial("mount", path))
    if exit_code in (125, 126) or denials:
        for match in _DOCKER_GENERIC_RE.finditer(blob):
            path = match.group(1).strip()
            if path:
                denials.append(_file_denial("file-read", path))
    return _dedup(denials)


def parse_denials(
    sandbox_type: SandboxType,
    stderr: str,
    exit_code: int,
    *,
    seatbelt_unified_log: str | None = None,
) -> list[dict[str, Any]]:
    """Dispatch to the per-tier parser for ``sandbox_type``."""
    if sandbox_type == SandboxType.SEATBELT:
        return parse_seatbelt(stderr, unified_log=seatbelt_unified_log)
    if sandbox_type == SandboxType.BWRAP:
        return parse_bwrap(stderr)
    if sandbox_type == SandboxType.DOCKER:
        return parse_docker(stderr, exit_code)
    return []


def build_suggested_patch(denials: list[dict[str, Any]]) -> dict[str, list[str]]:
    """Fold a list of denials into a ``ProfileFile``-shaped patch dict."""
    patch: dict[str, list[str]] = {}
    for denial in denials:
        field = denial.get("profile_field")
        if not field:
            continue
        value = denial.get("path") if "path" in denial else denial.get("host")
        if not value:
            continue
        bucket = patch.setdefault(field, [])
        if value not in bucket:
            bucket.append(value)
    return patch


def append_denial_log(
    denials: list[dict[str, Any]],
    *,
    sandbox_type: str,
    fatal: bool,
    log_path: Path | None = None,
) -> None:
    """Append each denial as a JSON line to the user-scope audit log."""
    if not denials:
        return
    if log_path is None:
        # Resolve at call time so tests can monkeypatch the module global.
        log_path = DENIAL_LOG_PATH
    try:
        log_path.parent.mkdir(parents=True, exist_ok=True)
    except OSError:
        return
    now = time.time()
    try:
        with log_path.open("a", encoding="utf-8") as handle:
            for denial in denials:
                entry = {
                    "ts": now,
                    "sandbox_type": sandbox_type,
                    "fatal": fatal,
                    **denial,
                }
                handle.write(json.dumps(entry, sort_keys=True) + "\n")
    except OSError:
        return


def log_observed_denials(
    denials: list[dict[str, Any]],
    *,
    stream: Any = None,
) -> None:
    """Print one ``code-exec: observed denial: ...`` line per denial."""
    if not denials:
        return
    out = stream if stream is not None else sys.stderr
    for denial in denials:
        target = denial.get("path") or denial.get("host") or ""
        kind = denial.get("kind", "unknown")
        print(f"code-exec: observed denial: {kind} {target}".rstrip(), file=out)
