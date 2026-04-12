"""Profile loader with merge semantics across project/user/bundled scopes."""

from __future__ import annotations

import json
import shutil
import sys
from importlib import resources
from pathlib import Path
from typing import Any

from code_execution_tool.errors import SandboxError
from code_execution_tool.models import ProfileFile, SandboxPolicy

ARRAY_FIELDS: tuple[str, ...] = (
    "write_paths",
    "read_paths",
    "deny_read_paths",
    "allow_read_paths",
    "extra_denied_paths",
    "allowed_domains",
    "excluded_commands",
    "content_scan_allowlist",
)

SCALAR_FIELDS: tuple[str, ...] = (
    "tier",
    "timeout",
    "max_output_bytes",
    "allow_network",
    "docker_image",
    "docker_memory",
    "docker_cpus",
    "fail_if_unavailable",
    "content_scan_mode",
)

PROJECT_PROFILE_REL = Path(".sandbox/profile.json")
USER_PROFILE_PATH = Path.home() / ".config" / "sandbox-env" / "profile.json"


def _bundled_default_text() -> str:
    return (
        resources.files("code_execution_tool")
        .joinpath("resources/default_profile.json")
        .read_text(encoding="utf-8")
    )


def _load_bundled_default() -> ProfileFile:
    return ProfileFile.model_validate_json(_bundled_default_text())


def _load_profile_file(path: Path) -> ProfileFile | None:
    if not path.exists():
        return None
    try:
        return ProfileFile.model_validate_json(path.read_text(encoding="utf-8"))
    except Exception as exc:
        raise SandboxError(
            code="INVALID_INPUT",
            message=f"Invalid profile file at {path}: {exc}",
        )


def _install_user_default_if_missing() -> None:
    """On first run, copy the bundled default profile to the user-scope path."""
    if USER_PROFILE_PATH.exists():
        return
    try:
        USER_PROFILE_PATH.parent.mkdir(parents=True, exist_ok=True)
        USER_PROFILE_PATH.write_text(_bundled_default_text(), encoding="utf-8")
        print(
            f"code-exec: installed default profile at {USER_PROFILE_PATH}",
            file=sys.stderr,
        )
    except OSError:
        # Non-fatal: loader still uses the in-memory bundled default.
        pass


def _merge(layers: list[ProfileFile]) -> dict[str, Any]:
    """Merge layers lowest→highest precedence into a policy kwargs dict.

    Arrays are unioned with order preserved (lowest first) and dedup.
    Scalars: highest-precedence non-null wins.
    """
    merged: dict[str, Any] = {}

    for field in ARRAY_FIELDS:
        seen: set[str] = set()
        out: list[str] = []
        for layer in layers:
            value = getattr(layer, field, None)
            if value is None:
                continue
            for item in value:
                if item not in seen:
                    seen.add(item)
                    out.append(item)
        merged[field] = out

    for field in SCALAR_FIELDS:
        value: Any = None
        for layer in layers:
            candidate = getattr(layer, field, None)
            if candidate is not None:
                value = candidate
        if value is not None:
            merged[field] = value

    return merged


def load_profile(
    cwd: Path,
    *,
    explicit_path: Path | None = None,
    install_default: bool = True,
) -> SandboxPolicy:
    """Load and merge profiles in precedence order.

    Order (lowest → highest):
      1. Built-in bundled default (resources/default_profile.json)
      2. User profile (~/.config/sandbox-env/profile.json)
      3. Project profile (./.sandbox/profile.json)
      4. Explicit profile path (if provided via --profile)
    """
    if install_default:
        _install_user_default_if_missing()

    layers: list[ProfileFile] = [_load_bundled_default()]

    user_layer = _load_profile_file(USER_PROFILE_PATH)
    if user_layer is not None:
        layers.append(user_layer)

    project_path = cwd / PROJECT_PROFILE_REL
    project_layer = _load_profile_file(project_path)
    if project_layer is not None:
        layers.append(project_layer)

    if explicit_path is not None:
        explicit_layer = _load_profile_file(explicit_path)
        if explicit_layer is None:
            raise SandboxError(
                code="NOT_FOUND",
                message=f"Profile not found at {explicit_path}",
            )
        layers.append(explicit_layer)

    merged = _merge(layers)
    return SandboxPolicy(**merged)


def install_default_profile(*, force: bool = False) -> tuple[Path, bool]:
    """Copy the bundled default profile to the user-scope path.

    Returns (target_path, wrote_file). `wrote_file` is False if the file
    already existed and force=False.
    """
    target = USER_PROFILE_PATH
    target.parent.mkdir(parents=True, exist_ok=True)
    if target.exists() and not force:
        return target, False
    target.write_text(_bundled_default_text(), encoding="utf-8")
    return target, True
