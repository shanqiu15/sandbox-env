"""Domain allow-list matching for the filtering proxy.

Wildcard entries like ``*.npmjs.org`` are compiled to a single regex
that can be evaluated against connection hostnames.
"""

from __future__ import annotations

import re
from dataclasses import dataclass


@dataclass(frozen=True)
class DomainMatcher:
    """Compiled domain allow-list."""

    patterns: tuple[str, ...]
    _regex: re.Pattern[str] | None

    def match(self, host: str) -> bool:
        """Return True if host is allowed by this matcher.

        Host comparison is case-insensitive. A port suffix (``:443``) is
        stripped before matching. An empty allow-list matches nothing.
        """
        if self._regex is None:
            return False
        if not host:
            return False
        cleaned = host.strip().lower()
        if cleaned.startswith("[") and "]" in cleaned:
            # IPv6 literal: [::1]:443 -> ::1
            cleaned = cleaned[1 : cleaned.index("]")]
        elif cleaned.count(":") == 1:
            cleaned = cleaned.rsplit(":", 1)[0]
        return bool(self._regex.fullmatch(cleaned))


def _compile_pattern(pattern: str) -> str:
    """Convert a single wildcard pattern into a regex fragment."""
    cleaned = pattern.strip().lower()
    if not cleaned:
        raise ValueError("empty domain pattern")
    parts: list[str] = []
    for char in cleaned:
        if char == "*":
            parts.append(r"[A-Za-z0-9_.\-]*")
        else:
            parts.append(re.escape(char))
    return "".join(parts)


def compile_allowed_domains(patterns: list[str]) -> DomainMatcher:
    """Compile a list of domain patterns into a :class:`DomainMatcher`.

    Each pattern may contain ``*`` wildcards (e.g. ``*.npmjs.org``). An
    empty list produces a matcher that rejects every host.
    """
    normalized: list[str] = []
    fragments: list[str] = []
    for raw in patterns:
        if raw is None:
            continue
        cleaned = raw.strip().lower()
        if not cleaned:
            continue
        normalized.append(cleaned)
        fragments.append(_compile_pattern(cleaned))

    if not fragments:
        return DomainMatcher(patterns=tuple(), _regex=None)

    joined = "|".join(f"(?:{f})" for f in fragments)
    return DomainMatcher(
        patterns=tuple(normalized),
        _regex=re.compile(joined, re.IGNORECASE),
    )
