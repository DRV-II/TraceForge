"""Validated JSON profiles for the configurable native debugger."""

from __future__ import annotations

from copy import deepcopy
import json
import os
from pathlib import Path
import re
from typing import Any


class ProfileError(ValueError):
    """Raised when a debugger profile is missing required configuration."""


_ENV_RE = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}")
_EXTENSION_RE = re.compile(r"^\.[A-Za-z0-9]+$")
_DEFAULT_SOURCE_EXTENSIONS = [
    ".c", ".h", ".cc", ".cpp", ".cxx", ".hh", ".hpp", ".hxx", ".inc",
    ".sql", ".json", ".md",
]
_DEFAULT_EXCLUDED_SOURCE_PATTERNS = [
    ".env", "*.pem", "*.key", "*.p12", "*.pfx", "*credential*", "*secret*",
]


def _expand(value: Any) -> Any:
    """Expand required environment variables recursively in profile values."""
    if isinstance(value, str):
        def replace(match: re.Match[str]) -> str:
            name = match.group(1)
            if name not in os.environ:
                raise ProfileError(f"Profile requires environment variable {name}")
            return os.environ[name]

        return _ENV_RE.sub(replace, value)
    if isinstance(value, list):
        return [_expand(item) for item in value]
    if isinstance(value, dict):
        return {key: _expand(item) for key, item in value.items()}
    return value


def _resolve_path(value: str, base: Path) -> str:
    """Resolve one profile path relative to the profile file."""
    path = Path(value).expanduser()
    if not path.is_absolute():
        path = base / path
    return str(path.resolve())


def _source_extensions(profile: dict) -> list[str]:
    """Normalize and validate source extensions from one profile."""
    configured = profile.get("source_extensions", _DEFAULT_SOURCE_EXTENSIONS)
    if not isinstance(configured, list) or not configured:
        raise ProfileError("source_extensions must be a non-empty list")
    extensions: list[str] = []
    for value in configured:
        extension = str(value).lower()
        if not extension.startswith("."):
            extension = f".{extension}"
        if not _EXTENSION_RE.fullmatch(extension):
            raise ProfileError(f"Invalid source extension: {value}")
        extensions.append(extension)
    return list(dict.fromkeys(extensions))


def _redaction_patterns(profile: dict) -> list[dict[str, str]]:
    """Validate bounded custom redaction rules before runtime use."""
    configured = profile.get("redaction_patterns", [])
    if not isinstance(configured, list) or len(configured) > 32:
        raise ProfileError("redaction_patterns must be a list of at most 32 rules")
    patterns: list[dict[str, str]] = []
    for index, item in enumerate(configured, start=1):
        if not isinstance(item, dict) or not item.get("pattern"):
            raise ProfileError(f"Redaction rule {index} requires pattern")
        pattern = str(item["pattern"])
        replacement = str(item.get("replacement", "[REDACTED]"))
        if len(pattern) > 512 or len(replacement) > 128:
            raise ProfileError(f"Redaction rule {index} is too long")
        try:
            re.compile(pattern)
        except re.error as exc:
            raise ProfileError(f"Invalid redaction rule {index}: {exc}") from exc
        patterns.append(
            {
                "name": str(item.get("name", f"rule-{index}")),
                "pattern": pattern,
                "replacement": replacement,
            }
        )
    return patterns


def load_profile(
    path: Path,
    *,
    pid: int | None = None,
    program: str | None = None,
    source_roots: list[str] | None = None,
    breakpoints: list[str] | None = None,
) -> dict:
    """Load, expand, override, and validate one debugger profile."""
    try:
        profile = _expand(json.loads(path.read_text(encoding="utf-8")))
    except (OSError, json.JSONDecodeError) as exc:
        raise ProfileError(f"Cannot load profile {path}: {exc}") from exc
    if not isinstance(profile, dict):
        raise ProfileError("Profile root must be a JSON object")

    base = path.resolve().parent
    result = deepcopy(profile)
    result["profile_path"] = str(path.resolve())
    result["id"] = str(result.get("id") or path.stem)
    result["title"] = str(result.get("title") or result["id"])
    result["description"] = str(result.get("description") or "Native C debugging")

    configured_program = program or result.get("program")
    if not configured_program:
        raise ProfileError("Profile requires program or --program")
    result["program"] = _resolve_path(str(configured_program), base)
    result["pid"] = pid if pid is not None else result.get("pid")

    configured_roots = list(result.get("source_roots") or [])
    if source_roots:
        configured_roots.extend(source_roots)
    if not configured_roots:
        raise ProfileError("Profile requires at least one source root")
    result["source_roots"] = [
        _resolve_path(str(root), base) for root in configured_roots
    ]

    configured_breakpoints = list(result.get("breakpoints") or [])
    if breakpoints:
        configured_breakpoints.extend(breakpoints)
    result["breakpoints"] = list(dict.fromkeys(configured_breakpoints))
    result["symbol_globs"] = list(
        result.get("symbol_globs") or ["**/*.c", "**/*.h"]
    )
    result["symbol_name_pattern"] = str(
        result.get("symbol_name_pattern")
        or r"[A-Za-z_][A-Za-z0-9_]*"
    )
    result["source_extensions"] = _source_extensions(result)
    excluded = result.get(
        "excluded_source_patterns",
        _DEFAULT_EXCLUDED_SOURCE_PATTERNS,
    )
    if not isinstance(excluded, list) or len(excluded) > 64:
        raise ProfileError(
            "excluded_source_patterns must be a list of at most 64 patterns"
        )
    excluded_patterns: list[str] = []
    for item in excluded:
        pattern = str(item)
        if not pattern or len(pattern) > 256:
            raise ProfileError(
                "Excluded source patterns must contain 1-256 characters"
            )
        excluded_patterns.append(pattern)
    result["excluded_source_patterns"] = excluded_patterns
    result["redaction_patterns"] = _redaction_patterns(result)

    runner = dict(result.get("runner") or {"type": "none"})
    runner["type"] = str(runner.get("type") or "none")
    for key in ("cwd",):
        if runner.get(key):
            runner[key] = _resolve_path(str(runner[key]), base)
    result["runner"] = runner
    result["can_run"] = runner["type"] != "none"
    result["trace_directory"] = _resolve_path(
        str(result.get("trace_directory") or "../debug.log"),
        base,
    )

    if result["pid"] is not None:
        try:
            result["pid"] = int(result["pid"])
        except (TypeError, ValueError) as exc:
            raise ProfileError("pid must be an integer") from exc
        if result["pid"] <= 0:
            raise ProfileError("pid must be positive")

    if runner["type"] not in {"none", "command"}:
        raise ProfileError("runner.type must be none or command")
    return result
