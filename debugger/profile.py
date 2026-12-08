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
