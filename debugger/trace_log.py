"""Persistent, sanitized history for guided debugging runs."""

from __future__ import annotations

from datetime import datetime, timezone
import json
import os
from pathlib import Path
import threading
from typing import Callable

from .redaction import redact


class DebugTraceLog:
    """Write one latest log and rotate it when the next test run begins."""

    def __init__(
        self,
        directory: Path,
        redactor: Callable[[object], str] = redact,
    ) -> None:
        """Configure the private directory that owns all debug history."""
        self.directory = directory.resolve()
        self.latest = self.directory / "latest.log"
        self.redact = redactor
        self._lock = threading.RLock()
        self._stream = None

    @property
    def active(self) -> bool:
        """Return whether a test run currently has an open trace file."""
        with self._lock:
            return self._stream is not None

    def start_run(self, metadata: dict) -> Path:
        """Rotate the previous latest log and start a private new run log."""
        with self._lock:
            self._close_locked()
            self.directory.mkdir(mode=0o700, parents=True, exist_ok=True)
            os.chmod(self.directory, 0o700)
            self._rotate_latest_locked()
            flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
            if hasattr(os, "O_NOFOLLOW"):
                flags |= os.O_NOFOLLOW
            descriptor = os.open(self.latest, flags, 0o600)
            self._stream = os.fdopen(descriptor, "w", encoding="utf-8")
            self._write_locked("RUN START", metadata)
            return self.latest

    def record(self, event_type: str, payload: dict | None = None) -> None:
        """Append and flush one sanitized event when a run is active."""
        with self._lock:
            if self._stream is None:
                return
            self._write_locked(event_type, payload or {})

    def finish(self, status: str) -> None:
        """Record the terminal run status and close the latest file."""
        with self._lock:
            if self._stream is None:
                return
            self._write_locked("RUN END", {"status": status})
            self._close_locked()

    def close(self) -> None:
        """Close an active trace during application shutdown."""
        with self._lock:
            self._close_locked()

    def _rotate_latest_locked(self) -> None:
        """Rename the previous latest log using its last update time."""
        if not self.latest.exists() and not self.latest.is_symlink():
            return
        try:
            modified = self.latest.lstat().st_mtime
        except OSError:
            modified = datetime.now(tz=timezone.utc).timestamp()
        stamp = datetime.fromtimestamp(modified, tz=timezone.utc).strftime(
            "%Y%m%d-%H%M%S"
        )
        archive = self.directory / f"debug-{stamp}.log"
        suffix = 2
        while archive.exists() or archive.is_symlink():
            archive = self.directory / f"debug-{stamp}-{suffix}.log"
            suffix += 1
        self.latest.replace(archive)

    def _write_locked(self, event_type: str, payload: dict) -> None:
        """Write one readable JSON event with a UTC timestamp."""
        assert self._stream is not None
        timestamp = datetime.now(tz=timezone.utc).isoformat(timespec="milliseconds")
        serialized = json.dumps(
            self._sanitize(payload),
            indent=2,
            sort_keys=True,
            default=str,
        )
        self._stream.write(f"\n[{timestamp}] {event_type}\n")
        self._stream.write(serialized)
        self._stream.write("\n")
        self._stream.flush()

    def _sanitize(self, value):
        """Redact every string before JSON escaping can hide secret fields."""
        if isinstance(value, dict):
            return {
                self.redact(key): self._sanitize(item)
                for key, item in value.items()
            }
        if isinstance(value, (list, tuple)):
            return [self._sanitize(item) for item in value]
        if isinstance(value, str):
            return self.redact(value)
        return value

    def _close_locked(self) -> None:
        """Flush and close the current file without rotating it."""
        if self._stream is None:
            return
        self._stream.flush()
        self._stream.close()
        self._stream = None
