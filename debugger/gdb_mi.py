"""Small GDB/MI2 client used by the local web application."""

from __future__ import annotations

from dataclasses import dataclass, field
import json
import re
import subprocess
import threading
from typing import Callable

from .redaction import redact


class GdbError(RuntimeError):
    """Raised when a GDB/MI command fails or times out."""


@dataclass
class _PendingCommand:
    """Track one outstanding tokenized GDB/MI command."""

    event: threading.Event = field(default_factory=threading.Event)
    response: str | None = None


_RESULT_RE = re.compile(r"^(\d+)\^([a-z-]+)(?:,(.*))?$")
_QUOTED_FIELD_RE = re.compile(r'([A-Za-z_][A-Za-z0-9_-]*)="((?:\\.|[^"\\])*)"')
_FRAME_RE = re.compile(r"frame=\{([^{}]*)\}")


def mi_unescape(value: str) -> str:
    """Decode a GDB/MI C string without evaluating arbitrary text."""
    try:
        return json.loads(f'"{value}"')
    except (json.JSONDecodeError, UnicodeDecodeError):
        return value.replace(r"\n", "\n").replace(r'\"', '"').replace(r"\\", "\\")


def parse_quoted_fields(record: str) -> dict[str, str]:
    """Extract simple quoted fields from an MI result fragment."""
    return {name: mi_unescape(value) for name, value in _QUOTED_FIELD_RE.findall(record)}


def parse_stop_record(
    record: str,
    redactor: Callable[[object], str] = redact,
) -> dict:
    """Extract the useful top-frame fields from an MI stopped record."""
    fields = parse_quoted_fields(record)
    frame_record = extract_braced_value(record, "frame=")
    frame = parse_quoted_fields(frame_record or "")
    return {
        "reason": fields.get("reason", "stopped"),
        "breakpoint": fields.get("bkptno"),
        "thread_id": fields.get("thread-id"),
        "function": frame.get("func"),
        "file": frame.get("file"),
        "fullname": frame.get("fullname"),
        "line": int(frame["line"]) if frame.get("line", "").isdigit() else None,
        "address": frame.get("addr"),
        "raw": redactor(record),
    }


def extract_braced_value(record: str, field_prefix: str) -> str | None:
    """Extract one balanced MI object while ignoring braces inside strings."""
    marker = field_prefix + "{"
    marker_index = record.find(marker)
    if marker_index < 0:
        return None
    start = marker_index + len(marker)
    depth = 1
    in_string = False
    escaped = False
    for index in range(start, len(record)):
        character = record[index]
        if escaped:
            escaped = False
            continue
        if in_string and character == "\\":
            escaped = True
            continue
        if character == '"':
            in_string = not in_string
            continue
        if in_string:
            continue
        if character == "{":
            depth += 1
        elif character == "}":
            depth -= 1
            if depth == 0:
                return record[start:index]
    return None


class GdbMI:
    """Manage one attached GDB process using the MI2 protocol."""

    def __init__(
        self,
        binary: str,
        on_stop: Callable[[dict], None],
        on_output: Callable[[str], None] | None = None,
        redactor: Callable[[object], str] = redact,
    ) -> None:
        """Start GDB for binary and register asynchronous event callbacks."""
        self.binary = binary
        self.on_stop = on_stop
        self.on_output = on_output or (lambda _line: None)
        self.redact = redactor
        self.process: subprocess.Popen[str] | None = None
        self._write_lock = threading.Lock()
        self._pending_lock = threading.Lock()
        self._pending: dict[int, _PendingCommand] = {}
        self._token = 0
        self._reader: threading.Thread | None = None
        self._stopped = threading.Event()
        self._running = False

    @property
    def running(self) -> bool:
        """Return whether GDB last reported the target as running."""
        return self._running

    def start(self) -> None:
        """Launch GDB and configure MI asynchronous operation."""
        if self.process is not None:
            raise GdbError("GDB is already started")
        self.process = subprocess.Popen(
            ["gdb", "--interpreter=mi2", "--nx", "--quiet", self.binary],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            bufsize=1,
        )
        self._reader = threading.Thread(target=self._read_loop, daemon=True)
        self._reader.start()
        self.command("-gdb-set target-async on")
        self.command("-gdb-set pagination off")
        self.command("-gdb-set breakpoint pending on")

    def attach(self, pid: int) -> None:
        """Attach to a verified native target process."""
        self.command(f"-target-attach {pid}", timeout=30)
        if not self._stopped.wait(10):
            raise GdbError("GDB attached but did not report a stopped target")

    def add_source_directory(self, path: str) -> None:
        """Add a source directory used to resolve compiled file names."""
        self.command(f"-environment-directory {self._mi_quote(path)}")

    def insert_breakpoint(self, function: str) -> str:
        """Insert or pend a symbolic function breakpoint."""
        return self.command(f"-break-insert -f {self._mi_quote(function)}")

    def continue_execution(self) -> None:
        """Resume the attached process."""
        self._stopped.clear()
        self.command("-exec-continue")
        self._running = True

    def next(self) -> None:
        """Execute one source line without entering called functions."""
        self._resume_command("-exec-next")

    def step(self) -> None:
        """Execute one source line and enter a called function."""
        self._resume_command("-exec-step")

    def finish(self) -> None:
        """Run until the current function returns."""
        self._resume_command("-exec-finish")

    def interrupt(self) -> None:
        """Interrupt a running target without killing it."""
        if not self._running:
            return
        self.command("-exec-interrupt --all")
        if not self._stopped.wait(10):
            raise GdbError("Target did not stop after interrupt")

    def detach(self) -> None:
        """Detach safely and allow the target process to continue."""
        if self.process is None:
            return
        try:
            if self._running:
                self.interrupt()
            self.command("-target-detach", timeout=15)
        finally:
            self.close()

    def stack_frames(self, limit: int = 8) -> list[dict[str, str]]:
        """Return a compact native call stack from the stopped thread."""
        response = self.command(f"-stack-list-frames 0 {max(0, limit - 1)}")
        return [parse_quoted_fields(fragment) for fragment in _FRAME_RE.findall(response)]

    def evaluate(self, expression: str) -> str:
        """Evaluate one predefined expression in the selected frame."""
        response = self.command(f"-data-evaluate-expression {self._mi_quote(expression)}")
        fields = parse_quoted_fields(response)
        return self.redact(fields.get("value", "unavailable"))

    def command(self, command: str, timeout: float = 15) -> str:
        """Send a tokenized MI command and wait for its result record."""
        if self.process is None or self.process.stdin is None:
            raise GdbError("GDB is not running")
        with self._pending_lock:
            self._token += 1
            token = self._token
            pending = _PendingCommand()
            self._pending[token] = pending
        with self._write_lock:
            self.process.stdin.write(f"{token}{command}\n")
            self.process.stdin.flush()
        if not pending.event.wait(timeout):
            with self._pending_lock:
                self._pending.pop(token, None)
            raise GdbError(f"Timed out waiting for GDB command: {command}")
        response = pending.response or ""
        match = _RESULT_RE.match(response)
        if not match:
            raise GdbError(f"Malformed GDB response: {self.redact(response)}")
        if match.group(2) == "error":
            fields = parse_quoted_fields(match.group(3) or "")
            raise GdbError(self.redact(fields.get("msg", response)))
        return response

    def close(self) -> None:
        """Exit the local GDB process without issuing a target kill."""
        process = self.process
        self.process = None
        if process is None:
            return
        if process.poll() is None and process.stdin is not None:
            try:
                process.stdin.write("-gdb-exit\n")
                process.stdin.flush()
                process.wait(timeout=5)
            except (BrokenPipeError, subprocess.TimeoutExpired):
                process.terminate()
        self._fail_pending("GDB exited")

    def _resume_command(self, command: str) -> None:
        """Run one MI resume command and update target state."""
        self._stopped.clear()
        self.command(command)
        self._running = True

    def _read_loop(self) -> None:
        """Dispatch MI result records and asynchronous stop events."""
        assert self.process is not None and self.process.stdout is not None
        for raw_line in self.process.stdout:
            line = raw_line.rstrip("\r\n")
            result = _RESULT_RE.match(line)
            if result:
                token = int(result.group(1))
                with self._pending_lock:
                    pending = self._pending.pop(token, None)
                if pending is not None:
                    pending.response = line
                    pending.event.set()
                continue
            if line.startswith("*running"):
                self._running = True
                self._stopped.clear()
                continue
            if line.startswith("*stopped"):
                self._running = False
                self._stopped.set()
                stop = parse_stop_record(line, self.redact)
                threading.Thread(target=self.on_stop, args=(stop,), daemon=True).start()
                continue
            if line.startswith(("~", "&", "@")):
                self.on_output(self.redact(line))
        self._fail_pending("GDB output stream closed")

    def _fail_pending(self, message: str) -> None:
        """Release all callers waiting for a GDB process that exited."""
        with self._pending_lock:
            pending_commands = list(self._pending.values())
            self._pending.clear()
        for pending in pending_commands:
            pending.response = f'0^error,msg="{message}"'
            pending.event.set()

    @staticmethod
    def _mi_quote(value: str) -> str:
        """Quote one argument for GDB/MI without shell interpretation."""
        return json.dumps(value)
