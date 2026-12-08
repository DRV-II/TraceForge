"""Profile-driven GDB session with optional managed runners."""

from __future__ import annotations

from copy import deepcopy
import os
from pathlib import Path
import subprocess
import threading
from typing import Callable

from .events import EventBroker
from .gdb_mi import GdbError, GdbMI
from .redaction import Redactor
from .source_access import resolve_gdb_source
from .trace_log import DebugTraceLog


class SessionError(RuntimeError):
    """Raised when the guided debugging session cannot perform an action."""


class SessionController:
    """Own the configured runner and attached GDB process used by the UI."""

    def __init__(
        self,
        broker: EventBroker,
        profile: dict,
        workflow,
        redactor: Redactor,
        test_timeout_seconds: float | None,
    ) -> None:
        """Configure one target profile and initialize an idle session."""
        self.broker = broker
        self.profile = profile
        self.workflow = workflow
        self.runner = profile["runner"]
        self.redact = redactor.redact
        self.program = Path(profile["program"]).resolve()
        self.source_directories = [
            Path(path).resolve() for path in profile["source_roots"]
        ]
        self.trace = DebugTraceLog(
            Path(profile["trace_directory"]),
            redactor=self.redact,
        )
        self.test_timeout_seconds = test_timeout_seconds
        self.binary = self.program
        self.gdb: GdbMI | None = None
        self.runner_process: subprocess.Popen[str] | None = None
        self.tracker = workflow.tracker
        self._state = "IDLE"
        self._lock = threading.RLock()
        self._accept_stops = False
        self._shutting_down = False
        self._target_pid: int | None = None
        self._breakpoint_warnings: list[str] = []
        self._stop_history: list[dict] = []

    def status(self) -> dict:
        """Return browser-safe status for the current session."""
        with self._lock:
            return {
                "state": self._state,
                "profile_id": self.profile["id"],
                "profile_title": self.profile["title"],
                "profile_description": self.profile["description"],
                "program": str(self.binary),
                "program_exists": self.binary.is_file(),
                "source_roots": [str(path) for path in self.source_directories],
                "target_pid": self._target_pid,
                "breakpoint_warnings": list(self._breakpoint_warnings),
                "latest_log": str(self.trace.latest),
                "test_timeout_minutes": (
                    None
                    if self.test_timeout_seconds is None
                    else self.test_timeout_seconds / 60
                ),
                "stop_history_count": len(self._stop_history),
                "can_run": self.profile["can_run"],
                "run_label": self.runner.get("run_label", "Run managed command"),
                "runner_title": self.runner.get("title", "Process output"),
                "environment": self._environment_entries(),
            }

    def stop_history(self) -> list[dict]:
        """Return snapshots captured during the current test run."""
        with self._lock:
            return deepcopy(self._stop_history)

    def start(self) -> dict:
        """Resolve the configured target process and attach GDB safely."""
        with self._lock:
            if self._state != "IDLE":
                raise SessionError(f"Cannot start a session from state {self._state}")
            self._state = "STARTING"
            self._shutting_down = False
            self._breakpoint_warnings.clear()
        self._publish_state()
        try:
            self._run_preflight()
            target_pid = self.profile.get("pid")
            if target_pid is None:
                raise SessionError(
                    "Profile requires pid or the --pid command-line override"
                )
            self._verify_target_process(int(target_pid))

            gdb = GdbMI(
                str(self.binary),
                self._on_gdb_stop,
                self._on_gdb_output,
                redactor=self.redact,
            )
            with self._lock:
                self.gdb = gdb
            gdb.start()
            for source_root in self.source_directories:
                gdb.add_source_directory(str(source_root))
            gdb.attach(int(target_pid))
            warnings: list[str] = []
            installed = 0
            for function in self.workflow.breakpoints:
                try:
                    gdb.insert_breakpoint(function)
                    installed += 1
                except GdbError as exc:
                    warnings.append(f"{function}: {self.redact(exc)}")
            if self.workflow.breakpoints and installed == 0:
                raise SessionError("No configured breakpoints could be installed")

            with self._lock:
                self._target_pid = int(target_pid)
                self._breakpoint_warnings = warnings
                self._accept_stops = True
                self._state = "READY" if self.profile["can_run"] else "STOPPED"
            self._publish(
                {
                    "type": "session.ready",
                    "target_pid": int(target_pid),
                    "breakpoints_installed": installed,
                    "breakpoint_warnings": warnings,
                }
            )
            if not self.profile["can_run"]:
                self._capture_current_stop()
            self._publish_state()
            return self.status()
        except Exception as exc:
            self._cleanup_partial()
            with self._lock:
                self._state = "ERROR"
            self._publish_error(str(exc))
            self._publish_state()
            raise SessionError(str(exc)) from exc

    def run_test(self) -> dict:
        """Resume the target and execute the profile's optional managed runner."""
        with self._lock:
            if not self.profile["can_run"]:
                raise SessionError("This profile has no managed runner")
            if self._state not in {"READY", "COMPLETED", "STOPPED"}:
                raise SessionError(f"Cannot run the test from state {self._state}")
            if self.gdb is None:
                raise SessionError("Debugging session is not initialized")
            gdb = self.gdb
            self.tracker.reset()
            self._stop_history.clear()
            self._state = "TEST_RUNNING"
            trace_metadata = {
                "profile": self.profile["id"],
                "program": str(self.binary),
                "target_pid": self._target_pid,
                "test_timeout_seconds": self.test_timeout_seconds,
            }
        self.trace.start_run(trace_metadata)
        self._publish(
            {
                "type": "test.started",
                "runner": self.runner["type"],
            }
        )
        self._publish_state()
        if not gdb.running:
            gdb.continue_execution()
        thread = threading.Thread(target=self._execute_command_runner, daemon=True)
        thread.start()
        return self.status()

    def debug_action(self, action: str) -> dict:
        """Perform one allowed debugger control operation."""
        allowed: dict[str, Callable[[GdbMI], None]] = {
            "continue": lambda gdb: gdb.continue_execution(),
            "next": lambda gdb: gdb.next(),
            "step": lambda gdb: gdb.step(),
            "finish": lambda gdb: gdb.finish(),
        }
        if action not in allowed:
            raise SessionError(f"Unsupported debug action: {action}")
        with self._lock:
            if self._state != "STOPPED":
                raise SessionError(f"Cannot {action} from state {self._state}")
            if self.gdb is None:
                raise SessionError("GDB is not initialized")
            gdb = self.gdb
            self._state = "RUNNING"
        allowed[action](gdb)
        self._publish({"type": "debug.resumed", "action": action})
        self._publish_state()
        return self.status()

    def stop(self) -> dict:
        """Detach GDB and close only the managed command runner."""
        with self._lock:
            self._shutting_down = True
            self._accept_stops = False
            gdb = self.gdb
            runner_process = self.runner_process
            self.gdb = None
            self.runner_process = None
            self._state = "DETACHING"
        self._publish_state()
        errors: list[str] = []
        if gdb is not None:
            try:
                gdb.detach()
            except Exception as exc:
                errors.append(f"GDB detach: {self.redact(exc)}")
        if runner_process is not None and runner_process.poll() is None:
            try:
                runner_process.terminate()
                runner_process.wait(timeout=5)
            except Exception as exc:
                errors.append(f"Runner close: {self.redact(exc)}")
        with self._lock:
            self._target_pid = None
            self._breakpoint_warnings.clear()
            self._state = "IDLE"
        self._publish({"type": "session.detached", "warnings": errors})
        self.trace.finish("detached")
        self._publish_state()
        return self.status()

    def shutdown(self) -> None:
        """Best-effort safe cleanup for application exit."""
        try:
            if self.status()["state"] != "IDLE":
                self.stop()
        except Exception:
            self._cleanup_partial()

    def _run_preflight(self) -> None:
        """Verify configured paths and optional debug-symbol information."""
        required = [self.binary, *self.source_directories]
        missing = [str(path) for path in required if not path.exists()]
        if missing:
            raise SessionError("Missing required path(s): " + ", ".join(missing))
        debug_symbol = self.profile.get("debug_symbol")
        if not debug_symbol:
            return
        result = subprocess.run(
            [
                "gdb",
                "--quiet",
                "--batch",
                str(self.binary),
                "-ex",
                f"info line {debug_symbol}",
            ],
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        output = result.stdout + result.stderr
        if result.returncode != 0 or "starts at address" not in output:
            raise SessionError(
                f"Program lacks usable debug line information for {debug_symbol}"
            )

    def _verify_target_process(self, pid: int) -> None:
        """Ensure GDB attaches only to this user's configured executable."""
        proc_dir = Path("/proc") / str(pid)
        try:
            executable = (proc_dir / "exe").resolve(strict=True)
            owner_uid = (proc_dir / "status").stat().st_uid
        except OSError as exc:
            raise SessionError(f"Cannot inspect target PID {pid}: {exc}") from exc
        if self.profile.get("verify_executable", True) and executable != self.binary:
            raise SessionError(
                f"Target PID {pid} uses {executable}, expected {self.binary}"
            )
        if owner_uid != os.getuid():
            raise SessionError(f"Target PID {pid} is not owned by the current user")

    def _execute_command_runner(self) -> None:
        """Run a configured argv command without invoking a shell."""
        command = self.runner.get("command")
        if not isinstance(command, list) or not command:
            self._finish_runner(False, "command runner requires a non-empty argv list")
            return
        try:
            process = subprocess.Popen(
                [str(item) for item in command],
                cwd=self.runner.get("cwd"),
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
            )
            with self._lock:
                self.runner_process = process
            output, _ = process.communicate(timeout=self.test_timeout_seconds)
            for line in output.splitlines():
                self._publish(
                    {"type": "runner.output", "line": self.redact(line)}
                )
            success_codes = set(self.runner.get("success_exit_codes") or [0])
            marker = str(self.runner.get("success_marker") or "")
            passed = process.returncode in success_codes and (
                not marker or marker in output
            )
            self._finish_runner(passed, marker or f"exit code in {sorted(success_codes)}")
        except subprocess.TimeoutExpired as exc:
            process = self.runner_process
            if process is not None and process.poll() is None:
                process.terminate()
                process.wait(timeout=5)
            self._finish_runner(False, f"runner timeout: {exc}")
        except Exception as exc:
            self._finish_runner(False, str(exc))
        finally:
            with self._lock:
                self.runner_process = None

    def _finish_runner(self, passed: bool, expected: str) -> None:
        """Publish one managed-runner completion and update session state."""
        with self._lock:
            if self._shutting_down:
                return
            self._state = "COMPLETED" if passed else "ERROR"
        self._publish(
            {
                "type": "test.completed" if passed else "test.failed",
                "passed": passed,
                "expected": expected,
            }
        )
        if not passed:
            self._publish_error(f"Managed runner failed: {expected}")
        self._publish_state()
        self.trace.finish("passed" if passed else "failed")

    def _on_gdb_stop(self, stop: dict) -> None:
        """Enrich a GDB stop with its guided stage, stack and safe values."""
        with self._lock:
            if not self._accept_stops or self.gdb is None or self._shutting_down:
                return
            gdb = self.gdb
        resolved_source = resolve_gdb_source(
            stop.get("fullname"),
            stop.get("file"),
            self.source_directories,
        )
        if resolved_source is not None:
            stop["fullname"] = resolved_source
        try:
            frames = gdb.stack_frames()
        except GdbError as exc:
            frames = [{"error": self.redact(exc)}]
        stage = self.tracker.classify(stop.get("function"), frames)
        values: list[dict[str, str]] = []
        if stage is not None:
            for label, expression in stage.get("inspectors", []):
                try:
                    value = gdb.evaluate(expression)
                except GdbError:
                    value = "unavailable in this frame"
                values.append({"label": label, "expression": expression, "value": value})
        with self._lock:
            if self._shutting_down:
                return
            self._state = "STOPPED"
        stop_event = {
            "type": "debug.stopped",
            "stop": stop,
            "stage": stage,
            "frames": frames,
            "values": values,
        }
        with self._lock:
            self._stop_history.append(deepcopy(stop_event))
            if len(self._stop_history) > 500:
                self._stop_history = self._stop_history[-500:]
        self._publish(stop_event)
        self._publish_state()

    def _capture_current_stop(self) -> None:
        """Capture the frame where a generic target stopped during attach."""
        if self.gdb is None:
            return
        try:
            frames = self.gdb.stack_frames(limit=1)
        except GdbError:
            return
        if not frames:
            return
        frame = frames[0]
        self._on_gdb_stop(
            {
                "reason": "attached",
                "breakpoint": None,
                "thread_id": None,
                "function": frame.get("func"),
                "file": frame.get("file"),
                "fullname": frame.get("fullname"),
                "line": int(frame["line"]) if frame.get("line", "").isdigit() else None,
                "address": frame.get("addr"),
                "raw": "generic attach snapshot",
            }
        )

    def _on_gdb_output(self, line: str) -> None:
        """Publish sanitized diagnostic GDB output."""
        self._publish({"type": "gdb.output", "line": self.redact(line)})

    def _cleanup_partial(self) -> None:
        """Close partially constructed processes after startup failure."""
        with self._lock:
            gdb = self.gdb
            runner_process = self.runner_process
            self.gdb = None
            self.runner_process = None
        if gdb is not None:
            try:
                gdb.detach()
            except Exception:
                gdb.close()
        if runner_process is not None and runner_process.poll() is None:
            runner_process.terminate()

    def _environment_entries(self) -> list[dict[str, str]]:
        """Return profile-neutral environment details for the browser."""
        entries = [
            {"label": "Profile", "value": self.profile["id"]},
            {"label": "Program", "value": str(self.binary)},
            {"label": "PID", "value": str(self._target_pid or "Not attached")},
            {
                "label": "Runner",
                "value": str(self.runner.get("type", "none")),
            },
            {
                "label": "Sources",
                "value": ", ".join(str(path) for path in self.source_directories),
            },
            {"label": "Latest log", "value": str(self.trace.latest)},
        ]
        return entries

    def _publish_state(self) -> None:
        """Publish the complete browser-safe session status."""
        self._publish({"type": "session.state", "status": self.status()})

    def _publish_error(self, message: str) -> None:
        """Publish a sanitized actionable error."""
        self._publish({"type": "error", "message": self.redact(message)})

    def _publish(self, event: dict) -> None:
        """Send one browser event and copy it into the active run trace."""
        self.trace.record(event.get("type", "event"), event)
        self.broker.publish(event)
