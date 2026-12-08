#!/usr/bin/env python3
"""Local profile-driven web server for native C debugging."""

from __future__ import annotations

import argparse
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import queue
import secrets
import signal
import threading
from urllib.parse import parse_qs, urlparse

from debugger.events import EventBroker
from debugger.profile import ProfileError, load_profile
from debugger.redaction import Redactor
from debugger.session import SessionController, SessionError
from debugger.source_access import SourceAccess, SourceAccessError
from debugger.workflow import Workflow


ROOT = Path(__file__).resolve().parent
STATIC_ROOT = ROOT / "static"


class DebugServer(ThreadingHTTPServer):
    """HTTP server carrying shared debugger application state."""

    daemon_threads = True

    def __init__(
        self,
        address: tuple[str, int],
        token: str,
        controller: SessionController,
        broker: EventBroker,
        sources: SourceAccess,
    ) -> None:
        """Store the authenticated application services."""
        super().__init__(address, DebugRequestHandler)
        self.token = token
        self.controller = controller
        self.broker = broker
        self.sources = sources


class DebugRequestHandler(BaseHTTPRequestHandler):
    """Serve the static UI and authenticated debugging API."""

    server: DebugServer

    def do_GET(self) -> None:  # noqa: N802 - HTTP method name
        """Handle static files, status, stages, source and event streaming."""
        parsed = urlparse(self.path)
        if parsed.path == "/":
            self._serve_file(STATIC_ROOT / "index.html", "text/html; charset=utf-8")
            return
        if parsed.path.startswith("/static/"):
            name = parsed.path.removeprefix("/static/")
            if name not in {"app.js", "styles.css"}:
                self.send_error(HTTPStatus.NOT_FOUND)
                return
            content_type = "text/javascript" if name.endswith(".js") else "text/css"
            self._serve_file(STATIC_ROOT / name, f"{content_type}; charset=utf-8")
            return
        if not self._authorized(parsed):
            self._json(HTTPStatus.FORBIDDEN, {"error": "Invalid session token"})
            return
        if parsed.path == "/api/status":
            self._json(HTTPStatus.OK, self.server.controller.status())
        elif parsed.path == "/api/history":
            self._json(
                HTTPStatus.OK,
                {"stops": self.server.controller.stop_history()},
            )
        elif parsed.path == "/api/stages":
            profile = self.server.controller.profile
            self._json(
                HTTPStatus.OK,
                {
                    "app_title": profile["title"],
                    "test_title": profile["description"],
                    "run_label": profile["runner"].get("run_label"),
                    "runner_title": profile["runner"].get("title"),
                    "stages": self.server.controller.workflow.public_stages(),
                },
            )
        elif parsed.path == "/api/source":
            query = parse_qs(parsed.query)
            path = query.get("path", [""])[0]
            try:
                line = int(query.get("line", ["1"])[0])
                radius = int(query.get("radius", ["24"])[0])
                full_file = query.get("full", ["0"])[0] == "1"
                self._json(
                    HTTPStatus.OK,
                    self.server.sources.read(path, line, radius, full_file),
                )
            except (ValueError, SourceAccessError) as exc:
                self._json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
        elif parsed.path == "/api/symbol":
            query = parse_qs(parsed.query)
            name = query.get("name", [""])[0]
            try:
                self._json(HTTPStatus.OK, self.server.sources.find_symbol(name))
            except SourceAccessError as exc:
                self._json(HTTPStatus.NOT_FOUND, {"error": str(exc)})
        elif parsed.path == "/api/symbols":
            self._json(
                HTTPStatus.OK,
                {"symbols": self.server.sources.available_symbols()},
            )
        elif parsed.path == "/api/events":
            self._event_stream()
        else:
            self.send_error(HTTPStatus.NOT_FOUND)

    def do_POST(self) -> None:  # noqa: N802 - HTTP method name
        """Handle the small allowlist of state-changing debugger actions."""
        parsed = urlparse(self.path)
        if not self._authorized(parsed):
            self._json(HTTPStatus.FORBIDDEN, {"error": "Invalid session token"})
            return
        try:
            if parsed.path == "/api/session/start":
                result = self.server.controller.start()
            elif parsed.path == "/api/session/stop":
                result = self.server.controller.stop()
            elif parsed.path == "/api/test/run":
                result = self.server.controller.run_test()
            elif parsed.path.startswith("/api/debug/"):
                action = parsed.path.removeprefix("/api/debug/")
                result = self.server.controller.debug_action(action)
            else:
                self.send_error(HTTPStatus.NOT_FOUND)
                return
            self._json(HTTPStatus.OK, result)
        except SessionError as exc:
            self._json(HTTPStatus.CONFLICT, {"error": str(exc)})
        except Exception as exc:
            self._json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": str(exc)})

    def log_message(self, format_string: str, *args: object) -> None:
        """Keep the terminal log compact and omit token-bearing URLs."""
        if self.path.startswith("/api/events"):
            return
        print(f"HTTP {self.command} {urlparse(self.path).path} - {format_string % args}")

    def _authorized(self, parsed) -> bool:
        """Validate the launch token from a header or query parameter."""
        header = self.headers.get("X-Debug-Token", "")
        query = parse_qs(parsed.query).get("token", [""])[0]
        return secrets.compare_digest(header or query, self.server.token)

    def _serve_file(self, path: Path, content_type: str) -> None:
        """Serve one fixed static asset with restrictive browser headers."""
        try:
            content = path.read_bytes()
        except OSError:
            self.send_error(HTTPStatus.NOT_FOUND)
            return
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(content)))
        self.send_header("Cache-Control", "no-store")
        self.send_header(
            "Content-Security-Policy",
            "default-src 'self'; script-src 'self'; style-src 'self'; "
            "connect-src 'self'; img-src 'self'; frame-ancestors 'none'",
        )
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(content)

    def _json(self, status: HTTPStatus, payload: dict) -> None:
        """Write one JSON response."""
        content = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(content)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(content)

    def _event_stream(self) -> None:
        """Stream debugger events and periodic keepalives to one browser."""
        subscriber = self.server.broker.subscribe()
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Connection", "keep-alive")
        self.end_headers()
        try:
            self.wfile.write(b": connected\n\n")
            self.wfile.flush()
            while True:
                try:
                    event = subscriber.get(timeout=15)
                    data = json.dumps(event, separators=(",", ":"))
                    self.wfile.write(f"data: {data}\n\n".encode("utf-8"))
                except queue.Empty:
                    self.wfile.write(b": keepalive\n\n")
                self.wfile.flush()
        except (BrokenPipeError, ConnectionResetError):
            pass
        finally:
            self.server.broker.unsubscribe(subscriber)


def build_server(
    host: str,
    port: int,
    profile: dict,
    test_timeout_minutes: float = 240,
) -> tuple[DebugServer, str]:
    """Construct the local server and all application services."""
    if host not in {"127.0.0.1", "localhost", "::1"}:
        raise ValueError("The debugger UI may bind only to a loopback address")
    if test_timeout_minutes < 0:
        raise ValueError("Test timeout must be zero or a positive number of minutes")
    broker = EventBroker()
    workflow = Workflow(profile)
    redactor = Redactor(profile["redaction_patterns"])
    controller = SessionController(
        broker=broker,
        profile=profile,
        workflow=workflow,
        redactor=redactor,
        test_timeout_seconds=(
            None if test_timeout_minutes == 0 else test_timeout_minutes * 60
        ),
    )
    sources = SourceAccess(
        [Path(path) for path in profile["source_roots"]],
        symbol_globs=profile["symbol_globs"],
        symbol_name_pattern=profile["symbol_name_pattern"],
        source_extensions=profile["source_extensions"],
        excluded_source_patterns=profile["excluded_source_patterns"],
    )
    token = secrets.token_urlsafe(24)
    server = DebugServer((host, port), token, controller, broker, sources)
    return server, token


def main() -> None:
    """Parse local-server options and serve until interrupted."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument(
        "--profile",
        type=Path,
        default=ROOT / "profiles" / "generic.json",
        help="JSON debugger profile (default: generic profile)",
    )
    parser.add_argument("--pid", type=int, help="override target PID")
    parser.add_argument("--program", help="override target executable")
    parser.add_argument(
        "--source-root",
        action="append",
        default=[],
        help="add an approved source root; may be repeated",
    )
    parser.add_argument(
        "--breakpoint",
        action="append",
        default=[],
        help="add a symbolic breakpoint; may be repeated",
    )
    parser.add_argument(
        "--test-timeout-minutes",
        type=float,
        default=float(os.environ.get("TRACEFORGE_TEST_TIMEOUT_MINUTES", "240")),
        help="overall test/debug timeout; 0 disables it (default: 240)",
    )
    args = parser.parse_args()
    try:
        profile = load_profile(
            args.profile,
            pid=args.pid,
            program=args.program,
            source_roots=args.source_root,
            breakpoints=args.breakpoint,
        )
    except ProfileError as exc:
        parser.error(str(exc))
    server, token = build_server(
        args.host,
        args.port,
        profile,
        args.test_timeout_minutes,
    )
    url = f"http://{args.host}:{server.server_port}/?token={token}"
    print(profile["title"])
    print(f"Profile: {profile['id']}")
    print(f"Open: {url}")
    print("The server accepts loopback connections only. Use SSH port forwarding remotely.")

    def stop_server(_signum, _frame) -> None:
        """Schedule shutdown outside the signal handler."""
        threading.Thread(target=server.shutdown, daemon=True).start()

    signal.signal(signal.SIGTERM, stop_server)
    signal.signal(signal.SIGINT, stop_server)
    try:
        server.serve_forever()
    finally:
        server.controller.shutdown()
        server.server_close()


if __name__ == "__main__":
    main()
