#!/usr/bin/env python3
"""Serve the local guard dashboard and safely dispatch allowlisted CLI actions."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit


ROOT = Path(__file__).resolve().parents[1]
UI_ROOT = Path(__file__).resolve().parent / "ui"
CLI = Path(__file__).resolve().parent / "cluster_security.py"
HOST = "127.0.0.1"
PORT = 8765
MAX_REQUEST_BYTES = 4096
COMMAND_TIMEOUT_SECONDS = 300

ACTION_ARGS: dict[str, tuple[str, ...]] = {
    "audit": ("audit",),
    "apply-rules": ("apply-rules",),
    "clear-rules": ("clear-rules",),
    "incident-1": ("drill", "--incident", "1"),
    "incident-2": ("drill", "--incident", "2"),
    "incident-3": ("drill", "--incident", "3"),
    "incident-4": ("drill", "--incident", "4"),
    "drill-all": ("drill", "--incident", "all"),
    "remediate": ("remediate",),
}

COMMAND_LOCK = threading.Lock()


def command_display(args: tuple[str, ...]) -> str:
    command = ["python", "security_guard/cluster_security.py", *args]
    return subprocess.list2cmdline(command)


def run_action(action: str) -> dict[str, Any]:
    args = ACTION_ARGS[action]
    command = [sys.executable, str(CLI), *args]
    displayed_command = ["python", "security_guard/cluster_security.py", *args]
    environment = os.environ.copy()
    environment["MSYS_NO_PATHCONV"] = "1"
    started = time.monotonic()

    with COMMAND_LOCK:
        try:
            result = subprocess.run(
                command,
                cwd=ROOT,
                env=environment,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=COMMAND_TIMEOUT_SECONDS,
                check=False,
            )
        except subprocess.TimeoutExpired as exc:
            elapsed_ms = round((time.monotonic() - started) * 1000)
            stdout = exc.stdout or ""
            stderr = exc.stderr or ""
            if isinstance(stdout, bytes):
                stdout = stdout.decode("utf-8", errors="replace")
            if isinstance(stderr, bytes):
                stderr = stderr.decode("utf-8", errors="replace")
            return {
                "action": action,
                "command": displayed_command,
                "command_display": command_display(args),
                "exit_code": 124,
                "duration_ms": elapsed_ms,
                "stdout": stdout,
                "stderr": (stderr + "\n").lstrip("\n")
                + f"Command timed out after {COMMAND_TIMEOUT_SECONDS} seconds.",
            }

    return {
        "action": action,
        "command": displayed_command,
        "command_display": command_display(args),
        "exit_code": result.returncode,
        "duration_ms": round((time.monotonic() - started) * 1000),
        "stdout": result.stdout,
        "stderr": result.stderr,
    }


class GuardRequestHandler(BaseHTTPRequestHandler):
    server_version = "GuardDashboard/1.0"

    def do_GET(self) -> None:
        path = urlsplit(self.path).path
        if path == "/api/health":
            self._send_json(200, {"ok": True, "host": HOST, "port": PORT})
            return
        if path not in ("/", "/index.html"):
            self.send_error(404, "Not found")
            return

        try:
            page = (UI_ROOT / "index.html").read_bytes()
        except OSError as exc:
            self.send_error(500, f"Could not read dashboard: {exc}")
            return
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(page)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(page)

    def do_POST(self) -> None:
        if urlsplit(self.path).path != "/api/run":
            self.send_error(404, "Not found")
            return

        try:
            content_length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            self._send_json(400, {"error": "Invalid Content-Length."})
            return
        if content_length <= 0 or content_length > MAX_REQUEST_BYTES:
            self._send_json(400, {"error": "Request body size is invalid."})
            return

        try:
            body = json.loads(self.rfile.read(content_length))
        except (json.JSONDecodeError, UnicodeDecodeError):
            self._send_json(400, {"error": "Expected a JSON request body."})
            return
        if not isinstance(body, dict):
            self._send_json(400, {"error": "Expected a JSON object."})
            return

        action = body.get("action")
        if not isinstance(action, str) or action not in ACTION_ARGS:
            self._send_json(
                400,
                {"error": "Unsupported action. Choose a dashboard action."},
            )
            return

        result = run_action(action)
        self._send_json(200, result)

    def _send_json(self, status: int, payload: dict[str, Any]) -> None:
        encoded = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(encoded)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(encoded)

    def log_message(self, format_string: str, *args: object) -> None:
        print(f"[{self.log_date_time_string()}] {format_string % args}")


class LocalDashboardServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def main() -> None:
    os.environ["MSYS_NO_PATHCONV"] = "1"
    if not CLI.is_file() or not (UI_ROOT / "index.html").is_file():
        raise SystemExit("Dashboard files are missing; restore security_guard/ui.")

    server = LocalDashboardServer((HOST, PORT), GuardRequestHandler)
    print(f"Guard dashboard: http://{HOST}:{PORT}/")
    print("Press Ctrl+C to stop the local server.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopping guard dashboard.")
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
