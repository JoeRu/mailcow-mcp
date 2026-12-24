"""Starts the server: python -m mailcow_mcp"""

import os
import signal
import socket
import sys
import threading
from typing import Any

import uvicorn

from mailcow_mcp.app import create_app, server_config
from mailcow_mcp.config import ConfigError, Settings
from mailcow_mcp.logging import log_event, replace_library_logs


def _listen(settings: Settings) -> socket.socket:
    """Listen here, because uvicorn reports a failure only in its own log."""
    sock = socket.socket()
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((settings.listen_host, settings.listen_port))
        sock.listen(128)
    except OSError as error:
        sock.close()
        raise ConfigError(
            f"MCP_LISTEN_PORT: cannot listen on port {settings.listen_port}: {error.strerror}"
        ) from None
    return sock


def _stop(*_: Any) -> None:
    sys.exit(0)


def _report(*_: Any) -> None:
    """Replace a traceback, whose last line could contain anything."""
    log_event("internal_error", detail="unhandled")


def main() -> int:
    # Before the server runs, stop at once. uvicorn has handlers of its own, and after its
    # shutdown repeats the signal, which must not look like a crash.
    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)
    replace_library_logs()
    sys.excepthook = threading.excepthook = sys.unraisablehook = _report
    try:
        settings = Settings.from_env(os.environ)
        sock = _listen(settings)
        app = create_app(settings)
    except ConfigError as error:
        print(f"mailcow-mcp: {error}", file=sys.stderr)
        return 1
    server = uvicorn.Server(server_config(app, settings))
    server.run([sock])
    return 0 if server.started else 1


if __name__ == "__main__":
    sys.exit(main())
