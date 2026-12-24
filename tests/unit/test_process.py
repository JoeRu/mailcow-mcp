"""The real process, `python -m mailcow_mcp`, without a mail server."""

import json
import os
import signal
from pathlib import Path

import pytest
from mcp_site import (
    MODES,
    HttpSite,
    error,
    free_socket,
    issue_tokens,
    make_settings,
    running,
    start,
)
from oauth_server import PASSWORD, Documents

from mailcow_mcp.config import Permission
from mailcow_mcp.oauth.provider import Provider
from mailcow_mcp.store import Store
from mailcow_mcp.vault import load_server_secret


def environment(directory: Path, port: int, **changes: str) -> dict[str, str]:
    return {
        "PATH": os.environ["PATH"],
        "MAILCOW_HOSTNAME": "mail.example.org",
        "MCP_DATA_DIR": str(directory / "data"),
        "MCP_SECRET_DIR": str(directory / "secret"),
        "MCP_IMAP_HOST": "127.0.0.1",  # nothing listens on the mail ports of this address
        "MCP_SMTP_HOST": "127.0.0.1",
        "MCP_LISTEN_HOST": "127.0.0.1",
        "MCP_LISTEN_PORT": str(port),
    } | changes


def free_port() -> int:
    with free_socket() as sock:
        port: int = sock.getsockname()[1]
        return port


@pytest.mark.parametrize("number", [signal.SIGTERM, signal.SIGINT])
def test_process(number: signal.Signals, tmp_path: Path) -> None:
    port = free_port()
    with running(environment(tmp_path, port)) as process:
        site = HttpSite(port)
        assert site.request("GET", "/healthz", {}).json() == {"status": "ok"}
        settings = make_settings(tmp_path)
        store = Store(settings.data_dir / "mailcow-mcp.db")
        provider = Provider(settings, store, load_server_secret(settings.secret_dir), Documents())
        import asyncio

        token = asyncio.run(issue_tokens(provider, Permission.READ))["access_token"]
        store.close()
        for mode in MODES:
            tools = site.client(lambda client: client.list_tools(), mode, token).tools
            assert len(tools) == 5
            assert "not available" in error(site.call(token, "list_folders", mode=mode))
        process.send_signal(number)
        out, err = process.communicate(timeout=30)
    assert process.returncode == 0 and err == ""
    lines = [json.loads(line) for line in out.splitlines()]
    assert [line["event"] for line in lines] == ["forwarding_inactive", "tool_call", "tool_call"]
    assert PASSWORD not in out and token not in out


@pytest.mark.parametrize(
    ("changes", "named"),
    [
        ({"MAILCOW_HOSTNAME": ""}, "MAILCOW_HOSTNAME"),
        ({"MCP_MAX_PERMISSION": "all"}, "MCP_MAX_PERMISSION"),
        ({"MCP_DATA_DIR": "/proc/nothing"}, "MCP_DATA_DIR"),
        ({"MCP_SECRET_DIR": "/proc/nothing"}, "MCP_SECRET_DIR"),
        ({"MCP_TLS_CA_FILE": "/etc/hostname"}, "MCP_TLS_CA_FILE"),
        ({"MCP_LISTEN_PORT": "99999"}, "MCP_LISTEN_PORT"),
    ],
)
def test_configuration_errors(changes: dict[str, str], named: str, tmp_path: Path) -> None:
    process = start(environment(tmp_path, free_port(), **changes))
    out, err = process.communicate(timeout=30)
    assert process.returncode == 1 and out == ""
    (line,) = err.splitlines()
    assert named in line and "Traceback" not in line


def test_port_in_use(tmp_path: Path) -> None:
    with free_socket() as sock:
        process = start(environment(tmp_path, sock.getsockname()[1]))
        _, err = process.communicate(timeout=30)
    assert process.returncode == 1 and len(err.splitlines()) == 1 and "MCP_LISTEN_PORT" in err
