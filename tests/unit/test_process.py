"""The real process, `python -m mailcow_mcp`, without a mail server."""

import asyncio
import json
import os
import signal
import threading
import time
from pathlib import Path
from typing import Any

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

from mailcow_mcp import __main__, __version__, app
from mailcow_mcp.config import Permission
from mailcow_mcp.oauth.provider import Provider
from mailcow_mcp.store import Store
from mailcow_mcp.tools import access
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
        token = asyncio.run(issue_tokens(provider, Permission.READ))["access_token"]
        store.close()
        for mode in MODES:
            tools = site.client(lambda client: client.list_tools(), mode, token).tools
            assert len(tools) == 6
            assert "not available" in error(site.call(token, "list_folders", mode=mode))
        process.send_signal(number)
        out, err = process.communicate(timeout=30)
    assert process.returncode == 0 and err == ""
    lines = [json.loads(line) for line in out.splitlines()]
    # The store above is a second connection. It can block the first purge of the process.
    blocked = {"event": "purge_incomplete", "reason": "blocked"}
    lines = [line for line in lines if {k: line[k] for k in line if k != "time"} != blocked]
    names = [line["event"] for line in lines]
    assert names == ["started", "forwarding_inactive", "tool_call", "tool_call", "stopped"]
    del lines[0]["time"], lines[-1]["time"]
    assert lines[-1] == {"event": "stopped"}
    assert lines[0] == {
        "event": "started",
        "version": __version__,
        "max_permission": "send",
        "require_app_password": True,
        "allow_dcr": True,
        "allow_filters": True,
        "allow_contacts": False,
        "allow_contact_write": False,
        "allow_calendar": "no",
        "allow_calendar_shared": True,
        "allow_calendar_invite": False,
        "allow_forward": True,
        "allow_delete": True,
        "allow_shared": True,
        "send_limit_per_hour": 20,
        "max_recipients": 20,
        "attachment_max_mb": 5,
        "forward_max_mb": 25,
        "refresh_token_days": 90,
        "gate": False,
    }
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


def test_started_says_that_there_is_a_gate(tmp_path: Path) -> None:
    with running(environment(tmp_path, free_port(), MCP_GATE="gate")) as process:
        assert process.stdout
        line = json.loads(process.stdout.readline())
    assert (line["event"], line["gate"]) == ("started", True)


def test_started_says_which_critical_rights_are_offered(tmp_path: Path) -> None:
    env = environment(
        tmp_path, free_port(), MCP_ALLOW_FILTER_FORWARD="false", MCP_ALLOW_SHARED_FOLDERS="false"
    )
    with running(env) as process:
        assert process.stdout
        line = json.loads(process.stdout.readline())
    offered = line["allow_forward"], line["allow_delete"], line["allow_shared"]
    assert offered == (False, True, False)


def test_contacts_without_a_gate_stay_off(tmp_path: Path) -> None:
    env = environment(tmp_path, free_port(), MCP_ALLOW_CONTACTS="true")
    with running(env) as process:
        assert process.stdout
        started, inactive = (json.loads(process.stdout.readline()) for _ in range(2))
    assert (started["event"], started["allow_contacts"]) == ("started", False)
    del inactive["time"]
    assert inactive == {"event": "contacts_inactive", "reason": "no_gate"}


def test_contacts_with_a_gate(tmp_path: Path) -> None:
    env = environment(tmp_path, free_port(), MCP_ALLOW_CONTACTS="true", MCP_GATE="gate")
    with running(env) as process:
        assert process.stdout
        started = json.loads(process.stdout.readline())
        process.send_signal(signal.SIGTERM)
        out, _ = process.communicate(timeout=30)
    assert (started["event"], started["allow_contacts"]) == ("started", True)
    assert started["allow_contact_write"] is False
    assert "contacts_inactive" not in out


def test_contact_write_with_contacts(tmp_path: Path) -> None:
    env = environment(
        tmp_path,
        free_port(),
        MCP_ALLOW_CONTACTS="true",
        MCP_ALLOW_CONTACT_WRITE="true",
        MCP_GATE="gate",
    )
    with running(env) as process:
        assert process.stdout
        started = json.loads(process.stdout.readline())
        process.send_signal(signal.SIGTERM)
        out, _ = process.communicate(timeout=30)
    assert started["allow_contact_write"] is True
    assert "contacts_inactive" not in out


@pytest.mark.parametrize(
    ("changes", "reasons"),
    [
        ({}, ["write_without_contacts"]),
        ({"MCP_GATE": "gate"}, ["write_without_contacts"]),
        ({"MCP_ALLOW_CONTACTS": "true"}, ["no_gate", "write_without_contacts"]),
    ],
    ids=["neither", "no contacts", "no gate"],
)
def test_contact_write_without_contacts_stays_off(
    changes: dict[str, str], reasons: list[str], tmp_path: Path
) -> None:
    env = environment(tmp_path, free_port(), MCP_ALLOW_CONTACT_WRITE="true", **changes)
    with running(env) as process:
        assert process.stdout
        started = json.loads(process.stdout.readline())
        inactive = [json.loads(process.stdout.readline()) for _ in reasons]
    assert started["allow_contact_write"] is False
    assert [(e["event"], e["reason"]) for e in inactive] == [
        ("contacts_inactive", reason) for reason in reasons
    ]


def test_port_in_use(tmp_path: Path) -> None:
    with free_socket() as sock:
        process = start(environment(tmp_path, sock.getsockname()[1]))
        _, err = process.communicate(timeout=30)
    assert process.returncode == 1 and len(err.splitlines()) == 1 and "MCP_LISTEN_PORT" in err


@pytest.mark.parametrize(
    ("finish", "numbers", "kind"),
    [
        ("0.5", [signal.SIGTERM], "task"),
        ("50", [signal.SIGTERM, signal.SIGTERM], "task"),
        ("50", [signal.SIGINT, signal.SIGINT], "task"),
        ("0.5", [signal.SIGTERM], "thread"),
    ],
)
def test_stopped_during_a_send(
    finish: str, numbers: list[signal.Signals], kind: str, tmp_path: Path
) -> None:
    """With a thread that hangs, only the limit for the whole shutdown ends the process."""
    port = free_port()
    script = str(Path(__file__).with_name("slow_process.py"))
    with running(environment(tmp_path, port), script, finish, "8", kind) as process:
        settings = make_settings(tmp_path)
        store = Store(settings.data_dir / "mailcow-mcp.db")
        provider = Provider(settings, store, load_server_secret(settings.secret_dir), Documents())
        token = asyncio.run(issue_tokens(provider, Permission.SEND))["access_token"]
        store.close()
        message = {"to": ["b@x.example"], "subject": "s", "text": "t"}
        params = {"name": "send_message", "arguments": message}
        body = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": params}
        answers: list[Any] = []
        thread = threading.Thread(target=lambda: answers.append(HttpSite(port).rpc(token, body)))
        thread.start()
        assert process.stdout
        lines = []
        while "smtp_started" not in "".join(lines):
            lines.append(process.stdout.readline())
        started = time.monotonic()
        for number in numbers:
            process.send_signal(number)
            time.sleep(0.5)
        out, err = process.communicate(timeout=30)
        assert time.monotonic() - started < 12
        thread.join(10)
    assert (process.returncode, err) == (0, "")
    (answer,) = answers
    assert answer.status_code == 200
    assert answer.json()["result"]["structuredContent"]["status"] == "uncertain"
    (event,) = [json.loads(line) for line in out.splitlines() if "tool_call" in line]
    assert (event["outcome"], event["count"]) == ("uncertain", 1)


def test_times_of_the_shutdown_fit_together() -> None:
    answered = app.FINISH_SECONDS + access.ABORT_SECONDS
    assert answered < app.GRACE_SECONDS < __main__.STOP_SECONDS < 40


@pytest.mark.parametrize(("gate", "level"), [("gate", "write"), ("", "no")])
def test_calendar_at_the_start(gate: str, level: str, tmp_path: Path) -> None:
    env = environment(tmp_path, free_port(), MCP_ALLOW_CALENDAR="write", MCP_GATE=gate)
    with running(env) as process:
        assert process.stdout
        started = json.loads(process.stdout.readline())
        inactive = None if gate else json.loads(process.stdout.readline())
    assert started["allow_calendar"] == level
    if inactive:
        del inactive["time"]
        assert inactive == {"event": "calendar_inactive", "reason": "no_gate"}
