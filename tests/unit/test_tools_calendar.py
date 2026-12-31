"""The tools for calendars, over HTTP with the SDK's client, and a CalDAV server behind them."""

import asyncio
from collections.abc import Iterator
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest
from dav_server import MAILBOX, DavServer, multistatus, response
from mcp_site import MODES, McpSite, data, error, issue_tokens, make_settings
from oauth_server import PASSWORD, events
from test_dav_calendar import BASE, collection

from mailcow_mcp.config import CalendarLevel, Grant, Permission
from mailcow_mcp.dav import client
from mailcow_mcp.mail import errors


@pytest.fixture
def dav(certificate: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[DavServer]:
    server = DavServer(certificate)
    server.password = PASSWORD
    server.base = BASE
    server.answers[BASE] = (
        207,
        multistatus(
            response(BASE, name="Calendar"),
            collection("team", "boss@example.org", "read", "write"),
            collection("holidays", "boss@example.org", "read"),
            collection("personal", MAILBOX, "read", "write"),
        ),
    )
    monkeypatch.setattr(client, "PORT", server.server_address[1])
    yield server
    server.close()


def new_site(directory: Path, certificate: Path, mailbox: Any, level: str) -> McpSite:
    env = {"MCP_ALLOW_CALENDAR": level, "MCP_TLS_CA_FILE": str(certificate)}
    # MCP_GATE takes only the name of a container, so the address is set afterwards.
    return McpSite(replace(make_settings(directory, **env), gate="127.0.0.1"), mailbox)


@pytest.fixture
def mcp(tmp_path: Path, certificate: Path, mailbox: Any, dav: DavServer) -> Iterator[McpSite]:
    site = new_site(tmp_path, certificate, mailbox, "write")
    with site.serve():
        yield site


def token(mcp: McpSite, calendar: CalendarLevel = "read", shared: bool = False) -> str:
    grant = Grant(Permission.READ, calendar=calendar, calendar_shared=shared)
    issued = asyncio.run(issue_tokens(mcp.provider, Permission.READ, grant=grant))
    access: str = issued["access_token"]
    return access


def listed(mcp: McpSite, token: str) -> set[str]:
    found = mcp.client(lambda client: client.list_tools(), MODES[0], token)
    return {each.name for each in found.tools}


def outcome(capsys: pytest.CaptureFixture[str]) -> tuple[Any, ...]:
    event = [event for event in events(capsys) if event["event"] == "tool_call"][-1]
    return event["tool"], event["count"], event["outcome"]


def writable(mcp: McpSite, token: str) -> dict[str, bool]:
    found = data(mcp.call(token, "list_calendars"))
    return {each["name"]: each["writable"] for each in found["calendars"]}


def test_list(mcp: McpSite, capsys: Any) -> None:
    access = token(mcp, "write")
    assert "list_calendars" in listed(mcp, access)
    found = data(mcp.call(access, "list_calendars"))
    own, *others = found["calendars"]
    assert own == {
        "name": "personal",
        "untrusted_title": "Title personal",
        "kind": "own",
        "writable": True,
    }
    assert [(each["name"], each["kind"], each["writable"]) for each in others] == [
        ("team", "shared", False),
        ("holidays", "shared", False),
    ]
    assert "belong to others" in others[0]["reason"]
    assert others[1]["reason"] == "You may only read this calendar."
    assert any("untrusted_" in note for note in found["notes"])
    assert outcome(capsys) == ("list_calendars", 3, "ok")


def test_writable_follows_the_rights(mcp: McpSite) -> None:
    assert writable(mcp, token(mcp)) == {"personal": False, "team": False, "holidays": False}
    shared = token(mcp, "write", shared=True)
    assert writable(mcp, shared) == {"personal": True, "team": True, "holidays": False}


def test_needs_the_right(mcp: McpSite, dav: DavServer, capsys: Any) -> None:
    access = mcp.token(Permission.READ)
    assert "list_calendars" not in listed(mcp, access)
    assert "'Read calendars'" in error(mcp.call(access, "list_calendars"))
    assert outcome(capsys) == ("list_calendars", 0, "permission_denied")
    assert dav.requests == []


def test_switched_off_for_the_server(
    tmp_path: Path, certificate: Path, mailbox: Any, dav: DavServer
) -> None:
    site = new_site(tmp_path, certificate, mailbox, "no")
    with site.serve():
        access = site.token(Permission.READ)
        assert "list_calendars" not in listed(site, access)
        assert "(MCP_ALLOW_CALENDAR)" in error(site.call(access, "list_calendars"))
    assert dav.requests == []


def test_refused_password(mcp: McpSite, dav: DavServer, capsys: Any) -> None:
    dav.password = "another one"
    access = token(mcp)
    for _ in range(2):
        assert "'Read calendars'" in error(mcp.call(access, "list_calendars"))
        assert outcome(capsys) == ("list_calendars", 0, "calendar_not_allowed")
    assert len(dav.requests) == 1 and mcp.alive(access)


def test_password_that_is_gone(mcp: McpSite, dav: DavServer, capsys: Any) -> None:
    def refuse() -> None:
        raise errors.CredentialsRejected

    dav.password = "another one"
    mcp.mailbox.on_login = refuse
    access = token(mcp)
    assert "sign in again" in error(mcp.call(access, "list_calendars"))
    assert outcome(capsys) == ("list_calendars", 0, "signed_out") and not mcp.alive(access)


def test_a_failure_is_not_an_empty_list(mcp: McpSite, dav: DavServer, capsys: Any) -> None:
    dav.answers[BASE] = (500, b"")
    assert error(mcp.call(token(mcp), "list_calendars"))
    assert outcome(capsys) == ("list_calendars", 0, "temporary")
