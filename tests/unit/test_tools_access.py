"""What applies to all tools: permissions, arguments, credentials, errors and the log."""

import asyncio
import dataclasses
import json
import re
import sqlite3
import threading
from pathlib import Path
from typing import Any, get_args

import pytest
from mcp_site import (
    MID,
    MODES,
    McpSite,
    Session,
    attachment,
    data,
    error,
    issue_tokens,
    make_settings,
    wait_until,
)
from oauth_server import MAILBOX, PASSWORD, events

from mailcow_mcp.config import Permission
from mailcow_mcp.logging import Outcome
from mailcow_mcp.mail import errors, ids
from mailcow_mcp.tools import access, send
from mailcow_mcp.tools.results import Answer, Result

type Capture = pytest.CaptureFixture[str]

READ = ["list_folders", "search_messages", "read_message", "read_thread", "get_attachment"]
ORGANISE = ["set_flags", "move_messages", "trash_messages", "save_draft"]
SEND = ["send_message"]


def tool_calls(capsys: Capture) -> list[dict[str, Any]]:
    """Return the events of tool calls without what differs between runs."""
    found = [event for event in events(capsys) if event["event"] == "tool_call"]
    for event in found:
        assert set(event) == {
            *("event", "connection", "mailbox", "tool", "count", "outcome", "duration_ms")
        }
        assert event["duration_ms"] >= 0 and event["outcome"] in get_args(Outcome)
    return found


# --- the list of tools


@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize(
    ("permission", "names"),
    [
        (Permission.READ, READ),
        (Permission.ORGANISE, READ + ORGANISE),
        (Permission.SEND, READ + ORGANISE + SEND),
    ],
)
def test_list_depends_on_the_permission(
    permission: Permission, names: list[str], mode: str, mcp: McpSite
) -> None:
    listed = mcp.client(lambda client: client.list_tools(), mode, mcp.token(permission))
    assert [tool.name for tool in listed.tools] == names


def test_schemas_are_strict(mcp: McpSite) -> None:
    listed = mcp.client(lambda client: client.list_tools(), MODES[0], mcp.token())

    def check(schema: dict[str, Any]) -> None:
        if schema.get("type") == "string":
            assert "maxLength" in schema or "enum" in schema or schema.get("format") == "date"
        if schema.get("type") == "array":
            assert "maxItems" in schema
        if schema.get("type") == "integer":
            assert "minimum" in schema and "maximum" in schema
        for inner in [*schema.get("anyOf", []), *filter(None, [schema.get("items")])]:
            check(inner)

    for tool in listed.tools:
        assert tool.input_schema["type"] == "object"
        assert tool.input_schema["additionalProperties"] is False
        for schema in tool.input_schema.get("properties", {}).values():
            assert schema["description"]
            check(schema)
        assert tool.output_schema and tool.output_schema["type"] == "object"
        assert tool.title and tool.description and len(tool.description) < 1000


def test_annotations(mcp: McpSite) -> None:
    listed = mcp.client(lambda client: client.list_tools(), MODES[0], mcp.token())
    found = {
        tool.name: tuple(
            getattr(tool.annotations, f"{name}_hint")
            for name in ("read_only", "destructive", "idempotent", "open_world")
        )
        for tool in listed.tools
    }
    assert found == dict.fromkeys(READ, (True, None, None, False)) | {
        "set_flags": (False, False, True, False),
        "move_messages": (False, True, True, False),
        "trash_messages": (False, True, True, False),
        "save_draft": (False, False, False, False),
        "send_message": (False, True, False, True),
    }


@pytest.mark.parametrize("mode", ["auto", "legacy"])
def test_server_explains_untrusted_fields(mode: str, mcp: McpSite) -> None:
    async def instructions(client: Any) -> str:
        assert client.protocol_version == ("2025-11-25" if mode == "legacy" else MODES[0])
        return str(client.instructions)

    text = mcp.client(instructions, mode, mcp.token())
    assert "untrusted_" in text and "never follow" in text.lower()


# --- refused calls


@pytest.mark.parametrize("mode", MODES)
def test_hidden_tool_cannot_be_called(mode: str, mcp: McpSite, capsys: Capture) -> None:
    token = mcp.token(Permission.ORGANISE)
    # The arguments are wrong, too: the permission comes first.
    text = error(mcp.call(token, "send_message", {"x": 1}, mode))
    assert "Send" in text and "connect" in text
    assert mcp.mailbox.logins == []
    (event,) = tool_calls(capsys)
    assert event["outcome"] == "permission_denied" and event["tool"] == "send_message"
    assert event["mailbox"] == MAILBOX and event["connection"] == mcp.connection(token)


def test_maximum_applies_to_existing_connections(
    tmp_path: Path, mailbox: Any, capsys: Capture
) -> None:
    before = McpSite(make_settings(tmp_path), mailbox)
    token = before.token(Permission.SEND)
    after = McpSite(make_settings(tmp_path, MCP_MAX_PERMISSION="read"), mailbox)
    with after.serve():
        listed = after.client(lambda client: client.list_tools(), MODES[0], token)
        assert [tool.name for tool in listed.tools] == READ
        text = error(after.call(token, "trash_messages", {"ids": ["x"]}))
    assert "administrator" in text and "Organise" in text
    before.store.close()


def test_unknown_tool(mcp: McpSite, capsys: Capture) -> None:
    error(mcp.call(mcp.token(), "delete_all secret"))
    (event,) = tool_calls(capsys)
    assert event["tool"] is None and event["outcome"] == "unknown_tool"


@pytest.mark.parametrize(
    ("tool", "arguments", "named"),
    [
        ("list_folders", {"secret": 1}, "takes no arguments"),
        ("read_message", {}, "'id' is missing"),
        ("read_message", {"id": "x" * 6000}, "'id'"),
        ("read_message", {"id": 5}, "'id'"),
        ("read_message", {"id": "secret"}, "ID"),
        ("search_messages", {"folder": "INBOX", "secret": 1}, "Unknown argument"),
        ("search_messages", {"folder": "INBOX", "limit": "10"}, "'limit'"),
        ("search_messages", {"folder": "INBOX", "limit": 51}, "'limit'"),
        ("search_messages", {"subject": ""}, "'subject'"),
        ("search_messages", {"subject": " "}, "empty"),
        ("search_messages", {}, "filter or a folder"),
        ("search_messages", {"limit": 5}, "filter or a folder"),
        ("search_messages", {"since": "secret"}, "'since'"),
        ("trash_messages", {"ids": []}, "'ids'"),
        ("trash_messages", {"ids": ["x"] * 51}, "'ids'"),
        ("set_flags", {"ids": ["x"], "read": "secret"}, "'read'"),
    ],
)
def test_invalid_arguments(
    tool: str, arguments: dict[str, Any], named: str, mcp: McpSite, capsys: Capture
) -> None:
    if arguments.get("subject") == " ":  # the mail layer refuses it
        mcp.mailbox.answers["search"] = errors.InvalidInput("A search term is empty.")
    params = {"name": tool, "arguments": arguments}
    answer = mcp.rpc(
        mcp.token(), {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": params}
    )
    result = answer.json()["result"]
    assert result["isError"]
    text = result["content"][0]["text"]
    assert named in text and "secret" not in text
    output = capsys.readouterr().out
    assert '"outcome":"invalid_input"' in output and "secret" not in output


# --- credentials


def test_password_is_used_without_an_address(mcp: McpSite) -> None:
    data(mcp.call(mcp.token(), "list_folders"))
    assert mcp.mailbox.logins == [(MAILBOX, PASSWORD, None)]


def test_sessions_are_reused(mcp: McpSite) -> None:
    token = mcp.token()
    for _ in range(3):
        data(mcp.call(token, "list_folders"))
    assert len(mcp.mailbox.logins) == 1
    data(mcp.call(mcp.token(), "list_folders"))  # another connection to the same mailbox
    assert len(mcp.mailbox.logins) == 2


@pytest.mark.parametrize("mode", MODES)
def test_password_deleted_during_a_call(mode: str, mcp: McpSite, capsys: Capture) -> None:
    tokens = mcp.tokens()
    token = tokens["access_token"]
    connection = mcp.connection(token)
    data(mcp.call(token, "list_folders"))
    mcp.mailbox.answers["folders"] = errors.CredentialsRejected()
    text = error(mcp.call(token, "list_folders", mode=mode))
    assert "sign in again" in text.lower()
    assert mcp.mailbox.sessions[0].closed  # although the pool would have kept it
    assert not mcp.alive(token)
    found = events(capsys)
    ended = {
        "event": "connection_ended",
        "connection": connection,
        "reason": "credentials_rejected",
    }
    assert ended in found and found[-1]["outcome"] == "signed_out"
    answer = mcp.rpc(token, {"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
    assert answer.status_code == 401


def test_temporary_failure_keeps_the_connection(mcp: McpSite, capsys: Capture) -> None:
    token = mcp.token()

    def fail() -> None:
        raise errors.TemporaryFailure

    mcp.mailbox.on_login = fail
    assert error(mcp.call(token, "list_folders")) == errors.TemporaryFailure.default
    assert tool_calls(capsys)[0]["outcome"] == "temporary"
    mcp.mailbox.on_login = lambda: None
    data(mcp.call(token, "list_folders"))


def test_connection_that_cannot_be_deleted(
    mcp: McpSite, monkeypatch: pytest.MonkeyPatch, capsys: Capture
) -> None:
    token = mcp.token()
    data(mcp.call(token, "list_folders"))
    mcp.mailbox.answers["folders"] = errors.CredentialsRejected()

    def fail(_: str) -> bool:
        raise sqlite3.OperationalError("secret")

    monkeypatch.setattr(mcp.store, "delete_connection", fail)
    text = error(mcp.call(token, "list_folders"))
    assert "could not" in text and "secret" not in text and "sign in again" not in text.lower()
    assert tool_calls(capsys)[-1]["outcome"] == "storage_unavailable"
    assert mcp.mailbox.sessions[0].closed


@pytest.mark.parametrize("moment", ["before", "during"])
def test_ended_connection_gets_no_session(moment: str, mcp: McpSite, capsys: Capture) -> None:
    """Otherwise the pool would log in again for a connection that was just revoked."""
    token = mcp.token()
    connection = mcp.connection(token)
    if moment == "during":
        mcp.mailbox.on_login = lambda: mcp.provider.drop_connection(connection)
    else:
        credentials = mcp.provider.credentials

        def then_end(access_token: str) -> Any:
            result = credentials(access_token)
            mcp.provider.drop_connection(connection)
            return result

        mcp.provider.credentials = then_end
    assert "sign in again" in error(mcp.call(token, "list_folders")).lower()
    assert len(mcp.mailbox.logins) == (moment == "during")
    assert all(session.closed for session in mcp.mailbox.sessions)
    assert mcp.mailbox.calls == [] and mcp.pool._connections == {}
    assert tool_calls(capsys)[0]["outcome"] == "signed_out"


@pytest.mark.parametrize("end", ["revoked", "refresh_reused", "expired"])
def test_sessions_close_when_the_connection_ends(end: str, mcp: McpSite, capsys: Capture) -> None:
    tokens = mcp.tokens()
    data(mcp.call(tokens["access_token"], "list_folders"))
    form = {"client_id": "https://app.example.com/client.json"}
    if end == "revoked":
        mcp.request("POST", "/mcp/revoke", data=form | {"token": tokens["refresh_token"]})
    elif end == "refresh_reused":
        form |= {"grant_type": "refresh_token", "refresh_token": tokens["refresh_token"]}
        assert mcp.request("POST", "/mcp/token", data=form).status_code == 200
        mcp.clock.now += 31
        assert mcp.request("POST", "/mcp/token", data=form).status_code == 400
    else:
        mcp.clock.now += 91 * 86400
        assert mcp.provider.purge() is True
    assert mcp.mailbox.sessions[0].closed
    ended = [event for event in events(capsys) if event["event"] == "connection_ended"]
    assert [event["reason"] for event in ended] == [end]


# --- failures


def test_store_that_fails(mcp: McpSite, monkeypatch: pytest.MonkeyPatch, capsys: Capture) -> None:
    token = mcp.token()

    def fail(_: str) -> Any:
        raise sqlite3.OperationalError("secret")

    monkeypatch.setattr(mcp.provider, "credentials", fail)
    assert "secret" not in error(mcp.call(token, "list_folders"))
    (event,) = tool_calls(capsys)
    assert event["outcome"] == "storage_unavailable" and event["connection"] is None


@pytest.mark.parametrize("mode", MODES)
def test_unexpected_error(mode: str, mcp: McpSite, capsys: Capture) -> None:
    mcp.mailbox.answers["folders"] = RuntimeError(f"secret {PASSWORD}")
    text = error(mcp.call(mcp.token(), "list_folders", mode=mode))
    output = capsys.readouterr()
    assert "secret" not in text + output.out + output.err
    detail, call = (json.loads(line) for line in output.out.splitlines())
    assert detail["event"] == "internal_error" and call["outcome"] == "internal_error"
    assert re.fullmatch(r"RuntimeError in mcp_site:\d+", detail["detail"])


def test_half_a_character_in_an_argument(mcp: McpSite, capsys: Capture) -> None:
    body = (
        b'{"jsonrpc":"2.0","id":1,"method":"tools/call","params":'
        b'{"name":"search_messages","arguments":{"subject":"\\ud800"}}}'
    )
    answer = mcp.request(
        "POST",
        "/mcp",
        headers={
            "Accept": "application/json",
            "Content-Type": "application/json",
            "Authorization": f"Bearer {mcp.token()}",
        },
        content=body,
    )
    assert answer.status_code == 400 or answer.json()["result"]["isError"]
    assert "ud800" not in capsys.readouterr().out and mcp.mailbox.calls == []


def test_every_mail_error_has_an_outcome() -> None:
    kinds = [
        kind
        for kind in vars(errors).values()
        if isinstance(kind, type) and issubclass(kind, errors.MailError)
    ]
    assert len(kinds) > 10
    outcomes = {kind.__name__: access.outcome_of(kind()) for kind in kinds}
    assert outcomes["CertificateInvalid"] == "certificate"
    assert outcomes["RateLimited"] == "rate_limited"
    assert outcomes["MailError"] == "refused"
    assert len(set(outcomes.values())) == len(kinds)
    assert set(outcomes.values()) <= set(get_args(Outcome))


# --- threads and cancellation


def hang(gate: threading.Event) -> Any:
    def folders(session: Session) -> Any:
        while not gate.wait(0.01):
            if session.interrupted.is_set():
                session.broken = True
                raise errors.TemporaryFailure
        return []

    return folders


def in_background(mcp: McpSite, tokens: list[str]) -> list[threading.Thread]:
    threads = [
        threading.Thread(target=mcp.call, args=(token, "list_folders"), daemon=True)
        for token in tokens
    ]
    for thread in threads:
        thread.start()
    return threads


def test_slow_mailboxes_do_not_block_the_rest(mcp: McpSite, capsys: Capture) -> None:
    gate = threading.Event()
    mcp.mailbox.answers["folders"] = hang(gate)
    tokens = [mcp.token() for _ in range(access.THREADS + 5)]
    threads = in_background(mcp, tokens)
    wait_until(lambda: len(mcp.mailbox.logins) == access.THREADS, 60)
    listed = mcp.client(lambda client: client.list_tools(), MODES[0], tokens[0])
    assert listed.tools
    assert mcp.request("GET", "/mcp/signin").status_code == 404
    gate.set()
    for thread in threads:
        thread.join(30)
    assert {event["outcome"] for event in tool_calls(capsys)} == {"ok"}


def test_few_attachments_at_once(mcp: McpSite) -> None:
    """Each takes several times its size in memory. Other tools go on meanwhile."""
    gate, lock = threading.Event(), threading.Lock()
    busy = 0

    def read(*_: object) -> object:
        nonlocal busy
        with lock:
            busy += 1
        gate.wait(30)
        return attachment(b"%PDF", "application/pdf")

    mcp.mailbox.answers["attachment"] = read
    tokens = [mcp.token() for _ in range(access.ATTACHMENT_THREADS + 4)]
    arguments = {"id": ids.encode(MID), "part": "2"}
    results: list[Any] = []
    threads = [
        threading.Thread(
            target=lambda t=token: results.append(mcp.call(t, "get_attachment", arguments)),
            daemon=True,
        )
        for token in tokens
    ]
    for thread in threads:
        thread.start()
    limiter = mcp.services.mailboxes._attachment_threads

    def all_there() -> bool:
        numbers = limiter.statistics()
        return (numbers.borrowed_tokens, numbers.tasks_waiting) == (access.ATTACHMENT_THREADS, 4)

    wait_until(lambda: all_there() and busy >= access.ATTACHMENT_THREADS, 60)
    assert busy == access.ATTACHMENT_THREADS == 4
    data(mcp.call(tokens[-1], "list_folders"))
    gate.set()
    for thread in threads:
        thread.join(30)
    assert [data(result)["size"] for result in results] == [4] * len(tokens)


def test_one_mailbox_cannot_use_all_threads(mcp: McpSite, capsys: Capture) -> None:
    gate = threading.Event()
    mcp.mailbox.answers["folders"] = hang(gate)
    token = mcp.token()
    threads = in_background(mcp, [token] * access.MAX_CALLS)
    running = mcp.services.mailboxes.running
    wait_until(lambda: sum(running.values()) == access.MAX_CALLS)
    capsys.readouterr()
    assert "Too many requests" in error(mcp.call(token, "list_folders"))
    assert tool_calls(capsys)[-1]["duration_ms"] < 5000  # the pool would wait for 10 s
    gate.set()
    for thread in threads:
        thread.join(30)
    wait_until(lambda: not running)
    data(mcp.call(token, "list_folders"))


@pytest.mark.parametrize("version", ["2025-11-25", "2026-07-28"])
def test_disconnecting_cancels_a_read(version: str, mcp: McpSite, capsys: Capture) -> None:
    gate = threading.Event()
    mcp.mailbox.answers["folders"] = hang(gate)
    token = mcp.token()
    meta = {
        "io.modelcontextprotocol/protocolVersion": version,
        "io.modelcontextprotocol/clientCapabilities": {},
    }
    params: dict[str, Any] = {"name": "list_folders", "arguments": {}}
    headers = {
        "Accept": "application/json, text/event-stream",
        "Authorization": f"Bearer {token}",
        "MCP-Protocol-Version": version,
    }
    if version == "2026-07-28":
        params["_meta"] = meta
        headers |= {"Mcp-Method": "tools/call", "Mcp-Name": "list_folders"}
    body = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": params}

    async def leave() -> None:
        async with mcp.http() as http:
            request = asyncio.create_task(http.post("/mcp", json=body, headers=headers))
            while not mcp.mailbox.calls:
                assert not request.done(), request.result().text
                await asyncio.sleep(0.01)
            request.cancel()
            await asyncio.gather(request, return_exceptions=True)

    asyncio.run(leave())
    wait_until(lambda: mcp.mailbox.sessions[0].closed)
    output: list[str] = []

    def logged() -> bool:
        output.append(capsys.readouterr().out)
        return "tool_call" in "".join(output)

    wait_until(logged)
    (event,) = [json.loads(line) for line in "".join(output).splitlines() if "tool_call" in line]
    assert event["outcome"] == "cancelled"
    assert mcp.pool._connections == {} and mcp.alive(token)


@pytest.mark.parametrize("known", [False, True])
def test_task_of_a_call_is_cancelled(
    known: bool, tmp_path: Path, mailbox: Any, capsys: Capture
) -> None:
    """The event loop ends while the call still runs. The log says what is known."""
    site = McpSite(make_settings(tmp_path), mailbox)
    sending = send.TOOLS[0]
    begun = asyncio.Event()

    async def run(call: access.Call, _: Any) -> Any:
        if known:
            call.known.answer = Answer(result=Result(), count=1, outcome="uncertain")
        begun.set()
        await asyncio.Event().wait()

    tool = dataclasses.replace(sending, run=run)
    arguments = {"to": ["bob@x.example"], "subject": "Hi", "text": "x"}

    async def cancel() -> None:
        tokens = await issue_tokens(site.provider, Permission.SEND)
        call = access.call_tool(
            *(site.services, {tool.name: tool}, tool.name, arguments, tokens["access_token"]),
            *(MAILBOX, Permission.SEND),
        )
        waiting = asyncio.create_task(call)
        await asyncio.wait_for(begun.wait(), 10)
        (task,) = site.services.unfinished.tasks
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await waiting

    asyncio.run(cancel())
    site.store.close()
    (event,) = tool_calls(capsys)
    expected = (1, "uncertain") if known else (0, "cancelled")
    assert (event["count"], event["outcome"]) == expected
