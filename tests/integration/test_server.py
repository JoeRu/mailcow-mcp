"""The real process with the test mailcow. Start with tests/integration/run.sh.

An SDK client registers, signs in on the page and calls the tools over HTTP.
"""

import asyncio
import json
import os
import secrets
import signal
import tempfile
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

import pytest
from every_tool import put_conversation, use_every_tool
from helpers import ALICE, BOB, RUN, MakeFolder, Password, wait_for
from mcp_site import (
    MODES,
    HttpSite,
    Storage,
    data,
    error,
    free_socket,
    issue_tokens,
    oauth,
    running,
)
from oauth_server import Documents

from mailcow_mcp.app import DATABASE
from mailcow_mcp.config import Permission, Settings
from mailcow_mcp.mail.imap import ImapSession
from mailcow_mcp.oauth.provider import Provider
from mailcow_mcp.store import Store
from mailcow_mcp.vault import load_server_secret

pytestmark = pytest.mark.mailcow


class Server(HttpSite):
    def __init__(self, directory: Path) -> None:
        with free_socket() as sock:
            super().__init__(sock.getsockname()[1])
        self.env = {
            "PATH": os.environ["PATH"],
            "PYTHONPATH": os.environ.get("PYTHONPATH", ""),
            "MAILCOW_HOSTNAME": "mail.mcptest.example",
            "MCP_PUBLIC_URL": "https://mail.example.org/mcp",
            "MCP_TLS_CA_FILE": str(RUN / "ca.pem"),
            "MCP_DATA_DIR": str(directory / "data"),
            "MCP_SECRET_DIR": str(directory / "secret"),
            "MCP_LISTEN_HOST": "127.0.0.1",
            "MCP_LISTEN_PORT": str(self.port),
        }

    def sign_in(self, mailbox: str, password: str, *levels: str) -> str:
        storage = Storage()
        auth = oauth(self, storage, None, mailbox, password, *levels)
        self.client(lambda client: client.list_tools(), MODES[0], auth)
        assert storage.tokens
        return Password(storage.tokens.access_token)


@pytest.fixture
def server() -> Iterator[Server]:
    with tempfile.TemporaryDirectory() as directory:
        yield Server(Path(directory))


def resident(pid: int) -> int:
    """Return the memory of a process in MiB."""
    [line] = [
        line for line in Path(f"/proc/{pid}/status").read_text().splitlines() if "VmRSS" in line
    ]
    return int(line.split()[1]) // 1024


def test_every_tool(
    server: Server,
    session: ImapSession,
    bob: ImapSession,
    make_folder: MakeFolder,
    subject: str,
    credentials: dict[str, str],
) -> None:
    folder = make_folder(f"mcptest-{secrets.token_hex(4)}")
    target = make_folder(f"mcptest-{secrets.token_hex(4)} Größe")
    put_conversation(session, folder, subject)

    # Read the log all the time: the server waits if the pipe, which can be small, is full.
    with ThreadPoolExecutor(1) as reader, running(server.env) as process:
        assert process.stdout and process.stderr
        log = reader.submit(process.stdout.read)
        token = server.sign_in(ALICE, credentials["ALICE_NARROW"], "organise", "send")
        at_rest = resident(process.pid)
        calls = 0

        def call(tool: str, arguments: dict[str, Any], mode: str) -> Any:
            nonlocal calls
            calls += 1
            return server.call(token, tool, arguments, mode)

        for mode in MODES:
            mid = use_every_tool(call, folder, target, subject, BOB, mode)
        for each in session.folders():
            if each.name.startswith(f"Trash/{folder} "):
                session._imap.start(30)
                session._client.unsubscribe_folder(each.name)
                session._client.delete_folder(each.name)
        trashed = data(call("trash_messages", {"ids": [mid]}, MODES[0]))
        assert trashed["results"][0]["status"] == "done"

        arrived = wait_for(bob, subject)
        assert arrived.sender and arrived.sender.email == ALICE
        assert len(bob.message(arrived.id).attachments) == 2
        print(f"memory: {at_rest} MiB after the sign-in, {resident(process.pid)} MiB at the end")

        process.send_signal(signal.SIGTERM)
        process.wait(40)
        out, err = log.result(5), process.stderr.read()
    assert process.returncode == 0 and err == ""
    events = [json.loads(line) for line in out.splitlines()]
    tools = [event for event in events if event["event"] == "tool_call"]
    assert len(tools) == calls
    assert [event["outcome"] for event in tools].count("ok") == calls - 2
    for private in (subject.split()[0], "joerg", BOB, "Ignore", folder, token):
        assert private not in out
    assert credentials["ALICE_NARROW"] not in out


def test_password_that_no_longer_exists(server: Server) -> None:
    """Dovecot accepts a password for up to 5 minutes after it was deleted (spec 2). So this
    connection has one that mailcow never knew."""
    with running(server.env) as process:
        settings = Settings.from_env(server.env)
        store = Store(settings.data_dir / DATABASE)
        provider = Provider(settings, store, load_server_secret(settings.secret_dir), Documents())
        wrong = Password(secrets.token_hex(12))
        tokens = asyncio.run(issue_tokens(provider, Permission.SEND, ALICE, wrong))
        store.close()
        token = Password(tokens["access_token"])
        for _ in range(5):
            text = error(server.call(token, "list_folders"))
            if "too long" not in text:
                break
            # Dovecot delays answers to an address that sent wrong passwords before. A
            # timeout says nothing about the password, so the connection must still exist.
        assert "sign in again" in text
        ping = {"jsonrpc": "2.0", "id": 1, "method": "ping"}
        assert server.rpc(token, ping).status_code == 401
        process.terminate()
        out, _ = process.communicate(timeout=40)
    assert '"reason":"credentials_rejected"' in out and '"outcome":"signed_out"' in out


def test_permissions_and_wrong_passwords(server: Server, credentials: dict[str, str]) -> None:
    with running(server.env) as process:
        token = server.sign_in(ALICE, credentials["ALICE_NARROW"])
        tools = server.client(lambda client: client.list_tools(), "legacy", token).tools
        assert [tool.name for tool in tools][-1] == "get_attachment" and len(tools) == 5
        message = {"to": [BOB], "subject": "mcptest", "text": "no"}
        assert "'Send'" in error(server.call(token, "send_message", message))
        with pytest.raises(BaseException):  # noqa: B017 - a group of the SDK's exceptions
            server.sign_in(ALICE, secrets.token_hex(12))
        process.terminate()
        out, _ = process.communicate(timeout=40)
    [refused] = [json.loads(line) for line in out.splitlines() if "signin_failed" in line]
    assert (refused["reason"], refused["ip"]) == ("bad_credentials", "203.0.113.7")
