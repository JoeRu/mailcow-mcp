"""The whole application on a real HTTP port, with faked mail, for the SDK's client."""

import asyncio
import base64
import hashlib
import json
import secrets
import socket
import subprocess
import sys
import threading
import time
from collections.abc import Awaitable, Callable, Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from html import unescape
from pathlib import Path
from typing import Any

import httpx2
from mcp.client import Client as McpClient
from mcp.client.auth import OAuthClientProvider
from mcp.client.streamable_http import streamable_http_client
from mcp.shared.auth import (
    AuthorizationCodeResult,
    OAuthClientInformationFull,
    OAuthClientMetadata,
    OAuthToken,
)
from mcp_types import CallToolResult
from oauth_server import CALLBACK, CLIENT_URL, MAILBOX, PASSWORD, URL, Clock, Documents, query
from signin_site import Method, returned, token_in

from mailcow_mcp.app import HttpServer, create_app
from mailcow_mcp.config import Grant, Permission, Settings
from mailcow_mcp.mail import errors, sieve
from mailcow_mcp.mail.ids import MessageId
from mailcow_mcp.mail.imap import (
    Address,
    Attachment,
    Folder,
    FolderChange,
    ItemResult,
    Message,
    MessageSummary,
    NeedsRoom,
    Original,
    SearchPage,
    Thread,
)
from mailcow_mcp.mail.sieve import ScriptName

MODES = ["2026-07-28", "legacy"]  # legacy: the newest version with a handshake, 2025-11-25
NOW = datetime(2026, 12, 24, 10, 0, tzinfo=UTC)
IP = "203.0.113.7"
MID = MessageId("INBOX", 7, 42)
ORIGIN = "https://mail.example.org"


def summary(uid: int = 42, **changes: Any) -> MessageSummary:
    values: dict[str, Any] = {
        "id": MessageId("INBOX", 7, uid),
        "sender": Address("Jörg", "joerg@sender.example"),
        "to": (Address("", MAILBOX),),
        "cc": (),
        "subject": "Größe",
        "date": NOW,
        "received": NOW,
        "unread": True,
        "flagged": False,
        "size": 1234,
        "partial": False,
        "sender_ambiguous": False,
    }
    return MessageSummary(**(values | changes))


def message(**changes: Any) -> Message:
    values: dict[str, Any] = {
        "summary": summary(),
        "reply_to": (),
        "message_id": "<1@sender.example>",
        "in_reply_to": None,
        "references": (),
        "body": "Hello\n",
        "body_format": "plain",
        "body_offset": 0,
        "next_offset": None,
        "attachments": (),
        "partial": False,
        "body_partial": False,
        "attachments_partial": False,
    }
    return Message(**(values | changes))


def attachment(data: bytes, content_type: str, name: str | None = "a.bin", **changes: Any) -> Any:
    values: dict[str, Any] = {"part": "2", "charset": None, "damaged": False} | changes
    return Attachment(filename=name, content_type=content_type, data=data, **values)


class Session:
    """Stands in for ImapSession. `mailbox` decides what the methods return."""

    def __init__(self, mailbox: "Mailbox") -> None:
        self.mailbox = mailbox
        self.broken = self.closed = False
        self.interrupted = threading.Event()

    def is_alive(self) -> bool:
        return not self.broken and not self.interrupted.is_set()

    def interrupt(self) -> None:
        self.interrupted.set()

    def close(self) -> None:
        self.broken = self.closed = True

    def __getattr__(self, name: str) -> Any:
        if name not in self.mailbox.answers:
            raise AttributeError(name)

        def method(*args: Any, room: int | None = None, **kwargs: Any) -> Any:
            needed = self.mailbox.needs.get(name, 0)
            if room is not None and room < needed:
                raise NeedsRoom(needed)
            self.mailbox.calls.append((name, args, kwargs))
            answer = self.mailbox.answers[name]
            if callable(answer):
                answer = answer(self, *args, **kwargs)
            if isinstance(answer, Exception):
                raise answer
            return answer

        return method


class Scripts:
    """Stands in for the ManageSieve server. Sessions behave like ScriptSession."""

    def __init__(self) -> None:
        self.stored: dict[str, str | Exception] = {}
        """By name. An error stands for a text that cannot be read."""
        self.active: str | None = None
        self.offered = {"fileinto", "imap4flags", "vacation", "envelope", "date", "variables"}
        self.refused = False
        self.problem: str | None = None
        """What the server finds wrong with every script."""
        self.logins: list[tuple[str, str]] = []
        self.timeouts: list[float] = []
        self.calls: list[tuple[str, ...]] = []
        self.before: dict[str, Callable[[ScriptsSession], object]] = {}
        """Called by method, before it does anything."""
        self.after: dict[str, Callable[[ScriptsSession], object]] = {}
        self.sessions: list[ScriptsSession] = []

    def login(
        self, settings: Settings, mailbox: str, password: str, timeout: float = 30.0
    ) -> "ScriptsSession":
        self.logins.append((mailbox, password))
        self.timeouts.append(timeout)
        self.before.get("login", lambda _: None)(ScriptsSession(self))
        if self.refused:
            raise errors.SieveNotAllowed
        self.sessions.append(ScriptsSession(self))
        return self.sessions[-1]

    @property
    def changes(self) -> list[tuple[str, ...]]:
        return [call for call in self.calls if call[0] in ("put", "activate", "delete", "rename")]


class ScriptsSession:
    def __init__(self, server: Scripts) -> None:
        self.server = server
        self.more_scripts = False
        self.closed = False
        self.interrupted = threading.Event()

    def __enter__(self) -> "ScriptsSession":
        return self

    def __exit__(self, *_: object) -> None:
        self.closed = True

    def interrupt(self) -> None:
        self.interrupted.set()

    @contextmanager
    def _command(self, method: str, *names: str, text: str = "") -> Iterator[None]:
        for name in names:
            sieve._name(name)
        sieve._text(text)
        if self.interrupted.is_set():
            raise errors.TemporaryFailure
        self.server.calls.append((method, *names))
        self.server.before.get(method, lambda _: None)(self)
        yield
        self.server.after.get(method, lambda _: None)(self)

    def _existing(self, name: str) -> None:
        if name not in self.server.stored:
            raise errors.NotFound("The filter script does not exist (any more).")

    def extensions(self) -> frozenset[str]:
        return frozenset(self.server.offered)

    def scripts(self) -> list[ScriptName]:
        with self._command("scripts"):
            found = [ScriptName(name, name == self.server.active) for name in self.server.stored]
            self.more_scripts = len(found) > 100
            rest = [script for script in found[100:] if script.active]
            return found[: 100 - len(rest)] + rest

    def get(self, name: str) -> str:
        with self._command("get", name):
            self._existing(name)
            text = self.server.stored[name]
            if isinstance(text, Exception):
                raise text
            return text

    def check(self, text: str) -> str | None:
        with self._command("check", text=text):
            return self.server.problem

    def put(self, name: str, text: str) -> None:
        with self._command("put", name, text=text):
            if self.server.problem:
                raise errors.MailError("The mail server refused the filter request.")
            self.server.stored[name] = text

    def activate(self, name: str) -> None:
        with self._command("activate", name):
            self._existing(name)
            self.server.active = name

    def delete(self, name: str) -> None:
        with self._command("delete", name):
            self._existing(name)
            if name == self.server.active:
                raise errors.InvalidInput("This is not possible with the active filter script.")
            del self.server.stored[name]

    def rename(self, name: str, new_name: str) -> None:
        with self._command("rename", name, new_name):
            self._existing(name)
            if new_name in self.server.stored:
                raise errors.ScriptExists
            self.server.stored[new_name] = self.server.stored.pop(name)
            if self.server.active == name:
                self.server.active = new_name


class Mailbox:
    def __init__(self) -> None:
        self.sieve = Scripts()
        self.logins: list[tuple[str, str, str | None]] = []
        self.timeouts: list[float | None] = []
        self.sessions: list[Session] = []
        self.calls: list[tuple[str, tuple[Any, ...], dict[str, Any]]] = []
        self.needs: dict[str, int] = {}
        """Bytes of memory by method."""
        self.on_login: Callable[[], None] = lambda: None
        self.answers: dict[str, Any] = {
            "folders": [Folder("INBOX", "inbox", 3, 1), Folder("Entwürfe", "drafts", 0, 0)],
            "own_folders": frozenset({"INBOX", "Entwürfe", "Invoices", "Trash"}),
            "search": SearchPage((summary(),), None, 1),
            "message": message(),
            "thread": Thread((summary(1), summary()), False, False),
            "attachment": attachment(b"\x00\x01", "application/octet-stream"),
            "original": lambda _, mid, attachments: Original(message(summary=summary(id=mid))),
            "set_flags": lambda _, ids, read, flagged, **__: [ItemResult(i, True) for i in ids],
            "move": lambda _, ids, target, allow_shared=False, **__: [
                ItemResult(i, True, None, MessageId(target, 9, i.uid)) for i in ids
            ],
            "trash": lambda _, ids, **__: [
                ItemResult(i, True, None, MessageId("Trash", 9, i.uid)) for i in ids
            ],
            "append": None,
            "create_folder": lambda _, name: FolderChange(name, True),
            "rename_folder": lambda _, name, new_name: FolderChange(new_name, True),
            "trash_folder": lambda _, name: FolderChange(f"Trash/{name}", True),
            "subscribe_folder": lambda _, name, wanted: FolderChange(name, True),
        }

    def login(
        self,
        settings: Settings,
        mailbox: str,
        password: str,
        ip: Any = None,
        *,
        timeout: float | None = None,
    ) -> Session:
        self.logins.append((mailbox, password, ip))
        self.timeouts.append(timeout)
        self.on_login()
        self.sessions.append(Session(self))
        return self.sessions[-1]

    def called(self, name: str) -> list[tuple[tuple[Any, ...], dict[str, Any]]]:
        return [(args, kwargs) for method, args, kwargs in self.calls if method == name]


def free_socket() -> socket.socket:
    """Return a listening socket on a port that the tests may use."""
    for _ in range(200):
        sock = socket.socket()
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            sock.bind(("127.0.0.1", 24000 + secrets.randbelow(1000)))
        except OSError:
            sock.close()
            continue
        sock.listen(100)
        return sock
    raise OSError("no free port")


class Nginx(httpx2.AsyncBaseTransport):
    """Sends requests for the public address to the test server, as nginx would."""

    def __init__(self, port: int, headers: dict[str, str] | None = None) -> None:
        self.port = port
        self.headers = {"X-Real-IP": IP} if headers is None else headers
        self.inner = httpx2.AsyncHTTPTransport()

    async def handle_async_request(self, request: httpx2.Request) -> httpx2.Response:
        # A new request, because the client compares cookies with the public address.
        passed_on = httpx2.Request(
            request.method,
            request.url.copy_with(scheme="http", host="127.0.0.1", port=self.port),
            headers=self.headers | dict(request.headers),
            stream=request.stream,
            extensions=request.extensions,
        )
        return await self.inner.handle_async_request(passed_on)

    async def aclose(self) -> None:
        await self.inner.aclose()


async def issue_tokens(
    provider: Any,
    permission: Permission,
    mailbox: str = MAILBOX,
    password: str = PASSWORD,
    filters: bool = False,
    contacts: bool = False,
    grant: Grant | None = None,
) -> dict[str, Any]:
    """Sign in without the page and return the token response.

    grant: for rights that the other arguments cannot express. It replaces them.
    """
    verifier = secrets.token_urlsafe(32)
    digest = hashlib.sha256(verifier.encode()).digest()
    challenge = base64.urlsafe_b64encode(digest).decode().rstrip("=")
    client = Documents().clients[CLIENT_URL]
    started = await provider.authorize(client, CALLBACK, None, challenge)
    url = await provider.finish_signin(
        started.pending_id,
        started.secret,
        mailbox,
        password,
        grant or Grant(permission, filters, contacts),
    )
    tokens: dict[str, Any] = await provider.exchange_code(
        CLIENT_URL, query(url)["code"], verifier, CALLBACK
    )
    return tokens


class HttpSite:
    """Talks to a server on a local port. Also used for the real process."""

    url = URL

    def __init__(self, port: int) -> None:
        self.port = port

    def http(self, headers: dict[str, str] | None = None, **options: Any) -> httpx2.AsyncClient:
        return httpx2.AsyncClient(
            transport=Nginx(self.port, headers), base_url=ORIGIN, timeout=45, **options
        )

    def request(
        self, method: str, path: str, proxy: dict[str, str] | None = None, **options: Any
    ) -> httpx2.Response:
        async def run() -> httpx2.Response:
            async with self.http(proxy) as http:
                return await http.request(method, path, **options)

        return asyncio.run(run())

    def rpc(
        self, token: str | None, body: object, version: str | None = "2025-11-25", **headers: str
    ) -> httpx2.Response:
        """Send one message to /mcp without the SDK."""
        sent = {"Accept": "application/json, text/event-stream"}
        if version:
            sent["MCP-Protocol-Version"] = version
        if token:
            sent["Authorization"] = f"Bearer {token}"
        sent |= {name.replace("_", "-"): value for name, value in headers.items()}
        return self.request("POST", "/mcp", headers=sent, json=body)

    def client[T](self, use: Callable[[McpClient], Awaitable[T]], mode: str, auth: Any = None) -> T:
        """Run use with the SDK's client. auth is an access token or an httpx2.Auth."""

        async def run() -> T:
            options: dict[str, Any] = (
                {"headers": {"Authorization": f"Bearer {auth}"}}
                if isinstance(auth, str)
                else {"auth": auth}
            )
            async with self.http(**options) as http:
                transport = streamable_http_client(self.url, http_client=http)
                async with McpClient(transport, mode=mode) as client:
                    return await use(client)

        return asyncio.run(run())

    def call(
        self, token: str, tool: str, arguments: dict[str, Any] | None = None, mode: str = MODES[0]
    ) -> CallToolResult:
        return self.client(lambda client: client.call_tool(tool, arguments or {}), mode, token)


class McpSite(HttpSite):
    def __init__(self, settings: Settings, mailbox: Mailbox) -> None:
        self.settings = settings
        self.mailbox = mailbox
        self.method = Method()
        self.clock = Clock()
        self.app = create_app(settings, fetcher=Documents(), method=self.method, clock=self.clock)
        self.services = self.app.state.services
        self.provider = self.services.provider
        self.store = self.services.store
        self.pool = self.services.pool

    def tokens(
        self,
        permission: Permission = Permission.SEND,
        mailbox: str = MAILBOX,
        filters: bool = False,
        contacts: bool = False,
    ) -> dict[str, Any]:
        issued = issue_tokens(self.provider, permission, mailbox, PASSWORD, filters, contacts)
        return asyncio.run(issued)

    def token(
        self,
        permission: Permission = Permission.SEND,
        mailbox: str = MAILBOX,
        filters: bool = False,
        contacts: bool = False,
    ) -> str:
        access: str = self.tokens(permission, mailbox, filters, contacts)["access_token"]
        return access

    def connection(self, token: str) -> str:
        found: str = self.provider.credentials(token).connection_id
        return found

    def alive(self, token: str) -> bool:
        return asyncio.run(self.provider.verify_token(token)) is not None

    def post_call(self, token: str, tool: str, arguments: dict[str, Any]) -> httpx2.Response:
        """Call a tool with one request and no SDK, which would hide the status."""
        params = {"name": tool, "arguments": arguments}
        body = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": params}
        return self.rpc(token, body)

    @contextmanager
    def serve(self) -> Iterator[None]:
        with free_socket() as sock:
            super().__init__(sock.getsockname()[1])
            self.server = server = HttpServer(self.app, self.settings)
            thread = threading.Thread(target=server.run, args=([sock],))
            thread.start()
            try:
                wait_until(lambda: server.started or not thread.is_alive())
                assert server.started
                yield
            finally:
                server.should_exit = True
                thread.join(60)
                assert not thread.is_alive()


def wait_until(condition: Callable[[], object], seconds: float = 10) -> None:
    """Wait for something that another thread does."""
    deadline = time.monotonic() + seconds
    while not condition():
        assert time.monotonic() < deadline, "it did not happen"
        time.sleep(0.005)


def data(result: CallToolResult) -> dict[str, Any]:
    """Return the structured result, which the text must repeat."""
    assert not result.is_error, result.content
    first = result.content[0]
    assert first.type == "text"
    assert json.loads(first.text) == result.structured_content
    structured: dict[str, Any] = result.structured_content
    return structured


def error(result: CallToolResult) -> str:
    assert result.is_error and result.structured_content is None
    (only,) = result.content
    assert only.type == "text"
    return only.text


def make_settings(directory: Path, **env: str) -> Settings:
    return Settings.from_env(
        {
            "MAILCOW_HOSTNAME": "mail.example.org",
            "MCP_DATA_DIR": str(directory / "data"),
            "MCP_SECRET_DIR": str(directory / "secret"),
            "MCP_IMAP_HOST": "127.0.0.1",
            "MCP_SMTP_HOST": "127.0.0.1",
        }
        | env
    )


class Storage:
    tokens: OAuthToken | None = None
    client: OAuthClientInformationFull | None = None

    async def get_tokens(self) -> OAuthToken | None:
        return self.tokens

    async def set_tokens(self, tokens: OAuthToken) -> None:
        self.tokens = tokens

    async def get_client_info(self) -> OAuthClientInformationFull | None:
        return self.client

    async def set_client_info(self, client_info: OAuthClientInformationFull) -> None:
        self.client = client_info


def oauth(
    site: HttpSite,
    storage: Storage,
    client_url: str | None,
    mailbox: str,
    password: str,
    *levels: str,
    forward_to: str = "",
) -> OAuthClientProvider:
    """Return the SDK's OAuth client, with a user who signs in on our page."""
    answers: list[str] = []

    async def browse(url: str) -> None:
        async with site.http() as browser:
            page = (await browser.get(url)).headers["location"]
            form = {
                "csrf": token_in((await browser.get(page)).text),
                "mailbox": mailbox,
                "password": password,
                "permission": list(levels),
            }
            if forward_to:  # the addresses below the box for "forward"
                form["forward_to"] = forward_to
            answers.append(returned(await browser.post(page, data=form)))

    async def callback() -> AuthorizationCodeResult:
        return AuthorizationCodeResult(**query(unescape(answers[-1])))

    return OAuthClientProvider(
        site.url,
        OAuthClientMetadata(client_name="SDK", redirect_uris=[CALLBACK]),  # type: ignore[list-item]
        storage,
        browse,
        callback,
        client_metadata_url=client_url,
    )


def start(env: dict[str, str], *command: str) -> subprocess.Popen[str]:
    command = (sys.executable, *(command or ("-m", "mailcow_mcp")))
    pipe = subprocess.PIPE
    return subprocess.Popen(command, env=env, stdout=pipe, stderr=pipe, text=True)


@contextmanager
def running(env: dict[str, str], *command: str) -> Iterator[subprocess.Popen[str]]:
    process = start(env, *command)
    try:
        wait_until(lambda: process.poll() is not None or accepts(int(env["MCP_LISTEN_PORT"])), 30)
        assert process.poll() is None, process.communicate()
        yield process
    finally:
        process.kill()
        process.wait()


def accepts(port: int) -> bool:
    with socket.socket() as sock:
        return sock.connect_ex(("127.0.0.1", port)) == 0


@contextmanager
def stopped_during_a_call(
    site: McpSite,
    tool: str,
    arguments: dict[str, Any],
    begun: Callable[[], object],
    filters: bool = False,
    contacts: bool = False,
    token: str | None = None,
) -> Iterator[list[Any]]:
    """Stop the server while a client waits for a call. Afterwards, the list has the answer."""
    answers: list[Any] = []
    with site.serve():
        token = token or site.token(filters=filters, contacts=contacts)
        thread = threading.Thread(
            target=lambda: answers.append(site.post_call(token, tool, arguments))
        )
        thread.start()
        wait_until(begun)
        site.server.should_exit = True
        yield answers
        thread.join(30)
    assert not thread.is_alive()


def structured(answers: list[Any]) -> Any:
    (answer,) = answers
    assert answer.status_code == 200, answer.text
    return answer.json()["result"]


@contextmanager
def unread(
    mcp: McpSite, token: str, tool: str, arguments: dict[str, Any]
) -> Iterator[socket.socket]:
    """Call a tool and read only the status line of the answer."""
    params = {"name": tool, "arguments": arguments}
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": params})
    head = (
        "POST /mcp HTTP/1.1\r\nHost: mail.example.org\r\nX-Real-IP: 203.0.113.7\r\n"
        f"Accept: application/json, text/event-stream\r\nAuthorization: Bearer {token}\r\n"
        "MCP-Protocol-Version: 2025-11-25\r\nContent-Type: application/json\r\n"
        f"Content-Length: {len(body)}\r\n\r\n"
    )
    with socket.socket() as sock:
        # Before connecting, so that not much fits into the kernel's buffers on any machine.
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 64 * 1024)
        sock.settimeout(30)
        sock.connect(("127.0.0.1", mcp.port))
        sock.sendall((head + body).encode())
        yield sock
