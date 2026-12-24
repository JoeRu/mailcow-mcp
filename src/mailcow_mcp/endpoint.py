"""HTTP rules around the MCP server and all other routes (spec 6).

The SDK's own checks are not used: they cover only the MCP route, log requests as text, read
bodies of up to 4 MB, and let a call of an older client go on after it disconnected.
"""

import asyncio
from collections.abc import MutableMapping
from ipaddress import ip_address
from typing import Any
from urllib.parse import urlsplit

import anyio
from mcp.server.auth.middleware.bearer_auth import (
    AuthenticatedUser,
    BearerAuthBackend,
    RequireAuthMiddleware,
)
from mcp.server.auth.routes import build_resource_metadata_url
from mcp.server.streamable_http_manager import StreamableHTTPSessionManager
from pydantic import AnyHttpUrl
from starlette.datastructures import Headers, MutableHeaders
from starlette.requests import HTTPConnection, Request
from starlette.responses import JSONResponse, Response
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from mailcow_mcp.config import Settings
from mailcow_mcp.logging import RequestReason, TokenReason, log_event
from mailcow_mcp.mail.errors import Busy
from mailcow_mcp.memory import ORDINARY, ROOM, Memory, Room
from mailcow_mcp.oauth.errors import Rejected
from mailcow_mcp.oauth.provider import CONNECTION, Provider
from mailcow_mcp.signin.address import client_ip

MAX_BODY = 1024 * 1024
MAX_HEADERS = 32 * 1024
MAX_REQUESTS = 256
"""At the same time for each of the two kinds of paths, see Front."""
ANSWER_SECONDS = 120.0
"""How long a client may take to read an answer of /mcp. Until then, the memory is reserved."""
ABORT = "abort"
"""Key in the ASGI state of a function that cuts the connection."""
_ARRIVED = "mailcow_mcp.arrived"
"""Key of the time in the ASGI scope."""
_PIECE = 64 * 1024
HEALTH_PATH = "/healthz"
MCP_PATH = "/mcp"
_CONNECTED_PATHS = (MCP_PATH, "/mcp/token")
_SIGNIN_PATH = "/mcp/signin"  # logs its own refusals
_DEFAULT_PORTS = {"https": ":443", "http": ":80"}


def _reject(scope: Scope, reason: RequestReason) -> None:
    user = scope.get("user")
    known: dict[str, str] = {}
    if isinstance(user, AuthenticatedUser):
        known = {"connection": (user.access_token.claims or {})[CONNECTION]}
    log_event("request_rejected", ip=client_ip(Request(scope)), reason=reason, **known)


def _error(status: int, text: str, headers: dict[str, str] | None = None) -> Response:
    """Return an error in the form that MCP clients expect. No request ID is known."""
    error = {"code": -32600, "message": text}
    return JSONResponse({"jsonrpc": "2.0", "id": None, "error": error}, status, headers)


def _busy() -> Response:
    return _error(503, "The server is busy. Try again soon.", {"Retry-After": "5"})


class Front:
    """Goes around the whole application: limits requests, checks Host, answers /healthz."""

    def __init__(self, app: ASGIApp, settings: Settings) -> None:
        self._app = app
        self._requests = {True: 0, False: 0}
        url = urlsplit(settings.public_url)
        self._hosts = {url.netloc.lower()}
        if url.port is None:
            self._hosts.add(url.netloc.lower() + _DEFAULT_PORTS[url.scheme])

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self._app(scope, receive, send)
            return
        # h11 has a limit, too, but it does not see headers that arrive in one piece.
        if sum(len(name) + len(value) for name, value in scope["headers"]) > MAX_HEADERS:
            _reject(scope, "request_too_large")
            await _error(431, "The request headers are too large.")(scope, receive, send)
            return
        if scope["path"] == HEALTH_PATH:
            await self._health(scope)(scope, receive, send)
            return
        # Mail and tokens have places of their own, so that sign-ins and clients that wait for
        # something else, such as a slow metadata document, cannot take them.
        kind = scope["path"] in _CONNECTED_PATHS
        if self._requests[kind] >= MAX_REQUESTS:
            _reject(scope, "server_busy")
            await _busy()(scope, receive, send)
            return
        self._requests[kind] += 1
        try:
            await self._forward(scope, receive, send)
        finally:
            self._requests[kind] -= 1

    async def _forward(self, scope: Scope, receive: Receive, send: Send) -> None:
        path = scope["path"]
        hosts = Headers(scope=scope).getlist("host")
        if len(hosts) != 1 or hosts[0].lower() not in self._hosts:
            _reject(scope, "host_refused")
            await _error(421, "This server is not available under this name.")(scope, receive, send)
            return

        async def watched(message: Message) -> None:
            if (
                message["type"] == "http.response.start"
                and message["status"] == 405
                and path != _SIGNIN_PATH
            ):
                _reject(scope, "method_refused")
            await send(message)

        await self._app(scope, receive, watched)

    @staticmethod
    def _health(scope: Scope) -> Response:
        """Answer only Docker's health check, not requests that come through nginx."""
        peer = scope["client"][0] if scope["client"] else ""
        try:
            direct = ip_address(peer).is_private and "x-real-ip" not in Headers(scope=scope)
        except ValueError:
            direct = False
        if not direct:
            return Response("Not Found", 404)
        return JSONResponse({"status": "ok"}, headers={"Cache-Control": "no-store"})


async def _read(scope: Scope, receive: Receive) -> bytes | None:
    """Return the body, or None if it is too large. Raises EOFError if the client left."""
    length = Headers(scope=scope).get("content-length", "")
    if length.isdecimal() and int(length[:20]) > MAX_BODY:
        return None
    body = bytearray()
    while True:
        message = await receive()
        if message["type"] == "http.disconnect":
            raise EOFError
        body += message.get("body", b"")
        if len(body) > MAX_BODY:
            return None
        if not message.get("more_body"):
            return bytes(body)


async def _send_slowly(scope: Scope, answer: list[Message], send: Send) -> None:
    """Send an answer as fast as the client reads it, but cut a client that takes too long.

    Given a whole body, uvicorn would keep what is unread and report it as sent.
    """
    try:
        async with asyncio.timeout(ANSWER_SECONDS):
            for message in answer:
                body = message.get("body", b"")
                for start in range(0, len(body), _PIECE):
                    more = message.get("more_body", False) or start + _PIECE < len(body)
                    piece = body[start : start + _PIECE]
                    await send({"type": message["type"], "body": piece, "more_body": more})
                if not body:
                    await send(message)
    except TimeoutError:
        _reject(scope, "answer_not_read")
        abort = scope.get("state", {}).get(ABORT)
        if abort:
            abort()
            await asyncio.sleep(0)  # now the HTTP server knows


class McpEndpoint:
    """The route /mcp. Checks a request, then gives it to the SDK."""

    def __init__(
        self,
        manager: StreamableHTTPSessionManager,
        provider: Provider,
        settings: Settings,
        memory: Memory,
    ) -> None:
        url = AnyHttpUrl(settings.public_url)
        parts = urlsplit(settings.public_url)
        self._origin = f"{parts.scheme}://{parts.netloc}".lower()
        self._manager = manager
        self._memory = memory
        self._tokens = BearerAuthBackend(provider, resource_server_url=url)
        self._protected = RequireAuthMiddleware(
            self._serve,
            [],
            build_resource_metadata_url(url),
            scopes_supported=list(settings.max_permission.scopes),
        )

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        async def uncached(message: Message) -> None:
            if message["type"] == "http.response.start":
                MutableHeaders(raw=message["headers"])["Cache-Control"] = "no-store"
            await send(message)

        scope[_ARRIVED] = asyncio.get_running_loop().time()
        response = await self._check(scope)
        await (response or self._protected)(scope, receive, uncached)

    async def _check(self, scope: MutableMapping[str, Any]) -> Response | None:
        """Refuse a request, or add the user to its scope if it has a valid token."""
        headers = Headers(scope=scope)
        if any(origin.lower() != self._origin for origin in headers.getlist("origin")):
            _reject(scope, "origin_refused")
            return _error(403, "Requests from this origin are not allowed.")
        if scope["method"] != "POST":  # logged by Front
            return _error(405, "Only POST is supported.", {"Allow": "POST"})
        try:
            found = await self._tokens.authenticate(HTTPConnection(scope))
        except Rejected as error:  # the store failed, which says nothing about the token
            log_event("oauth_rejected", ip=client_ip(Request(scope)), reason=error.reason)
            return _error(503, "The server is not available at the moment.", {"Retry-After": "30"})
        if found:
            scope["auth"], scope["user"] = found
        elif headers.get("authorization", "").lower().startswith("bearer "):
            reason: TokenReason = "token_invalid"
            log_event("token_rejected", ip=client_ip(Request(scope)), reason=reason)
        return None

    async def _serve(self, scope: Scope, receive: Receive, send: Send) -> None:
        room = scope[ROOM] = self._memory.room(scope[_ARRIVED])
        try:
            await room.enough(ORDINARY)
            await self._handle(scope, receive, send, room)
        except Busy:
            _reject(scope, "server_busy")
            await _busy()(scope, receive, send)
        finally:
            room.leave()

    async def _handle(self, scope: Scope, receive: Receive, send: Send, room: Room) -> None:
        try:
            body = await _read(scope, receive)
        except EOFError:
            return
        if body is None:
            _reject(scope, "request_too_large")
            await _error(413, "The request is larger than 1 MB.")(scope, receive, send)
            return

        messages: list[Message] = [{"type": "http.request", "body": body, "more_body": False}]

        async def replay() -> Message:
            if not messages:
                await anyio.sleep_forever()  # the watcher ends everything on a disconnect
            return messages.pop()

        # Cancelling the SDK's request also cancels the tool call.
        async with anyio.create_task_group() as group:

            async def watch() -> None:
                while (await receive())["type"] != "http.disconnect":
                    pass
                group.cancel_scope.cancel()

            answer: list[Message] = []

            async def collect(message: Message) -> None:
                answer.append(message)

            group.start_soon(watch)
            # Sent only afterwards, so that of all copies only one waits for a slow client.
            await self._manager.handle_request(scope, replay, collect)
            room.now(sum(len(message.get("body", b"")) for message in answer))
            await _send_slowly(scope, answer, send)
            group.cancel_scope.cancel()
