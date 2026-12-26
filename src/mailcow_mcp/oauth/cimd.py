"""Client ID metadata documents (spec 4.4).

Anyone can make the server fetch a document, so the fetch must not reach anything that is
not public, and must end soon. The name is looked up once, all its addresses are checked,
and the connection goes to a checked address. Behind the gate, the add-on has no internet:
then the gate does this, and the add-on starts TLS through it.
"""

import asyncio
import re
import socket
import ssl
from asyncio import StreamReader, StreamWriter
from collections import Counter
from collections.abc import Awaitable, Callable
from concurrent.futures import ThreadPoolExecutor
from typing import Any
from weakref import WeakValueDictionary

import h11

from mailcow_mcp.config import is_hostname
from mailcow_mcp.oauth.clients import (
    URI_CHARS,
    Client,
    clean_name,
    is_redirect_uri,
    parse_json_object,
    uses_codes,
)
from mailcow_mcp.oauth.errors import Rejected
from mailcow_mcp.public_address import NotPublic, check_addresses

Resolver = Callable[[str], list[str]]
"""Returns all addresses of a name. Runs in a worker thread."""
Connector = Callable[[str, str], Awaitable[tuple[StreamReader, StreamWriter]]]
"""Connects to an address, with TLS for a host name."""
Way = Callable[[str], Awaitable[tuple[StreamReader, StreamWriter]]]
"""Connects to a host by its name, with TLS. It looks up and checks the addresses itself."""

_MAX_URL = 2048
_MAX_BODY = 10 * 1024
_MAX_HEAD = 16 * 1024
_MAX_FETCHES = 16
_MAX_FETCHES_PER_HOST = 2
_MAX_WAITING = 48  # for one of these places
_MAX_WAITING_PER_HOST = 8
_MIN_LIFETIME = 5 * 60
_MAX_LIFETIME = 24 * 3600

_CLIENT_URL = re.compile(rf"https://(?P<host>[a-z0-9.-]+)(?::443)?(?P<target>/{URI_CHARS}+)")
_DOT_SEGMENT = re.compile(r"/(?:\.|%2[eE]){1,2}(?:/|$)")


def is_client_url(client_id: str) -> bool:
    """Whether client_id is meant as the URL of a document."""
    return client_id.startswith("https://")


def _split(url: str) -> tuple[str, str]:
    """Return host and request target of a valid client ID. Raises Rejected."""
    match = _CLIENT_URL.fullmatch(url) if len(url) <= _MAX_URL else None
    if not match or not is_hostname(match["host"]):
        raise Rejected("client_url_refused")
    if _DOT_SEGMENT.search(match["target"].partition("?")[0]):
        raise Rejected("client_url_refused")
    return match["host"], match["target"]


def client_url_host(url: str) -> str:
    """Return the host of a valid client ID. Raises Rejected."""
    return _split(url)[0]


def _resolve(host: str) -> list[str]:
    found = socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)
    return [str(address[0]) for *_, address in found]


def tls_connector(context: ssl.SSLContext, port: int = 443) -> Connector:
    """Return a connector that verifies certificates with context."""

    async def connect(address: str, host: str) -> tuple[StreamReader, StreamWriter]:
        return await asyncio.open_connection(address, port, ssl=context, server_hostname=host)

    return connect


_GATE_ANSWER = re.compile(rb"HTTP/1\.1 ([0-9]{3}) [^\r\n]*\r\n(?:[^\r\n]+\r\n)*\r\n")
_GATE_REASONS = {403: "client_address_refused", 503: "client_fetches_busy"}
_MAX_GATE_ANSWER = 1024


def gate_way(gate: str, context: ssl.SSLContext, port: int = 3128) -> Way:
    """Return the way through the gate, which connects only to public addresses. TLS begins
    here, so the gate cannot read the document or change it."""

    async def connect(host: str) -> tuple[StreamReader, StreamWriter]:
        loop = asyncio.get_running_loop()
        found = await loop.getaddrinfo(gate, port, family=socket.AF_INET, type=socket.SOCK_STREAM)
        # A plain socket until TLS begins: a StreamReader could keep bytes that came with the
        # answer, and they would be read as if TLS had protected them.
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            sock.setblocking(False)
            await loop.sock_connect(sock, found[0][4])
            target = f"{host}:443"
            request = f"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n"
            await loop.sock_sendall(sock, request.encode())
            data = b""
            while b"\r\n\r\n" not in data and len(data) <= _MAX_GATE_ANSWER:
                if not (piece := await loop.sock_recv(sock, _MAX_GATE_ANSWER)):
                    break
                data += piece
            # All that has come, so anything after the answer makes it wrong.
            answer = _GATE_ANSWER.fullmatch(data) if len(data) <= _MAX_GATE_ANSWER else None
            status = int(answer[1]) if answer else 0
            if status != 200:
                raise Rejected(_GATE_REASONS.get(status, "client_unreachable"))
            return await asyncio.open_connection(sock=sock, ssl=context, server_hostname=host)
        except BaseException:
            sock.close()
            raise

    return connect


def _lifetime(cache_control: str) -> int:
    """Return for how many seconds a document may be cached."""
    directives = [directive.strip().lower() for directive in cache_control.split(",")]
    if "no-store" in directives or "no-cache" in directives:
        return _MIN_LIFETIME
    for directive in directives:
        if match := re.fullmatch(r'max-age="?0*([0-9]+)"?', directive):
            seconds = int(match[1]) if len(match[1]) < 10 else _MAX_LIFETIME
            return min(max(seconds, _MIN_LIFETIME), _MAX_LIFETIME)
    return _MAX_LIFETIME


async def _request(
    reader: StreamReader, writer: StreamWriter, host: str, target: str
) -> tuple[bytes, int]:
    """Send the request and return body and lifetime. Raises Rejected or RemoteProtocolError."""
    connection = h11.Connection(h11.CLIENT, max_incomplete_event_size=_MAX_HEAD)
    headers = [
        ("Host", host),
        ("Accept", "application/json"),
        ("Accept-Encoding", "identity"),
        ("User-Agent", "oauth-client-metadata-fetcher"),
        ("Connection", "close"),
    ]
    request = h11.Request(method="GET", target=target, headers=headers)
    writer.write((connection.send(request) or b"") + (connection.send(h11.EndOfMessage()) or b""))
    await writer.drain()

    body = bytearray()
    lifetime = _MIN_LIFETIME
    received = 0
    while True:
        event = connection.next_event()
        if event is h11.NEED_DATA:
            data = await reader.read(4096)
            received += len(data)
            # Also limits interim responses and the overhead of chunks.
            if received > 4 * _MAX_HEAD:
                raise Rejected("client_response_refused")
            connection.receive_data(data)
        elif isinstance(event, h11.Response):
            lifetime = _check_response(event)
        elif isinstance(event, h11.Data):
            body += event.data
            if len(body) > _MAX_BODY:
                raise Rejected("client_response_refused")
        elif isinstance(event, h11.EndOfMessage):
            return bytes(body), lifetime
        elif not isinstance(event, h11.InformationalResponse):
            raise Rejected("client_response_refused")


def _check_response(response: h11.Response) -> int:
    """Return the lifetime of the document. Raises Rejected if this cannot be one."""

    def header(name: bytes) -> str:
        return ",".join(v.decode("latin-1") for n, v in response.headers if n == name)

    content_type = header(b"content-type").partition(";")[0].strip().lower()
    if (
        response.status_code != 200
        or not re.fullmatch(r"application/(?:\S+\+)?json", content_type)
        or header(b"content-encoding").strip().lower() not in ("", "identity")
    ):
        raise Rejected("client_response_refused")
    return _lifetime(header(b"cache-control"))


def _needs_no_authentication(document: dict[str, Any]) -> bool:
    """Whether the client can be a public one, the only kind that this server supports."""
    methods = document.get("token_endpoint_auth_methods_supported")
    if isinstance(methods, list) and methods and all(isinstance(m, str) for m in methods):
        return "none" in methods
    return document.get("token_endpoint_auth_method") in (None, "none")


def _parse_document(url: str, body: bytes) -> Client:
    """Return the client described by a document fetched from url. Raises Rejected."""
    document = parse_json_object(body)
    if (
        document is None
        or document.get("client_id") != url
        or not _needs_no_authentication(document)
        or not uses_codes(document)
    ):
        raise Rejected("client_document_invalid")
    name = clean_name(document.get("client_name"))
    uris = document.get("redirect_uris")
    # A document serves many servers, so it may list URIs that only others accept.
    usable = (
        tuple(uri for uri in uris if isinstance(uri, str) and is_redirect_uri(uri))
        if isinstance(uris, list)
        else ()
    )
    if name is None or not usable:
        raise Rejected("client_document_invalid")
    return Client(url, name, usable)


class MetadataFetcher:
    """Fetches documents. Use one instance per process and event loop."""

    def __init__(
        self,
        resolve: Resolver = _resolve,
        connect: Connector | None = None,
        seconds: float = 5,
        *,
        way: Way | None = None,
    ) -> None:
        """With a way, resolve and connect are not used."""
        self.seconds = seconds
        self._way = way
        self._resolve = resolve
        self._connect = connect or tls_connector(ssl.create_default_context())
        self._places = asyncio.Semaphore(_MAX_FETCHES)
        self._host_places: WeakValueDictionary[str, asyncio.Semaphore] = WeakValueDictionary()
        self._running: dict[str, asyncio.Task[tuple[Client, int]]] = {}
        self._hosts = Counter[str]()
        """Number of these by host."""
        # A lookup cannot be interrupted. Its thread stays occupied beyond the time limit,
        # so the lookups have their own few threads.
        self._threads = ThreadPoolExecutor(_MAX_FETCHES, thread_name_prefix="client-lookup")

    async def fetch(self, url: str) -> tuple[Client, int]:
        """Return the client and for how many seconds it may be cached. Raises Rejected.

        Simultaneous calls for the same URL share one request.
        """
        host, target = _split(url)
        task = self._running.get(url)
        if task is None:
            if (
                len(self._running) >= _MAX_FETCHES + _MAX_WAITING
                or self._hosts[host] >= _MAX_FETCHES_PER_HOST + _MAX_WAITING_PER_HOST
            ):
                raise Rejected("client_fetches_busy")
            task = asyncio.create_task(self._fetch(url, host, target))
            self._running[url] = task
            self._hosts[host] += 1
            task.add_done_callback(lambda done: self._finished(url, host, done))
        # A caller that goes away must not stop the request for the others.
        return await asyncio.shield(task)

    def _finished(self, url: str, host: str, task: asyncio.Task[tuple[Client, int]]) -> None:
        del self._running[url]
        self._hosts[host] -= 1
        if not self._hosts[host]:
            del self._hosts[host]
        if not task.cancelled():
            task.exception()  # otherwise asyncio reports it if no caller is left

    async def _fetch(self, url: str, host: str, target: str) -> tuple[Client, int]:
        # Kept in a variable, because the dictionary forgets semaphores that nobody uses.
        host_places = self._host_places.setdefault(host, asyncio.Semaphore(_MAX_FETCHES_PER_HOST))
        try:
            # The time limit includes waiting for a place, first for one of the host, so
            # that requests to a slow host do not take the places of others.
            async with asyncio.timeout(self.seconds) as limit, host_places, self._places:
                if self._way:
                    reader, writer = await self._way(host)
                else:
                    loop = asyncio.get_running_loop()
                    found = await loop.run_in_executor(self._threads, self._resolve, host)
                    deadline = limit.when() or loop.time()
                    reader, writer = await self._open(check_addresses(found), host, deadline)
                try:
                    body, lifetime = await _request(reader, writer, host, target)
                finally:
                    writer.transport.abort()
        except NotPublic:
            raise Rejected("client_address_refused") from None
        except h11.RemoteProtocolError:
            raise Rejected("client_response_refused") from None
        except (OSError, UnicodeError):  # includes TimeoutError and all TLS errors
            raise Rejected("client_unreachable") from None
        return _parse_document(url, body), lifetime

    async def _open(
        self, addresses: list[str], host: str, deadline: float
    ) -> tuple[StreamReader, StreamWriter]:
        """Connect to the first address that works. Each gets a share of the time."""
        loop = asyncio.get_running_loop()
        for index, address in enumerate(addresses):
            share = (deadline - loop.time()) / (len(addresses) - index)
            try:
                async with asyncio.timeout(share):
                    return await self._connect(address, host)
            except OSError:
                continue
        raise ConnectionError
