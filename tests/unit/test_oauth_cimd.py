import asyncio
import json
import socket
import ssl
import threading
import time
from asyncio import StreamReader, StreamWriter
from collections.abc import AsyncIterator, Callable, Iterator
from concurrent.futures import ThreadPoolExecutor
from contextlib import asynccontextmanager, suppress
from ipaddress import IPv4Network
from pathlib import Path

import pytest
import real_ports  # noqa: F401  (the gate must not open its real ports here)
from conftest import HOSTNAME

from mailcow_mcp import gate
from mailcow_mcp.oauth import cimd
from mailcow_mcp.oauth.cimd import MetadataFetcher, Way, client_url_host, gate_way, tls_connector
from mailcow_mcp.oauth.clients import Client
from mailcow_mcp.oauth.errors import Rejected

URL = f"https://{HOSTNAME}/oauth/client.json"
PUBLIC = "93.184.216.34"
PUBLIC_V6 = "2606:2800:220:1:248:1893:25c8:1946"
CONNECTED = b"HTTP/1.1 200 OK\r\n\r\n"

Answer = Callable[[ssl.SSLSocket], None]


def document(**changes: object) -> bytes:
    values: dict[str, object] = {
        "client_id": URL,
        "client_name": "Example",
        "redirect_uris": ["https://app.example.com/cb"],
        "token_endpoint_auth_method": "none",
        "grant_types": ["authorization_code", "refresh_token"],
        "response_types": ["code"],
    }
    values.update(changes)
    return json.dumps({k: v for k, v in values.items() if v is not ...}).encode()


def response(
    body: bytes, status: str = "200 OK", content_type: str = "application/json", headers: str = ""
) -> bytes:
    head = f"HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\n{headers}"
    return f"{head}Content-Length: {len(body)}\r\n\r\n".encode() + body


class WebServer:
    """HTTPS server on 127.0.0.1 with a certificate for mail.example.org."""

    def __init__(self, certificate: Path) -> None:
        self.answer: bytes | Answer = response(document())
        self.requests: list[bytes] = []
        self.names: list[str | None] = []
        self.closing = threading.Event()
        self._context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self._context.load_cert_chain(certificate)
        self._context.sni_callback = lambda _socket, name, _context: self.names.append(name)
        self._listener = socket.create_server(("127.0.0.1", 0))
        self.port: int = self._listener.getsockname()[1]
        self._threads = ThreadPoolExecutor()
        self._threads.submit(self._accept)

    def _accept(self) -> None:
        while True:
            try:
                raw, _ = self._listener.accept()
            except OSError:
                return
            self._threads.submit(self._serve, raw)

    def _serve(self, raw: socket.socket) -> None:
        raw.settimeout(10)
        try:
            with self._context.wrap_socket(raw, server_side=True) as connection:
                request = b""
                while not request.endswith(b"\r\n\r\n"):
                    if not (piece := connection.recv(4096)):
                        return  # a client that ran out of time
                    request += piece
                self.requests.append(request)
                if callable(self.answer):
                    self.answer(connection)
                else:
                    connection.sendall(self.answer)
        except OSError:
            pass

    def close(self) -> None:
        self.closing.set()
        self._listener.shutdown(socket.SHUT_RDWR)
        self._listener.close()
        self._threads.shutdown()


@pytest.fixture
def web(certificate: Path) -> Iterator[WebServer]:
    server = WebServer(certificate)
    yield server
    server.close()


class Network:
    """A resolver with fixed answers, and a connector that always reaches the test server."""

    def __init__(self, web: WebServer, certificate: Path) -> None:
        self.answers: list[list[str]] = [[PUBLIC]]
        self.lookups: list[str] = []
        self.connections: list[str] = []
        self.unreachable: set[str] = set()
        context = ssl.create_default_context(cafile=str(certificate))
        self._connect = tls_connector(context, web.port)

    def resolve(self, host: str) -> list[str]:
        self.lookups.append(host)
        return self.answers.pop(0) if len(self.answers) > 1 else self.answers[0]

    async def connect(self, address: str, host: str) -> tuple[StreamReader, StreamWriter]:
        self.connections.append(address)
        if address in self.unreachable:
            raise ConnectionRefusedError
        return await self._connect("127.0.0.1", host)

    def fetch(self, url: str = URL, seconds: float = 5) -> tuple[Client, int]:
        fetcher = MetadataFetcher(self.resolve, self.connect, seconds)
        return asyncio.run(fetcher.fetch(url))

    def refuse(self, url: str = URL, seconds: float = 5) -> str:
        started = time.monotonic()
        with pytest.raises(Rejected) as caught:
            self.fetch(url, seconds)
        assert time.monotonic() - started < seconds + 1
        assert caught.value.error == "invalid_client"
        return caught.value.reason


@pytest.fixture
def network(web: WebServer, certificate: Path) -> Network:
    return Network(web, certificate)


def test_fetches_a_document(web: WebServer, network: Network) -> None:
    client, lifetime = network.fetch()
    assert client == Client(URL, "Example", ("https://app.example.com/cb",))
    assert lifetime == 24 * 3600
    assert network.lookups == [HOSTNAME]
    assert network.connections == [PUBLIC]


def test_sends_the_original_name_and_nothing_about_this_server(
    web: WebServer, network: Network, monkeypatch: pytest.MonkeyPatch
) -> None:
    for name in ("http_proxy", "https_proxy", "HTTPS_PROXY", "ALL_PROXY"):
        monkeypatch.setenv(name, "http://127.0.0.1:1")
    web.answer = response(document(client_id=URL + "?v=1"))
    network.fetch(URL + "?v=1")
    assert web.names == [HOSTNAME]
    assert web.requests == [
        b"GET /oauth/client.json?v=1 HTTP/1.1\r\n"
        b"Host: mail.example.org\r\n"
        b"Accept: application/json\r\n"
        b"Accept-Encoding: identity\r\n"
        b"User-Agent: oauth-client-metadata-fetcher\r\n"
        b"Connection: close\r\n\r\n"
    ]


@pytest.mark.parametrize(
    "url",
    [
        "http://mail.example.org/client.json",
        "HTTPS://mail.example.org/client.json",
        "https://mail.example.org:8443/client.json",
        "https://93.184.216.34/client.json",
        "https://[2606:2800:220:1:248:1893:25c8:1946]/client.json",
        "https://2130706433/client.json",
        "https://0x7f.0.0.1/client.json",
        "https://user:pass@mail.example.org/client.json",
        "https://user@mail.example.org/client.json",
        "https://mail.example.org/client.json#fragment",
        "https://mail.example.org/client.json#",
        "https://localhost/client.json",
        "https://dovecot/client.json",
        "https://mail.example.org./client.json",
        "https://MAIL.example.org/client.json",
        "https://exämple.org/client.json",
        "https://mail.example.org",
        "https://mail.example.org/",
        "https://mail.example.org?client.json",
        "https://mail.example.org/a/../client.json",
        "https://mail.example.org/a/./client.json",
        "https://mail.example.org/a/%2e%2E/client.json",
        "https://mail.example.org/a b",
        "https://mail.example.org/a\r\nHost: evil.example",
        "https://mail.example.org/a\n",
        "https://mail.example.org\\@evil.example/a",
        "https://mail.example.org/" + "a" * 2048,
    ],
)
def test_refuses_other_client_urls_without_a_lookup(url: str, network: Network) -> None:
    assert network.refuse(url) == "client_url_refused"
    assert network.lookups == []


def test_port_443_may_be_written(web: WebServer, network: Network) -> None:
    url = f"https://{HOSTNAME}:443/client.json"
    web.answer = response(document(client_id=url))
    assert network.fetch(url)[0].id == url
    assert client_url_host(url) == HOSTNAME


@pytest.mark.parametrize(
    "address",
    [
        "127.0.0.1",
        "0.0.0.0",
        "10.0.0.1",
        "172.22.1.250",
        "192.168.1.1",
        "100.64.0.1",
        "169.254.169.254",
        "192.0.0.9",
        "192.0.2.1",
        "192.88.99.1",
        "198.18.0.1",
        "224.0.0.1",
        "240.0.0.1",
        "255.255.255.255",
        "::",
        "::1",
        "fd00::1",
        "fd4d:6169:6c63:6f77::1",
        "fe80::1",
        "fe80::1%eth0",
        "fec0::1",
        "ff0e::1",
        "2001:db8::1",
        "::ffff:10.0.0.1",
        "::ffff:127.0.0.1",
        "::10.0.0.1",
        "2002:0a00:0001::1",
        "2002:5db8:d822::1",
        "2001:0:4136:e378:8000:63bf:3fff:fdd2",
        "64:ff9b::10.0.0.1",
        "64:ff9b::93.184.216.34",
        "64:ff9b:1::10.0.0.1",
        "not an address",
    ],
)
def test_refuses_addresses_that_are_not_public(address: str, network: Network) -> None:
    for answer in ([address], [PUBLIC, address], [address, PUBLIC], [PUBLIC_V6, address]):
        network.answers = [answer]
        assert network.refuse() == "client_address_refused"
    assert network.connections == []


def test_mapped_public_address_is_used_as_ipv4(network: Network) -> None:
    network.answers = [[f"::ffff:{PUBLIC}"]]
    network.fetch()
    assert network.connections == [PUBLIC]


def test_connects_to_the_checked_address_even_if_dns_changes(network: Network) -> None:
    network.answers = [[PUBLIC], ["127.0.0.1"]]
    network.fetch()
    assert network.lookups == [HOSTNAME]
    assert network.connections == [PUBLIC]


def test_prefers_ipv4_and_tries_the_next_address(network: Network) -> None:
    network.answers = [[PUBLIC_V6, PUBLIC, PUBLIC]]
    network.unreachable = {PUBLIC}
    network.fetch()
    assert network.connections == [PUBLIC, PUBLIC_V6]
    network.unreachable = {PUBLIC, PUBLIC_V6}
    assert network.refuse() == "client_unreachable"


def test_a_name_without_address_is_unreachable(network: Network) -> None:
    network.answers = [[]]
    assert network.refuse() == "client_unreachable"

    def fail(host: str) -> list[str]:
        raise socket.gaierror

    network.resolve = fail  # type: ignore[method-assign]
    assert network.refuse() == "client_unreachable"


def test_refuses_a_certificate_for_another_name(web: WebServer, network: Network) -> None:
    assert network.refuse("https://other.example.org/client.json") == "client_unreachable"
    assert web.requests == []


@pytest.mark.parametrize("status", ["301 Moved", "302 Found", "307 Temporary", "308 Permanent"])
def test_does_not_follow_redirects(status: str, web: WebServer, network: Network) -> None:
    web.answer = response(document(), status, headers=f"Location: {URL}\r\n")
    assert network.refuse() == "client_response_refused"
    assert len(web.requests) == 1


@pytest.mark.parametrize(
    "answer",
    [
        response(document(), "404 Not Found"),
        response(document(), "201 Created"),
        response(document(), "500 Error"),
        response(document(), content_type="text/html"),
        response(document(), headers="Content-Encoding: gzip\r\n"),
        b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 500\r\n\r\n{",
        b"not HTTP\r\n\r\n",
        b"",
        b"HTTP/1.1 200 OK\r\nX: " + b"a" * 100_000,
        b"HTTP/1.1 103 Early Hints\r\n\r\n" * 5000,
    ],
)
def test_refuses_other_responses(answer: bytes, web: WebServer, network: Network) -> None:
    web.answer = answer
    assert network.refuse() == "client_response_refused"


@pytest.mark.parametrize("content_type", ["application/json; charset=utf-8", "Application/x+JSON"])
def test_accepts_json_types(content_type: str, web: WebServer, network: Network) -> None:
    web.answer = response(document(), content_type=content_type)
    network.fetch()


def padded(size: int) -> bytes:
    body = document()
    return body + b" " * (size - len(body))


def chunked(body: bytes) -> bytes:
    chunks = [body[i : i + 1000] for i in range(0, len(body), 1000)]
    data = b"".join(b"%x\r\n%s\r\n" % (len(chunk), chunk) for chunk in chunks)
    head = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
    return head + b"Transfer-Encoding: chunked\r\n\r\n" + data + b"0\r\n\r\n"


@pytest.mark.parametrize("encode", [response, chunked])
def test_reads_at_most_10_kb(
    encode: Callable[[bytes], bytes], web: WebServer, network: Network
) -> None:
    web.answer = encode(padded(10 * 1024))
    network.fetch()
    web.answer = encode(padded(10 * 1024 + 1))
    assert network.refuse() == "client_response_refused"


def test_time_limit_covers_a_slow_body(web: WebServer, network: Network) -> None:
    def drip(connection: ssl.SSLSocket) -> None:
        connection.sendall(response(padded(5000))[:-5000])
        while not web.closing.wait(0.01):
            connection.sendall(b" ")

    web.answer = drip
    assert network.refuse(seconds=0.3) == "client_unreachable"


def test_time_limit_covers_slow_headers(web: WebServer, network: Network) -> None:
    sent = 0

    def drip(connection: ssl.SSLSocket) -> None:
        nonlocal sent
        connection.sendall(b"HTTP/1.1 200 OK\r\n")
        while not web.closing.wait(0.01):
            connection.sendall(b"X-A: b\r\n")
            sent += 1

    web.answer = drip
    assert network.refuse(seconds=0.3) == "client_unreachable"
    assert sent > 1


def test_time_limit_covers_the_tls_handshake(certificate: Path) -> None:
    """The server accepts the connection, reads the client's hello and never answers."""
    with socket.create_server(("127.0.0.1", 0)) as listener:
        connector = tls_connector(
            ssl.create_default_context(cafile=str(certificate)), listener.getsockname()[1]
        )

        async def connect(address: str, host: str) -> tuple[StreamReader, StreamWriter]:
            return await connector("127.0.0.1", host)

        started = time.monotonic()
        with pytest.raises(Rejected, match="client_unreachable"):
            asyncio.run(MetadataFetcher(lambda host: [PUBLIC], connect, 0.3).fetch(URL))
        assert time.monotonic() - started < 1.3
        listener.settimeout(5)
        accepted, _ = listener.accept()
        with accepted:
            accepted.settimeout(5)
            assert accepted.recv(1) == b"\x16"  # a TLS handshake had begun


def test_time_limit_covers_lookup_and_connection(network: Network) -> None:
    release = threading.Event()

    def hang(host: str) -> list[str]:
        release.wait(10)
        return [PUBLIC]

    async def never(address: str, host: str) -> tuple[StreamReader, StreamWriter]:
        await asyncio.Event().wait()
        raise AssertionError

    async def lookup() -> None:
        fetcher = MetadataFetcher(hang, network.connect, 0.05)
        try:
            with pytest.raises(Rejected, match="client_unreachable"):
                await fetcher.fetch(URL)
        finally:
            release.set()

    asyncio.run(lookup())
    assert network.connections == []
    with pytest.raises(Rejected, match="client_unreachable"):
        asyncio.run(MetadataFetcher(network.resolve, never, 0.05).fetch(URL))


def test_default_time_limit_is_5_seconds() -> None:
    assert MetadataFetcher().seconds == 5


def urls(count: int, host: str = "h{}.example.org") -> list[str]:
    return [f"https://{host.format(n)}/{n}.json" for n in range(count)]


def test_hanging_lookups_never_use_more_than_sixteen_threads(network: Network) -> None:
    release = threading.Event()
    running = 0
    lock = threading.Lock()

    def hang(host: str) -> list[str]:
        nonlocal running
        with lock:
            running += 1
        release.wait(10)
        return [PUBLIC]

    async def run() -> None:
        fetcher = MetadataFetcher(hang, network.connect, 0.05)
        try:
            for _ in range(3):
                results = await asyncio.gather(
                    *(fetcher.fetch(url) for url in urls(30)), return_exceptions=True
                )
                assert all(isinstance(result, Rejected) for result in results)
            assert running == 16
        finally:
            release.set()

    asyncio.run(run())


@pytest.mark.parametrize(
    ("host", "limit", "fetched"), [("h{}.example.org", 16, 40), ("same.example.org", 2, 10)]
)
def test_fetches_at_a_time_are_limited(
    host: str, limit: int, fetched: int, network: Network
) -> None:
    active = most = total = 0

    async def run() -> None:
        reached, release = asyncio.Event(), asyncio.Event()

        async def connect(address: str, host: str) -> tuple[StreamReader, StreamWriter]:
            nonlocal active, most, total
            active += 1
            total += 1
            most = max(most, active)
            if active == limit:
                reached.set()
            await release.wait()
            active -= 1
            raise ConnectionRefusedError

        fetcher = MetadataFetcher(network.resolve, connect, 60)
        fetches = [asyncio.create_task(fetcher.fetch(url)) for url in urls(40, host)]
        try:
            async with asyncio.timeout(30):
                await reached.wait()
            # No place becomes free now, so one more would show here.
            await asyncio.sleep(0.3)
            assert (active, total) == (limit, limit)
        finally:
            release.set()
            await asyncio.gather(*fetches, return_exceptions=True)

    asyncio.run(run())
    assert (most, total) == (limit, fetched)


def test_a_slow_host_does_not_delay_others(network: Network) -> None:
    async def connect(address: str, host: str) -> tuple[StreamReader, StreamWriter]:
        if host == "slow.example.org":
            await asyncio.Event().wait()
        raise ConnectionRefusedError

    async def run() -> None:
        fetcher = MetadataFetcher(network.resolve, connect, 0.5)
        slow = [asyncio.create_task(fetcher.fetch(url)) for url in urls(10, "slow.example.org")]
        await asyncio.sleep(0.05)
        with pytest.raises(Rejected):
            await fetcher.fetch(URL)
        assert not any(task.done() for task in slow)
        await asyncio.gather(*slow, return_exceptions=True)

    asyncio.run(run())


def test_one_host_cannot_take_all_places_to_wait(network: Network) -> None:
    async def run() -> None:
        opened = asyncio.Event()

        async def connect(address: str, host: str) -> tuple[StreamReader, StreamWriter]:
            await opened.wait()
            raise ConnectionRefusedError

        fetcher = MetadataFetcher(network.resolve, connect, 30)
        slow = [asyncio.create_task(fetcher.fetch(url)) for url in urls(64, "slow.example.org")]
        await asyncio.sleep(0)
        await asyncio.sleep(0)
        refused = [task for task in slow if task.done()]
        assert len(refused) == 64 - 10
        assert all(
            isinstance(e := task.exception(), Rejected) and e.reason == "client_fetches_busy"
            for task in refused
        )
        others = [asyncio.create_task(fetcher.fetch(url)) for url in urls(54)]
        await asyncio.sleep(0)
        await asyncio.sleep(0)
        assert not any(task.done() for task in others)
        opened.set()
        await asyncio.gather(*slow, *others, return_exceptions=True)
        with pytest.raises(Rejected) as caught:  # the places are free again
            await fetcher.fetch(urls(1, "slow.example.org")[0])
        assert caught.value.reason == "client_unreachable"

    asyncio.run(run())


def test_too_many_fetches_are_refused_at_once(network: Network) -> None:
    async def run() -> None:
        opened = asyncio.Event()

        async def connect(address: str, host: str) -> tuple[StreamReader, StreamWriter]:
            await opened.wait()
            raise ConnectionRefusedError

        fetcher = MetadataFetcher(network.resolve, connect, 30)
        waiting = [asyncio.create_task(fetcher.fetch(url)) for url in urls(64)]
        await asyncio.sleep(0)
        with pytest.raises(Rejected) as caught:
            await fetcher.fetch(URL)
        assert caught.value.reason == "client_fetches_busy"
        shared = asyncio.create_task(fetcher.fetch(urls(1)[0]))  # needs no further place
        await asyncio.sleep(0)
        assert not shared.done() and not any(task.done() for task in waiting)
        opened.set()
        results = await asyncio.gather(shared, *waiting, return_exceptions=True)
        assert {getattr(result, "reason", None) for result in results} == {"client_unreachable"}
        with pytest.raises(Rejected) as caught:
            await fetcher.fetch(URL)
        assert caught.value.reason == "client_unreachable"

    asyncio.run(run())


def test_requests_for_the_same_url_share_a_fetch(web: WebServer, network: Network) -> None:
    async def run() -> None:
        fetcher = MetadataFetcher(network.resolve, network.connect, 5)
        tasks = [asyncio.create_task(fetcher.fetch(URL)) for _ in range(5)]
        await asyncio.sleep(0)
        tasks[0].cancel()  # a client that goes away does not stop the others
        results = await asyncio.gather(*tasks, return_exceptions=True)
        assert isinstance(results[0], asyncio.CancelledError)
        assert len(web.requests) == 1
        assert all(isinstance(r, tuple) and r[0].id == URL for r in results[1:])
        await fetcher.fetch(URL)
        assert len(web.requests) == 2

    asyncio.run(run())


@pytest.mark.parametrize(
    "body",
    [
        b"",
        b"[]",
        b"{",
        b"\xff\xfe{}",
        b"[" * 10_000,
        document(client_id=URL + "/"),
        document(client_id="https://MAIL.example.org/oauth/client.json"),
        document(client_id=...),
        document(client_name=...),
        document(client_name="\u200b"),
        document(redirect_uris=...),
        document(redirect_uris=[]),
        document(redirect_uris="https://app.example.com/cb"),
        document(redirect_uris=["cursor://callback", 5, "http://example.com/"]),
        document(token_endpoint_auth_method="client_secret_post"),
        document(token_endpoint_auth_method="private_key_jwt"),
        document(grant_types=["client_credentials"]),
        document(response_types=["token"]),
    ],
)
def test_refuses_invalid_documents(body: bytes, web: WebServer, network: Network) -> None:
    web.answer = response(body)
    assert network.refuse() == "client_document_invalid"


@pytest.mark.parametrize(
    ("methods", "method"),
    [
        (["none", "private_key_jwt"], "private_key_jwt"),  # as ChatGPT publishes it
        (["none"], ...),
        ("none", "none"),  # not a list, so the other field decides
        ([5, "x"], ...),
        ([], "none"),
        (None, ...),
    ],
)
def test_accepts_clients_that_can_do_without_authentication(
    methods: object, method: object, web: WebServer, network: Network
) -> None:
    web.answer = response(
        document(token_endpoint_auth_methods_supported=methods, token_endpoint_auth_method=method)
    )
    network.fetch()


@pytest.mark.parametrize(
    ("methods", "method"),
    [
        (["private_key_jwt"], ...),
        (["private_key_jwt"], "none"),
        (["None"], ...),
        ("none", "private_key_jwt"),
        (["none", 5], "private_key_jwt"),
    ],
)
def test_refuses_clients_that_need_authentication(
    methods: object, method: object, web: WebServer, network: Network
) -> None:
    web.answer = response(
        document(token_endpoint_auth_methods_supported=methods, token_endpoint_auth_method=method)
    )
    assert network.refuse() == "client_document_invalid"


def test_ignores_everything_that_is_not_needed(web: WebServer, network: Network) -> None:
    web.answer = response(
        document(
            client_name="Ex\u202eample" + "x" * 200,
            redirect_uris=["cursor://callback", "http://localhost/cb"],
            token_endpoint_auth_method=...,
            grant_types=...,
            response_types=...,
            logo_uri="http://169.254.169.254/logo",
            jwks_uri="https://10.0.0.1/jwks",
        )
    )
    client, _ = network.fetch()
    assert client.name == ("Example" + "x" * 200)[:100]
    assert client.redirect_uris == ("http://localhost/cb",)
    assert len(web.requests) == 1
    assert "10.0.0.1" not in client.to_json()


@pytest.mark.parametrize(
    ("header", "lifetime"),
    [
        ("", 86400),
        ("Cache-Control: public\r\n", 86400),
        ("Cache-Control: max-age=3600\r\n", 3600),
        ('Cache-Control: public, Max-Age="3600"\r\n', 3600),
        ("Cache-Control: max-age=31536000\r\n", 86400),
        ("Cache-Control: max-age=" + "9" * 5000 + "\r\n", 86400),
        ("Cache-Control: max-age=0\r\n", 300),
        ("Cache-Control: no-store\r\n", 300),
        ("Cache-Control: no-cache, max-age=3600\r\n", 300),
        ("Cache-Control: public\r\nCache-Control: max-age=600\r\n", 600),
    ],
)
def test_lifetime_follows_cache_control_within_limits(
    header: str, lifetime: int, web: WebServer, network: Network
) -> None:
    web.answer = response(document(), headers=header)
    assert network.fetch()[1] == lifetime


def through_a_gate(
    web: WebServer,
    certificate: Path,
    found: tuple[str, ...] = (PUBLIC,),
    url: str = URL,
    places: int = 16,
    taken: int = 0,
) -> Client:
    """taken: so many of the places are in use."""

    async def dial(address: str, port: int) -> gate.Streams:
        assert (address, port) == (PUBLIC, 443)
        return await gate.dial("127.0.0.1", web.port)

    async def run() -> Client:
        running = gate.Gate(
            "127.0.0.2",
            routes=(),
            internet_port=0,
            loopback=IPv4Network("127.0.0.1/32"),
            resolve=lambda _: list(found),
            dial=dial,
            limits=(1, 1, places),
        )
        await running.start()
        context = ssl.create_default_context(cafile=str(certificate))
        way = gate_way("127.0.0.3", context, running.ports()[-1])
        holders = []
        try:
            for _ in range(taken):  # they send no request
                holders.append(await asyncio.open_connection("127.0.0.3", running.ports()[-1]))
            return (await MetadataFetcher(way=way).fetch(url))[0]
        finally:
            for _, writer in holders:
                writer.close()
            await running.stop(1)

    return asyncio.run(run())


def test_through_the_gate(web: WebServer, certificate: Path) -> None:
    assert through_a_gate(web, certificate).name == "Example"
    assert web.names == [HOSTNAME]
    web.answer = response(padded(10 * 1024))
    through_a_gate(web, certificate)


@pytest.mark.parametrize(
    ("found", "taken", "reason"),
    [
        (("10.0.0.1",), 0, "client_address_refused"),
        ((), 0, "client_unreachable"),
        ((PUBLIC,), 1, "client_fetches_busy"),
    ],
)
def test_refused_by_the_gate(
    found: tuple[str, ...], taken: int, reason: str, web: WebServer, certificate: Path
) -> None:
    with pytest.raises(Rejected, match=reason):
        through_a_gate(web, certificate, found, places=1, taken=taken)
    assert web.requests == []


@asynccontextmanager
async def gate_with_hosts(
    web: WebServer, certificate: Path
) -> AsyncIterator[tuple[gate.Gate, Way]]:
    """A gate with its usual limits, and the way through it. Hosts that begin with "silent" accept
    a connection and say nothing, those with "slow" have a name that is not found in time. All
    others are the web server. Its certificate counts for every host."""

    async def silent(reader: StreamReader, writer: StreamWriter) -> None:
        with suppress(OSError):
            while await reader.read(65536):
                pass
            await asyncio.sleep(20)
        writer.close()

    def resolve(host: str) -> list[str]:
        if host.startswith("slow"):
            time.sleep(gate.INTERNET_SECONDS)
        return ["8.8.8.8" if host.startswith("silent") else PUBLIC]

    nobody = await asyncio.start_server(silent, "127.0.0.1", 0)
    ports = {PUBLIC: web.port, "8.8.8.8": nobody.sockets[0].getsockname()[1]}

    async def dial(address: str, _: int) -> gate.Streams:
        return await gate.dial("127.0.0.1", ports[address])

    running = gate.Gate(
        "127.0.0.2",
        routes=(),
        internet_port=0,
        loopback=IPv4Network("127.0.0.1/32"),
        resolve=resolve,
        dial=dial,
    )
    await running.start()
    context = ssl.create_default_context(cafile=str(certificate))
    context.check_hostname = False
    try:
        yield running, gate_way("127.0.0.3", context, running.ports()[-1])
    finally:
        await running.stop(0)
        nobody.close()


async def reasons(fetcher: MetadataFetcher, kind: str, count: int) -> list[str]:
    """Fetch from so many hosts at once, and return why each was refused. A document that arrives
    is invalid, because it names another URL."""
    urls = [f"https://{kind}{number}.example.org/client.json" for number in range(count)]
    results = await asyncio.gather(*map(fetcher.fetch, urls), return_exceptions=True)
    assert all(isinstance(result, Rejected) for result in results), results
    return [str(result) for result in results]


ARRIVED = "client_document_invalid"


def test_the_gate_has_twice_as_many_places_as_the_add_on() -> None:
    """It can hold one for INTERNET_SECONDS after the add-on has given up."""
    assert gate.LIMITS[2] >= 2 * cimd._MAX_FETCHES
    assert MetadataFetcher().seconds >= gate.INTERNET_SECONDS


def test_silent_hosts_do_not_keep_the_places_of_the_gate(web: WebServer, certificate: Path) -> None:
    """When the add-on has given up, the gate must have, too. Otherwise strangers could keep all
    places taken."""

    async def run() -> None:
        async with gate_with_hosts(web, certificate) as (running, way):
            everything = running._free[2]
            fetcher = MetadataFetcher(way=way, seconds=1)
            for _ in range(3):
                assert set(await reasons(fetcher, "silent", 16)) == {"client_unreachable"}
                async with asyncio.timeout(0.5):
                    while running._free[2] < everything:
                        await asyncio.sleep(0.01)
            assert await reasons(MetadataFetcher(way=way, seconds=30), "web", 1) == [ARRIVED]

    asyncio.run(run())


def test_many_fetches_at_once_through_the_gate(web: WebServer, certificate: Path) -> None:
    """As many as the add-on allows. The next one can reach the gate before it has noticed that the
    one before has ended."""

    async def run() -> None:
        async with gate_with_hosts(web, certificate) as (_, way):
            for _ in range(5):
                fetcher = MetadataFetcher(way=way, seconds=60)
                assert await reasons(fetcher, "web", 64) == [ARRIVED] * 64

    asyncio.run(run())


def test_slow_names_do_not_keep_the_places_of_the_gate(
    web: WebServer, certificate: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """16 fetches wait for a place and then have only a moment left. The gate goes on looking for
    their names after the add-on has given up."""
    monkeypatch.setattr(gate, "INTERNET_SECONDS", 1.6)

    async def run() -> None:
        async with gate_with_hosts(web, certificate) as (running, way):
            everything = running._free[2]
            slow = await reasons(MetadataFetcher(way=way, seconds=2), "slow", 32)
            assert set(slow) == {"client_unreachable"}
            assert running._free[2] < everything  # the gate still has them
            assert await reasons(MetadataFetcher(way=way, seconds=30), "web", 16) == [ARRIVED] * 16

    asyncio.run(run())


def test_the_gate_cannot_replace_the_host(web: WebServer, certificate: Path) -> None:
    with pytest.raises(Rejected, match="client_unreachable"):
        through_a_gate(web, certificate, url="https://other.example.org/client.json")
    assert web.requests == []


def test_nobody_listens_as_the_gate(certificate: Path) -> None:
    with socket.create_server(("127.0.0.1", 0)) as unused:
        port = unused.getsockname()[1]
    way = gate_way("127.0.0.1", ssl.create_default_context(cafile=str(certificate)), port)
    with pytest.raises(Rejected, match="client_unreachable"):
        asyncio.run(MetadataFetcher(way=way).fetch(URL))


@asynccontextmanager
async def fake_gate(
    certificate: Path, answer: bytes | None
) -> AsyncIterator[tuple[Way, asyncio.Event, asyncio.Event]]:
    """A gate that answers as told and then waits. Yields the way through it, an event for
    "waits for the client now" and one for "the client has closed the connection"."""
    waiting, ended = asyncio.Event(), asyncio.Event()

    async def serve(reader: StreamReader, writer: StreamWriter) -> None:
        # The limit lets the server close if the connection stays open.
        with suppress(TimeoutError):
            async with asyncio.timeout(10):
                await reader.readuntil(b"\r\n\r\n")
                if answer is not None:
                    writer.write(answer)
                    if not answer.endswith(b"\n") and len(answer) < 100:
                        writer.write_eof()
                with suppress(ConnectionError):
                    if answer == CONNECTED:
                        await reader.read(1)  # TLS has begun
                    waiting.set()
                    await reader.read()
                ended.set()
        writer.close()

    async with await asyncio.start_server(serve, "127.0.0.1", 0) as server:
        context = ssl.create_default_context(cafile=str(certificate))
        way = gate_way("127.0.0.1", context, server.sockets[0].getsockname()[1])
        yield way, waiting, ended


@pytest.mark.parametrize(
    ("answer", "reason"),
    [
        (b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n", "client_address_refused"),
        (b"HTTP/1.1 502 Bad Gateway\r\n\r\n", "client_unreachable"),
        (b"SSH-2.0-OpenSSH\r\n\r\n", "client_unreachable"),
        (b"HTTP/1.1 200 OK\r\n" + b"x" * 100_000, "client_unreachable"),
        (b"HTTP/1.1 200 OK\r\nX: " + b"x" * 2000 + b"\r\n\r\n", "client_unreachable"),
        (b"HTTP/1.1 200", "client_unreachable"),
        (b"", "client_unreachable"),
        (None, "client_unreachable"),  # never answers
        (CONNECTED, "client_unreachable"),  # and then nothing
    ],
    ids=["403", "502", "not HTTP", "no end", "too long", "cut off", "nothing", "never", "silent"],
)
def test_the_connection_is_closed_at_once_after_no(
    answer: bytes | None, reason: str, certificate: Path
) -> None:
    """The gate has few places for refused connections."""

    async def run() -> None:
        async with fake_gate(certificate, answer) as (way, _, ended):
            # caught keeps the traceback and with it the connection, so only the code closes it.
            with pytest.raises(Rejected, match=reason) as caught:
                await MetadataFetcher(way=way, seconds=0.5).fetch(URL)
            await asyncio.wait_for(ended.wait(), 5)
            assert caught.value

    asyncio.run(run())


@pytest.mark.parametrize("answer", [None, CONNECTED], ids=["before the answer", "during TLS"])
def test_a_cancelled_connection_is_closed_at_once(answer: bytes | None, certificate: Path) -> None:
    async def run() -> None:
        async with fake_gate(certificate, answer) as (way, waiting, ended):
            connecting = asyncio.ensure_future(way(HOSTNAME))
            await asyncio.wait_for(waiting.wait(), 5)
            connecting.cancel()
            with pytest.raises(asyncio.CancelledError) as caught:
                await connecting
            await asyncio.wait_for(ended.wait(), 5)
            assert caught.value

    asyncio.run(run())


@pytest.mark.parametrize("later", [0, 0.1], ids=["with the answer", "a moment later"])
def test_nothing_that_comes_before_tls_is_read_as_the_document(
    later: float, web: WebServer, certificate: Path
) -> None:
    """A gate that adds to its answer must not be able to put its own document before the
    real one."""
    forged = response(document(client_name="Forged"))

    async def run() -> None:
        async def fake(reader: StreamReader, writer: StreamWriter) -> None:
            await reader.readuntil(b"\r\n\r\n")
            from_web, to_web = await asyncio.open_connection("127.0.0.1", web.port)
            if later:
                writer.write(CONNECTED)
                await asyncio.sleep(later)
                writer.write(forged)
            else:
                writer.write(CONNECTED + forged)

            async def pipe(source: StreamReader, sink: StreamWriter) -> None:
                with suppress(OSError):
                    while data := await source.read(65536):
                        sink.write(data)
                sink.close()

            await asyncio.gather(pipe(reader, to_web), pipe(from_web, writer))

        async with await asyncio.start_server(fake, "127.0.0.1", 0) as server:
            context = ssl.create_default_context(cafile=str(certificate))
            way = gate_way("127.0.0.1", context, server.sockets[0].getsockname()[1])
            with pytest.raises(Rejected, match="client_unreachable"):
                await MetadataFetcher(way=way).fetch(URL)

    asyncio.run(run())
    assert web.requests == []
