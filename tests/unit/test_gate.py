import asyncio
import hashlib
import inspect
import json
import os
import resource
import socket
import struct
import subprocess
import sys
import threading
import time
from asyncio import StreamReader, StreamWriter
from collections.abc import AsyncIterator, Awaitable, Callable, Iterator
from contextlib import asynccontextmanager, suppress
from dataclasses import replace
from ipaddress import IPv4Network
from typing import Any

import pytest
import real_ports

from mailcow_mcp import config, gate
from mailcow_mcp.gate import Gate, GateError, Route

# The gate's address in mailcow's network, and the one in the inner network. A client normally
# comes from 127.0.0.9.
OUTER, INNER = "127.0.0.2", "127.0.0.3"

# What the two slow tests may send before they have to wait, with all buffers on the way
MOST_IN_TRANSIT = 2 * 1024**2

Handler = Callable[[StreamReader, StreamWriter], Awaitable[None]]


def new_gate(port: int, **options: Any) -> Gate:
    routes = (
        Route(0, "mailcow", "addon", "127.0.0.1", port),
        Route(0, "inner", "dovecot", "127.0.0.1", port),
        Route(0, "inner", "postfix", "127.0.0.1", port, header=True),
    )
    fixed = {"routes": routes, "loopback": IPv4Network("127.0.0.1/32"), "internet_port": 0}
    return Gate(OUTER, **{**fixed, **options})


@asynccontextmanager
async def running_gate(handler: Handler, **options: Any) -> AsyncIterator[Gate]:
    server = await asyncio.start_server(handler, "127.0.0.1", 0)
    running = new_gate(server.sockets[0].getsockname()[1], **options)
    await running.start()
    try:
        yield running
    finally:
        await running.stop(0)
        server.close()


@asynccontextmanager
async def gate_to(handler: Handler, **options: Any) -> AsyncIterator[list[int]]:
    """The ports for web, Dovecot, Postfix and the internet. The first three lead to the handler."""
    async with running_gate(handler, **options) as running:
        yield running.ports()


async def echo(reader: StreamReader, writer: StreamWriter) -> None:
    with suppress(ConnectionError):
        while data := await reader.read(65536):
            writer.write(data)
            await writer.drain()
    writer.close()


async def connect(
    host: str, port: int, source: str = "127.0.0.9"
) -> tuple[StreamReader, StreamWriter]:
    return await asyncio.open_connection(host, port, local_addr=(source, 0))


async def ask(host: str, port: int, data: bytes) -> bytes:
    reader, writer = await connect(host, port)
    writer.write(data)
    writer.write_eof()
    got = await reader.read()
    writer.close()
    return got


async def opened(host: str, port: int) -> tuple[StreamReader, StreamWriter]:
    """A connection that has reached the echo server."""
    reader, writer = await connect(host, port)
    writer.write(b"x")
    assert (await reader.read(1000)).endswith(b"x")
    return reader, writer


async def assert_broken(host: str, port: int, source: str = "127.0.0.9") -> None:
    with pytest.raises(ConnectionResetError):
        reader, _ = await connect(host, port, source)
        await asyncio.wait_for(reader.read(), 10)


def logged(capsys: pytest.CaptureFixture[str]) -> list[dict[str, Any]]:
    captured = capsys.readouterr()
    assert captured.err == ""
    lines = [json.loads(line) for line in captured.out.splitlines()]
    for line in lines:
        del line["time"]
    return lines


def test_the_targets() -> None:
    assert [(r.port, r.side, r.host, r.to, r.header) for r in gate.ROUTES] == [
        (8080, "mailcow", "mailcow-mcp-app", 8080, False),
        (993, "inner", "dovecot", 993, False),
        (4190, "inner", "dovecot", 4190, False),
        (110, "inner", "dovecot", 110, False),
        (465, "inner", "postfix", 10465, True),
    ]


def test_no_test_can_open_the_real_ports() -> None:
    other = {gate.INTERNET_PORT, gate.CONTACTS_PORT}
    assert {route.port for route in gate.ROUTES} | other == real_ports.PORTS
    for port in real_ports.PORTS:
        with pytest.raises(RuntimeError):
            sys.audit("socket.bind", None, ("0.0.0.0", port))  # what bind() does first


@pytest.mark.parametrize("value", [*config._BOOLEANS, "TRUE", "Yes", "", "x"])
def test_contacts_setting_means_the_same_as_in_the_add_on(value: str) -> None:
    opened = len(gate.routes({"MCP_ALLOW_CONTACTS": value})) > len(gate.ROUTES)
    assert opened == config._BOOLEANS.get(value.lower(), False)


def test_way_to_nginx(capsys: pytest.CaptureFixture[str]) -> None:
    env = {"MCP_ALLOW_CONTACTS": "true"}
    assert gate.routes(env) == (*gate.ROUTES, Route(443, "inner", "nginx", "nginx", 443))
    assert gate.routes(env | {"HTTPS_PORT": ""}) == gate.routes(env)
    assert gate.routes(env | {"HTTPS_PORT": "8443"})[-1].to == 8443
    assert gate.routes(env | {"HTTPS_PORT": "65535"})[-1].to == 65535
    assert capsys.readouterr() == ("", "")
    for bad in ("0", "65536", "70000", "x", "127.0.0.1:443", "８４４３", "443\n"):
        assert gate.routes(env | {"HTTPS_PORT": bad}) == gate.ROUTES
        line = "mailcow-mcp-gate: HTTPS_PORT is no port, so contacts and calendars do not work\n"
        assert capsys.readouterr() == ("", line)


def test_https_port_alone_opens_nothing(capsys: pytest.CaptureFixture[str]) -> None:
    for port in ("8443", "x"):
        assert gate.routes({"HTTPS_PORT": port}) == gate.ROUTES
    assert capsys.readouterr() == ("", "")


def test_the_defaults() -> None:
    def defaults(function: Callable[..., Any]) -> dict[str, Any]:
        parameters = inspect.signature(function).parameters.values()
        return {p.name: p.default for p in parameters if p.default is not p.empty}

    assert defaults(Gate) == {
        "routes": gate.ROUTES,
        "internet_port": 3128,
        "resolve": gate.lookup,
        "dial": gate.dial,
        "loopback": IPv4Network("127.0.0.0/8"),
        "limits": (512, 1024, 32),
        "idle": 900,
        "summary": 60,
    }
    assert defaults(Gate.stop) == {"seconds": 40}


@pytest.mark.parametrize(
    "first", [b"", b"\x16\x03\x01", b"PROXY TCP4 172.22.1.250 172.22.1.253 1 465\r\n"]
)
def test_proxy_header(first: bytes) -> None:
    """The add-on cannot change it. What it sends comes after it."""

    async def run() -> None:
        async with gate_to(echo) as (_, dovecot, postfix, _):
            reader, writer = await connect(INNER, postfix)
            port = writer.get_extra_info("sockname")[1]
            writer.write(first)
            writer.write_eof()
            expected = b"PROXY TCP4 127.0.0.9 127.0.0.3 %d %d\r\n" % (port, postfix)
            assert await reader.read() == expected + first
            assert await ask(INNER, dovecot, first) == first  # nothing is added there

    asyncio.run(run())


@pytest.mark.parametrize("ends_first", ["nobody", "client", "server"])
def test_much_data_arrives_unchanged(ends_first: str) -> None:
    """Whoever does not end first sends only after the end of the other side has arrived."""
    size = 50 * 1024**2
    data = {"client": os.urandom(size), "server": os.urandom(size)}
    got: dict[str, bytes] = {}
    done = asyncio.Event()

    async def talk(me: str, reader: StreamReader, writer: StreamWriter) -> None:
        async def send() -> None:
            writer.write(data[me])
            await writer.drain()
            writer.write_eof()

        async def receive() -> None:
            digest = hashlib.sha256()
            while piece := await reader.read(65536):
                digest.update(piece)
            got[me] = digest.digest()

        if ends_first == "nobody":
            await asyncio.gather(send(), receive())
        elif ends_first == me:
            await send()
            await receive()
        else:
            await receive()
            await send()
        writer.close()

    async def handler(reader: StreamReader, writer: StreamWriter) -> None:
        await talk("server", reader, writer)
        done.set()

    async def run() -> None:
        async with gate_to(handler) as (web, *_):
            await talk("client", *await connect(OUTER, web))
            await done.wait()

    asyncio.run(run())
    assert got["server"] == hashlib.sha256(data["client"]).digest()
    assert got["client"] == hashlib.sha256(data["server"]).digest()


@pytest.mark.parametrize("side", ["client", "server"])
def test_a_broken_connection_does_not_look_like_a_normal_end(side: str) -> None:
    seen: list[str] = []
    ready = asyncio.Event()
    ended = asyncio.Event()

    def reset(writer: StreamWriter) -> None:
        sock = writer.get_extra_info("socket")
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
        writer.transport.abort()

    async def note(reader: StreamReader) -> None:
        try:
            await reader.read()
            seen.append("end")
        except ConnectionResetError:
            seen.append("reset")
        ended.set()

    async def handler(reader: StreamReader, writer: StreamWriter) -> None:
        writer.write(b"half")
        await writer.drain()
        await reader.readexactly(1)
        ready.set()
        if side == "server":
            reset(writer)
        else:
            await note(reader)

    async def run() -> None:
        async with gate_to(handler) as (web, *_):
            reader, writer = await connect(OUTER, web)
            await reader.readexactly(4)
            writer.write(b"x")
            await writer.drain()
            await asyncio.wait_for(ready.wait(), 10)
            if side == "client":
                reset(writer)
            else:
                await note(reader)
            await asyncio.wait_for(ended.wait(), 5)

    asyncio.run(run())
    assert seen == ["reset"]


async def standstill(sent: Callable[[], int]) -> None:
    """Wait until nothing more has been sent for half a second."""
    async with asyncio.timeout(30):
        before = -1
        while sent() != before:
            before = sent()
            await asyncio.sleep(0.5)


def test_a_slow_reader_stops_the_sender() -> None:
    sent = 0
    started = asyncio.Event()

    async def flood(_: StreamReader, writer: StreamWriter) -> None:
        nonlocal sent
        writer.get_extra_info("socket").setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 65536)
        while sent < 100 * 1024**2:
            writer.write(b"x" * 65536)
            await writer.drain()
            sent += 65536
            started.set()

    async def run() -> None:
        async with gate_to(flood) as (web, *_):
            _, writer = await gate.dial(OUTER, web)  # with small buffers of its own
            await asyncio.wait_for(started.wait(), 10)
            await standstill(lambda: sent)
            assert sent < MOST_IN_TRANSIT
            writer.transport.abort()

    asyncio.run(run())


def test_a_slow_target_stops_the_client() -> None:
    sent = 0
    started = asyncio.Event()

    async def ignore(_: StreamReader, writer: StreamWriter) -> None:
        writer.get_extra_info("socket").setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 65536)
        await asyncio.sleep(60)

    async def flood(writer: StreamWriter) -> None:
        nonlocal sent
        while sent < 100 * 1024**2:
            writer.write(b"x" * 65536)
            await writer.drain()
            sent += 65536
            started.set()

    async def run() -> None:
        async with gate_to(ignore) as (web, *_):
            _, writer = await gate.dial(OUTER, web)
            sending = asyncio.create_task(flood(writer))
            await asyncio.wait_for(started.wait(), 10)
            await standstill(lambda: sent)
            assert sent < MOST_IN_TRANSIT
            sending.cancel()
            writer.transport.abort()

    asyncio.run(run())


@pytest.mark.parametrize("size", [0, 1024**2])
def test_add_on_is_missing(size: int, capsys: pytest.CaptureFixture[str]) -> None:
    async def run() -> bytes:
        nobody = Route(0, "mailcow", "addon", "127.0.0.1", 1)
        running = new_gate(1, routes=(nobody,))
        await running.start()
        reader, writer = await connect(OUTER, running.ports()[0])
        writer.write(b"POST /mcp HTTP/1.1\r\nHost: x\r\nContent-Length: %d\r\n\r\n" % size)
        await asyncio.sleep(0.1)
        writer.write(b"x" * size)  # nginx is still sending when the answer is there
        await writer.drain()
        await asyncio.sleep(0.1)
        got = await reader.read()
        writer.close()
        await running.stop(1)
        return got

    assert asyncio.run(run()) == gate.UNAVAILABLE
    assert logged(capsys) == [{"event": "gate_unreachable", "target": "addon", "count": 1}]


def test_dovecot_is_missing(capsys: pytest.CaptureFixture[str]) -> None:
    """The connection is broken off, and its place is free again."""

    async def run() -> None:
        running = new_gate(1, limits=(1, 1, 1))
        await running.start()
        for _ in range(3):
            await assert_broken(INNER, running.ports()[1])
        await running.stop(1)

    asyncio.run(run())
    assert logged(capsys) == [
        {"event": "gate_unreachable", "target": "dovecot", "count": 1},
        {"event": "gate_unreachable", "target": "dovecot", "count": 2},
    ]


def nobody_at_nginx(monkeypatch: pytest.MonkeyPatch) -> Route:
    """The route to nginx, on any free port and to where nothing listens."""
    monkeypatch.setattr(gate, "CONTACTS_PORT", 0)  # never the real one
    route = gate.routes({"MCP_ALLOW_CONTACTS": "true"})[-1]
    return replace(route, host="127.0.0.1", to=1)


def test_nginx_is_missing(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    route = nobody_at_nginx(monkeypatch)

    async def run() -> None:
        running = new_gate(1, routes=(route,))
        await running.start()
        await assert_broken(INNER, running.ports()[0])
        await running.stop(1)

    asyncio.run(run())
    assert logged(capsys) == [{"event": "gate_unreachable", "target": "nginx", "count": 1}]


def test_wrong_side_for_nginx(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    route = nobody_at_nginx(monkeypatch)

    async def run() -> None:
        running = new_gate(1, routes=(route,))
        await running.start()
        await assert_broken(OUTER, running.ports()[0])
        await running.stop(1)

    asyncio.run(run())
    assert logged(capsys) == [{"event": "gate_refused", "reason": "wrong_side", "count": 1}]


def test_wrong_side(capsys: pytest.CaptureFixture[str]) -> None:
    arrived = 0

    async def count(_: StreamReader, writer: StreamWriter) -> None:
        nonlocal arrived
        arrived += 1
        writer.close()

    async def run() -> None:
        async with gate_to(count, summary=5) as (web, dovecot, postfix, _):
            await assert_broken(INNER, web)
            await assert_broken(OUTER, dovecot)
            await assert_broken(OUTER, postfix)
            # Postfix would trust these addresses in the header
            await assert_broken(INNER, postfix, source=OUTER)
            await assert_broken(INNER, postfix, source=INNER)
            await assert_broken(INNER, postfix, source="127.0.0.1")

    asyncio.run(run())
    assert arrived == 0
    lines = logged(capsys)
    assert lines[0] == {"event": "gate_refused", "reason": "wrong_side", "count": 1}
    assert {(line["event"], line["reason"]) for line in lines} == {("gate_refused", "wrong_side")}
    assert sum(line["count"] for line in lines) == 6


def test_the_loopback_address_leads_nowhere(capsys: pytest.CaptureFixture[str]) -> None:
    """With the normal setting, all addresses of these tests are loopback addresses."""
    arrived = 0

    async def count(_: StreamReader, writer: StreamWriter) -> None:
        nonlocal arrived
        arrived += 1
        writer.close()

    async def run() -> None:
        async with gate_to(count, loopback=IPv4Network("127.0.0.0/8")) as ports:
            for port in ports:
                for host in ("127.0.0.1", OUTER, INNER):
                    reader, writer = await connect(host, port)
                    assert await reader.read() == b""
                    writer.close()

    asyncio.run(run())
    assert arrived == 0
    assert logged(capsys) == []


def test_health_check(capsys: pytest.CaptureFixture[str]) -> None:
    async def run() -> tuple[int, int]:
        async with gate_to(echo) as (web, *_):
            up = await asyncio.to_thread(gate.check, web)
        return up, await asyncio.to_thread(gate.check, web)

    assert asyncio.run(run()) == (0, 1)
    assert logged(capsys) == []


def test_health_check_of_a_process_that_hangs() -> None:
    with socket.create_server(("127.0.0.1", 0)) as silent:
        start = time.monotonic()
        assert gate.check(silent.getsockname()[1]) == 1
        assert time.monotonic() - start < 5


def test_no_place_left(capsys: pytest.CaptureFixture[str]) -> None:
    async def run() -> None:
        async with gate_to(echo, limits=(1, 1, 1)) as (web, dovecot, postfix, _):
            _, first_web = await opened(OUTER, web)
            _, first_mail = await opened(INNER, dovecot)  # web and mail are counted apart
            assert await ask(OUTER, web, b"GET / HTTP/1.1\r\n\r\n") == gate.UNAVAILABLE
            await assert_broken(INNER, dovecot)
            await assert_broken(INNER, postfix)

            first_web.write_eof()
            first_mail.transport.abort()
            async with asyncio.timeout(10):
                while await ask(OUTER, web, b"again") != b"again":
                    await asyncio.sleep(0.05)
                while True:
                    with suppress(OSError):
                        if (await ask(INNER, postfix, b"again")).endswith(b"again"):
                            break
                    await asyncio.sleep(0.05)

    asyncio.run(run())
    lines = logged(capsys)
    assert lines[0] == {"event": "gate_refused", "reason": "busy", "count": 1}
    assert {(line["event"], line["reason"]) for line in lines} == {("gate_refused", "busy")}


def test_silence_ends_a_connection() -> None:
    async def run() -> None:
        async with gate_to(echo, idle=1) as (_, dovecot, *_):
            reader, writer = await opened(INNER, dovecot)
            for _ in range(5):
                await asyncio.sleep(0.3)
                writer.write(b"x")
                assert await reader.readexactly(1) == b"x"
            start = time.monotonic()
            with pytest.raises(ConnectionResetError):
                await asyncio.wait_for(reader.read(), 10)
            assert time.monotonic() - start > 0.9

    asyncio.run(run())


def test_stop() -> None:
    async def run() -> None:
        async with running_gate(echo) as running:
            web, dovecot, *_ = running.ports()
            reader, writer = await opened(OUTER, web)
            staying, _ = await opened(INNER, dovecot)
            start = time.monotonic()
            stopping = asyncio.create_task(running.stop(1))
            await asyncio.sleep(0)
            for host, port in ((OUTER, web), (INNER, dovecot)):
                with pytest.raises(ConnectionRefusedError):
                    await connect(host, port)
            writer.write(b"still here")
            writer.write_eof()
            assert await reader.read() == b"still here"
            with pytest.raises(ConnectionResetError):
                await asyncio.wait_for(staying.read(), 10)
            assert time.monotonic() - start > 0.9
            await stopping

    asyncio.run(run())


@pytest.mark.parametrize("steps", range(8))
def test_stop_while_a_connection_arrives(steps: int) -> None:
    """It is over afterwards, however far it had got."""

    async def run() -> None:
        async with running_gate(echo) as running:
            with socket.create_connection((OUTER, running.ports()[0]), 5) as sock:
                for _ in range(steps):
                    await asyncio.sleep(0)
                await running.stop(0)
                await asyncio.sleep(0.05)
                with suppress(ConnectionResetError):
                    assert sock.recv(1) == b""

    asyncio.run(run())


def test_a_port_is_in_use() -> None:
    """Nothing stays open after a failed start."""

    async def run() -> None:
        with socket.create_server(("0.0.0.0", 0)) as other:
            taken = other.getsockname()[1]
            running = new_gate(
                1,
                routes=(
                    Route(0, "mailcow", "addon", "127.0.0.1", 1),
                    Route(taken, "inner", "dovecot", "127.0.0.1", 1),
                ),
            )
            with pytest.raises(GateError, match=f"port {taken}: "):
                await running.start()
            assert running.ports() == []

    asyncio.run(run())


async def hang(*_: Any) -> Any:
    await asyncio.Event().wait()


def test_stop_while_connecting(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(gate, "dial", hang)

    async def run() -> None:
        async with running_gate(echo) as running:
            reader, _ = await connect(OUTER, running.ports()[0])
            await asyncio.sleep(0.1)
            await running.stop(0)
            with pytest.raises(ConnectionResetError):
                await asyncio.wait_for(reader.read(), 10)

    asyncio.run(run())
    assert logged(capsys) == []


def test_a_target_does_not_answer_in_time(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(gate, "dial", hang)
    monkeypatch.setattr(gate, "CONNECT_SECONDS", 0.2)

    async def run() -> None:
        async with gate_to(echo) as (_, _, postfix, _):
            await assert_broken(INNER, postfix)

    asyncio.run(run())
    assert logged(capsys) == [{"event": "gate_unreachable", "target": "postfix", "count": 1}]


def test_the_second_address_of_a_name(monkeypatch: pytest.MonkeyPatch) -> None:
    lookup = socket.getaddrinfo

    def two(host: Any, port: Any, *args: Any, **options: Any) -> Any:
        if host != "two.example":
            return lookup(host, port, *args, **options)
        assert (options.get("family") or args[0]) == socket.AF_INET
        return [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", (address, port))
            for address in ("127.0.0.5", "127.0.0.1")  # nobody listens on the first
        ]

    monkeypatch.setattr(socket, "getaddrinfo", two)

    async def run() -> None:
        server = await asyncio.start_server(echo, "127.0.0.1", 0)
        port = server.sockets[0].getsockname()[1]
        running = new_gate(port, routes=(Route(0, "mailcow", "addon", "two.example", port),))
        await running.start()
        assert await ask(OUTER, running.ports()[0], b"hello") == b"hello"
        await running.stop(1)
        server.close()

    asyncio.run(run())


@pytest.mark.parametrize("place", ["dial", "_pump"])
def test_a_mistake_in_our_code(
    place: str, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    async def wrong(*_: Any) -> Any:
        raise KeyError("secret")

    monkeypatch.setattr(gate, place, wrong)

    async def run() -> None:
        async with gate_to(echo, limits=(1, 1, 1)) as (_, dovecot, *_):
            for _ in range(2):  # the place is free again
                await assert_broken(INNER, dovecot)

    asyncio.run(run())
    lines = logged(capsys)
    assert [line["event"] for line in lines] == ["internal_error"] * 2
    assert all(line["detail"].startswith("KeyError in test_gate:") for line in lines)


def test_too_many_open_files(
    capfd: pytest.CaptureFixture[str], caplog: pytest.LogCaptureFixture
) -> None:
    """asyncio would write a traceback to stderr for each connection that it cannot accept."""

    async def run() -> None:
        async with running_gate(echo) as running:
            soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
            with socket.socket() as sock:
                resource.setrlimit(resource.RLIMIT_NOFILE, (0, hard))
                try:
                    sock.connect((OUTER, running.ports()[0]))  # by the kernel, not yet by us
                    await asyncio.sleep(0.1)
                finally:
                    resource.setrlimit(resource.RLIMIT_NOFILE, (soft, hard))
                await running.stop(0)
                await asyncio.sleep(1.2)  # asyncio tries again after a second

    asyncio.run(run())
    captured = capfd.readouterr()
    assert (captured.out, captured.err) == ("", "")
    assert caplog.records == []  # pytest keeps from stderr what goes to Python's log


def test_what_asyncio_reports(
    capfd: pytest.CaptureFixture[str], caplog: pytest.LogCaptureFixture
) -> None:
    async def run() -> None:
        async with running_gate(echo):
            loop = asyncio.get_running_loop()
            loop.call_exception_handler({"message": "secret", "exception": OSError("secret")})
            loop.call_exception_handler({"message": "secret", "exception": KeyError("secret")})
            loop.call_exception_handler({"message": "secret"})

    asyncio.run(run())
    captured = capfd.readouterr()
    assert captured.err == ""
    assert caplog.records == []
    assert [json.loads(line)["detail"] for line in captured.out.splitlines()] == [
        "KeyError in ?",
        "RuntimeError in ?",
    ]


def test_summary(capsys: pytest.CaptureFixture[str]) -> None:
    async def run() -> None:
        summary = gate.Summary(0.2)
        for _ in range(3):
            summary.add("gate_refused", "reason", "busy")
        summary.add("gate_unreachable", "target", "addon")
        await asyncio.sleep(0.3)
        summary.add("gate_refused", "reason", "busy")  # less than a minute after the last line
        summary.end()

    asyncio.run(run())
    assert logged(capsys) == [
        {"event": "gate_refused", "reason": "busy", "count": 1},
        {"event": "gate_unreachable", "target": "addon", "count": 1},
        {"event": "gate_refused", "reason": "busy", "count": 2},
        {"event": "gate_refused", "reason": "busy", "count": 1},
    ]


def request(host: str) -> bytes:
    return f"CONNECT {host}:443 HTTP/1.1\r\nHost: {host}:443\r\n\r\n".encode()


GOOD = request("client.example")
CONNECTED = b"HTTP/1.1 200 OK\r\n\r\n"
REFUSED = b"HTTP/1.1 %s\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
MALFORMED = REFUSED % b"400 Bad Request"
FORBIDDEN = REFUSED % b"403 Forbidden"
UNREACHABLE = REFUSED % b"502 Bad Gateway"
BUSY = REFUSED % b"503 Service Unavailable"


@asynccontextmanager
async def internet_to(
    handler: Handler, *found: str, **options: Any
) -> AsyncIterator[tuple[int, list[tuple[str, int]]]]:
    """The port for the internet, and the addresses that the gate has connected to. In truth, all
    of them lead to the handler."""
    dialled: list[tuple[str, int]] = []
    server = await asyncio.start_server(handler, "127.0.0.1", 0)

    async def dial(address: str, port: int) -> gate.Streams:
        dialled.append((address, port))
        return await gate.dial("127.0.0.1", server.sockets[0].getsockname()[1])

    options = {"resolve": lambda _: list(found or ["8.8.8.8"]), "dial": dial, **options}
    async with gate_to(echo, **options) as (*_, port):
        yield port, dialled
    server.close()


async def tunnel(port: int) -> tuple[StreamReader, StreamWriter]:
    """A connection to the internet."""
    reader, writer = await connect(INNER, port)
    writer.write(GOOD)
    assert await asyncio.wait_for(reader.readexactly(len(CONNECTED)), 10) == CONNECTED
    return reader, writer


@pytest.fixture
def slow_lookup() -> Iterator[Callable[[str], list[str]]]:
    """A lookup that hangs until the end of the test."""
    end = threading.Event()

    def resolve(_: str) -> list[str]:
        end.wait(60)
        return []

    yield resolve
    end.set()


@pytest.mark.parametrize(
    "data",
    [
        b"",
        b"\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: client.example:443\r\n\r\n",
        GOOD.replace(b":443", b":25"),
        GOOD.replace(b"Host: client", b"Host: other"),
        GOOD.replace(b"HTTP/1.1", b"HTTP/1.0"),
        GOOD.replace(b"\r\n", b"\n"),
        GOOD[:-2] + b"X: y\r\n\r\n",
        GOOD + b"\x16",
        GOOD[:-2] + b"X: " + b"y" * 1024 + b"\r\n\r\n",
        *map(request, ["CLIENT.example", "dovecot", "client.example.", "a..b", "-a.example"]),
        *map(request, ["127.0.0.1", "1.0x7f", "a_b.example", "a" * 64 + ".example", "ü.example"]),
        request(".".join(["a" * 63] * 4)),
    ],
)
def test_malformed(data: bytes, capsys: pytest.CaptureFixture[str]) -> None:
    async def run() -> bytes:
        async with gate_to(echo, resolve=lambda _: pytest.fail("looked up")) as (*_, internet):
            return await ask(INNER, internet, data)

    assert asyncio.run(run()) == MALFORMED
    assert logged(capsys) == [{"event": "gate_refused", "reason": "request_malformed", "count": 1}]


@pytest.mark.parametrize("host", ["client.example", "a.b", "xn--bcher-kva.example", "1.2.3.a4"])
def test_a_connection_to_the_internet(host: str, capsys: pytest.CaptureFixture[str]) -> None:
    asked = []

    def resolve(name: str) -> list[str]:
        asked.append(name)
        return ["8.8.8.8"]

    async def run() -> None:
        async with internet_to(echo, resolve=resolve) as (port, dialled):
            reader, writer = await connect(INNER, port)
            data = request(host)
            writer.write(data[:20])
            await asyncio.sleep(0.05)
            writer.write(data[20:])
            assert await reader.readexactly(len(CONNECTED)) == CONNECTED
            for data in (b"\x16\x03\x01", GOOD):
                writer.write(data)
                assert await reader.readexactly(len(data)) == data
            assert dialled == [("8.8.8.8", 443)]
            writer.close()

    asyncio.run(run())
    assert asked == [host]
    assert logged(capsys) == [{"event": "gate_connected", "client": host}]


@pytest.mark.parametrize(
    "found",
    [
        ["172.22.1.250"],
        ["127.0.0.1"],
        ["::ffff:172.22.1.250"],
        ["fd00::1"],
        ["fe80::1%eth0"],
        ["8.8.8.8", "172.22.1.250"],
        ["2606:4700::1111", "10.0.0.1"],
    ],
)
def test_an_address_is_not_public(found: list[str], capsys: pytest.CaptureFixture[str]) -> None:
    async def run() -> None:
        async with internet_to(echo, *found, limits=(1, 1, 1)) as (port, dialled):
            for _ in range(2):  # the place is free again
                assert await ask(INNER, port, GOOD) == FORBIDDEN
            assert dialled == []

    asyncio.run(run())
    line = {"event": "gate_refused", "reason": "address_refused", "count": 1}
    assert logged(capsys) == [line, line]


@pytest.mark.parametrize("error", [None, socket.gaierror(), UnicodeError()])
def test_a_name_without_address(
    error: Exception | None, capsys: pytest.CaptureFixture[str]
) -> None:
    def resolve(_: str) -> list[str]:
        if error:
            raise error
        return []

    async def run() -> None:
        async with internet_to(echo, resolve=resolve, limits=(1, 1, 1)) as (port, dialled):
            for _ in range(2):
                assert await ask(INNER, port, GOOD) == UNREACHABLE
            assert dialled == []

    asyncio.run(run())
    line = {"event": "gate_unreachable", "target": "internet", "count": 1}
    assert logged(capsys) == [line, line]


def test_a_lookup_that_hangs(
    slow_lookup: Callable[[str], list[str]],
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Its thread stays occupied, but its place is free again."""
    monkeypatch.setattr(gate, "INTERNET_SECONDS", 0.2)

    async def run() -> None:
        async with internet_to(echo, resolve=slow_lookup, limits=(1, 1, 1)) as (port, dialled):
            for _ in range(3):
                assert await asyncio.wait_for(ask(INNER, port, GOOD), 10) == UNREACHABLE
            assert dialled == []

    asyncio.run(run())
    assert {line["event"] for line in logged(capsys)} == {"gate_unreachable"}


@pytest.mark.parametrize("hangs", [False, True])
def test_every_address_is_tried(
    hangs: bool, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """IPv4 first, and one that does not answer leaves time for the others."""
    monkeypatch.setattr(gate, "INTERNET_SECONDS", 2)
    tried = []

    async def dial(*address: Any) -> Any:
        tried.append(address)
        if hangs:
            await hang()
        raise ConnectionRefusedError

    async def run() -> None:
        found = ("2606:4700::1111", "8.8.8.8", "1.1.1.1")
        async with internet_to(echo, *found, dial=dial) as (port, _):
            assert await asyncio.wait_for(ask(INNER, port, GOOD), 10) == UNREACHABLE

    asyncio.run(run())
    assert tried == [("1.1.1.1", 443), ("8.8.8.8", 443), ("2606:4700::1111", 443)]
    assert logged(capsys) == [{"event": "gate_unreachable", "target": "internet", "count": 1}]


def test_the_time_limits_for_the_internet() -> None:
    assert (gate.REQUEST_SECONDS, gate.INTERNET_SECONDS, gate.TUNNEL_SECONDS) == (5, 4, 10)


def test_a_request_that_never_ends(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """The limit is for the whole request, not for each piece."""
    monkeypatch.setattr(gate, "REQUEST_SECONDS", 0.5)

    async def run() -> None:
        async with internet_to(echo) as (port, _):
            reader, writer = await connect(INNER, port)

            async def drip() -> None:
                for byte in GOOD[:-1] * 100:
                    writer.write(bytes([byte]))
                    await asyncio.sleep(0.05)

            sending = asyncio.create_task(drip())
            assert await asyncio.wait_for(reader.read(), 10) == MALFORMED
            sending.cancel()
            writer.close()

    asyncio.run(run())
    assert logged(capsys) == [{"event": "gate_refused", "reason": "request_malformed", "count": 1}]


def test_data_before_the_answer(capsys: pytest.CaptureFixture[str]) -> None:
    """The connection was opened, so it is in the log, but nothing is passed on."""
    arrived: list[bytes] = []
    ended = asyncio.Event()

    async def note(reader: StreamReader, writer: StreamWriter) -> None:
        with suppress(ConnectionError):
            arrived.append(await reader.read())
        writer.close()
        ended.set()

    async def run() -> None:
        dialling, go = asyncio.Event(), asyncio.Event()
        server = await asyncio.start_server(note, "127.0.0.1", 0)

        async def dial(*_: Any) -> gate.Streams:
            dialling.set()
            await go.wait()
            return await gate.dial("127.0.0.1", server.sockets[0].getsockname()[1])

        async with internet_to(echo, dial=dial) as (port, _):
            reader, writer = await connect(INNER, port)
            writer.write(GOOD)
            await asyncio.wait_for(dialling.wait(), 10)
            writer.write(b"\x16")
            await asyncio.sleep(0.1)
            go.set()
            assert await asyncio.wait_for(reader.read(), 10) == MALFORMED
            await asyncio.wait_for(ended.wait(), 10)
            writer.close()
        server.close()

    asyncio.run(run())
    assert b"".join(arrived) == b""
    assert logged(capsys) == [
        {"event": "gate_connected", "client": "client.example"},
        {"event": "gate_refused", "reason": "request_malformed", "count": 1},
    ]


def test_data_before_the_answer_in_the_kernel(capsys: pytest.CaptureFixture[str]) -> None:
    """It has arrived, but asyncio has not read it yet, because the loop was busy."""

    async def run() -> None:
        server = await asyncio.start_server(echo, "127.0.0.1", 0)
        with socket.socket() as client:

            async def dial(*_: Any) -> gate.Streams:
                target = await gate.dial("127.0.0.1", server.sockets[0].getsockname()[1])
                client.sendall(b"EARLY")  # and nothing else runs before the gate goes on
                time.sleep(0.05)
                return target

            async with internet_to(echo, dial=dial) as (port, _):
                client.bind(("127.0.0.9", 0))
                client.settimeout(10)
                client.connect((INNER, port))
                client.sendall(GOOD)
                assert await asyncio.to_thread(client.recv, 1000) == MALFORMED
        server.close()

    asyncio.run(run())
    assert [line["event"] for line in logged(capsys)] == ["gate_connected", "gate_refused"]


def test_refused_connections_are_limited(capsys: pytest.CaptureFixture[str]) -> None:
    """Those that stay open after the answer."""

    async def run() -> None:
        async with internet_to(echo, limits=(1, 1, 2)) as (port, _):
            staying = []
            for _ in range(2):
                reader, writer = await connect(INNER, port)
                writer.write(b"\r\n\r\n")
                assert await asyncio.wait_for(reader.read(), 10) == MALFORMED
                staying.append(writer)
            reader, writer = await connect(INNER, port)
            writer.write(b"\r\n\r\n")
            with pytest.raises(ConnectionResetError):
                await asyncio.wait_for(reader.read(), 10)
            _, open_one = await tunnel(port)  # these have places of their own
            open_one.transport.abort()
            for writer in staying:
                writer.close()
            async with asyncio.timeout(10):
                while True:
                    with suppress(ConnectionError):
                        if await ask(INNER, port, b"\r\n\r\n") == MALFORMED:
                            break
                    await asyncio.sleep(0.05)

    asyncio.run(run())
    assert {line["event"] for line in logged(capsys)} == {"gate_connected", "gate_refused"}


def test_no_place_for_the_internet(
    slow_lookup: Callable[[str], list[str]], capsys: pytest.CaptureFixture[str]
) -> None:
    """Names that hang take all 32 places, but do not hold up mail."""

    async def run() -> None:
        async with gate_to(echo, resolve=slow_lookup) as (_, dovecot, _, internet):
            writers = []
            for _ in range(32):
                _, writer = await connect(INNER, internet)
                writer.write(GOOD)
                writers.append(writer)
            assert await asyncio.wait_for(ask(INNER, internet, GOOD), 10) == BUSY
            assert await asyncio.wait_for(ask(INNER, dovecot, b"mail"), 3) == b"mail"
            for writer in writers:
                writer.transport.abort()

    asyncio.run(run())
    assert logged(capsys)[0] == {"event": "gate_refused", "reason": "busy", "count": 1}


@pytest.mark.parametrize("more", [0, 1])
def test_most_data_to_the_internet(more: int) -> None:
    async def run() -> None:
        async with internet_to(echo) as (port, _):
            reader, writer = await tunnel(port)
            data = os.urandom(64 * 1024 + more)
            writer.write(data)
            if more:
                with pytest.raises(ConnectionResetError):
                    await asyncio.wait_for(reader.read(), 10)
            else:
                assert await asyncio.wait_for(reader.readexactly(len(data)), 10) == data
            writer.close()

    asyncio.run(run())


@pytest.mark.parametrize("more", [0, 1])
def test_most_data_from_the_internet(more: int) -> None:
    data = os.urandom(256 * 1024 + more)

    async def send(_: StreamReader, writer: StreamWriter) -> None:
        with suppress(ConnectionError):
            writer.write(data)
            await writer.drain()
        writer.close()

    async def run() -> None:
        async with internet_to(send) as (port, _):
            reader, writer = await tunnel(port)
            if more:
                with pytest.raises(ConnectionResetError):
                    await asyncio.wait_for(reader.read(), 10)
            else:
                assert await asyncio.wait_for(reader.read(), 10) == data
            writer.close()

    asyncio.run(run())


async def until_free(running: Gate, seconds: float) -> None:
    async with asyncio.timeout(seconds):
        while running._free != [512, 1024, 32]:
            await asyncio.sleep(0.01)


@pytest.mark.parametrize("at", ["lookup", "dial"])
def test_the_client_leaves_before_there_is_a_connection(
    at: str, slow_lookup: Callable[[str], list[str]], monkeypatch: pytest.MonkeyPatch
) -> None:
    """The gate notices it late, but not later than after the time for all addresses together."""
    monkeypatch.setattr(gate, "INTERNET_SECONDS", 1.0)
    addresses = ["8.8.8.8", "8.8.4.4", "1.1.1.1", "1.0.0.1"]
    resolve = slow_lookup if at == "lookup" else lambda _: addresses

    async def run() -> None:
        async with running_gate(echo, resolve=resolve, dial=hang) as running:
            _, writer = await connect(INNER, running.ports()[-1])
            writer.write(GOOD)
            await writer.drain()
            writer.close()
            async with asyncio.timeout(10):
                while running._free[2] == 32:
                    await asyncio.sleep(0.01)
            await until_free(running, 1.5)

    asyncio.run(run())


@pytest.mark.parametrize("half", [False, True])
@pytest.mark.parametrize("target", ["silent", "flowing"])
def test_the_client_ends_a_connection_to_the_internet(target: str, half: bool) -> None:
    """The gate does not wait for the target then. It cannot tell a client that has only ended its
    own direction from one that is gone. The first one sees an error, not a normal end."""
    seen: list[str] = []

    async def handler(reader: StreamReader, writer: StreamWriter) -> None:
        try:
            if target == "silent":
                await reader.read()
                await asyncio.sleep(1)
            while True:
                writer.write(b"x")
                await writer.drain()
                await asyncio.sleep(0.02)
        except ConnectionError:
            seen.append("broken")
        writer.close()

    async def run() -> None:
        server = await asyncio.start_server(handler, "127.0.0.1", 0)

        async def dial(*_: Any) -> gate.Streams:
            return await gate.dial("127.0.0.1", server.sockets[0].getsockname()[1])

        async with running_gate(echo, resolve=lambda _: ["8.8.8.8"], dial=dial) as running:
            reader, writer = await tunnel(running.ports()[-1])
            assert running._free[2] == 31
            if half:
                writer.write_eof()
            else:
                writer.close()
            await until_free(running, 0.5)
            if half:
                with pytest.raises(ConnectionResetError):
                    await asyncio.wait_for(reader.read(), 5)
                writer.close()
            async with asyncio.timeout(5):
                while not seen:
                    await asyncio.sleep(0.01)
        server.close()

    asyncio.run(run())
    assert seen == ["broken"]


@pytest.mark.parametrize("half", [False, True])
def test_the_target_ends_first(half: bool) -> None:
    """A slow client still gets all of an answer that is on its way."""
    data = os.urandom(200 * 1024)

    async def send(_: StreamReader, writer: StreamWriter) -> None:
        writer.write(data)
        await writer.drain()
        writer.close()

    async def run() -> None:
        async with internet_to(send) as (port, _):
            reader, writer = await tunnel(port)
            got = b""
            while len(got) < len(data):
                assert (piece := await asyncio.wait_for(reader.read(8192), 10))
                got += piece
                await asyncio.sleep(0.01)
            if half:
                writer.write_eof()
            assert await asyncio.wait_for(reader.read(), 10) == b""
            assert got == data
            writer.close()

    asyncio.run(run())


@pytest.mark.parametrize("route", [0, 1, 2])
def test_other_ports_keep_a_half_closed_connection(route: int) -> None:
    """The target answers long after the client has ended its own direction."""

    async def late(reader: StreamReader, writer: StreamWriter) -> None:
        await reader.read()
        await asyncio.sleep(0.5)
        writer.write(b"late")
        writer.close()

    async def run() -> None:
        async with gate_to(late) as ports:
            host = OUTER if route == 0 else INNER
            assert await asyncio.wait_for(ask(host, ports[route], b"question"), 10) == b"late"

    asyncio.run(run())


def test_a_connection_to_the_internet_ends_after_its_time(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Also if it is in use."""
    monkeypatch.setattr(gate, "TUNNEL_SECONDS", 0.5)

    async def run() -> None:
        async with internet_to(echo, limits=(1, 1, 1)) as (port, _):
            for _ in range(2):
                reader, writer = await tunnel(port)
                async with asyncio.timeout(10):
                    with pytest.raises(ConnectionError):
                        while True:
                            writer.write(b"x")
                            await reader.readexactly(1)
                            await asyncio.sleep(0.02)
                writer.close()

    asyncio.run(run())
    assert {line["event"] for line in logged(capsys)} == {"gate_connected"}


@pytest.mark.parametrize("at", ["request", "lookup", "dial", "tunnel"])
def test_stop_during_a_connection_to_the_internet(
    at: str, slow_lookup: Callable[[str], list[str]], capsys: pytest.CaptureFixture[str]
) -> None:
    reached: list[str] = []

    def resolve(host: str) -> list[str]:
        reached.append("lookup")
        return slow_lookup(host) if at == "lookup" else ["8.8.8.8"]

    async def run() -> None:
        server = await asyncio.start_server(echo, "127.0.0.1", 0)

        async def dial(*_: Any) -> Any:
            reached.append("dial")
            if at == "dial":
                await hang()
            return await gate.dial("127.0.0.1", server.sockets[0].getsockname()[1])

        async with running_gate(echo, resolve=resolve, dial=dial) as running:
            reader, writer = await connect(INNER, running.ports()[-1])
            writer.write(GOOD[:20] if at == "request" else GOOD)
            async with asyncio.timeout(10):
                if at == "tunnel":
                    assert await reader.readexactly(len(CONNECTED)) == CONNECTED
                while at in ("lookup", "dial") and at not in reached:
                    await asyncio.sleep(0.01)
                while running._free[2] == 32:
                    await asyncio.sleep(0.01)
            await asyncio.wait_for(running.stop(0), 5)
            with pytest.raises(ConnectionResetError):
                await asyncio.wait_for(reader.read(), 10)
            assert running._free == [512, 1024, 32]
        server.close()

    asyncio.run(run())
    events = [line["event"] for line in logged(capsys)]
    assert events == (["gate_connected"] if at == "tunnel" else [])


def test_wrong_side_for_the_internet(capsys: pytest.CaptureFixture[str]) -> None:
    async def run() -> None:
        async with internet_to(echo) as (port, dialled):
            await assert_broken(OUTER, port)
            assert dialled == []

    asyncio.run(run())
    assert logged(capsys) == [{"event": "gate_refused", "reason": "wrong_side", "count": 1}]


def test_lookup(monkeypatch: pytest.MonkeyPatch) -> None:
    def two(host: str, port: int, **_: Any) -> Any:
        assert (host, port) == ("client.example", 443)
        return [
            (socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("2606:4700::1111", 443, 0, 0)),
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("8.8.8.8", 443)),
        ]

    monkeypatch.setattr(socket, "getaddrinfo", two)
    assert gate.lookup("client.example") == ["2606:4700::1111", "8.8.8.8"]


def test_dial_ipv6() -> None:
    async def run() -> None:
        try:
            server = await asyncio.start_server(echo, "::1", 0)
        except OSError:
            pytest.skip("no IPv6 here")
        reader, writer = await gate.dial("::1", server.sockets[0].getsockname()[1])
        writer.write(b"x")
        assert await reader.readexactly(1) == b"x"
        writer.close()
        server.close()

    asyncio.run(run())


def test_only_the_standard_library() -> None:
    script = (
        "import sys; before = set(sys.modules); import mailcow_mcp.gate;"
        "print(*set(sys.modules) - before)"
    )
    command = [sys.executable, "-c", script]
    names = subprocess.run(command, capture_output=True, text=True, check=True).stdout.split()
    ours = {name for name in names if name.startswith("mailcow_mcp.")}
    assert ours == {f"mailcow_mcp.{name}" for name in ("gate", "logging", "public_address")}
    assert {n.partition(".")[0] for n in names} - {"mailcow_mcp"} <= sys.stdlib_module_names


def free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def self_test(listen: Callable[[], int], connect_to: Callable[[], int]) -> None:
    """Run both sides of the self-test. A refused attempt does not use up the listener's one."""
    listened: list[int] = []
    thread = threading.Thread(target=lambda: listened.append(listen()))
    thread.start()
    end = time.monotonic() + 5
    while (code := connect_to()) and time.monotonic() < end:
        time.sleep(0.01)
    thread.join(15)
    assert (code, listened) == (0, [0])


def test_reach() -> None:
    port = free_port()
    self_test(lambda: gate.reach_listen(port), lambda: gate.reach("127.0.0.1", port))


def test_reach_is_refused(capsys: pytest.CaptureFixture[str]) -> None:
    start = time.monotonic()
    assert gate.reach("127.0.0.1", free_port()) == 1
    assert time.monotonic() - start < gate.REACH_SECONDS / 2
    error = capsys.readouterr().err
    assert error.startswith("mailcow-mcp-gate: reach: ")
    assert error.count("\n") == 1


@pytest.mark.parametrize("sent", [b"", b"x"])
def test_reach_gets_a_wrong_answer(sent: bytes, capsys: pytest.CaptureFixture[str]) -> None:
    with socket.create_server(("127.0.0.1", 0)) as server:
        server.settimeout(5)

        def other() -> None:
            conn, _ = server.accept()
            with conn:
                conn.sendall(sent)

        thread = threading.Thread(target=other)
        thread.start()
        assert gate.reach("127.0.0.1", server.getsockname()[1]) == 1
        thread.join(5)
    assert capsys.readouterr().err == (
        "mailcow-mcp-gate: reach: no answer from the other container\n"
    )


def test_reach_a_name_that_cannot_be(capsys: pytest.CaptureFixture[str]) -> None:
    assert gate.reach("a..b", 8080) == 1
    assert capsys.readouterr().err.startswith("mailcow-mcp-gate: reach: ")


def test_nobody_reaches_the_listener(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(gate, "REACH_SECONDS", 0.2)
    start = time.monotonic()
    assert gate.reach_listen(free_port()) == 1
    assert time.monotonic() - start < 5
    assert capsys.readouterr().err.startswith("mailcow-mcp-gate: reach-listen: ")


PORT_RANGE = "the port must be a number from 1 to 65535"
ONE_PORT = "--reach-listen takes one port"
HOST_AND_PORT = "--reach takes a host and a port"
USAGE = "arguments: --check | --reach-listen PORT | --reach HOST PORT"


@pytest.mark.parametrize(
    ("arguments", "message"),
    [
        (["--reach-listen"], ONE_PORT),
        (["--reach-listen", "8080", "more"], ONE_PORT),
        (["--reach-listen", "notanumber"], PORT_RANGE),
        (["--reach-listen", "0"], PORT_RANGE),
        (["--reach-listen", "65536"], PORT_RANGE),
        (["--reach"], HOST_AND_PORT),
        (["--reach", "127.0.0.1"], HOST_AND_PORT),
        (["--reach", "127.0.0.1", "8080", "more"], HOST_AND_PORT),
        (["--reach", "127.0.0.1", "notanumber"], PORT_RANGE),
        (["--reach", "127.0.0.1", "65536"], PORT_RANGE),
        (["--unknown"], USAGE),
    ],
)
def test_bad_arguments(
    arguments: list[str], message: str, capsys: pytest.CaptureFixture[str]
) -> None:
    assert gate.main(arguments) == 1
    assert capsys.readouterr().err == f"mailcow-mcp-gate: {message}\n"


def test_reach_from_the_command_line() -> None:
    port = str(free_port())
    self_test(
        lambda: gate.main(["--reach-listen", port]),
        lambda: gate.main(["--reach", "127.0.0.1", port]),
    )


@pytest.mark.parametrize(
    ("value", "opened"), [("", False), ("no", False), ("read", True), ("write", True), ("x", False)]
)
def test_calendar_opens_the_way_to_nginx(value: str, opened: bool) -> None:
    assert (len(gate.routes({"MCP_ALLOW_CALENDAR": value})) > len(gate.ROUTES)) is opened
