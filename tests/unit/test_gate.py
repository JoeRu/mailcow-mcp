import asyncio
import hashlib
import inspect
import json
import os
import resource
import socket
import struct
import time
from asyncio import StreamReader, StreamWriter
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager, suppress
from ipaddress import IPv4Network
from typing import Any

import pytest

from mailcow_mcp import gate
from mailcow_mcp.gate import Gate, Route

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
    return Gate(OUTER, **{"routes": routes, "loopback": IPv4Network("127.0.0.1/32"), **options})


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
    """The ports for web, Dovecot and Postfix. All lead to the handler."""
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


def test_the_defaults() -> None:
    def defaults(function: Callable[..., Any]) -> dict[str, Any]:
        parameters = inspect.signature(function).parameters.values()
        return {p.name: p.default for p in parameters if p.default is not p.empty}

    assert defaults(Gate) == {
        "routes": gate.ROUTES,
        "loopback": IPv4Network("127.0.0.0/8"),
        "limits": (512, 1024, 16),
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
        async with gate_to(echo) as (_, dovecot, postfix):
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
            await ready.wait()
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
            await started.wait()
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
            await started.wait()
            await standstill(lambda: sent)
            assert sent < MOST_IN_TRANSIT
            sending.cancel()
            writer.transport.abort()

    asyncio.run(run())


@pytest.mark.parametrize("size", [0, 1024**2])
def test_add_on_is_missing(size: int, capsys: pytest.CaptureFixture[str]) -> None:
    async def run() -> bytes:
        nobody = Route(0, "mailcow", "addon", "127.0.0.1", 1)
        running = Gate(OUTER, routes=(nobody,), loopback=IPv4Network("127.0.0.1/32"))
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


def test_wrong_side(capsys: pytest.CaptureFixture[str]) -> None:
    arrived = 0

    async def count(_: StreamReader, writer: StreamWriter) -> None:
        nonlocal arrived
        arrived += 1
        writer.close()

    async def run() -> None:
        async with gate_to(count, summary=5) as (web, dovecot, postfix):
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
        async with gate_to(echo, limits=(1, 1, 1)) as (web, dovecot, postfix):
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
        async with gate_to(echo, idle=1) as (_, dovecot, _):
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
            web, dovecot, _ = running.ports()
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
            with pytest.raises(OSError):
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
        async with gate_to(echo) as (_, _, postfix):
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
        async with gate_to(echo, limits=(1, 1, 1)) as (_, dovecot, _):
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
