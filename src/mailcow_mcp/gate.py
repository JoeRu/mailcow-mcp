"""The gate between the add-on's own network and mailcow's.

It passes connections on to fixed targets and does not read them. It uses only Python's standard
library and our log, so that a flaw in another library is not in here, too.
"""

import asyncio
import socket
import struct
import time
from asyncio import StreamReader, StreamWriter
from collections.abc import Callable
from contextlib import suppress
from dataclasses import dataclass
from functools import partial
from ipaddress import IPv4Address, IPv4Network
from typing import Any, Literal

from mailcow_mcp.logging import GateTarget, log_event, log_internal_error

Side = Literal["mailcow", "inner"]
Streams = tuple[StreamReader, StreamWriter]

PIECE = 24 * 1024
CONNECT_SECONDS = 5.0
CHECK_SECONDS = 4.0

UNAVAILABLE = (
    b"HTTP/1.1 503 Service Unavailable\r\nRetry-After: 60\r\nCache-Control: no-store\r\n"
    b"Content-Length: 0\r\nConnection: close\r\n\r\n"
)
"""Nothing was passed on. nginx would answer 504, which means that something may have happened."""


@dataclass(frozen=True, slots=True)
class Route:
    port: int
    side: Side
    target: GateTarget  # for the log
    host: str
    to: int
    header: bool = False  # tell the target the add-on's address


ROUTES = (
    Route(8080, "mailcow", "addon", "mailcow-mcp-app", 8080),
    Route(993, "inner", "dovecot", "dovecot", 993),
    Route(4190, "inner", "dovecot", "dovecot", 4190),
    Route(110, "inner", "dovecot", "dovecot", 110),
    # Postfix trusts mailcow's network. On this port it judges the address in the header.
    Route(465, "inner", "postfix", "postfix", 10465, header=True),
)

LOOPBACK = IPv4Network("127.0.0.0/8")

# With these and PIECE, the gate needs up to 191 MiB, with the kernel, if all 256 requests and 112
# mail connections of the add-on stall and 1,168 more are open. With smaller buffers, both
# sides can wait for each other's packets: 5 instead of 170 MB/s on loopback.
_BUFFER = 64 * 1024


def _limit_buffers(sock: socket.socket) -> None:
    """Before connecting or listening. Otherwise the kernel keeps up to 6 MB for each connection
    whose other side does not read, and that counts as memory of the container."""
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, _BUFFER)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, _BUFFER)


def _reset(writer: StreamWriter) -> None:
    """End a connection so that the other side sees an error. abort() alone is not enough: the
    kernel would send a normal end."""
    with suppress(OSError):
        option = struct.pack("ii", 1, 0)
        writer.get_extra_info("socket").setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, option)
    writer.transport.abort()


async def _pump(
    reader: StreamReader, writer: StreamWriter, alive: Callable[[], None], most: int | None
) -> None:
    while data := await reader.read(PIECE):
        alive()
        if most is not None and (most := most - len(data)) < 0:
            raise ConnectionAbortedError
        writer.write(data)
        await writer.drain()
        alive()
    writer.write_eof()


async def relay(
    one: Streams, two: Streams, idle: float, up: int | None = None, down: int | None = None
) -> None:
    """Pass everything on in both directions until both have ended or something breaks."""
    loop = asyncio.get_running_loop()
    for _, writer in (one, two):
        writer.transport.set_write_buffer_limits(0)  # otherwise up to 64 KB more for each
    try:
        async with asyncio.timeout(idle) as limit:

            def alive() -> None:
                if not limit.expired():  # it may not be moved any more then
                    limit.reschedule(loop.time() + idle)

            async with asyncio.TaskGroup() as both:
                both.create_task(_pump(one[0], two[1], alive, up))
                both.create_task(_pump(two[0], one[1], alive, down))
            for _, writer in (one, two):
                writer.close()
                await writer.wait_closed()
    except* OSError:  # including TimeoutError
        pass
    finally:
        for _, writer in (one, two):
            _reset(writer)  # does nothing after a normal end


async def answer(streams: Streams, data: bytes) -> None:
    """Send an answer although the request was not read. If it stayed unread, the kernel would
    break the connection, and the answer could be lost."""
    reader, writer = streams
    try:
        async with asyncio.timeout(CONNECT_SECONDS):
            writer.write(data)
            writer.write_eof()
            left = 2 * 1024**2  # nginx sends at most 1 MB and its headers
            while left > 0 and (piece := await reader.read(PIECE)):
                left -= len(piece)
    except OSError:
        pass
    finally:
        writer.close()


async def dial(address: str, port: int) -> Streams:
    """Connect to an address, not a name."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.setblocking(False)
        _limit_buffers(sock)
        await asyncio.get_running_loop().sock_connect(sock, (address, port))
        return await asyncio.open_connection(sock=sock, limit=PIECE // 2)
    except BaseException:
        sock.close()
        raise


def proxy_header(source: tuple[str, int], target: tuple[str, int]) -> bytes:
    """Version 1 of the PROXY protocol."""
    return f"PROXY TCP4 {source[0]} {target[0]} {source[1]} {target[1]}\r\n".encode("ascii")


class Summary:
    """Logs the first event of a kind at once, then at most one line per period, with the number
    of those since."""

    def __init__(self, seconds: float) -> None:
        self._seconds = seconds
        self._more: dict[tuple[str, str, str], int] = {}
        self._timers: dict[tuple[str, str, str], asyncio.TimerHandle] = {}

    def add(self, event: str, field: str, value: str) -> None:
        kind = (event, field, value)
        if kind in self._more:
            self._more[kind] += 1
        else:
            self._log(kind, 1)

    def _log(self, kind: tuple[str, str, str], count: int) -> None:
        event, field, value = kind
        self._more[kind] = 0
        loop = asyncio.get_running_loop()
        self._timers[kind] = loop.call_later(self._seconds, self._period_over, kind)
        log_event(event, **{field: value}, count=count)

    def _period_over(self, kind: tuple[str, str, str]) -> None:
        del self._timers[kind]
        if count := self._more.pop(kind):
            self._log(kind, count)

    def end(self) -> None:
        """Log what is left."""
        for timer in self._timers.values():
            timer.cancel()
        self._timers.clear()
        left, self._more = self._more, {}
        for (event, field, value), count in left.items():
            if count:
                log_event(event, **{field: value}, count=count)


def _report(error: BaseException) -> None:
    """Connections break every day. Everything else is a mistake in our code."""
    while isinstance(error, BaseExceptionGroup):
        error = error.exceptions[0]
    if not isinstance(error, OSError):
        log_internal_error(error)


class Gate:
    def __init__(
        self,
        address: str,
        *,
        routes: tuple[Route, ...] = ROUTES,
        loopback: IPv4Network = LOOPBACK,
        limits: tuple[int, int, int] = (512, 1024, 16),  # web, mail, internet
        idle: float = 900.0,
        summary: float = 60,
    ) -> None:
        """The address is the gate's own in mailcow's network."""
        self._address = address
        self._routes = routes
        self._loopback = loopback
        self._free = list(limits)
        self._idle = idle
        self._summary = Summary(summary)
        self._listening: list[socket.socket] = []
        self._open: set[asyncio.Task[None]] = set()
        self._stopping = False

    async def start(self) -> None:
        asyncio.get_running_loop().set_exception_handler(self._asyncio_error)
        try:
            for route in self._routes:
                await self._listen(route)
        except BaseException:
            await self.stop(0)
            raise

    async def _listen(self, route: Route) -> None:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._listening.append(sock)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        _limit_buffers(sock)  # accepted connections inherit it
        sock.bind(("0.0.0.0", route.port))  # both networks. _serve() checks the side
        await asyncio.start_server(
            partial(self._accept, route), sock=sock, limit=PIECE // 2, backlog=512
        )

    def ports(self) -> list[int]:
        """Those in use, in the order of the routes."""
        return [sock.getsockname()[1] for sock in self._listening]

    async def stop(self, seconds: float = 40.0) -> None:
        """Take no new connections, let the open ones finish, then break the rest."""
        self._stopping = True
        # Not with Server.close(): asyncio would then forget a connection that it is just
        # accepting, and the other side would wait for nothing. This relies on asyncio watching
        # listening sockets as ordinary readers, as its selector loop does.
        for sock in self._listening:
            asyncio.get_running_loop().remove_reader(sock)
            sock.close()
        self._listening.clear()
        try:
            if self._open:
                await asyncio.wait(self._open, timeout=seconds)
        finally:
            for task in self._open:
                task.cancel()
            if self._open:
                await asyncio.wait(self._open)
            self._summary.end()

    def _accept(self, route: Route, reader: StreamReader, writer: StreamWriter) -> None:
        if self._stopping:  # it was accepted just before
            _reset(writer)
            return
        task = asyncio.create_task(self._serve(route, (reader, writer)))
        self._open.add(task)
        task.add_done_callback(partial(self._ended, writer))

    def _ended(self, writer: StreamWriter, task: asyncio.Task[None]) -> None:
        """Also called if the task was cancelled before it began."""
        self._open.discard(task)
        if task.cancelled():
            _reset(writer)
        elif error := task.exception():
            _reset(writer)
            _report(error)

    def _asyncio_error(self, _: asyncio.AbstractEventLoop, context: dict[str, Any]) -> None:
        """asyncio would write its text and a traceback to stderr: for each connection that it
        cannot accept because too many files are open, and if the other side has broken the
        connection when asyncio tells it our end."""
        error = context.get("exception")
        if self._stopping and isinstance(error, ValueError):
            return  # it tries to accept again, but stop() has closed the socket
        _report(error or RuntimeError())

    async def _serve(self, route: Route, client: Streams) -> None:
        writer = client[1]
        local: tuple[str, int] = writer.get_extra_info("sockname")
        peer: tuple[str, int] = writer.get_extra_info("peername")
        if IPv4Address(local[0]) in self._loopback:  # the health check
            writer.close()
            return
        side: Side = "mailcow" if local[0] == self._address else "inner"
        if side != route.side:
            self._refuse_side(writer)
            return
        kind = 0 if side == "mailcow" else 1
        if not self._free[kind]:
            self._summary.add("gate_refused", "reason", "busy")
            await self._unavailable(route, client)
            return
        self._free[kind] -= 1
        try:
            await self._pass_on(route, client, local, peer)
        finally:
            self._free[kind] += 1

    def _refuse_side(self, writer: StreamWriter) -> None:
        self._summary.add("gate_refused", "reason", "wrong_side")
        _reset(writer)

    async def _unavailable(self, route: Route, client: Streams) -> None:
        """Nothing was passed on, and nginx can say so. Mail has no answer for that."""
        if route.side == "mailcow":
            await answer(client, UNAVAILABLE)
        else:
            _reset(client[1])

    async def _pass_on(
        self, route: Route, client: Streams, local: tuple[str, int], peer: tuple[str, int]
    ) -> None:
        if route.header and (
            peer[0] in (self._address, local[0]) or IPv4Address(peer[0]) in self._loopback
        ):
            self._refuse_side(client[1])  # Postfix could trust this address
            return
        target = await _reach(route.host, route.to)
        if target is None:
            self._summary.add("gate_unreachable", "target", route.target)
            await self._unavailable(route, client)
            return
        if route.header:
            target[1].write(proxy_header(peer, local))
        await relay(client, target, self._idle)


async def _reach(host: str, port: int) -> Streams | None:
    """Connect to the first address of a name that answers."""
    loop = asyncio.get_running_loop()
    with suppress(OSError):  # name unknown, or no time left
        async with asyncio.timeout(CONNECT_SECONDS):
            found = await loop.getaddrinfo(
                host, port, family=socket.AF_INET, type=socket.SOCK_STREAM
            )
            for *_, address in found:
                with suppress(OSError):
                    return await dial(str(address[0]), port)
    return None


def check(port: int = 8080) -> int:
    """The health check: 0 if the gate ends a connection to its loopback address in time. A
    process that hangs does not."""
    end = time.monotonic() + CHECK_SECONDS
    try:
        with socket.create_connection(("127.0.0.1", port), CHECK_SECONDS) as sock:
            sock.settimeout(max(end - time.monotonic(), 0.001))
            return 0 if sock.recv(1) == b"" else 1
    except OSError:
        return 1
