"""The gate between the add-on's own network and mailcow's.

It passes connections on to fixed targets and does not read them. Only for the internet, it reads a
short request with the name of the host. It uses only Python's standard library, our log and our
check of addresses, so that a flaw in another library is not in here, too.
"""

import asyncio
import os
import re
import resource
import signal
import socket
import struct
import sys
import time
from asyncio import StreamReader, StreamWriter
from collections.abc import Awaitable, Callable, Mapping
from concurrent.futures import ThreadPoolExecutor
from contextlib import suppress
from dataclasses import dataclass
from functools import partial
from ipaddress import IPv4Address, IPv4Network
from typing import Any, Literal

from mailcow_mcp import __version__
from mailcow_mcp.logging import GateReason, GateTarget, log_event, log_internal_error
from mailcow_mcp.public_address import NotPublic, check_addresses

Side = Literal["mailcow", "inner"]
Streams = tuple[StreamReader, StreamWriter]

PIECE = 24 * 1024
CONNECT_SECONDS = 5.0
CHECK_SECONDS = 4.0
REACH_SECONDS = 10.0  # the connectivity self-test: connect, and the listener's accept

INTERNET_PORT = 3128
REQUEST_SECONDS = 5.0
INTERNET_SECONDS = 4.0  # to look up the name and connect
TUNNEL_SECONDS = 10.0
_MAX_REQUEST = 1024
_MAX_UP = 64 * 1024
_MAX_DOWN = 256 * 1024

LIMITS = (512, 1024, 32)
"""Connections at the same time: web, mail, internet. For the internet, the add-on has 16 for up to
5 seconds each, and the gate can need INTERNET_SECONDS more to notice that it has given up."""
LOOKUPS = 8
"""Threads to look up Dovecot, Postfix and the add-on. asyncio would take up to 32, depending on the
processors. Together with those for the internet, the container could have too many."""
OPEN_FILES = 2 * sum(LIMITS) + LIMITS[2] + 96
"""Two for each connection, one for each refused one that has not ended, and some for what else is
open."""

UNAVAILABLE = (
    b"HTTP/1.1 503 Service Unavailable\r\nRetry-After: 60\r\nCache-Control: no-store\r\n"
    b"Content-Length: 0\r\nConnection: close\r\n\r\n"
)
"""Nothing was passed on. nginx would answer 504, which means that something may have happened."""

_REQUEST = re.compile(rb"CONNECT ([a-z0-9.-]{1,253}):443 HTTP/1\.1\r\nHost: \1:443\r\n\r\n")
_LABEL = r"[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?"
# The last part does not begin with a digit, so this is no IPv4 address in any spelling.
_HOST = re.compile(rf"({_LABEL}\.)+(?![0-9]){_LABEL}")

_CONNECTED = b"HTTP/1.1 200 OK\r\n\r\n"
_REFUSED = "HTTP/1.1 {}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
_MALFORMED = _REFUSED.format("400 Bad Request").encode()
_FORBIDDEN = _REFUSED.format("403 Forbidden").encode()
_UNREACHABLE = _REFUSED.format("502 Bad Gateway").encode()
_BUSY = _REFUSED.format("503 Service Unavailable").encode()


class GateError(Exception):
    """The gate cannot start. The text is for the administrator."""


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

CONTACTS_PORT = 443
"""Only with MCP_ALLOW_CONTACTS or MCP_ALLOW_CALENDAR."""
_TRUE = frozenset(["true", "1", "yes", "y"])  # as in config.py, which loads libraries


def routes(env: Mapping[str, str]) -> tuple[Route, ...]:
    """Return the ports to open. A wrong setting for contacts or calendars must not take away
    mail."""
    contacts = env.get("MCP_ALLOW_CONTACTS", "").lower() in _TRUE
    calendar = env.get("MCP_ALLOW_CALENDAR") in ("read", "write")  # as in config.py
    if not contacts and not calendar:
        return ROUTES
    port = env.get("HTTPS_PORT") or "443"
    if not re.fullmatch(r"[1-9][0-9]{0,4}", port) or int(port) > 65535:
        print(
            "mailcow-mcp-gate: HTTPS_PORT is no port, so contacts and calendars do not work",
            file=sys.stderr,
        )
        return ROUTES
    return (*ROUTES, Route(CONTACTS_PORT, "inner", "nginx", "nginx", int(port)))


LOOPBACK = IPv4Network("127.0.0.0/8")

# With these and PIECE, the gate needs up to 223 MiB, with the kernel, if all 256 requests and 112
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
    one: Streams,
    two: Streams,
    idle: float,
    up: int | None = None,
    down: int | None = None,
    *,
    one_ends_both: bool = False,
) -> None:
    """Pass everything on in both directions until both have ended or something breaks. With
    one_ends_both, the end of the first side is enough."""
    loop = asyncio.get_running_loop()
    for _, writer in (one, two):
        writer.transport.set_write_buffer_limits(0)  # otherwise up to 64 KB more for each
    try:
        async with asyncio.timeout(idle) as limit:

            def alive() -> None:
                if not limit.expired():  # it may not be moved any more then
                    limit.reschedule(loop.time() + idle)

            async def pump_up() -> None:
                await _pump(one[0], two[1], alive, up)
                if one_ends_both and not coming_down.done():
                    raise ConnectionAbortedError  # so that nobody takes it for a complete answer

            async with asyncio.TaskGroup() as both:
                coming_down = both.create_task(_pump(two[0], one[1], alive, down))
                both.create_task(pump_up())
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
    family = socket.AF_INET6 if ":" in address else socket.AF_INET
    sock = socket.socket(family, socket.SOCK_STREAM)
    try:
        sock.setblocking(False)
        _limit_buffers(sock)
        await asyncio.get_running_loop().sock_connect(sock, (address, port))
        return await asyncio.open_connection(sock=sock, limit=PIECE // 2)
    except BaseException:
        sock.close()
        raise


def lookup(host: str) -> list[str]:
    """Return all addresses of a public host. Runs in a thread."""
    found = socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)
    return [str(address[0]) for *_, address in found]


async def _read_host(reader: StreamReader) -> str | None:
    """Return the host of a request for the internet, or None if it is not exactly as it must be."""
    data = b""
    try:
        async with asyncio.timeout(REQUEST_SECONDS):
            while b"\r\n\r\n" not in data and len(data) <= _MAX_REQUEST:
                if not (piece := await reader.read(_MAX_REQUEST + 1 - len(data))):
                    return None
                data += piece
    except TimeoutError:
        return None
    match = _REQUEST.fullmatch(data)
    host = match[1].decode("ascii") if match else ""
    return host if _HOST.fullmatch(host) else None


async def _has_more(reader: StreamReader) -> bool:
    """Whether something has arrived. Does not wait for it."""
    for _ in range(2):  # asyncio reads in the first round what is still in the kernel
        await asyncio.sleep(0)
    with suppress(TimeoutError):
        async with asyncio.timeout(0):
            return await reader.read(1) != b""
    return False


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
        internet_port: int = INTERNET_PORT,
        resolve: Callable[[str], list[str]] = lookup,  # these two only for the internet
        dial: Callable[[str, int], Awaitable[Streams]] = dial,
        loopback: IPv4Network = LOOPBACK,
        limits: tuple[int, int, int] = LIMITS,
        idle: float = 900.0,
        summary: float = 60,
    ) -> None:
        """The address is the gate's own in mailcow's network."""
        self._address = address
        self._routes = routes
        self._internet_port = internet_port
        self._resolve = resolve
        self._dial = dial
        # The add-on chooses these names. A lookup cannot be interrupted, so slow ones have
        # their own threads and do not hold up the lookup of Dovecot.
        self._threads = ThreadPoolExecutor(limits[2], thread_name_prefix="internet-lookup")
        self._loopback = loopback
        self._free = list(limits)
        self._free_refusals = limits[2]
        self._idle = idle
        self._summary = Summary(summary)
        self._listening: list[socket.socket] = []
        self._open: set[asyncio.Task[None]] = set()
        self._stopping = False

    async def start(self) -> None:
        asyncio.get_running_loop().set_exception_handler(self._asyncio_error)
        try:
            for route in self._routes:
                await self._listen(route.port, route)
            await self._listen(self._internet_port, None)
        except BaseException:
            await self.stop(0)
            raise

    async def _listen(self, port: int, route: Route | None) -> None:
        """Without a route, the port leads to the internet."""
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self._listening.append(sock)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            _limit_buffers(sock)  # accepted connections inherit it
            sock.bind(("0.0.0.0", port))  # both networks. _serve() checks the side
            await asyncio.start_server(
                partial(self._accept, route), sock=sock, limit=PIECE // 2, backlog=512
            )
        except OSError as error:
            reason = os.strerror(error.errno) if error.errno else type(error).__name__
            raise GateError(f"cannot listen on port {port}: {reason}") from None

    def ports(self) -> list[int]:
        """Those in use, in the order of the routes. The one for the internet is the last."""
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
            self._threads.shutdown(wait=False, cancel_futures=True)
            self._summary.end()

    def _accept(self, route: Route | None, reader: StreamReader, writer: StreamWriter) -> None:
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

    async def _serve(self, route: Route | None, client: Streams) -> None:
        writer = client[1]
        local: tuple[str, int] = writer.get_extra_info("sockname")
        peer: tuple[str, int] = writer.get_extra_info("peername")
        if IPv4Address(local[0]) in self._loopback:  # the health check
            writer.close()
            return
        side: Side = "mailcow" if local[0] == self._address else "inner"
        if side != (route.side if route else "inner"):
            self._refuse_side(writer)
            return
        kind = 2 if route is None else 0 if side == "mailcow" else 1
        if not self._free[kind]:
            self._refused("busy")
            if route:
                await self._unavailable(route, client)
            else:
                await self._refuse(client, _BUSY)
            return
        refusal = None
        self._free[kind] -= 1
        try:
            if route:
                await self._pass_on(route, client, local, peer)
            else:
                refusal = await self._to_internet(client)
        finally:
            self._free[kind] += 1
        if refusal:  # without a place: whoever has this answer may already need the next one
            await self._refuse(client, refusal)

    async def _refuse(self, client: Streams, data: bytes) -> None:
        """Answer on the port for the internet. The client can keep the connection open for a
        while, so only a few get an answer at the same time."""
        if not self._free_refusals:
            _reset(client[1])
            return
        self._free_refusals -= 1
        try:
            await answer(client, data)
        finally:
            self._free_refusals += 1

    def _refused(self, reason: GateReason) -> None:
        self._summary.add("gate_refused", "reason", reason)

    def _refuse_side(self, writer: StreamWriter) -> None:
        self._refused("wrong_side")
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

    async def _to_internet(self, client: Streams) -> bytes | None:
        """Pass on a connection to a public host. Returns the answer if it is refused."""
        host = await _read_host(client[0])
        if host is None:
            self._refused("request_malformed")
            return _MALFORMED
        try:
            target = await self._reach_public(host)
        except NotPublic:
            self._refused("address_refused")
            return _FORBIDDEN
        except (OSError, UnicodeError):  # includes TimeoutError
            self._summary.add("gate_unreachable", "target", "internet")
            return _UNREACHABLE
        try:
            log_event("gate_connected", client=host)
            if await _has_more(client[0]):
                self._refused("request_malformed")
                return _MALFORMED
            client[1].write(_CONNECTED)
            async with asyncio.timeout(TUNNEL_SECONDS):
                # The add-on uses TLS, which needs both directions. When it ends one, it has given
                # up, and its place here must be free as soon as its own.
                await relay(
                    client,
                    target,
                    TUNNEL_SECONDS,
                    up=_MAX_UP,
                    down=_MAX_DOWN,
                    one_ends_both=True,
                )
        finally:
            _reset(target[1])  # does nothing after a normal end
        return None

    async def _reach_public(self, host: str) -> Streams:
        """Look the name up once and connect to the first of these addresses that answers. Raises
        NotPublic, OSError or UnicodeError."""
        loop = asyncio.get_running_loop()
        end = loop.time() + INTERNET_SECONDS
        async with asyncio.timeout_at(end):
            found = await loop.run_in_executor(self._threads, self._resolve, host)
            addresses = check_addresses(found)
            for index, address in enumerate(addresses):
                share = (end - loop.time()) / (len(addresses) - index)
                with suppress(OSError):
                    async with asyncio.timeout(share):
                        return await self._dial(address, 443)
        raise ConnectionError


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


def reach_listen(port: int) -> int:
    """Self-test listener: accept one connection, send one byte, so a second container can prove it
    reaches this one over the inner network. 0 on success, 1 if nobody connects in time."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server:
            server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            server.bind(("0.0.0.0", port))
            server.listen(1)
            server.settimeout(REACH_SECONDS)
            conn, _ = server.accept()
            with conn:
                conn.sendall(b"R")
        return 0
    except OSError as error:
        print(f"mailcow-mcp-gate: reach-listen: {error}", file=sys.stderr)
        return 1


def reach(host: str, port: int) -> int:
    """Self-test connector: 0 if it reaches a reach_listen() on host:port and gets its byte. Prints
    one line and returns 1 on refusal, timeout or a wrong/empty answer."""
    try:
        with socket.create_connection((host, port), REACH_SECONDS) as sock:
            sock.settimeout(REACH_SECONDS)
            if sock.recv(1) == b"R":
                return 0
        print("mailcow-mcp-gate: reach: no answer from the other container", file=sys.stderr)
        return 1
    except (OSError, UnicodeError) as error:  # UnicodeError: a name that cannot be
        print(f"mailcow-mcp-gate: reach: {error}", file=sys.stderr)
        return 1


def _read_port(text: str) -> int:
    """Raises GateError."""
    with suppress(ValueError):
        if 0 < (port := int(text)) < 65536:
            return port
    raise GateError("the port must be a number from 1 to 65535")


def read_address(env: Mapping[str, str]) -> str:
    """Return the gate's own address in mailcow's network. Raises GateError.

    With a wrong one, the gate would take mailcow's network for the add-on's."""
    try:
        address = IPv4Address(env.get("MCP_GATE_ADDRESS", ""))
    except ValueError:
        raise GateError("MCP_GATE_ADDRESS must be the gate's IPv4 address") from None
    try:
        if address.is_unspecified or address.is_multicast:  # bind() accepts them
            raise OSError
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.bind((str(address), 0))
            sock.connect((str(address), 9))  # fails for a broadcast address. Sends nothing
    except OSError:
        raise GateError("MCP_GATE_ADDRESS is not an address of this container") from None
    return str(address)


def _allow_open_files() -> None:
    """Containers usually start with a limit of 1,024. Raises GateError."""
    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    if soft == resource.RLIM_INFINITY or soft >= OPEN_FILES:
        return
    if hard != resource.RLIM_INFINITY and hard < OPEN_FILES:
        raise GateError(f"the limit of open files is {hard}, but the gate needs {OPEN_FILES}")
    resource.setrlimit(resource.RLIMIT_NOFILE, (OPEN_FILES, hard))


async def _run(address: str) -> None:
    stopped = asyncio.Event()
    for number in (signal.SIGTERM, signal.SIGINT):
        asyncio.get_running_loop().add_signal_handler(number, stopped.set)
    gate = Gate(address, routes=routes(os.environ))
    await gate.start()
    log_event("gate_started", version=__version__)
    await stopped.wait()
    await gate.stop()
    log_event("gate_stopped", version=__version__)


def main(arguments: list[str]) -> int:
    """Return the exit code. End the process with os._exit() then: Python would wait for lookups
    that hang."""
    if arguments == ["--check"]:
        return check()
    try:
        match arguments:
            case ["--reach-listen", port]:
                return reach_listen(_read_port(port))
            case ["--reach-listen", *_]:
                raise GateError("--reach-listen takes one port")
            case ["--reach", host, port]:
                return reach(host, _read_port(port))
            case ["--reach", *_]:
                raise GateError("--reach takes a host and a port")
            case [_, *_]:
                raise GateError("arguments: --check | --reach-listen PORT | --reach HOST PORT")
        address = read_address(os.environ)
        _allow_open_files()
        # Not asyncio.run(), which waits for lookups, too
        loop = asyncio.new_event_loop()
        loop.set_default_executor(ThreadPoolExecutor(LOOKUPS, thread_name_prefix="lookup"))
        try:
            loop.run_until_complete(_run(address))
        finally:
            loop.close()
    except GateError as error:
        print(f"mailcow-mcp-gate: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    code = main(sys.argv[1:])
    sys.stdout.flush()
    os._exit(code)
