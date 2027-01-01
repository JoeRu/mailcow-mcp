"""TLS and TCP connections to mailcow."""

import asyncio
import socket
import ssl
import time
from collections.abc import Buffer, Callable
from concurrent.futures import ThreadPoolExecutor
from contextlib import suppress
from pathlib import Path
from typing import Any, Self

from mailcow_mcp.config import ConfigError, Settings
from mailcow_mcp.mail.errors import CertificateInvalid, MailError, TemporaryFailure


def _clear_error_queue() -> None:
    """Empty the queue of errors that OpenSSL keeps for this thread.

    Python has no call for this, but empties the queue when loading a certificate fails.
    """
    with suppress(ssl.SSLError):
        ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT).load_verify_locations(cadata="no certificate")


class TlsSocket(ssl.SSLSocket):
    """Cleans up after a failed write or read.

    Python can leave the error in OpenSSL's queue of the thread: after a write, and after a read
    that another thread has cut, as OpenSSL then tries to send an alert. The next read that has
    to wait, on whatever connection, would report it and fail. A thread serves one user after
    another, so one user's cut connection would break a parked session of somebody else.
    """

    def send(self, data: Buffer, flags: int = 0) -> int:  # sendall() uses this, too
        try:
            return super().send(data, flags)
        except BaseException:
            _clear_error_queue()
            raise

    def read(self, len: int = 1024, buffer: Any = None) -> Any:  # recv() and recv_into() use this
        try:
            return super().read(len, buffer)
        except ssl.SSLWantReadError:  # nothing there yet, and nothing queued
            raise
        except BaseException:
            _clear_error_queue()
            raise


def make_context(ca_file: Path | None) -> ssl.SSLContext:
    """Return a verifying client context. ca_file is added to the system's CAs."""
    context = ssl.create_default_context()
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.sslsocket_class = TlsSocket
    if ca_file is not None:
        try:
            context.load_verify_locations(cafile=ca_file)
        except (OSError, ValueError):  # SSLError is an OSError
            raise ConfigError("MCP_TLS_CA_FILE is not a readable PEM certificate file") from None
    return context


def connect(host: str, port: int, timeout: float) -> socket.socket:
    """Connect over IPv4: Dovecot trusts only our IPv4 address (spec 3.5).

    The timeout covers all addresses together and stays set on the socket. It does not
    limit the name lookup, for which Python has no timeout: the resolver's own applies
    (by default 5 s and two attempts per name server).
    """
    deadline = time.monotonic() + timeout
    try:
        found = socket.getaddrinfo(host, port, socket.AF_INET, socket.SOCK_STREAM)
    except (OSError, UnicodeError):
        found = []
    for family, kind, protocol, _, address in found:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        sock = socket.socket(family, kind, protocol)
        try:
            sock.settimeout(remaining)
            # imapclient writes a command in pieces, which would wait for delayed ACKs.
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            sock.connect(address)
        except OSError:
            sock.close()
        except BaseException:
            sock.close()
            raise
        else:
            return sock
    raise TemporaryFailure


class StartTlsConnection:
    """A connection with one deadline that switches to TLS after a greeting in plain text.

    Subclasses say in _ask_for_tls() how, and read what they are told. Nothing else may be
    said before TLS, above all no password.
    """

    def __init__(self, settings: Settings, port: int, timeout: float) -> None:
        self._deadline = time.monotonic() + timeout
        self._buffer = b""
        context = make_context(settings.tls_ca_file)
        self._sock = connect(settings.imap_host, port, self._remaining())
        try:
            self._ask_for_tls()
            # Whatever came with the answer was not protected: somebody may have added it.
            if self._buffer:
                raise TemporaryFailure
            self._sock.settimeout(self._remaining())
            self._sock = context.wrap_socket(self._sock, server_hostname=settings.mail_hostname)
            self._greeted_over_tls()
        except BaseException:
            self._sock.close()
            raise

    def _ask_for_tls(self) -> None:
        """Read the greeting and ask for TLS. Raise unless the server agrees."""
        raise NotImplementedError

    def _greeted_over_tls(self) -> None:
        """Read what the server says on its own after the switch, if it does."""

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *_: object) -> None:
        self._sock.close()

    def _remaining(self) -> float:
        remaining = self._deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError
        return remaining

    def _recv(self, size: int) -> bytes:
        """Return what has come, for the buffer."""
        self._sock.settimeout(self._remaining())
        data = self._sock.recv(size)
        if not data:
            raise TemporaryFailure
        return data

    def _ready(self) -> None:
        if self._buffer:  # nothing was asked, so this cannot be an answer
            raise TemporaryFailure
        self._sock.settimeout(self._remaining())

    def _send(self, line: bytes) -> None:
        self._sock.sendall(line + b"\r\n")


async def in_thread[T](
    work: Callable[[float], T], timeout: float, threads: ThreadPoolExecutor | None = None
) -> T:
    """Run work, which blocks, with the seconds that are left. Only MailError and ConfigError
    get out, and they say nothing that came from the server."""
    deadline = time.monotonic() + timeout

    def run() -> T:
        # The time spent waiting for a thread counts, too.
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError
        return work(remaining)

    failure = TemporaryFailure()
    try:
        # The thread has the same deadline, except for the name lookup.
        async with asyncio.timeout(timeout):
            return await asyncio.get_running_loop().run_in_executor(threads, run)
    except (MailError, ConfigError):
        raise
    except ssl.SSLCertVerificationError:
        failure = CertificateInvalid()
    except (OSError, ValueError):  # including TimeoutError and SSLError
        pass
    raise failure  # outside the handler, so that __context__ stays empty
