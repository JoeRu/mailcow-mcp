"""ManageSieve (RFC 5804), used only to tell main passwords from app passwords (spec 4.3).

mailcow never lets an app password without the Sieve permission sign in here. No scripts
are read or changed.
"""

import asyncio
import base64
import re
import ssl
import time
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from typing import Self

from mailcow_mcp.config import ConfigError, Settings
from mailcow_mcp.mail import tls
from mailcow_mcp.mail.errors import CertificateInvalid, MailError, TemporaryFailure
from mailcow_mcp.mail.imap import check_credentials, client_address

SIEVE_PORT = 4190
LOGIN_TIMEOUT = 20.0  # connecting, TLS and login together; Dovecot delays some logins
PROBE_TIMEOUT = 10.0
# One user can start many logins, and each may take long. They must not use up asyncio's own
# threads, which sending needs. Threads start when needed. When the process ends, Python waits
# for logins that are running (__main__.py limits that), and those still waiting are cancelled.
_threads = ThreadPoolExecutor(64, "sieve")

_PROBE_ADDRESS = "192.0.2.1"  # reserved for documentation, so nobody can be banned
_MAX_RESPONSE = 16 * 1024

_STRING = rb'"(?:[^"\\\r\n]|\\[^\r\n])*"'
_STATUS = re.compile(
    rb"(?P<status>OK|NO|BYE)"
    rb"(?: \((?P<code>(?:" + _STRING + rb'|[^()"\r\n])*)\))?'
    rb"(?: (?:" + _STRING + rb"|\{[0-9]+\+?\}\r\n.*))?\r\n",
    re.IGNORECASE | re.DOTALL,
)
_LITERAL = re.compile(rb"\{([0-9]{1,5})\+?\}\r\n\Z")
_SASL = re.compile(rb'"SASL" "([^"\r\n]*)"\r\n', re.IGNORECASE)


class _Connection:
    """A connection with one deadline. Unclear answers raise TemporaryFailure."""

    def __init__(self, settings: Settings, timeout: float) -> None:
        """Connect and switch to TLS. Nothing else is said before that."""
        self._deadline = time.monotonic() + timeout
        self._buffer = b""
        context = tls.make_context(settings.tls_ca_file)
        self._sock = tls.connect(settings.imap_host, SIEVE_PORT, self._remaining())
        try:
            self._read_capabilities()
            if not self.command(b"STARTTLS"):
                raise TemporaryFailure
            # Whatever came with the answer was not protected: somebody may have added it.
            if self._buffer:
                raise TemporaryFailure
            self._sock.settimeout(self._remaining())
            self._sock = context.wrap_socket(self._sock, server_hostname=settings.mail_hostname)
            capabilities = self._read_capabilities()
        except BaseException:
            self._sock.close()
            raise
        sasl = _SASL.search(b"".join(capabilities))
        self.offers_plain = bool(sasl and b"PLAIN" in sasl[1].upper().split())

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *_: object) -> None:
        self._sock.close()

    def _remaining(self) -> float:
        remaining = self._deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError
        return remaining

    def _receive(self) -> None:
        self._sock.settimeout(self._remaining())
        data = self._sock.recv(4096)
        if not data or len(self._buffer) + len(data) > _MAX_RESPONSE:
            raise TemporaryFailure
        self._buffer += data

    def _take(self, size: int) -> bytes:
        while len(self._buffer) < size:
            self._receive()
        taken, self._buffer = self._buffer[:size], self._buffer[size:]
        return taken

    def _read_line(self) -> bytes:
        """Return a line, together with the literals in it."""
        parts: list[bytes] = []
        room = _MAX_RESPONSE
        while True:
            searched = 0
            while (end := self._buffer.find(b"\r\n", searched)) < 0:
                searched = max(0, len(self._buffer) - 1)  # "\r" may have come already
                self._receive()
            part = self._take(end + 2)
            literal = _LITERAL.search(part, max(0, len(part) - 10))
            size = int(literal[1]) if literal else 0
            room -= len(part) + size
            if room < 0:
                raise TemporaryFailure
            parts.append(part)
            if not literal:
                return b"".join(parts)
            parts.append(self._take(size))

    @staticmethod
    def _accepted(line: bytes) -> bool:
        """Return whether a status line says OK or NO."""
        match = _STATUS.fullmatch(line)
        if not match or match["status"].upper() == b"BYE":
            raise TemporaryFailure
        if match["status"].upper() == b"OK":
            return True
        if b"TRYLATER" in (match["code"] or b"").upper():
            raise TemporaryFailure
        return False

    def _read_capabilities(self) -> list[bytes]:
        lines = []
        size = 0
        while (line := self._read_line()).startswith(b'"'):
            lines.append(line)
            size += len(line)
            if size > _MAX_RESPONSE:
                raise TemporaryFailure
        if not self._accepted(line):
            raise TemporaryFailure
        return lines

    def command(self, line: bytes) -> bool:
        """Send a command and return whether the server answered OK or NO."""
        if self._buffer:  # nothing was asked, so this cannot be an answer
            raise TemporaryFailure
        self._sock.settimeout(self._remaining())
        self._sock.sendall(line + b"\r\n")
        return self._accepted(self._read_line())

    def forward(self, address: str) -> bool:
        """Name the client's address. Return whether Dovecot trusts us to do that (3.5)."""
        # Without PORT: Dovecot answers NO to port 0, although it takes over the address.
        return self.command(f"XCLIENT ADDR={address}".encode())

    def login(self, mailbox: str, password: str) -> bool:
        if not self.offers_plain:  # the server would say NO to any password
            raise TemporaryFailure
        credentials = base64.b64encode(f"\0{mailbox}\0{password}".encode())
        return self.command(b'AUTHENTICATE "PLAIN" "' + credentials + b'"')


async def _run(
    settings: Settings,
    timeout: float,
    action: Callable[[_Connection], bool],
    threads: ThreadPoolExecutor | None = None,
) -> bool:
    """Connect and run action in a thread. Only MailError and ConfigError get out."""
    deadline = time.monotonic() + timeout

    def connected() -> bool:
        # The time spent waiting for a thread counts, too.
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError
        with _Connection(settings, remaining) as connection:
            return action(connection)

    failure = TemporaryFailure()
    try:
        # The thread has the same deadline, except for the name lookup.
        async with asyncio.timeout(timeout):
            return await asyncio.get_running_loop().run_in_executor(threads, connected)
    except (MailError, ConfigError):
        raise
    except ssl.SSLCertVerificationError:
        failure = CertificateInvalid()
    except (OSError, ValueError):  # including TimeoutError and SSLError
        pass
    raise failure  # outside the handler, so that __context__ stays empty


async def probe_forwarding(settings: Settings, *, timeout: float = PROBE_TIMEOUT) -> bool:
    """Return whether Dovecot accepts client addresses from us. Does not sign in.

    Raises TemporaryFailure if that cannot be told.
    """
    return await _run(settings, timeout, lambda server: server.forward(_PROBE_ADDRESS))


async def login_refused(
    settings: Settings,
    mailbox: str,
    password: str,
    client_ip: str,
    *,
    timeout: float = LOGIN_TIMEOUT,
) -> bool:
    """Return whether the server clearly refuses the password. Call it only at sign-in.

    Raises TemporaryFailure for everything that is neither a yes nor a clear no.
    """
    check_credentials(mailbox, password)
    address = client_address(client_ip)

    def action(server: _Connection) -> bool:
        server.forward(address)  # if it is not trusted, the login still works (3.5)
        return not server.login(mailbox, password)

    return await _run(settings, timeout, action, _threads)
