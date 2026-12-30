"""POP3 (RFC 1939, 5034): tells main passwords from app passwords at sign-in.

POP3 accepts the main password and refuses an app password without POP3. So it catches a main
password where ManageSieve cannot: if Sieve is disabled for the mailbox, and with the permission
for filters, where an app password has to open ManageSieve. Nothing but the login is done here.
"""

import base64
import re
from concurrent.futures import ThreadPoolExecutor

from mailcow_mcp.config import Settings
from mailcow_mcp.mail import tls
from mailcow_mcp.mail.errors import TemporaryFailure
from mailcow_mcp.mail.imap import check_credentials, client_address

POP3_PORT = 110
# Of our own, like those of sieve.py: logins must not use up asyncio's threads.
_threads = ThreadPoolExecutor(64, "pop3")

_MAX_LINE = 1024
_OK = re.compile(rb"\+OK(?: [^\r\n]*)?\r\n")
# Only this code says that the password is wrong. Any other -ERR may be an outage.
_REFUSED = re.compile(rb"-ERR \[(?i:AUTH)\](?: [^\r\n]*)?\r\n")


class _Connection(tls.StartTlsConnection):
    """Unclear answers raise TemporaryFailure."""

    def __init__(self, settings: Settings, timeout: float) -> None:
        super().__init__(settings, POP3_PORT, timeout)

    def _ask_for_tls(self) -> None:
        self._expect_ok(self._read_line())
        self._expect_ok(self.command(b"STLS"))

    def _read_line(self) -> bytes:
        while (end := self._buffer.find(b"\r\n")) < 0:
            if len(self._buffer) >= _MAX_LINE:
                raise TemporaryFailure
            self._buffer += self._recv(_MAX_LINE)
        line, self._buffer = self._buffer[: end + 2], self._buffer[end + 2 :]
        return line

    @staticmethod
    def _expect_ok(line: bytes) -> None:
        if not _OK.fullmatch(line):
            raise TemporaryFailure

    def command(self, line: bytes) -> bytes:
        """Send a line and return the one line that answers it."""
        self._ready()
        self._send(line)
        return self._read_line()

    def login(self, mailbox: str, password: str) -> bool:
        """Return True if the password was accepted and False if it was clearly refused."""
        # The password goes on a line of its own: a command may have only 255 octets
        # (RFC 5034), and a password up to 500.
        if self.command(b"AUTH PLAIN") != b"+ \r\n":
            raise TemporaryFailure
        answer = self.command(base64.b64encode(f"\0{mailbox}\0{password}".encode()))
        if _REFUSED.fullmatch(answer):
            return False
        self._expect_ok(answer)
        return True


async def login_refused(
    settings: Settings,
    mailbox: str,
    password: str,
    client_ip: str,
    *,
    timeout: float,
) -> bool:
    """Return whether the server clearly refuses the password. Call it only at sign-in.

    Raises TemporaryFailure for everything that is neither a yes nor a clear no.
    """
    check_credentials(mailbox, password)
    address = client_address(client_ip)

    def refused(remaining: float) -> bool:
        with _Connection(settings, remaining) as server:
            # Any answer will do: Dovecot says +OK also if it does not trust us.
            server.command(f"XCLIENT ADDR={address}".encode())
            return not server.login(mailbox, password)

    return await tls.in_thread(refused, timeout, _threads)
