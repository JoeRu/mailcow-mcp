"""ManageSieve (RFC 5804): tells main passwords from app passwords, and works with filters.

mailcow never lets an app password without the Sieve permission sign in here (spec 4.3).
ScriptSession reads and changes scripts. Which scripts are allowed is not decided here, but
in sieve_rules.py.
"""

import asyncio
import base64
import re
import ssl
import time
import unicodedata
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from typing import Self

from mailcow_mcp.config import ConfigError, Settings
from mailcow_mcp.mail import tls
from mailcow_mcp.mail.errors import (
    CertificateInvalid,
    InvalidInput,
    MailError,
    NotFound,
    OverQuota,
    ScriptExists,
    SieveNotAllowed,
    TemporaryFailure,
    TooLarge,
    Uncertain,
)
from mailcow_mcp.mail.imap import check_credentials, client_address
from mailcow_mcp.mail.sieve_rules import MAX_SCRIPT

SIEVE_PORT = 4190
LOGIN_TIMEOUT = 20.0  # connecting, TLS and login together; Dovecot delays some logins
PROBE_TIMEOUT = 10.0
# One user can start many logins, and each may take long. They must not use up asyncio's own
# threads, which sending needs. Threads start when needed. When the process ends, Python waits
# for logins that are running (__main__.py limits that), and those still waiting are cancelled.
_threads = ThreadPoolExecutor(64, "sieve")

_PROBE_ADDRESS = "192.0.2.1"  # reserved for documentation, so nobody can be banned
_MAX_RESPONSE = 16 * 1024
_MAX_LISTED = 100  # scripts
_MAX_NAME = 128  # characters

_STRING = rb'"(?:[^"\\\r\n]|\\[^\r\n])*"'
_STATUS = re.compile(
    rb"(?P<status>OK|NO|BYE)"
    rb"(?: \((?P<code>(?:" + _STRING + rb'|[^()"\r\n])*)\))?'
    rb"(?: (?P<message>" + _STRING + rb"|\{[0-9]+\+?\}\r\n.*))?\r\n",
    re.IGNORECASE | re.DOTALL,
)
_LITERAL = re.compile(rb"\{([0-9]{1,10})\+?\}\r\n\Z")
# A string at the start of a line, as the server sends names and scripts
_QUOTED = re.compile(rb'"((?:[^"\\\r\n]|\\[^\r\n])*)"')
_PREFIX = re.compile(rb"\{([0-9]{1,10})\+?\}\r\n")
_ESCAPED = re.compile(rb"\\(.)")
_ACTIVE = re.compile(rb"(?P<active> ACTIVE)?\r\n", re.IGNORECASE)
_SASL = re.compile(rb'"SASL" "([^"\r\n]*)"\r\n', re.IGNORECASE)
_SIEVE = re.compile(rb'"SIEVE" "([^"\r\n]*)"\r\n', re.IGNORECASE)


class _TooLong(TemporaryFailure):
    """The answer is longer than we read."""


class _Connection:
    """A connection with one deadline. Unclear answers raise TemporaryFailure."""

    limit = _MAX_RESPONSE  # bytes of one line with its literals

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
        self.capabilities = capabilities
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
        if not data:
            raise TemporaryFailure
        if len(self._buffer) + len(data) > self.limit:
            raise _TooLong
        self._buffer += data

    def _take(self, size: int) -> bytes:
        while len(self._buffer) < size:
            self._receive()
        taken, self._buffer = self._buffer[:size], self._buffer[size:]
        return taken

    def _read_line(self) -> bytes:
        """Return a line, together with the literals in it."""
        parts: list[bytes] = []
        room = self.limit
        while True:
            searched = 0
            while (end := self._buffer.find(b"\r\n", searched)) < 0:
                searched = max(0, len(self._buffer) - 1)  # "\r" may have come already
                self._receive()
            part = self._take(end + 2)
            literal = _LITERAL.search(part, max(0, len(part) - 16))
            size = int(literal[1]) if literal else 0
            room -= len(part) + size
            if room < 0:
                raise _TooLong
            parts.append(part)
            if not literal:
                return b"".join(parts)
            parts.append(self._take(size))

    @staticmethod
    def _status(line: bytes) -> re.Match[bytes]:
        """Return the parts of a status line that says OK or NO."""
        match = _STATUS.fullmatch(line)
        if not match or match["status"].upper() == b"BYE":
            raise TemporaryFailure
        return match

    @classmethod
    def _accepted(cls, line: bytes) -> bool:
        """Return whether a status line says OK or NO."""
        match = cls._status(line)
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

    def _ready(self) -> None:
        if self._buffer:  # nothing was asked, so this cannot be an answer
            raise TemporaryFailure
        self._sock.settimeout(self._remaining())

    def _send(self, line: bytes) -> None:
        self._sock.sendall(line + b"\r\n")

    def _check_silence(self) -> None:
        """Raise if the server has hung up, or has said something that nobody asked for.

        Without this, such words would be taken as the answer to the next command.
        """
        self._ready()
        self._sock.settimeout(0)
        try:
            self._sock.recv(1)
        except (ssl.SSLWantReadError, BlockingIOError):
            self._sock.settimeout(self._remaining())
            return
        raise TemporaryFailure

    def command(self, line: bytes) -> bool:
        """Send a command and return whether the server answered OK or NO."""
        self._ready()
        self._send(line)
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


@dataclass(frozen=True, slots=True)
class ScriptName:
    name: str = field(repr=False)
    active: bool


def _literal(data: bytes) -> bytes:
    """Nothing in a literal can end the command."""
    return b"{%d+}\r\n%s" % (len(data), data)


def _encoded(text: str) -> bytes | None:
    # The exception would hold the text, so it must not get out, not even as __context__.
    try:
        return text.encode()
    except UnicodeEncodeError:
        return None


def _name(name: str) -> bytes:
    """Return a name as an argument. An empty one would make SETACTIVE switch all filters off."""
    data = _encoded(name)
    if (
        data is None
        or not 1 <= len(name) <= _MAX_NAME
        or any(char == "/" or unicodedata.category(char) == "Cc" for char in name)
    ):
        raise InvalidInput(
            "The name of a filter script has 1 to 128 characters, without control characters or /."
        )
    return _literal(data)


def _text(text: str) -> bytes:
    data = _encoded(text)
    if data is None:
        raise InvalidInput("The filter script is not valid text.")
    return _literal(data)


def _decoded(data: bytes) -> str:
    """Return what the server has stored, unchanged or not at all."""
    try:
        return data.decode()
    except UnicodeDecodeError:
        pass
    raise MailError("The filter script or its name is not valid UTF-8 text.")


def _string(line: bytes) -> tuple[bytes, bytes]:
    """Return the string at the start of a line, and the rest of the line."""
    if quoted := _QUOTED.match(line):
        return _ESCAPED.sub(rb"\1", quoted[1]), line[quoted.end() :]
    if prefix := _PREFIX.match(line):
        end = prefix.end() + int(prefix[1])
        return line[prefix.end() : end], line[end:]
    raise TemporaryFailure


def _refusal(code: bytes) -> MailError:
    """Return the error for NO. Nothing was changed."""
    # A code may have arguments, and more detail after "/".
    match code.upper().split()[0].split(b"/")[0] if code.strip() else b"":
        case b"NONEXISTENT":
            return NotFound("The filter script does not exist (any more).")
        case b"ALREADYEXISTS":
            return ScriptExists()
        case b"ACTIVE":
            return InvalidInput(
                "This is not possible with the active filter script. Nothing was changed."
            )
        case b"QUOTA":
            return OverQuota(
                "The mail server's limit for filter scripts is reached. Nothing was changed."
            )
        case b"TRYLATER":
            return TemporaryFailure()
    return MailError("The mail server refused the filter request. Nothing was changed.")


class ScriptSession:
    """Use as a context manager. One deadline for everything.

    Blocks, so it belongs in a thread. After an unclear answer nothing more is sent.
    """

    def __init__(
        self, settings: Settings, mailbox: str, password: str, timeout: float = 30.0
    ) -> None:
        check_credentials(mailbox, password)
        self.more_scripts = False  # whether the last scripts() left some out
        self._broken = False
        failure: MailError = TemporaryFailure()
        try:
            connection = _Connection(settings, timeout)
            try:
                accepted = connection.login(mailbox, password)
                if not accepted:
                    raise SieveNotAllowed
            except BaseException:
                connection.__exit__()
                raise
        except (MailError, ConfigError):
            raise
        except ssl.SSLCertVerificationError:
            failure = CertificateInvalid()
        except (OSError, ValueError):  # including TimeoutError and SSLError
            pass
        else:
            self._connection = connection
            return
        raise failure  # outside the handler, so that __context__ stays empty

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *_: object) -> None:
        self._connection.__exit__()

    def _ask(
        self,
        command: bytes,
        *,
        change: bool = False,
        string: Callable[[bytes], None] | None = None,
    ) -> re.Match[bytes]:
        """Send a command and return the status line, which says OK or NO.

        `string` gets the lines before it, which only some commands have.
        """
        if self._broken:  # the next answer could belong to the previous command
            raise TemporaryFailure
        self._broken = True  # until the whole answer is here
        connection = self._connection
        sent = False
        failure: MailError
        try:
            connection._check_silence()
            sent = True  # from here on, the server may have all of it
            connection._send(command)
            while (line := connection._read_line()).startswith((b'"', b"{")):
                if not string:
                    raise TemporaryFailure
                string(line)
            status = connection._status(line)
        except Exception as error:
            if change and sent:
                failure = Uncertain(
                    "It is not known whether the filter was changed. Look before trying again."
                )
            elif isinstance(error, _TooLong):
                failure = _TooLong()
            else:
                failure = TemporaryFailure()
        else:
            self._broken = False
            return status
        raise failure

    def _done(
        self,
        command: bytes,
        *,
        change: bool = False,
        string: Callable[[bytes], None] | None = None,
    ) -> None:
        """Like _ask(), but raise if the answer is NO."""
        status = self._ask(command, change=change, string=string)
        if status["status"].upper() != b"OK":
            raise _refusal(status["code"] or b"")

    def extensions(self) -> frozenset[str]:
        """Return the Sieve extensions that the server named in its greeting after TLS."""
        for line in self._connection.capabilities:
            if sieve := _SIEVE.fullmatch(line):
                return frozenset(sieve[1].decode("ascii", "replace").split())
        raise TemporaryFailure  # every server has to name them

    def scripts(self) -> list[ScriptName]:
        """Return up to 100 scripts, the active one among them. See `more_scripts`."""
        found: list[tuple[bytes, bool]] = []
        count = 0

        def add(line: bytes) -> None:
            nonlocal count
            name, rest = _string(line)
            end = _ACTIVE.fullmatch(rest)
            if not end:
                raise TemporaryFailure
            count += 1
            script = (name, bool(end["active"]))
            if len(found) < _MAX_LISTED:
                found.append(script)
            elif script[1]:  # whoever looks for the active one must find it
                found[-1] = script

        self._done(b"LISTSCRIPTS", string=add)
        self.more_scripts = count > _MAX_LISTED
        return [ScriptName(_decoded(name), active) for name, active in found]

    def get(self, name: str) -> str:
        """Return the text of a script exactly as it is stored."""
        command = b"GETSCRIPT " + _name(name)
        found: list[bytes] = []

        def add(line: bytes) -> None:
            script, rest = _string(line)
            if found or rest != b"\r\n":
                raise TemporaryFailure
            found.append(script)

        too_large = False
        self._connection.limit = MAX_SCRIPT + 1024  # the script and what is around it
        try:
            self._done(command, string=add)
        except _TooLong:
            too_large = True
        finally:
            self._connection.limit = _MAX_RESPONSE
        if too_large or (found and len(found[0]) > MAX_SCRIPT):
            raise TooLarge("The filter script is larger than this server allows.")
        if not found:  # OK without a script says nothing about it
            self._broken = True
            raise TemporaryFailure
        return _decoded(found[0])

    def check(self, text: str) -> str | None:
        """Return the server's message about an invalid script, or None if it is valid.

        The message may quote the script: it is as untrusted as that.
        """
        status = self._ask(b"CHECKSCRIPT " + _text(text))
        if status["status"].upper() == b"OK":
            return None
        refusal = _refusal(status["code"] or b"")
        if isinstance(refusal, TemporaryFailure):
            raise refusal
        message = _string(status["message"])[0] if status["message"] else b""
        return message.decode(errors="replace") or "The mail server refused the script."

    def put(self, name: str, text: str) -> None:
        """Store a script, replacing one with the same name."""
        self._done(b"PUTSCRIPT " + _name(name) + b" " + _text(text), change=True)

    def activate(self, name: str) -> None:
        self._done(b"SETACTIVE " + _name(name), change=True)

    def delete(self, name: str) -> None:
        self._done(b"DELETESCRIPT " + _name(name), change=True)

    def rename(self, name: str, new_name: str) -> None:
        self._done(b"RENAMESCRIPT " + _name(name) + b" " + _name(new_name), change=True)
