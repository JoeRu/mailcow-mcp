"""Reading mail over IMAP.

Everything blocks; the server calls it through anyio.to_thread. One session is used by
one thread at a time, which ImapPool ensures.
"""

import functools
import hashlib
import io
import ipaddress
import logging
import re
import select
import socket
import ssl
import struct
import time
from collections.abc import Callable, Iterator, Sequence
from contextlib import contextmanager, suppress
from dataclasses import astuple, dataclass, field
from datetime import UTC, date, datetime, timedelta
from imaplib import IMAP4
from threading import Condition
from typing import Any, Concatenate, Literal, Self

from imapclient import IMAPClient, imap_utf7
from imapclient.exceptions import IMAPClientError
from imapclient.imapclient import literal
from imapclient.tls import IMAP4_TLS

from mailcow_mcp.config import ConfigError, Settings
from mailcow_mcp.mail import parse, tls
from mailcow_mcp.mail.errors import (
    CredentialsRejected,
    InvalidInput,
    MailError,
    NotFound,
    StaleId,
    TemporaryFailure,
    TooLarge,
)
from mailcow_mcp.mail.ids import MessageId, folder_bytes, from_text, to_text
from mailcow_mcp.mail.parse import Address, Part, Plan

IMAP_PORT = 993
# Each covers a whole operation, however many commands it takes.
LOGIN_TIMEOUT = 10.0  # connecting, TLS and login together
SIGN_IN_TIMEOUT = 30.0  # the same with client_ip; Dovecot delays repeated wrong passwords
COMMAND_TIMEOUT = 30.0
BODY_SEARCH_TIMEOUT = 60.0

MAX_PAGE = 50
MAX_THREAD = 50
MAX_BODY_SEARCH_DAYS = 366
MAX_ADDRESSES = 100
BODY_PAGE = 50_000  # characters
MAX_BODY_BYTES = 2 * 1024 * 1024  # encoded, all text parts of a message together
# Limits for everything the server sends in answer to one command.
MAX_RESPONSE_BYTES = 1024 * 1024
MAX_UID_LIST_BYTES = 8 * 1024 * 1024  # SORT and THREAD: about a million messages
MAX_FOLDER_LIST_BYTES = 4 * 1024 * 1024
_MAX_TERM = 1000
_CHUNK = 1024 * 1024
_SUMMARY_HEADER_BYTES = 16 * 1024

# IMAPClient logs whole commands and responses at DEBUG, and undecodable text at WARNING.
logging.getLogger("imapclient").setLevel(logging.CRITICAL + 1)


# --- Data


type Role = Literal["inbox", "sent", "drafts", "trash", "junk", "archive"]


@dataclass(frozen=True, slots=True)
class Folder:
    """Several folders can have the same role. Counts are None if the server gives none."""

    name: str = field(repr=False)
    role: Role | None
    total: int | None
    unread: int | None
    selectable: bool = True


@dataclass(frozen=True, slots=True, kw_only=True)
class SearchQuery:
    """All filters must match. `since` is inclusive, `before` is not (date of arrival)."""

    folder: str = field(default="INBOX", repr=False)
    sender: str | None = field(default=None, repr=False)
    recipient: str | None = field(default=None, repr=False)
    subject: str | None = field(default=None, repr=False)
    since: date | None = None
    before: date | None = None
    unread: bool | None = None
    flagged: bool | None = None
    body: str | None = field(default=None, repr=False)


@dataclass(frozen=True, slots=True)
class MessageSummary:
    """`date` is the sender's claim, `received` the server's. `size` is in bytes.

    `partial`: some headers or addresses were left out because there were too many.
    `sender_ambiguous`: the header does not clearly name one sender, or was cut off, so
    that a second one may follow. `sender` is then only the first that was found.
    """

    id: MessageId
    sender: Address | None = field(repr=False)
    to: tuple[Address, ...] = field(repr=False)
    cc: tuple[Address, ...] = field(repr=False)
    subject: str = field(repr=False)
    date: datetime | None
    received: datetime
    unread: bool
    flagged: bool
    size: int
    partial: bool
    sender_ambiguous: bool


@dataclass(frozen=True, slots=True)
class SearchPage:
    messages: tuple[MessageSummary, ...]
    next_cursor: str | None
    total: int


@dataclass(frozen=True, slots=True)
class Thread:
    """Messages of one conversation in one folder, oldest first."""

    messages: tuple[MessageSummary, ...]
    truncated: bool


@dataclass(frozen=True, slots=True)
class AttachmentInfo:
    """`encoded_size` is the size in the message; base64 makes it a third larger."""

    part: str
    filename: str | None = field(repr=False)
    content_type: str
    encoded_size: int


@dataclass(frozen=True, slots=True)
class Message:
    """`next_offset` is where the body continues, or None at its end.

    `partial`: the message exceeds a limit or is damaged, and the rest cannot be read.
    `body_format` tells what the text was made from; None if there is no text.
    """

    summary: MessageSummary
    reply_to: tuple[Address, ...] = field(repr=False)
    message_id: str | None = field(repr=False)
    in_reply_to: str | None = field(repr=False)
    references: tuple[str, ...] = field(repr=False)
    body: str = field(repr=False)
    body_format: Literal["plain", "html"] | None
    body_offset: int
    next_offset: int | None
    attachments: tuple[AttachmentInfo, ...]
    partial: bool

    @property
    def sender_ambiguous(self) -> bool:
        return self.summary.sender_ambiguous


@dataclass(frozen=True, slots=True)
class Attachment:
    """`damaged`: the data ends where the encoding was broken; the rest is missing."""

    part: str
    filename: str | None = field(repr=False)
    content_type: str
    charset: str | None
    data: bytes = field(repr=False)
    damaged: bool

    def text(self) -> str:
        return parse.clean_text(parse.decode_text(self.data, self.charset))


# --- Connection


class _DeadlineReader(io.RawIOBase):
    """Reads from a socket until a deadline.

    A plain socket timeout starts again with every packet, and Dovecot sends a progress
    line every few seconds during a long search.
    """

    def __init__(self, sock: socket.socket, remaining: Callable[[], float]) -> None:
        self._sock = sock
        self._remaining = remaining

    def readable(self) -> bool:
        return True

    def readinto(self, buffer: Any) -> int:
        self._sock.settimeout(self._remaining())
        return self._sock.recv_into(buffer)


class _ResponseTooLarge(Exception):
    """Not an IMAP4.abort, which imaplib would replace with one of its own."""


class _Connection(IMAP4_TLS):  # type: ignore[misc]
    """Connects to one name and verifies the certificate for another.

    Limits the time for an operation and the size of the answer to each command.
    """

    def __init__(self, settings: Settings, timeout: float, clock: Callable[[], float]) -> None:
        self._server_name = settings.mail_hostname
        self._clock = clock
        self.start(timeout)
        self._budget = self._next_budget = MAX_RESPONSE_BYTES
        super().__init__(settings.imap_host, IMAP_PORT, tls.make_context(settings.tls_ca_file))

    def start(self, timeout: float) -> None:
        self._deadline = self._clock() + timeout

    def remaining(self) -> float:
        remaining = self._deadline - self._clock()
        if remaining <= 0:
            raise TimeoutError
        return remaining

    def allow(self, size: int) -> None:
        """Set the size limit for the next command only."""
        self._next_budget = size

    def _new_tag(self) -> bytes:  # imaplib and IMAPClient call this once per command
        self._budget, self._next_budget = self._next_budget, MAX_RESPONSE_BYTES
        tag: bytes = super()._new_tag()
        return tag

    def _spend(self, size: int) -> None:
        self._budget -= size
        if self._budget < 0:
            raise _ResponseTooLarge

    def hang_up(self) -> None:
        # Both hold the descriptor.
        self.file.close()
        self.sock.close()

    def _create_socket(self, timeout: float | None = None) -> socket.socket:
        sock = tls.connect(self.host, self.port, self.remaining())
        try:
            sock.settimeout(self.remaining())
            wrapped: socket.socket = self.ssl_context.wrap_socket(
                sock, server_hostname=self._server_name
            )
        except BaseException:
            sock.close()
            raise
        return wrapped

    def open(self, *args: Any, **kwargs: Any) -> None:
        super().open(*args, **kwargs)
        self._reader = io.BufferedReader(_DeadlineReader(self.sock, self.remaining), 64 * 1024)

    def readline(self) -> bytes:
        line = self._reader.readline(self._budget + 1)
        self._spend(len(line))
        return line

    def read(self, size: int) -> bytes:
        self._spend(size)  # before reading
        return self._reader.read(size)

    def send(self, data: bytes) -> None:
        self.sock.settimeout(self.remaining())
        self.sock.sendall(data)


class _Client(IMAPClient):  # type: ignore[misc]
    def __init__(self, settings: Settings, timeout: float, clock: Callable[[], float]) -> None:
        self._connection_args = (settings, timeout, clock)
        super().__init__(settings.imap_host, IMAP_PORT)
        self._imap.debug = 0  # IMAPClient sets 5, which formats all traffic for its log

    def _create_IMAP4(self) -> _Connection:
        return _Connection(*self._connection_args)

    def _raw_command_untagged(self, *args: Any, **kwargs: Any) -> Any:
        data = super()._raw_command_untagged(*args, **kwargs)
        if data is None or data == [None]:  # OK, but without a result
            raise self.AbortError("no result")
        return data


# --- Errors

_TIMEOUT_TEXT = (
    "The mail server took too long to answer. Try again, or ask for less, "
    "for example with a shorter date range."
)
_TOO_LARGE_TEXT = "The message or the list of results is too large to be processed."
_CERTIFICATE_TEXT = (
    "The mail server's certificate could not be verified. The administrator needs to fix this."
)
_CODES: dict[str, type[MailError]] = {
    "NONEXISTENT": NotFound,
    "NOPERM": NotFound,
    "CANNOT": NotFound,  # an impossible folder name
    "UNAVAILABLE": TemporaryFailure,
    "SERVERBUG": TemporaryFailure,
    "INUSE": TemporaryFailure,
    "LIMIT": TemporaryFailure,
    "CONTACTADMIN": TemporaryFailure,
}


def _translate(error: Exception) -> tuple[MailError, bool]:
    """Return the error to raise and whether the connection is unusable."""
    if isinstance(error, TimeoutError):
        return TemporaryFailure(_TIMEOUT_TEXT), True
    if isinstance(error, ssl.SSLCertVerificationError):
        return TemporaryFailure(_CERTIFICATE_TEXT), True
    if isinstance(error, _ResponseTooLarge):
        return TooLarge(_TOO_LARGE_TEXT), True
    if type(error) is IMAPClientError:
        # A clean NO, as worded by IMAPClient._check_resp.
        refused = re.match(r"(\w+) failed: (?:\[([A-Z-]+))?", str(error))
        if refused:
            command, code = refused.groups()
            # Dovecot gives no code when the folder to open does not exist.
            default = NotFound if command == "select" and code is None else MailError
            return _CODES.get(code, default)(), False
    # Network and protocol errors, and answers that our code could not read.
    return TemporaryFailure(), True


def _guarded[**P, T](
    method: Callable[Concatenate["ImapSession", P], T],
) -> Callable[Concatenate["ImapSession", P], T]:
    """Give a method one deadline, and let only MailError out of it.

    The original error is not kept as the context: it may contain mail or credentials.
    """

    @functools.wraps(method)
    def wrapper(self: "ImapSession", /, *args: P.args, **kwargs: P.kwargs) -> T:
        if self.broken:
            raise TemporaryFailure
        try:
            self._imap.start(COMMAND_TIMEOUT)
            return method(self, *args, **kwargs)
        except MailError:
            raise
        except Exception as error:
            failure, broken = _translate(error)
        self.broken = self.broken or broken
        raise failure  # outside the handler, so that __context__ stays empty

    return wrapper


# --- Session

_FLAG_ROLES: dict[bytes, Role] = {
    b"\\sent": "sent",
    b"\\drafts": "drafts",
    b"\\trash": "trash",
    b"\\junk": "junk",
    b"\\archive": "archive",
}
# mailcow's default names, used for a role that no folder has by its flags.
_DEFAULT_NAMES = {role.capitalize(): role for role in _FLAG_ROLES.values()}

_SUMMARY_FIELDS = "FROM TO CC SUBJECT DATE"
_THREAD_FIELDS = "MESSAGE-ID REFERENCES"
_MESSAGE_FIELDS = f"{_SUMMARY_FIELDS} REPLY-TO IN-REPLY-TO {_THREAD_FIELDS}"
_SECTION = b"BODY[]"  # our key for the one body section of a FETCH

_CURSOR = struct.Struct(">IqI8s")  # UIDVALIDITY, arrival, UID, query

type _Row = dict[bytes, Any]


def _header_item(fields: str, limit: int) -> str:
    return f"BODY.PEEK[HEADER.FIELDS ({fields})]<0.{limit}>"


def _summary_items(fields: str, limit: int) -> str:
    return f"FLAGS INTERNALDATE RFC822.SIZE {_header_item(fields, limit)}"


def _client_address(client_ip: str) -> str:
    try:
        address = ipaddress.ip_address(client_ip)
    except ValueError:
        address = None
    if isinstance(address, ipaddress.IPv6Address):
        if address.scope_id is not None:  # free text, could end the quoted string
            address = None
        elif address.ipv4_mapped is not None:
            address = address.ipv4_mapped
    if address is None:
        raise InvalidInput("The client address is not valid.")
    return str(address)


def _connect(
    settings: Settings,
    mailbox: str,
    password: str,
    client_ip: str | None,
    clock: Callable[[], float],
) -> _Client:
    timeout = LOGIN_TIMEOUT if client_ip is None else SIGN_IN_TIMEOUT
    client = _Client(settings, timeout, clock)
    try:
        if client_ip is not None:
            client.id_({"x-originating-ip": client_ip, "x-originating-port": "0"})
        # LOGIN cannot carry a password with umlauts.
        credentials = b"\0".join([b"", mailbox.encode(), password.encode()])
        client._imap.authenticate("PLAIN", lambda _: credentials)
        client._cached_capabilities = None  # they differ after login
        client.capabilities()
    except BaseException:
        client._imap.hang_up()
        raise
    return client


def _is_rejection(error: Exception) -> bool:
    """Whether the server said clearly that the password is wrong.

    Anything else, such as a closed connection or a NO without a code, must not end the
    user's connection.
    """
    return type(error) is IMAP4.error and str(error).startswith("[AUTHENTICATIONFAILED]")


def _criteria(query: SearchQuery) -> list[Any]:
    """Return IMAPClient search criteria, or raise InvalidInput."""
    since, before = query.since, query.before
    if since and before and since >= before:
        raise InvalidInput("The start date must be before the end date.")
    if query.body is not None:
        end = before or datetime.now(UTC).date() + timedelta(days=1)
        if since is None or end - since > timedelta(days=MAX_BODY_SEARCH_DAYS):
            raise InvalidInput(
                "Searching the message text needs a start date and a range of at most "
                f"{MAX_BODY_SEARCH_DAYS} days."
            )

    def term(value: str) -> Any:
        if not value.strip():  # would match every message
            raise InvalidInput("A search term is empty. Leave it out instead.")
        if len(value) > _MAX_TERM or re.search(r"[\r\n\0\ud800-\udfff]", value):
            raise InvalidInput("A search term is too long or contains control characters.")
        return literal(value.encode())

    epoch = date(1970, 1, 1)
    criteria: list[Any] = []
    if since:
        criteria += ["SINCE", max(since, epoch)]
    if before:
        criteria += ["BEFORE", max(before, epoch)]
    if query.unread is not None:
        criteria.append("UNSEEN" if query.unread else "SEEN")
    if query.flagged is not None:
        criteria.append("FLAGGED" if query.flagged else "UNFLAGGED")
    if query.sender is not None:
        criteria += ["FROM", term(query.sender)]
    if query.recipient is not None:
        who = term(query.recipient)
        criteria += ["OR", "TO", who, "OR", "CC", who, "BCC", who]
    if query.subject is not None:
        criteria += ["SUBJECT", term(query.subject)]
    if query.body is not None:
        criteria += ["BODY", term(query.body)]
    return criteria or ["ALL"]


@dataclass
class _BodyState:
    remaining: int
    partial: bool = False
    format: Literal["plain", "html"] | None = None


class ImapSession:
    """One authenticated connection. Folders are only opened read-only.

    `broken` is set after a network, protocol or timeout error. The connection may then
    still deliver the answer to an old command, so every further call fails.
    """

    def __init__(self, client: _Client, settings: Settings) -> None:
        self._client = client
        self._imap = client._imap
        self._attachment_max_bytes = settings.attachment_max_bytes
        self.broken = False

    @classmethod
    def login(
        cls,
        settings: Settings,
        mailbox: str,
        password: str,
        client_ip: str | None = None,
        *,
        clock: Callable[[], float] = time.monotonic,
    ) -> Self:
        """Sign in. Pass client_ip only when the user signs in, never for tool calls (3.5)."""
        if "\0" in mailbox + password or re.search("[\ud800-\udfff]", mailbox + password):
            raise InvalidInput("The mailbox or password contains characters that are not allowed.")
        address = None if client_ip is None else _client_address(client_ip)
        failure: MailError
        try:
            return cls(_connect(settings, mailbox, password, address, clock), settings)
        except (MailError, ConfigError):
            raise
        except Exception as error:
            failure = CredentialsRejected() if _is_rejection(error) else _translate(error)[0]
            if not isinstance(failure, CredentialsRejected | TemporaryFailure):
                failure = TemporaryFailure()
        raise failure

    # Connection state

    def is_alive(self) -> bool:
        """Whether an idle session still looks usable, without asking the server."""
        if self.broken:
            return False
        try:
            poll = select.poll()
            poll.register(self._imap.sock, select.POLLIN)
            # Nothing is expected while idle: data means BYE or a closed connection.
            return not poll.poll(0)
        except (OSError, ValueError):
            return False

    def interrupt(self) -> None:
        """Cut the connection from another thread; a running call then fails."""
        with suppress(OSError):
            # Not SSLSocket.shutdown(), which would switch the running call to plain text.
            socket.socket.shutdown(self._imap.sock, socket.SHUT_RDWR)

    def close(self) -> None:
        if not self.broken:
            self.broken = True
            with suppress(OSError):
                self._imap.start(1)
                self._imap.send(b"x LOGOUT\r\n")
        self._imap.hang_up()

    # Commands

    def _examine(self, folder: str) -> int:
        """Open a folder read-only and return its UIDVALIDITY."""
        folder_bytes(folder)
        return int(self._client.select_folder(folder, readonly=True)[b"UIDVALIDITY"])

    def _open(self, mid: MessageId) -> None:
        if self._examine(mid.folder) != mid.uidvalidity:
            raise StaleId

    def _fetch(
        self, uids: Sequence[int], items: str, limit: int = MAX_RESPONSE_BYTES
    ) -> dict[int, _Row]:
        """Fetch items. Messages that no longer exist are missing from the result."""
        self._imap.allow(limit)
        self._imap.untagged_responses.pop("FETCH", None)
        typ, data = self._imap._simple_command(
            "UID", "FETCH", ",".join(map(str, uids)), f"(UID {items})"
        )
        if not (typ == "NO" and data[0].startswith(b"[EXPUNGEISSUED]")):
            self._client._checkok("FETCH", typ, data)
        values = parse.parse_response(self._imap.untagged_responses.pop("FETCH", []))
        rows: dict[int, _Row] = {}
        for value in values[1::2]:  # after each sequence number
            row = {
                _SECTION if key.upper().startswith(b"BODY[") else key.upper(): item
                for key, item in zip(value[::2], value[1::2], strict=True)
            }
            if row.get(b"UID") in uids:
                rows.setdefault(row[b"UID"], {}).update(row)
        return rows

    def _fetch_one(self, uid: int, items: str, limit: int = MAX_RESPONSE_BYTES) -> _Row:
        row = self._fetch([uid], items, limit).get(uid)
        if row is None:
            raise NotFound
        return row

    def _section(self, uid: int, part: Part, start: int, count: int) -> bytes:
        row = self._fetch_one(
            uid, f"BODY.PEEK[{part.number}]<{start}.{count}>", count + MAX_RESPONSE_BYTES
        )
        data = row[_SECTION]
        if data is None:
            return b""
        # A short quoted answer may look like a number.
        return data if isinstance(data, bytes) else str(data).encode()

    # Folders

    @_guarded
    def folders(self) -> list[Folder]:
        self._imap.allow(MAX_FOLDER_LIST_BYTES)
        untagged = self._imap.untagged_responses
        for name in ("LIST", "STATUS"):
            untagged.pop(name, None)
        typ, data = self._imap._simple_command(
            "LIST", '""', '"*"', "RETURN (SPECIAL-USE STATUS (MESSAGES UNSEEN))"
        )
        self._client._checkok("LIST", typ, data)
        listed = parse.parse_response(untagged.pop("LIST"))
        status = parse.parse_response(untagged.pop("STATUS", []))
        counts = {
            name: dict(zip(items[::2], items[1::2], strict=True))
            for name, items in zip(status[::2], status[1::2], strict=True)
        }
        folders = []
        for flags, _, raw in zip(listed[::3], listed[1::3], listed[2::3], strict=True):
            encoded = raw if isinstance(raw, bytes) else str(raw).encode()
            flags = {flag.lower() for flag in flags}
            selectable = not flags & {b"\\noselect", b"\\nonexistent"}
            try:
                name = imap_utf7.decode(encoded)
                selectable = selectable and imap_utf7.encode(name) == encoded
            except UnicodeError:
                name, selectable = encoded.decode("ascii", "replace"), False
            role: Role | None = next(
                (role for flag, role in _FLAG_ROLES.items() if flag in flags), None
            )
            if name.upper() == "INBOX":
                role = "inbox"
            count = counts.get(raw, {})
            folders.append(
                Folder(name, role, count.get(b"MESSAGES"), count.get(b"UNSEEN"), selectable)
            )
        flagged = {folder.role for folder in folders}
        return [
            Folder(f.name, _DEFAULT_NAMES[f.name], f.total, f.unread, f.selectable)
            if f.role is None and f.name in _DEFAULT_NAMES and _DEFAULT_NAMES[f.name] not in flagged
            else f
            for f in folders
        ]

    # Search

    def _summary(self, mid: MessageId, row: _Row, limit: int) -> MessageSummary:
        raw = row[_SECTION] or b""
        headers = parse.parse_headers(raw)
        sender, ambiguous = parse.parse_sender(headers.get("from", []))
        cut = len(raw) >= limit
        to, more_to = parse.parse_addresses(headers.get("to", []), MAX_ADDRESSES)
        cc, more_cc = parse.parse_addresses(headers.get("cc", []), MAX_ADDRESSES)
        flags = {flag.lower() for flag in row[b"FLAGS"] if isinstance(flag, bytes)}
        return MessageSummary(
            id=mid,
            sender=sender,
            to=to,
            cc=cc,
            subject=parse.header_text(headers.get("subject", [""])[0]),
            date=parse.parse_date(headers.get("date", [""])[0]),
            received=_arrival(row),
            unread=b"\\seen" not in flags,
            flagged=b"\\flagged" in flags,
            size=row[b"RFC822.SIZE"],
            partial=more_to or more_cc or cut,
            sender_ambiguous=ambiguous or cut,
        )

    def _summaries(
        self, folder: str, uidvalidity: int, uids: Sequence[int]
    ) -> list[MessageSummary]:
        # Headers are cut by the server, so one message cannot use up the limit for all.
        rows = self._fetch(
            uids,
            _summary_items(_SUMMARY_FIELDS, _SUMMARY_HEADER_BYTES),
            len(uids) * _SUMMARY_HEADER_BYTES + MAX_RESPONSE_BYTES,
        )
        return [
            self._summary(MessageId(folder, uidvalidity, uid), rows[uid], _SUMMARY_HEADER_BYTES)
            for uid in uids
            if uid in rows
        ]

    def _position_after(self, uids: list[int], arrival: int, uid: int) -> int:
        """Return where a page starts that follows the given message.

        The message may be gone or no longer match, for example after it was read. Its
        place is then found by the sort order: newest first, then ascending UID.
        """
        if uid in uids:
            return uids.index(uid) + 1
        low, high = 0, len(uids)
        while low < high:
            middle = (low + high) // 2
            window = uids[middle : min(middle + MAX_PAGE, high)]
            rows = self._fetch(window, "INTERNALDATE")
            found = next((i for i, candidate in enumerate(window) if candidate in rows), None)
            if found is None:
                del uids[middle : middle + len(window)]
                high -= len(window)
                continue
            candidate = window[found]
            key = (-int(_arrival(rows[candidate]).timestamp()), candidate)
            if key > (-arrival, uid):
                high = middle
            else:
                low = middle + found + 1
        return low

    @_guarded
    def search(self, query: SearchQuery, cursor: str | None, limit: int) -> SearchPage:
        """Return one page, newest arrival first. Pass next_cursor for the following page."""
        if not 1 <= limit <= MAX_PAGE:
            raise InvalidInput(f"The page size must be between 1 and {MAX_PAGE}.")
        folder_bytes(query.folder)
        criteria = _criteria(query)
        digest = hashlib.sha256(repr(astuple(query)).encode()).digest()[:8]
        position = None
        if cursor is not None:
            data = from_text(cursor)
            if data is None or len(data) != _CURSOR.size:
                raise InvalidInput("The cursor is not valid. Start the search again without it.")
            position = _CURSOR.unpack(data)
            if position[3] != digest:
                raise InvalidInput("The cursor belongs to a different search.")

        if query.body is not None:
            self._imap.start(BODY_SEARCH_TIMEOUT)
        uidvalidity = self._examine(query.folder)
        if position and position[0] != uidvalidity:
            raise StaleId
        self._imap.allow(MAX_UID_LIST_BYTES)
        uids = self._client.sort("REVERSE ARRIVAL", criteria, "UTF-8")
        total = len(uids)
        start = self._position_after(uids, position[1], position[2]) if position else 0
        messages: list[MessageSummary] = []
        while start < len(uids) and not messages:  # again only if a whole page was just deleted
            messages = self._summaries(query.folder, uidvalidity, uids[start : start + limit])
            start += limit
        next_cursor = None
        if messages and start < len(uids):
            last = messages[-1]
            next_cursor = to_text(
                _CURSOR.pack(uidvalidity, int(last.received.timestamp()), last.id.uid, digest)
            )
        return SearchPage(tuple(messages), next_cursor, total)

    # Messages

    def _part_text(self, uid: int, part: Part, state: _BodyState) -> str:
        count = min(part.size, state.remaining)
        state.partial = state.partial or count < part.size
        if not count:
            return ""
        raw = b"".join(
            self._section(uid, part, start, min(_CHUNK, count - start))
            for start in range(0, count, _CHUNK)
        )
        state.remaining -= count
        data, damaged = parse.decode_transfer([raw], part.encoding, len(raw))
        state.partial = state.partial or damaged
        text = parse.decode_text(data, part.charset)
        if part.content_type == "text/html":
            text, cut = parse.html_to_text(text)
            state.partial = state.partial or cut
        text = parse.clean_text(text)
        if text.strip():
            is_html = part.content_type == "text/html" or state.format == "html"
            state.format = "html" if is_html else "plain"
        return text

    def _render(self, uid: int, plan: Plan, state: _BodyState) -> str:
        texts = []
        for item in plan:
            if isinstance(item, Part):
                text = self._part_text(uid, item, state)
            else:  # the first alternative that has any text
                options = (self._render(uid, option, state) for option in item)
                text = next((option for option in options if option.strip()), "")
            if text.strip():
                texts.append(text)
        return "\n\n".join(texts)

    @_guarded
    def message(self, mid: MessageId, body_offset: int = 0) -> Message:
        """Return headers, attachment list and up to 50,000 characters of the text."""
        self._open(mid)
        limit = parse.MAX_HEADER_BYTES
        row = self._fetch_one(mid.uid, f"BODYSTRUCTURE {_summary_items(_MESSAGE_FIELDS, limit)}")
        structure = parse.read_structure(row[b"BODYSTRUCTURE"])
        summary = self._summary(mid, row, limit)
        headers = parse.parse_headers(row[_SECTION] or b"")

        def ids(name: str) -> tuple[str, ...]:
            return parse.message_ids(headers.get(name, [""])[0])

        state = _BodyState(MAX_BODY_BYTES)
        text = self._render(mid.uid, structure.body, state)
        if not 0 <= body_offset <= len(text):
            raise InvalidInput("The offset lies outside the message text.")
        end = body_offset + BODY_PAGE
        reply_to, more = parse.parse_addresses(headers.get("reply-to", []), MAX_ADDRESSES)
        return Message(
            summary=summary,
            reply_to=reply_to,
            message_id=next(iter(ids("message-id")), None),
            in_reply_to=next(iter(ids("in-reply-to")), None),
            references=ids("references"),
            body=text[body_offset:end],
            body_format=state.format,
            body_offset=body_offset,
            next_offset=end if end < len(text) else None,
            attachments=tuple(
                AttachmentInfo(part.number, part.filename, part.content_type, part.size)
                for part in structure.attachments
            ),
            partial=summary.partial or structure.partial or state.partial or more,
        )

    @_guarded
    def attachment(self, mid: MessageId, part: str) -> Attachment:
        """Return one part, decoded. `part` is a number from Message.attachments."""
        self._open(mid)
        row = self._fetch_one(mid.uid, "BODYSTRUCTURE")
        found = parse.read_structure(row[b"BODYSTRUCTURE"]).parts.get(part)
        if found is None:
            raise NotFound
        limit = self._attachment_max_bytes
        # What encoding adds even with the shortest lines ("QUFB" or "=41=" on each). The
        # decoded size is checked while reading.
        factor = {"base64": 2, "quoted-printable": 6}.get(found.encoding, 1)
        if found.size > limit * factor + 100:
            raise TooLarge
        chunks = (
            self._section(mid.uid, found, start, min(_CHUNK, found.size - start))
            for start in range(0, found.size, _CHUNK)
        )
        data, damaged = parse.decode_transfer(chunks, found.encoding, limit)
        return Attachment(part, found.filename, found.content_type, found.charset, data, damaged)

    # Threads

    def _thread_uids(self, mid: MessageId, row: _Row) -> list[int]:
        self._imap.allow(MAX_UID_LIST_BYTES)
        if self._client.has_capability("THREAD=REFERENCES"):
            typ, data = self._imap.uid("THREAD", "REFERENCES", "UTF-8", "ALL")
            self._client._checkok("THREAD", typ, data)
            depth = 0
            group: list[int] = []
            for token in re.finditer(rb"[()]|\d+", b"".join(data)):
                if token[0] == b"(":
                    group = group if depth else []
                    depth += 1
                elif token[0] == b")":
                    depth -= 1
                    if not depth and mid.uid in group:
                        return group
                else:
                    group.append(int(token[0]))
            return [mid.uid]
        headers = parse.parse_headers(row[_SECTION] or b"")
        known = [
            *parse.message_ids(headers.get("message-id", [""])[0])[:1],
            *parse.message_ids(headers.get("references", [""])[0])[-20:],
        ]
        terms = [
            ["HEADER", name, literal(known_id.encode())]
            for known_id in known
            for name in ("MESSAGE-ID", "REFERENCES")
        ]
        if not terms:
            return [mid.uid]
        criteria: list[Any] = []
        for term in terms[:-1]:
            criteria += ["OR", *term]
        found = self._client.search([*criteria, *terms[-1]])
        return [*{mid.uid, *found}]

    @_guarded
    def thread(self, mid: MessageId) -> Thread:
        """Return the conversation around a message, as far as it is in the same folder."""
        self._open(mid)
        row = self._fetch_one(mid.uid, _header_item(_THREAD_FIELDS, _SUMMARY_HEADER_BYTES))
        uids = sorted(self._thread_uids(mid, row))
        truncated = len(uids) > MAX_THREAD
        if truncated:
            uids = uids[-MAX_THREAD:]
            if mid.uid not in uids:
                uids[0] = mid.uid
        messages = self._summaries(mid.folder, mid.uidvalidity, uids)
        messages.sort(key=lambda message: (message.received, message.id.uid))
        return Thread(tuple(messages), truncated)


def _arrival(row: _Row) -> datetime:
    return datetime.strptime(row[b"INTERNALDATE"].decode().strip(), "%d-%b-%Y %H:%M:%S %z")


# --- Pool


@dataclass(eq=False)
class _Entry:
    session: ImapSession
    created: float
    used: float


@dataclass(eq=False)
class _Sessions:
    """The sessions of one connection. `busy` counts logins in progress, too."""

    idle: list[_Entry] = field(default_factory=list)
    active: list[_Entry] = field(default_factory=list)
    busy: int = 0
    waiting: int = 0
    closed: bool = False


class ImapPool:
    """Keeps sessions for reuse, separately for each connection ID.

    An app password stays usable in an open session after it was deleted, so sessions
    have a maximum age. Call close_expired() regularly: nothing else closes the sessions
    of a connection that is no longer used.
    """

    def __init__(
        self,
        *,
        max_sessions: int = 3,
        max_idle: float = 60,
        max_age: float = 300,
        wait: float = 10,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._max_sessions = max_sessions
        self._max_idle = max_idle
        self._max_age = max_age
        self._wait = wait
        self._clock = clock
        self._changed = Condition()
        self._connections: dict[str, _Sessions] = {}

    def _expired(self, entry: _Entry) -> bool:
        now = self._clock()
        return now - entry.created >= self._max_age or now - entry.used >= self._max_idle

    def _forget_if_unused(self, connection_id: str, sessions: _Sessions) -> None:
        if not (sessions.idle or sessions.busy or sessions.waiting) and (
            self._connections.get(connection_id) is sessions
        ):
            del self._connections[connection_id]

    @contextmanager
    def session(
        self, connection_id: str, login: Callable[[], ImapSession]
    ) -> Iterator[ImapSession]:
        """Lend a session. login is called if none is free and is not kept."""
        sessions, entry = self._acquire(connection_id)
        reusable = False
        try:
            if entry is None:
                now = self._clock()
                entry = _Entry(login(), now, now)
                with self._changed:
                    sessions.active.append(entry)
                    closed = sessions.closed
                if closed:
                    raise TemporaryFailure
            yield entry.session
            reusable = True
        except MailError:
            reusable = True
            raise
        finally:
            self._release(connection_id, sessions, entry, reusable)

    def _acquire(self, connection_id: str) -> tuple[_Sessions, _Entry | None]:
        """Reserve a place; return an idle session for it if there is one."""
        discarded: list[_Entry] = []
        try:
            with self._changed:
                sessions = self._connections.setdefault(connection_id, _Sessions())
                sessions.waiting += 1
                try:
                    free = self._changed.wait_for(
                        lambda: sessions.closed or sessions.busy < self._max_sessions, self._wait
                    )
                finally:
                    sessions.waiting -= 1
                if sessions.closed:
                    raise TemporaryFailure
                if not free:
                    raise TemporaryFailure(
                        "Too many requests for this mailbox are running. Try again shortly."
                    )
                sessions.busy += 1
                while sessions.idle:
                    entry = sessions.idle.pop()
                    if not self._expired(entry) and entry.session.is_alive():
                        sessions.active.append(entry)
                        return sessions, entry
                    discarded.append(entry)
                return sessions, None
        finally:
            for entry in discarded:
                entry.session.close()

    def _release(
        self, connection_id: str, sessions: _Sessions, entry: _Entry | None, reusable: bool
    ) -> None:
        with self._changed:
            sessions.busy -= 1
            if entry is not None:
                sessions.active.remove(entry)
                entry.used = self._clock()
                if (
                    reusable
                    and not sessions.closed
                    and not entry.session.broken
                    and not self._expired(entry)
                ):
                    sessions.idle.append(entry)
                    entry = None
            self._forget_if_unused(connection_id, sessions)
            self._changed.notify_all()
        if entry is not None:
            entry.session.close()

    def close(self, connection_id: str) -> None:
        """End all sessions of a connection at once; calls that are running fail."""
        with self._changed:
            sessions = self._connections.pop(connection_id, None)
            if sessions is None:
                return
            sessions.closed = True
            idle, sessions.idle = sessions.idle, []
            for entry in sessions.active:
                entry.session.interrupt()
            self._changed.notify_all()
        for entry in idle:
            entry.session.close()

    def close_all(self) -> None:
        with self._changed:
            connection_ids = list(self._connections)
        for connection_id in connection_ids:
            self.close(connection_id)

    def close_expired(self) -> None:
        """Close sessions that have been idle or open for too long."""
        expired: list[_Entry] = []
        with self._changed:
            for connection_id, sessions in list(self._connections.items()):
                expired += [entry for entry in sessions.idle if self._expired(entry)]
                sessions.idle = [entry for entry in sessions.idle if entry not in expired]
                self._forget_if_unused(connection_id, sessions)
        for entry in expired:
            entry.session.close()
