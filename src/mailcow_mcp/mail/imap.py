"""Reading and organising mail over IMAP. Nothing here can delete a message or a folder.

Everything blocks; the server calls it through anyio.to_thread. One session is used by
one thread at a time, which ImapPool ensures.
"""

import functools
import hashlib
import heapq
import io
import ipaddress
import logging
import re
import select
import socket
import ssl
import struct
import sys
import time
import unicodedata
from array import array
from collections import Counter
from collections.abc import Callable, Iterable, Iterator, Sequence
from contextlib import contextmanager, suppress
from dataclasses import astuple, dataclass, field, replace
from datetime import UTC, date, datetime, timedelta
from imaplib import IMAP4
from threading import Condition
from typing import Any, Concatenate, Literal, Self

from imapclient import IMAPClient, imap_utf7
from imapclient.exceptions import IMAPClientError
from imapclient.imapclient import _normalise_search_criteria, literal
from imapclient.tls import IMAP4_TLS
from imapclient.util import to_bytes

from mailcow_mcp.config import ConfigError, Settings
from mailcow_mcp.mail import parse, tls
from mailcow_mcp.mail.errors import (
    CertificateInvalid,
    CredentialsRejected,
    FolderExists,
    InvalidInput,
    MailError,
    NotFound,
    OverQuota,
    SharedFolder,
    StaleId,
    TemporaryFailure,
    TooLarge,
    Uncertain,
)
from mailcow_mcp.mail.ids import MessageId, folder_bytes, from_text, to_text
from mailcow_mcp.mail.parse import Address, Part, Plan, Structure

IMAP_PORT = 993
# Each covers a whole operation, however many commands it takes.
LOGIN_TIMEOUT = 10.0  # connecting, TLS and login together
SIGN_IN_TIMEOUT = 30.0  # the same with client_ip; Dovecot delays repeated wrong passwords
COMMAND_TIMEOUT = 30.0
BODY_SEARCH_TIMEOUT = 60.0
# After this long, a search of the text or a conversation returns what it has.
SEARCH_TIME = 25.0
THREAD_TIME = 20.0
SEARCH_PERIOD = 30  # days: the first period that is searched; each further one is twice as long

MAX_PAGE = 50
MAX_THREAD = 50
THREAD_WINDOW = 10_000  # messages at most that are searched for a conversation
THREAD_STEP = 1000  # of them in each step outwards
MAX_ITEMS = 50  # messages to organise in one call
MAX_BULK = 1000  # the same for a selection, which progress is given for
MAX_JUNK = 100  # of those into or out of Junk: mailcow asks Rspamd three times for each
BLOCK = 200  # messages that are changed with one command
MAX_BODY_SEARCH_DAYS = 366
MAX_ADDRESSES = 100
BODY_PAGE = 50_000  # characters
MAX_BODY_BYTES = 2 * 1024 * 1024  # encoded, all text parts of a message together
# Limits for everything the server sends in answer to one command.
MAX_RESPONSE_BYTES = 1024 * 1024
MAX_UID_LIST_BYTES = 8 * 1024 * 1024  # SORT: about a million messages
MAX_FOUND_BYTES = 64 * 1024  # SEARCH around one message
MAX_FOLDER_LIST_BYTES = 4 * 1024 * 1024

# Memory that a call takes at most until its result is dropped, as a multiple of the bytes on
# the server or, for files, of the decoded size. Measured with the worst content that was found.
_TEXT_ROOM = 30
_HTML_ROOM = 100  # many short elements
_MAX_HTML_ROOM = 72 * 1024 * 1024  # because the number of elements is limited
_FILE_ROOM = 4
_TEXT_FILE_ROOM = 8  # for one byte per character, see room_for_text()
_FORWARD_ROOM = 4  # until it is sent and the copy is saved
_UID_LIST_ROOM = 5  # the answer is copied while it is received, and then read into an array
_MESSAGE_ROOM = 2 * 1024 * 1024  # headers, structure and the text of the caller
_THREAD_ROOM = 1536  # for each message that is searched for a conversation, beyond one step
_MAX_TERM = 1000
# The keywords that SOGo (SOGoMailLabelsColors) and Thunderbird use for their standard labels.
# confirm against real SOGo in Task 10
_LABEL_KEYWORDS = {
    "important": "$label1",
    "work": "$label2",
    "personal": "$label3",
    "to do": "$label4",
    "later": "$label5",
}
STANDARD_LABELS = tuple(_LABEL_KEYWORDS)
_LABEL_NAMES = {keyword: name for name, keyword in _LABEL_KEYWORDS.items()}
MAX_KEYWORDS = 26  # Dovecot's Maildir has room for no more in one folder
_CHUNK = 1024 * 1024
_SUMMARY_HEADER_BYTES = 16 * 1024
_THREAD_HEADER_BYTES = 4 * 1024
_THREAD_BATCH = 50
_SELECT_BATCH = 100
_SELECT_SENDERS = 10
_SELECT_SAMPLE = 5
_SELECT_CANDIDATES = 4  # times the limit: how many are checked at most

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
    subscribed: bool = False


@dataclass(frozen=True, slots=True)
class FolderChange:
    """A folder that was changed, with its name now.

    `complete` is False if the folder was changed, but not all subscriptions.
    """

    name: str = field(repr=False)
    complete: bool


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
    label: str | None = field(default=None, repr=False)  # a standard label or a keyword


@dataclass(frozen=True, slots=True)
class MessageSummary:
    """`date` is the sender's claim, `received` the server's. `size` is in bytes.

    `partial`: some headers or addresses were left out because there were too many.
    `sender_ambiguous`: the header does not clearly name one sender, or was cut off, so
    that a second one may follow. `sender` is then only the first that was found.
    `labels` are the standard ones, by name; `keywords` all others, as stored.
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
    labels: tuple[str, ...] = ()
    keywords: tuple[str, ...] = field(default=(), repr=False)


@dataclass(frozen=True, slots=True)
class SearchPage:
    messages: tuple[MessageSummary, ...]
    next_cursor: str | None
    total: int | None  # None: not the whole folder has been searched
    reached_back: date | None = None  # then the first day of arrival that was searched


@dataclass(frozen=True, slots=True)
class SelectionResult:
    """The messages that matched a selection, newest arrival first, and figures about them.

    `oldest` and `newest` are days of arrival, date.min if nothing matched. `senders` are the
    most frequent ones with their number of messages. `sample_new` is newest first,
    `sample_old` oldest first.
    """

    mids: tuple[MessageId, ...]
    unread: int
    oldest: date
    newest: date
    senders: tuple[tuple[str, int], ...] = field(repr=False)
    uidvalidity: int
    sample_new: tuple[MessageSummary, ...]
    sample_old: tuple[MessageSummary, ...]


@dataclass(frozen=True, slots=True)
class Thread:
    """Messages of one conversation in one folder, oldest first.

    `truncated`: more were found. `incomplete`: not the whole folder was searched, or some
    headers were too long, so there may be more.
    """

    messages: tuple[MessageSummary, ...]
    truncated: bool
    incomplete: bool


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
    `body_partial` and `attachments_partial` tell what is concerned: the text, or parts
    that are missing from the list. If both are false, it is the headers.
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
    body_partial: bool
    attachments_partial: bool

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


@dataclass(frozen=True, slots=True)
class Original:
    """The message that a reply or forward refers to. `attachments` are to be forwarded."""

    message: Message
    attachments: tuple[Attachment, ...] = ()


@dataclass(frozen=True, slots=True)
class ItemResult:
    """What became of one message. `success` is None if that is not known.

    `error` is fixed text, None on success. `new_id` is the ID after a move, if the server
    told it; the old one is no longer valid then.

    If the connection ended, `broke` marks those of the block that was being changed, and
    `untouched` those that certainly were not. `differed` is the number of requested flags
    that the message did not have as requested before. `shared` marks a move to a folder that
    is not the user's own.
    """

    id: MessageId
    success: bool | None
    error: str | None = None
    new_id: MessageId | None = None
    broke: bool = False
    untouched: bool = False
    differed: int = 0
    shared: bool = False


class NeedsRoom(MailError):
    """The call would take more memory than it may. Nothing was fetched or changed.

    Not shown to anybody: the caller repeats the call when it has `size` bytes.
    """

    def __init__(self, size: int) -> None:
        super().__init__()
        self.size = size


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
        count = self._sock.recv_into(buffer)
        self._remaining()  # so that an answer that is late never counts, however it was awaited
        return count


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
_TOO_MANY_TEXT = (
    "There are too many messages in this folder to put them in order. "
    "Use more filters, for example a date range."
)
_SELECTION_TEXT = (
    "More than {} messages match. Use more filters, for example a date range, to select fewer."
)
_CURSOR_TEXT = "The cursor is not valid. Start the search again without it."
_CANDIDATES_TEXT = (
    "There are too many possible matches to check. Use more filters, for example a date range."
)
_SLOW_THREAD_TEXT = (
    "The mail server took too long to read the messages around this one. A second attempt "
    "often works, because the server remembers what it has read."
)
_OWN_FOLDERS_TEXT = (
    "This folder is shared or belongs to another person. Only the user's own folders can be "
    "changed. Nothing was changed."
)
_SHARED_SOURCE_TEXT = (
    "At least one message is in a folder that is shared or belongs to another person. Messages "
    "cannot be moved out of it or to the trash here, because they would be gone for everybody who "
    "uses that folder. Nothing was changed, also not for the other messages of this call. The "
    "user can do it in a mail program."
)
_RIGHT_MISSING_TEXT = (
    "folder_right_missing: you may not both add and read messages in the target folder, so "
    "neither the result nor the way back would be known. Nothing was changed."
)
_TRASH_TARGET_TEXT = "The target is a Trash folder. Use the tool for trashing instead."
_FOLDER_NAME_TEXT = (
    "The folder name is not valid. No level of it may be empty, '.' or '..', and it may not "
    "begin with ~, begin or end with a space, or contain *, % or invisible characters. Nothing "
    "was changed."
)
_REFUSED_NAME_TEXT = (
    "The mail server refused this. It may not allow the name, or the folder no longer exists. "
    "Nothing was changed."
)
# Control characters, line separators and characters that hide text or turn it around. Not
# those that join letters and emoji.
_INVISIBLE = "\\x00-\\x1f\\x7f-\\x9f\\u200b\\u200e\\u200f\\u2028-\\u202e\\u2060-\\u206f\\ufeff"
_LABEL_UNKNOWN_TEXT = (
    "label_unknown: only the standard labels ({}) and those that the folder already has can be "
    "used. New ones are not created."
)
_LABEL_LIMIT_TEXT = (
    "label_limit: a folder has room for only {} labels and keywords, and this one has no room "
    "for a new one."
)
_SPECIAL_FOLDER_TEXT = (
    "This is a special folder, such as the inbox, Sent, Drafts, Junk, Archive or Trash, or it "
    "contains one. These cannot be renamed or deleted. Nothing was changed."
)
_UNKNOWN_TEXT = (
    "It is not known whether this message was changed, because the mail server did not "
    "confirm it. Check before trying again."
)
_CODES: dict[str, type[MailError]] = {
    "NONEXISTENT": NotFound,
    "NOPERM": NotFound,
    "CANNOT": NotFound,  # an impossible folder name
    "TRYCREATE": NotFound,
    "ALREADYEXISTS": FolderExists,
    "OVERQUOTA": OverQuota,
    "TOOBIG": TooLarge,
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
        return CertificateInvalid(), True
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


# --- Memory

TEXT_TYPE = re.compile(
    r"text/.+|message/rfc822|image/svg\+xml|"
    r"application/(?:json|xml|javascript|ecmascript|yaml|x-yaml|sql|.+\+(?:json|xml))"
)
"""Declared types whose content may be given to the client as text."""


def _most(part: Part) -> int:
    """Return the largest possible size of a part after decoding."""
    return part.size * 3 // 4 + 3 if part.encoding == "base64" else part.size


def _least(part: Part) -> int:
    """Return the size of a part after decoding if it was encoded with lines of normal length."""
    factor = {"base64": 0.72, "quoted-printable": 0.31}.get(part.encoding, 1)
    return int(part.size * factor)


def room_for_text(data: bytes, text: str) -> int:
    """Return how much memory an answer with this text takes until it is ready.

    A single emoji makes Python use four bytes for every character, also in the copies.
    """
    return _MESSAGE_ROOM + 3 * len(data) + 4 * sys.getsizeof(text)


def _read_uids(data: bytes) -> array[int]:
    """Return the numbers in a list. As objects, a million of them would take 200 MiB."""
    return array("I", (int(found[0]) for found in re.finditer(rb"[^ ]+", data)))


class _Groups:
    """Puts numbers that belong together into groups."""

    def __init__(self) -> None:
        self._parents: dict[int, int] = {}

    def find(self, number: int) -> int:
        """Return the number that stands for the whole group."""
        while (parent := self._parents.setdefault(number, number)) != number:
            self._parents[number] = number = self._parents[parent]
        return number

    def join(self, numbers: list[int]) -> None:
        for number in numbers:
            self._parents[self.find(number)] = self.find(numbers[0])


def _links(raw: bytes) -> list[int]:
    """Return its own message ID and those it refers to, as numbers to save memory.

    Of many references, the first and the last few are enough: the first is the same in the
    whole conversation, and the last ones are the messages that it answers.
    """
    headers = parse.parse_headers(raw)

    def ids(name: str) -> tuple[str, ...]:
        return parse.message_ids(headers.get(name, [""])[0])

    others = ids("references") or ids("in-reply-to")[:1]
    return [hash(each) for each in (*ids("message-id")[:1], *others[:1], *others[1:][-9:])]


def _check_room(needed: int, room: int | None) -> None:
    if room is not None and needed > room:
        raise NeedsRoom(needed)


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
_THREAD_FIELDS = "MESSAGE-ID REFERENCES IN-REPLY-TO"
_MESSAGE_FIELDS = f"{_SUMMARY_FIELDS} REPLY-TO {_THREAD_FIELDS}"
_SECTION = b"BODY[]"  # our key for the one body section of a FETCH
_SEQUENCE = b"SEQUENCE"  # and for the position in the folder

_CURSOR = struct.Struct(">IqI8s")  # UIDVALIDITY, arrival, UID, query
# Of a search in periods, too: the first day of the next period and the day after its last one
# (0: none), its length and the number of matches in the newer ones. UID 0: at its start.
_PERIOD_CURSOR = struct.Struct(">IqI8sIIII")

type _Row = dict[bytes, Any]


def _header_item(fields: str, limit: int) -> str:
    return f"BODY.PEEK[HEADER.FIELDS ({fields})]<0.{limit}>"


def _summary_items(fields: str, limit: int) -> str:
    return f"FLAGS INTERNALDATE RFC822.SIZE {_header_item(fields, limit)}"


def client_address(client_ip: str) -> str:
    """Return the address as Dovecot expects it, or raise InvalidInput."""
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
    timeout: float | None,
) -> _Client:
    if timeout is None:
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


def check_credentials(mailbox: str, password: str) -> None:
    """Refuse what would end a field of the SASL PLAIN message or cannot be encoded."""
    if re.search("[\0\ud800-\udfff]", mailbox + password):
        raise InvalidInput("The mailbox or password contains characters that are not allowed.")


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
    if query.label is not None:
        criteria += ["KEYWORD", _keyword(query.label).encode()]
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


def _fold(text: str) -> str:
    """Return text for comparing: without regard to case, way of composition or spacing."""
    return unicodedata.normalize("NFKD", " ".join(text.split()).casefold())


def _header_matches(query: SearchQuery, raw: bytes) -> bool:
    """Whether the headers really contain the sender, recipient and subject of the query.

    With full-text search, the server also returns messages that only resemble them.
    """
    headers = parse.parse_headers(raw)

    def found(term: str | None, *names: str) -> bool:
        if term is None:
            return True
        texts: list[str] = []
        for name in names:
            values = headers.get(name, [])
            texts += map(parse.header_text, values)
            if name != "subject":  # also as a program shows it, without quotes
                for each in parse.parse_addresses(values, MAX_ADDRESSES)[0]:
                    texts += [each.name, f"{each.name} <{each.email}>"]
        wanted = _fold(term)
        return any(wanted in _fold(text) for text in texts)

    return (
        found(query.sender, "from")
        and found(query.recipient, "to", "cc", "bcc")
        and found(query.subject, "subject")
    )


@dataclass
class _BodyState:
    remaining: int
    partial: bool = False
    format: Literal["plain", "html"] | None = None


class ImapSession:
    """One authenticated connection. Only the methods that organise open folders for writing.

    `broken` is set after a network, protocol or timeout error. The connection may then
    still deliver the answer to an old command, so every further call fails.
    """

    def __init__(self, client: _Client, settings: Settings) -> None:
        self._client = client
        self._imap = client._imap
        self._attachment_max_bytes = settings.attachment_max_bytes
        self._forward_max_bytes = settings.forward_max_bytes
        self._namespaces: list[tuple[str, str | None, bool]] | None = None
        self._opened: dict[bytes, Any] = {}  # what the server said about the open folder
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
        timeout: float | None = None,
    ) -> Self:
        """Sign in. Pass client_ip only when the user signs in, never for tool calls (3.5).

        timeout replaces the usual one, for the login only.
        """
        check_credentials(mailbox, password)
        address = None if client_ip is None else client_address(client_ip)
        failure: MailError
        try:
            return cls(_connect(settings, mailbox, password, address, clock, timeout), settings)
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
        self._opened = self._client.select_folder(folder, readonly=True)
        return int(self._opened[b"UIDVALIDITY"])

    def _open(self, mid: MessageId) -> None:
        if self._examine(mid.folder) != mid.uidvalidity:
            raise StaleId

    def _sort(self, arguments: list[bytes], room: int | None) -> array[int]:
        """Return the UIDs of messages of the open folder in the order asked for.

        How long it can get follows from the number of messages.
        """
        digits = len(str(self._opened.get(b"UIDNEXT") or 2**32))
        size = min(self._opened[b"EXISTS"] * (digits + 1), MAX_UID_LIST_BYTES)
        _check_room(_MESSAGE_ROOM + size * _UID_LIST_ROOM, room)
        self._imap.allow(size + MAX_FOUND_BYTES)  # new messages may have arrived
        try:
            data = self._client._raw_command_untagged(b"SORT", arguments)
        except _ResponseTooLarge:
            pass
        else:
            return _read_uids(data[0] if len(data) == 1 else b" ".join(data))
        self.broken = True  # the rest of the list was not read
        raise TooLarge(_TOO_MANY_TEXT)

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
        for sequence, value in zip(values[::2], values[1::2], strict=True):
            row = {_SEQUENCE: sequence} | {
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
        return self._folders("SPECIAL-USE SUBSCRIBED STATUS (MESSAGES UNSEEN)")

    def _folders(self, options: str = "SPECIAL-USE SUBSCRIBED") -> list[Folder]:
        self._imap.allow(MAX_FOLDER_LIST_BYTES)
        untagged = self._imap.untagged_responses
        for name in ("LIST", "STATUS"):
            untagged.pop(name, None)
        typ, data = self._imap._simple_command("LIST", '""', '"*"', f"RETURN ({options})")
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
                Folder(
                    name,
                    role,
                    count.get(b"MESSAGES"),
                    count.get(b"UNSEEN"),
                    selectable,
                    # Mail programs always show the inbox. mailcow keeps no subscription for it.
                    b"\\subscribed" in flags or role == "inbox",
                )
            )
        flagged = {folder.role for folder in folders}
        return [
            replace(f, role=_DEFAULT_NAMES[f.name])
            if f.role is None and f.name in _DEFAULT_NAMES and _DEFAULT_NAMES[f.name] not in flagged
            else f
            for f in folders
        ]

    @_guarded
    def own_folders(self) -> frozenset[str]:
        """Return the user's own folders that can hold mail, named as the server lists them."""
        folders = [folder for folder in self._folders() if folder.selectable]
        return frozenset(folder.name for folder in self._own(folders))

    def _own(self, folders: list[Folder]) -> list[Folder]:
        """Return the folders in the user's personal namespace (RFC 2342).

        The others are shared by somebody, who can read what is put there.
        """
        if self._namespaces is None:
            if not self._client.has_capability("NAMESPACE"):
                raise MailError("The mail server does not tell which folders are the user's own.")
            own, *shared = self._client.namespace()
            # Of prefixes that match, the longest counts, and a shared one before an own one.
            self._namespaces = sorted(
                [(prefix, separator, True) for prefix, separator in own or ()]
                + [
                    (prefix, separator, False)
                    for part in shared
                    for prefix, separator in part or ()
                ],
                key=lambda namespace: (-len(namespace[0]), namespace[2]),
            )

        def is_own(name: str) -> bool:
            for prefix, separator, own in self._namespaces or ():
                # The folder above a namespace does not have the separator at its end.
                if name.startswith(prefix) or name + (separator or "") == prefix:
                    return own
            return name == "INBOX"

        return [folder for folder in folders if is_own(_canonical(folder.name))]

    def _role_folder(self, folders: list[Folder], role: Role) -> str | None:
        """Return the user's own folder for a role: mailcow's own if several have it."""
        # The server may mark only a shared one, so names count for each folder by itself.
        found = [
            folder
            for folder in folders
            if folder.selectable
            and (folder.role == role or _DEFAULT_NAMES.get(folder.name) == role)
        ]
        own = self._own(found) if found else []
        marked = [folder.name for folder in own if folder.role == role]
        names = marked or [folder.name for folder in own]
        return min(names, key=lambda name: name != role.capitalize(), default=None)

    # Search

    def _summary(self, mid: MessageId, row: _Row, limit: int) -> MessageSummary:
        raw = row[_SECTION] or b""
        headers = parse.parse_headers(raw)
        sender, ambiguous = parse.parse_sender(headers.get("from", []))
        cut = len(raw) >= limit
        to, more_to = parse.parse_addresses(headers.get("to", []), MAX_ADDRESSES)
        cc, more_cc = parse.parse_addresses(headers.get("cc", []), MAX_ADDRESSES)
        flags = {flag.lower() for flag in row[b"FLAGS"] if isinstance(flag, bytes)}
        labels, keywords = split_labels(_keywords(row[b"FLAGS"]))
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
            labels=labels,
            keywords=keywords,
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

    def _position_after(self, uids: array[int], arrival: int, uid: int) -> int:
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
    def search(
        self, query: SearchQuery, cursor: str | None, limit: int, *, room: int | None = None
    ) -> SearchPage:
        """Return one page, newest arrival first. Pass next_cursor for the following page.

        A search for sender, recipient, subject or text goes back period by period, and can
        return less than a page before the whole folder has been searched.

        Raises NeedsRoom if that can take more than room bytes of memory. Same below.
        """
        if not 1 <= limit <= MAX_PAGE:
            raise InvalidInput(f"The page size must be between 1 and {MAX_PAGE}.")
        folder_bytes(query.folder)
        criteria = _criteria(query)
        digest = hashlib.sha256(repr(astuple(query)).encode()).digest()[:8]
        in_periods = any(
            term is not None for term in (query.sender, query.recipient, query.subject, query.body)
        )
        layout = _PERIOD_CURSOR if in_periods else _CURSOR
        position = None
        if cursor is not None:
            data = from_text(cursor)
            if data is None or len(data) != layout.size:
                raise InvalidInput(_CURSOR_TEXT)
            position = layout.unpack(data)
            if position[3] != digest:
                raise InvalidInput("The cursor belongs to a different search.")

        if query.body is not None:
            self._imap.start(BODY_SEARCH_TIMEOUT)
        uidvalidity = self._examine(query.folder)
        if position and position[0] != uidvalidity:
            raise StaleId
        if in_periods:
            return self._search_periods(query, position, uidvalidity, digest, limit, room)
        uids = self._matching(criteria, room)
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

    def _matching(self, criteria: list[Any], room: int | None) -> array[int]:
        """Return the UIDs of the open folder that match, newest arrival first."""
        arguments = _normalise_search_criteria(criteria, "UTF-8")
        return self._sort([b"(REVERSE ARRIVAL)", b"UTF-8", *arguments], room)

    def _search_periods(
        self,
        query: SearchQuery,
        cursor: tuple[Any, ...] | None,
        uidvalidity: int,
        digest: bytes,
        limit: int,
        room: int | None,
    ) -> SearchPage:
        """Search the last 30 days, then periods that double, until the page is full.

        Stops after SEARCH_TIME with what was found. A period that takes too long leaves the
        session broken. It counts as not searched, so the first one of a call is an error.
        """
        epoch = date(1970, 1, 1)
        floor = max(query.since, epoch) if query.since else None

        def start_of(end: date, span: int) -> date | None:
            """Return the first day of a period; None if it takes all that is older."""
            first = end.toordinal() - span
            if floor and first <= floor.toordinal():
                return floor
            return date.fromordinal(first) if first > epoch.toordinal() else None

        span, counted, after = SEARCH_PERIOD, 0, None
        hi: date | None = None  # the day after the period; None: it has no end
        if cursor is None:
            today = datetime.now(UTC).date()
            lo = start_of(query.before or today + timedelta(days=1), span)
        else:
            _, arrival, uid, _, first_day, end_day, span, counted = cursor
            if max(first_day, end_day) > date.max.toordinal():
                raise InvalidInput(_CURSOR_TEXT)
            lo = date.fromordinal(first_day) if first_day else None
            hi = date.fromordinal(end_day) if end_day else None
            after = (arrival, uid) if uid else None

        clock = self._imap._clock
        begin = clock()
        messages: list[MessageSummary] = []
        total: int | None = None
        searched: date | None = None  # first day of the oldest period that this call searched
        done = False  # nothing is left for another page
        while True:
            last = lo is None or lo == floor
            period = replace(query, since=lo, before=hi or query.before)
            started = clock()
            try:
                uids = self._matching(_criteria(period), room)
                found = len(uids)
                start = self._position_after(uids, *after) if after else 0
                new: list[MessageSummary] = []
                while start < len(uids) and len(messages) + len(new) < limit:
                    chunk = uids[start : start + limit - len(messages) - len(new)]
                    new += self._summaries(query.folder, uidvalidity, chunk)
                    start += len(chunk)
            except TimeoutError:
                if searched is None:
                    raise
                self.broken = True
                span //= 2  # as long as the one before, which was fast enough
                lo = start_of(hi, span) if hi else lo
                break
            messages += new
            searched, after = lo, None
            if last:
                total = counted + found
            if start < len(uids):  # the page is full
                after = (int(messages[-1].received.timestamp()), messages[-1].id.uid)
                break
            if last or lo is None:
                done = True
                break
            counted += found
            took, elapsed = clock() - started, clock() - begin
            # The next period takes at least as long as this one, as far as one can know.
            stop = len(messages) >= limit or elapsed + took >= SEARCH_TIME
            # Not twice as long if that may not fit into the time of the next call.
            if not (stop and took >= SEARCH_TIME / 3):
                span *= 2
            hi = lo
            lo = start_of(hi, span)
            if stop:
                break
            self._imap.start(SEARCH_TIME - elapsed)

        next_cursor = None
        if not done:
            arrival, uid = after or (0, 0)
            next_cursor = to_text(
                _PERIOD_CURSOR.pack(
                    uidvalidity,
                    arrival,
                    uid,
                    digest,
                    lo.toordinal() if lo else 0,
                    hi.toordinal() if hi else 0,
                    span,
                    counted,
                )
            )
        reached_back = searched if total is None else None
        return SearchPage(tuple(messages), next_cursor, total, reached_back)

    @_guarded
    def select(self, query: SearchQuery, *, limit: int, room: int | None = None) -> SelectionResult:
        """Return all messages that match, to be acted on later, and figures about them.

        Raises TooLarge if more than limit match, so that none is left out unsaid. With a
        sender, recipient or subject, only those count that really contain it, and TooLarge
        is also raised if the server finds too many to check.
        """
        if limit < 1:
            raise InvalidInput("The limit must be at least 1.")
        folder_bytes(query.folder)
        criteria = _criteria(query)
        if query.body is not None:
            self._imap.start(BODY_SEARCH_TIMEOUT)
        uidvalidity = self._examine(query.folder)
        uids = self._sort(
            [b"(REVERSE ARRIVAL)", b"UTF-8", *_normalise_search_criteria(criteria, "UTF-8")], room
        )
        checked = any(term is not None for term in (query.sender, query.recipient, query.subject))
        if not checked and len(uids) > limit:
            raise TooLarge(_SELECTION_TEXT.format(limit))
        candidates = uids[: _SELECT_CANDIDATES * limit]

        mids: list[MessageId] = []
        unread = 0
        days: list[date] = []
        senders: Counter[str] = Counter()
        newest: list[MessageSummary] = []
        oldest: list[MessageSummary] = []  # the last ones so far, newest first
        items = _summary_items(f"{_SUMMARY_FIELDS} BCC", _SUMMARY_HEADER_BYTES)
        for start in range(0, len(candidates), _SELECT_BATCH):
            batch = candidates[start : start + _SELECT_BATCH]
            rows = self._fetch(
                batch, items, len(batch) * _SUMMARY_HEADER_BYTES + MAX_RESPONSE_BYTES
            )
            for uid in batch:
                row = rows.get(uid)
                if row is None:
                    continue
                size = _SUMMARY_HEADER_BYTES
                raw = row[_SECTION] or b""
                matches = _header_matches(query, raw)
                if not matches and len(raw) >= size:  # the header asked for may be cut off
                    size = parse.MAX_HEADER_BYTES
                    row = self._fetch(
                        [uid],
                        _summary_items(f"{_SUMMARY_FIELDS} BCC", size),
                        size + MAX_RESPONSE_BYTES,
                    ).get(uid)
                    matches = row is not None and _header_matches(query, row[_SECTION] or b"")
                if row is None or not matches:
                    continue
                if len(mids) == limit:
                    raise TooLarge(_SELECTION_TEXT.format(limit))
                mid = MessageId(query.folder, uidvalidity, uid)
                summary = self._summary(mid, row, size)
                mids.append(mid)
                unread += summary.unread
                days.append(summary.received.date())
                if sender := summary.sender:
                    senders[sender.email.lower() or sender.name] += 1
                if len(newest) < _SELECT_SAMPLE:
                    newest.append(summary)
                oldest = [*oldest, summary][-_SELECT_SAMPLE:]
        if len(candidates) < len(uids):
            raise TooLarge(_CANDIDATES_TEXT)
        return SelectionResult(
            mids=tuple(mids),
            unread=unread,
            oldest=min(days, default=date.min),
            newest=max(days, default=date.min),
            senders=tuple(senders.most_common(_SELECT_SENDERS)),
            uidvalidity=uidvalidity,
            sample_new=tuple(newest),
            sample_old=tuple(reversed(oldest)),
        )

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

    @staticmethod
    def _text_room(plan: Plan) -> int:
        """Return how much memory the text of a message can take."""
        plain = html = 0
        waiting = [*plan]
        while waiting:
            item = waiting.pop()
            if not isinstance(item, Part):
                waiting += [inner for option in item for inner in option]
            elif item.content_type == "text/html":
                html += item.size
            else:
                plain += item.size
        room = min(html * _HTML_ROOM, _MAX_HTML_ROOM) + min(plain, MAX_BODY_BYTES) * _TEXT_ROOM
        return _MESSAGE_ROOM + min(room, _MAX_HTML_ROOM)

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
    def message(self, mid: MessageId, body_offset: int = 0, *, room: int | None = None) -> Message:
        """Return headers, attachment list and up to 50,000 characters of the text."""
        self._open(mid)
        limit = parse.MAX_HEADER_BYTES
        row = self._fetch_one(mid.uid, f"BODYSTRUCTURE {_summary_items(_MESSAGE_FIELDS, limit)}")
        structure = parse.read_structure(row[b"BODYSTRUCTURE"])
        _check_room(self._text_room(structure.body), room)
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
            body_partial=state.partial,
            attachments_partial=structure.partial,
        )

    @_guarded
    def attachment(self, mid: MessageId, part: str, *, room: int | None = None) -> Attachment:
        """Return one part, decoded. `part` is a number from Message.attachments."""
        found = self._structure(mid).parts.get(part)
        if found is None:
            raise NotFound
        limit = self._attachment_max_bytes
        factor = _TEXT_FILE_ROOM if TEXT_TYPE.fullmatch(found.content_type) else _FILE_ROOM
        _check_room(_MESSAGE_ROOM + min(_most(found), limit) * factor, room)
        return self._decode(mid, found, limit)

    @_guarded
    def _files_to_forward(self, mid: MessageId, room: int | None) -> list[str]:
        """Return the parts to forward. Raises TooLarge if they are above the limit."""
        structure = self._structure(mid)
        if structure.partial:
            raise TooLarge("The message has too many parts to be forwarded with attachments.")
        numbers = {part.number for part in structure.attachments}

        def is_nested(number: str) -> bool:  # it is forwarded inside the attached message
            pieces = number.split(".")
            return any(".".join(pieces[:end]) in numbers for end in range(1, len(pieces)))

        wanted = [part for part in structure.attachments if not is_nested(part.number)]
        if sum(map(_least, wanted)) > self._forward_max_bytes:
            raise self._too_large_to_forward()
        most = min(sum(map(_most, wanted)), self._forward_max_bytes)
        _check_room(_MESSAGE_ROOM + most * _FORWARD_ROOM, room)
        return [part.number for part in wanted]

    @_guarded
    def _fetch_files(self, mid: MessageId, wanted: list[str]) -> list[Attachment]:
        """Return all of these parts, or raise."""
        parts, left = self._structure(mid).parts, self._forward_max_bytes
        found = []
        for number in wanted:
            if number not in parts:
                raise NotFound
            try:
                file = self._decode(mid, parts[number], left, COMMAND_TIMEOUT)
            except TooLarge:  # the size that was announced was only a guess
                raise self._too_large_to_forward() from None
            if file.damaged:
                raise MailError(
                    "An attachment is damaged or has an unknown encoding, "
                    "so the message cannot be forwarded with attachments."
                )
            left -= len(file.data)
            found.append(file)
        return found

    def _too_large_to_forward(self) -> TooLarge:
        return TooLarge(
            "The attachments are larger than this server forwards "
            f"({self._forward_max_bytes // 1024**2} MB in total). The message was not sent. "
            "Share the files in another way, for example with a link."
        )

    def _structure(self, mid: MessageId) -> Structure:
        self._open(mid)
        row = self._fetch_one(mid.uid, "BODYSTRUCTURE")
        return parse.read_structure(row[b"BODYSTRUCTURE"])

    def _decode(
        self, mid: MessageId, found: Part, limit: int, per_chunk: float | None = None
    ) -> Attachment:
        """per_chunk: begin a new deadline with every chunk, for sizes that take long."""
        # What encoding adds even with the shortest lines ("QUFB" or "=41=" on each). The
        # decoded size is checked while reading.
        factor = {"base64": 2, "quoted-printable": 6}.get(found.encoding, 1)
        if found.size > limit * factor + 100:
            raise TooLarge

        def chunk(start: int) -> bytes:
            if per_chunk is not None:
                self._imap.start(per_chunk)
            return self._section(mid.uid, found, start, min(_CHUNK, found.size - start))

        chunks = map(chunk, range(0, found.size, _CHUNK))
        data, damaged = parse.decode_transfer(chunks, found.encoding, limit)
        return Attachment(
            found.number, found.filename, found.content_type, found.charset, data, damaged
        )

    def original(self, mid: MessageId, *, attachments: bool, room: int | None = None) -> Original:
        """Return what compose.build() needs to quote or forward a message.

        With attachments, it is all of them or an error. The limit for reading a single
        one does not apply, only the one for forwarding.
        """
        if not attachments:
            return Original(self.message(mid, room=room))
        wanted = self._files_to_forward(mid, room)
        message = self.message(mid, room=room)
        return Original(message, tuple(self._fetch_files(mid, wanted)))

    # Threads

    def _search_positions(self, first: int, last: int) -> list[int]:
        """Return the UIDs of the messages at these positions of the open folder."""
        self._imap.allow(MAX_FOUND_BYTES)
        # "*" because a number above the current last one could be an error.
        end = last if last < self._opened[b"EXISTS"] else "*"
        found: list[int] = self._client.search([f"{first}:{end}"])
        return found

    def _link(self, uids: list[int], groups: _Groups, first_id: dict[int, int]) -> bool:
        """Add messages to the conversations. Return whether a header was too long."""
        limit = len(uids) * _THREAD_HEADER_BYTES + MAX_RESPONSE_BYTES
        rows = self._fetch(uids, _header_item(_THREAD_FIELDS, _THREAD_HEADER_BYTES), limit)
        cut = False
        for each, row in rows.items():
            raw = row[_SECTION] or b""
            cut = cut or len(raw) >= _THREAD_HEADER_BYTES
            if links := _links(raw):
                first_id[each] = links[0]
                groups.join(links)
        return cut

    def _conversation(self, uid: int) -> tuple[list[int], bool]:
        """Return which messages of the open folder belong to the same conversation as uid.

        It is one of them. The messages around it are read, step by step further away, up to
        THREAD_WINDOW of them or until THREAD_TIME has passed; the first step is always
        finished. If there are fewer on one side, there are more on the other. Also returns
        whether some were not read, or a header was too long to be read completely.
        """
        clock = self._imap._clock
        begin = clock()
        position = self._fetch_one(uid, "FLAGS")[_SEQUENCE]
        exists = self._opened[b"EXISTS"]
        groups = _Groups()
        first_id: dict[int, int] = {}
        seen: set[int] = set()
        cut = stopped = False
        low, high = 0, 0  # the positions that were searched
        for size in range(THREAD_STEP, THREAD_WINDOW + 1, THREAD_STEP):
            first = max(1, min(position - size // 2, exists - size + 1))
            last = first + size - 1
            ranges = [(first, low - 1), (high + 1, last)] if low else [(first, last)]
            found = {
                each
                for start, end in ranges
                if start <= min(end, exists)
                for each in self._search_positions(start, end)
            }
            found |= set() if low else {uid}
            uids = sorted(found - seen)  # positions change when messages are deleted meanwhile
            seen |= found
            for start in range(0, len(uids), _THREAD_BATCH):
                stopped = bool(low) and clock() - begin >= THREAD_TIME
                if stopped:
                    break
                cut = self._link(uids[start : start + _THREAD_BATCH], groups, first_id) or cut
            low, high = first, last
            if stopped or (low == 1 and high >= exists) or clock() - begin >= THREAD_TIME:
                break
        incomplete = cut or stopped or low > 1 or high < exists
        if uid not in first_id:
            return [uid], incomplete
        group = groups.find(first_id[uid])
        found_ids = [each for each, link in first_id.items() if groups.find(link) == group]
        return found_ids, incomplete

    @_guarded
    def thread(self, mid: MessageId, *, room: int | None = None) -> Thread:
        """Return the conversation around a message, as far as it is in the same folder.

        The IMAP command THREAD is not used: even if it is limited to a few messages, Dovecot
        first reads every message of the folder that it has not read yet. That took 160 s for
        20,000 messages.
        """
        self._open(mid)
        searched = min(self._opened[b"EXISTS"], THREAD_WINDOW)
        if searched > THREAD_STEP:
            _check_room(_MESSAGE_ROOM + searched * _THREAD_ROOM, room)
        try:
            found, incomplete = self._conversation(mid.uid)
            truncated = len(found) > MAX_THREAD
            chosen = sorted(heapq.nlargest(MAX_THREAD, found))
            if mid.uid not in chosen:
                chosen[0] = mid.uid
            messages = self._summaries(mid.folder, mid.uidvalidity, chosen)
        except TimeoutError:
            pass
        else:
            messages.sort(key=lambda message: (message.received, message.id.uid))
            return Thread(tuple(messages), truncated, incomplete)
        self.broken = True
        raise TemporaryFailure(_SLOW_THREAD_TEXT)

    # Folders

    def _separator(self) -> str:
        """Return what separates the levels of the user's own folders. Call _own() before."""
        return next((sep for _, sep, own in self._namespaces or () if own and sep), "/")

    def _last_level(self, name: str) -> str:
        """Return the name without the folders above it. Call _own() before."""
        for _, separator, _ in self._namespaces or ():
            if separator:
                name = name.rsplit(separator, 1)[-1]
        return name

    def _check_own(self, name: str) -> None:
        if not self._own([Folder(name, None, None, None)]):
            raise SharedFolder(_OWN_FOLDERS_TEXT)

    def _check_new_name(self, name: str, taken: Iterable[Folder]) -> None:
        """Refuse names that are taken, belong to others or cause trouble in mail programs."""
        folder_bytes(name)
        self._check_own(name)
        levels = name.split(self._separator())
        if (
            any(level in ("", ".", "..") or level != level.strip() for level in levels)
            or name.startswith("~")
            or re.search(f"[*%{_INVISIBLE}]", name)
        ):
            raise InvalidInput(_FOLDER_NAME_TEXT)
        if any(_canonical(folder.name) == _canonical(name) for folder in taken):
            raise FolderExists

    def _find_own(self, name: str, folders: list[Folder]) -> Folder:
        folder_bytes(name)
        name = _canonical(name)
        self._check_own(name)
        found = next((folder for folder in folders if _canonical(folder.name) == name), None)
        if found is None:
            raise NotFound("The folder does not exist.")
        return found

    def _change_folder(self, command: Callable[[], object]) -> None:
        """Run a command that changes a folder. Raise Uncertain if its result is not known."""
        try:
            refused = self._attempt(command)
        except Exception:
            self.broken = True
        else:
            if refused:
                raise refused
            return
        raise Uncertain  # outside the handler, so that __context__ stays empty

    def _name_folder(self, command: Callable[[], object]) -> None:
        """Like _change_folder(), for commands with a new name, which the server may refuse."""
        try:
            self._change_folder(command)
        except NotFound:
            refused = InvalidInput(_REFUSED_NAME_TEXT)
        else:
            return
        raise refused

    def _subscribe(self, names: Sequence[str], wanted: bool) -> bool:
        """Change subscriptions after another change, which stays valid if this fails."""
        change = self._client.subscribe_folder if wanted else self._client.unsubscribe_folder
        done = True
        for name in names:
            if self.broken:
                return False
            try:
                done = self._attempt(functools.partial(change, name)) is None and done
            except Exception:
                self.broken = True
                done = False
        return done

    @_guarded
    def create_folder(self, name: str) -> FolderChange:
        """Create a folder and subscribe to it, because many programs show only such folders."""
        # A missing folder that contains others is listed, too, and can be created.
        self._check_new_name(name, (folder for folder in self._folders() if folder.selectable))
        self._name_folder(lambda: self._client.create_folder(name))
        return FolderChange(name, self._subscribe([name], True))

    def _movable(self, name: str, folders: list[Folder]) -> list[Folder]:
        """Return a folder and those in it. Refuse if one of them has a role."""
        found = self._find_own(name, folders)
        inside = found.name + self._separator()
        tree = [found, *(folder for folder in folders if folder.name.startswith(inside))]
        if any(folder.role or folder.name in _DEFAULT_NAMES for folder in tree):
            raise InvalidInput(_SPECIAL_FOLDER_TEXT)
        return tree

    def _rename(self, tree: list[Folder], new_name: str) -> FolderChange:
        old_name = tree[0].name
        if self._imap.state == "SELECTED":
            # Dovecot ends the session if the open folder gets another name.
            self._client.unselect_folder()
        self._name_folder(lambda: self._client.rename_folder(old_name, new_name))
        # The server keeps subscriptions by name and does not rename them.
        old = [folder.name for folder in tree if folder.subscribed]
        added = self._subscribe([new_name + name[len(old_name) :] for name in old], True)
        return FolderChange(new_name, self._subscribe(old, False) and added)

    @_guarded
    def rename_folder(self, name: str, new_name: str) -> FolderChange:
        """Rename or move a folder with everything in it."""
        folders = self._folders()
        tree = self._movable(name, folders)
        self._check_new_name(new_name, folders)
        if new_name.startswith(tree[0].name + self._separator()):
            raise InvalidInput("A folder cannot be moved into itself. Nothing was changed.")
        return self._rename(tree, new_name)

    @_guarded
    def trash_folder(self, name: str) -> FolderChange:
        """Move a folder with everything in it to Trash. DELETE would destroy its messages."""
        folders = self._folders()
        tree = self._movable(name, folders)
        separator = self._separator()
        source = tree[0].name
        if any(
            source.startswith(folder.name + separator)
            for folder in folders
            if folder.role == "trash" or _DEFAULT_NAMES.get(folder.name) == "trash"
        ):
            raise InvalidInput("The folder is already in the trash. Nothing was changed.")
        trash = self._role_folder(folders, "trash")
        if trash is None:
            raise NotFound("This mailbox has no Trash folder. Nothing was changed.")
        taken = {folder.name for folder in folders}
        target = free = trash + separator + source.rpartition(separator)[2]
        number = 2
        while free in taken:
            free = f"{target} ({number})"
            number += 1
        return self._rename(tree, free)

    @_guarded
    def subscribe_folder(self, name: str, wanted: bool) -> FolderChange:
        """Subscribe to a folder, or end that. Many programs show only subscribed folders."""
        folder_bytes(name)
        if wanted:
            name = self._find_own(name, self._folders()).name
            change = self._client.subscribe_folder
        else:  # also from a folder that is gone, whose name mail programs may still show
            self._check_own(name)
            change = self._client.unsubscribe_folder
        self._change_folder(lambda: change(name))
        return FolderChange(name, True)

    # Organising

    def _select(self, folder: str) -> int:
        """Open a folder for writing and return its UIDVALIDITY."""
        folder_bytes(folder)
        with suppress(IMAP4.readonly):
            self._opened = self._client.select_folder(folder)
            return int(self._opened[b"UIDVALIDITY"])
        # imaplib raises this again with every command as long as the answer is there.
        self._imap.untagged_responses.pop("READ-ONLY", None)
        raise MailError("This folder is read-only.")

    def _attempt(self, command: Callable[[], object]) -> MailError | None:
        """Run a command. Return the error if the server refused it."""
        try:
            command()
        except IMAPClientError as error:
            failure, broken = _translate(error)
            if broken:
                raise
            return failure
        return None

    def _look_again(self, uids: Sequence[int]) -> dict[int, _Row] | None:
        """Return the flags of messages after a change, or None if that fails.

        The change may have been made, so an error here must not look like its failure.
        """
        try:
            return self._fetch(uids, "FLAGS") if uids else {}
        except Exception as error:
            broken = _translate(error)[1]
        self.broken = self.broken or broken
        return None

    def _organise(
        self,
        ids: Sequence[MessageId],
        change: "_Change",
        refuse: dict[str, str] | None = None,
        progress: "Progress | None" = None,
        differs: Callable[[_Row], int] | None = None,
    ) -> list[ItemResult]:
        """Apply change to the messages, folder by folder in blocks, and return one result for
        each. After a break of the connection, no further block is begun.

        `refuse` maps folders to the error for messages in them. With `progress`, more messages
        are allowed, and it is called with all results so far after each block.
        """
        # INBOX is the one name that may be written in any case.
        given: dict[MessageId, MessageId] = {}
        for mid in ids:
            given.setdefault(replace(mid, folder=_canonical(mid.folder)), mid)
        if not given:
            raise InvalidInput("No messages were given.")
        most = MAX_ITEMS if progress is None else MAX_BULK
        if len(given) > most:
            raise InvalidInput(f"At most {most} messages can be changed in one call.")
        groups: dict[str, list[MessageId]] = {}
        for key in given:
            groups.setdefault(key.folder, []).append(key)

        results: dict[MessageId, ItemResult] = {}

        def record(
            key: MessageId, error: MailError | None, new_id: MessageId | None = None
        ) -> None:
            text = None if error is None else error.user_message
            results[key] = ItemResult(given[key], error is None, text, new_id)

        for folder, all_keys in groups.items():
            for start in range(0, len(all_keys), BLOCK):
                keys = all_keys[start : start + BLOCK]
                failure: MailError | None = None
                sent: dict[MessageId, _Row] = {}  # what was there right before the change
                if refuse and folder in refuse:
                    failure = InvalidInput(refuse[folder])
                elif not self.broken:
                    try:
                        if progress:  # each block of a selection has its own time
                            self._imap.start(COMMAND_TIMEOUT)
                        self._organise_folder(folder, keys, change, record, sent)
                    except MailError as error:
                        failure = error
                    except Exception as error:
                        failure, broken = _translate(error)
                        self.broken = self.broken or broken
                for key in keys:
                    if key not in results:
                        if failure is not None and (
                            not self.broken or isinstance(failure, InvalidInput)
                        ):
                            record(key, failure)
                        else:
                            results[key] = ItemResult(
                                given[key],
                                None,
                                _UNKNOWN_TEXT,
                                broke=self.broken and key in sent,
                                untouched=self.broken and key not in sent,
                            )
                    if differs and key in sent:
                        results[key] = replace(results[key], differed=differs(sent[key]))
                if progress:
                    progress(list(results.values()))
        return [results[key] for key in given]

    def _organise_folder(
        self,
        folder: str,
        keys: list[MessageId],
        change: "_Change",
        record: "_Record",
        sent: dict[MessageId, _Row],
    ) -> None:
        uidvalidity = self._select(folder)
        current = {key.uid: key for key in keys if key.uidvalidity == uidvalidity}
        for key in keys:
            if key.uidvalidity != uidvalidity:
                record(key, StaleId())
        # The server ignores UIDs that do not exist.
        present = self._fetch(list(current), "FLAGS") if current else {}
        for uid in current.keys() - present.keys():
            record(current[uid], NotFound())
        if present:
            sent |= {current[uid]: present[uid] for uid in present}
            change({uid: current[uid] for uid in sorted(present)}, record)

    @_guarded
    def look_up(self, ids: Sequence[MessageId]) -> dict[MessageId, frozenset[bytes] | None]:
        """Return the flags of messages in lower case, or None for one that is not there.

        Those of a folder that was rebuilt are left out. Nothing is changed.
        """
        groups: dict[str, list[MessageId]] = {}
        for mid in ids:
            groups.setdefault(_canonical(mid.folder), []).append(mid)
        found: dict[MessageId, frozenset[bytes] | None] = {}
        for folder, mids in groups.items():
            uidvalidity = self._examine(folder)
            current = [mid for mid in mids if mid.uidvalidity == uidvalidity]
            for start in range(0, len(current), BLOCK):
                block = current[start : start + BLOCK]
                self._imap.start(COMMAND_TIMEOUT)
                rows = self._fetch([mid.uid for mid in block], "FLAGS")
                for mid in block:
                    row = rows.get(mid.uid)
                    found[mid] = None if row is None else _lower_flags(row)
        return found

    @_guarded
    def set_flags(
        self,
        ids: Sequence[MessageId],
        *,
        read: bool | None,
        flagged: bool | None,
        progress: "Progress | None" = None,
    ) -> list[ItemResult]:
        """Mark messages as read or unread, flagged or not flagged. None: leave as it is."""
        wanted = _wanted_flags(read, flagged)
        if not wanted:
            raise InvalidInput("Nothing to change: neither read nor flagged was given.")
        return self._mark(ids, wanted, progress)

    def _folder_keywords(self) -> tuple[str, ...]:
        """Return the keywords of the open folder.

        Dovecot names none in PERMANENTFLAGS of a folder that is open read-only, so those in
        FLAGS count, too.
        """
        flags = (*self._opened.get(b"FLAGS", ()), *self._opened.get(b"PERMANENTFLAGS", ()))
        return _keywords(flags)

    @_guarded
    def labels(self, folder: str) -> tuple[str, ...]:
        """Return the keywords that a folder has, as stored."""
        self._examine(folder)
        return self._folder_keywords()

    @_guarded
    def set_labels(
        self,
        ids: Sequence[MessageId],
        *,
        add: Sequence[str],
        remove: Sequence[str],
        progress: "Progress | None" = None,
    ) -> list[ItemResult]:
        """Add and remove labels: standard ones, and keywords that the folder already has.

        All folders are checked before anything is changed.
        """
        adding = {_keyword(name).lower(): _keyword(name) for name in add}
        removing = {_keyword(name).lower(): _keyword(name) for name in remove}
        if not adding and not removing:
            raise InvalidInput("Nothing to change: no label was given.")
        if adding.keys() & removing.keys():
            raise InvalidInput("A label cannot be added and removed at once.")
        standard = {keyword.lower() for keyword in _LABEL_NAMES}
        spelling: dict[str, str] = {}
        for folder in {_canonical(mid.folder) for mid in ids}:
            if self._attempt(functools.partial(self._examine, folder)):
                continue  # _organise() reports it for each message
            present = {keyword.lower(): keyword for keyword in self._folder_keywords()}
            if (adding.keys() | removing.keys()) - standard - present.keys():
                raise InvalidInput(_LABEL_UNKNOWN_TEXT.format(", ".join(STANDARD_LABELS)))
            new = adding.keys() - present.keys()
            if new and len(present) + len(new) > MAX_KEYWORDS:
                raise InvalidInput(_LABEL_LIMIT_TEXT.format(MAX_KEYWORDS))
            spelling |= present
        wanted = {spelling.get(low, name).encode(): True for low, name in adding.items()}
        wanted |= {spelling.get(low, name).encode(): False for low, name in removing.items()}
        return self._mark(ids, wanted, progress)

    def _mark(
        self,
        ids: Sequence[MessageId],
        wanted: dict[bytes, bool],
        progress: "Progress | None",
    ) -> list[ItemResult]:
        """Add the flags that are True in wanted and remove the others."""

        def change(keys: dict[int, MessageId], record: _Record) -> None:
            uids = list(keys)
            refused = None
            for value, command in (
                (True, self._client.add_flags),
                (False, self._client.remove_flags),
            ):
                flags = [flag for flag in wanted if wanted[flag] == value]
                if flags:
                    store = functools.partial(command, uids, flags, silent=True)
                    refused = self._attempt(store) or refused
            rows = self._look_again(uids)
            if rows is None:
                return
            for uid, key in keys.items():
                if uid not in rows:
                    record(key, NotFound())
                    continue
                done = _as_wanted(_lower_flags(rows[uid]), wanted)
                if all(done):
                    record(key, None)
                elif any(done):
                    record(key, MailError("Only a part of the flags is as requested."))
                else:
                    record(key, refused or MailError())

        def differs(row: _Row) -> int:
            return _as_wanted(_lower_flags(row), wanted).count(False)

        return self._organise(ids, change, progress=progress, differs=progress and differs)

    def _move_to(self, target: str) -> "_Change":
        def change(keys: dict[int, MessageId], record: _Record) -> None:
            uids = list(keys)
            answers = self._imap.untagged_responses
            answers.pop("COPYUID", None)
            refused = self._attempt(lambda: self._client.move(uids, target))
            moved, readable = _copied_uids(answers.pop("COPYUID", []))
            for uid in uids:
                if uid in moved:
                    record(keys[uid], None, MessageId(target, *moved[uid]))
            rest = [uid for uid in uids if uid not in moved]
            left = self._look_again(rest)
            if left is None:
                return
            names_new_ids = self._client.has_capability("UIDPLUS")
            for uid in rest:
                if uid in left:
                    record(keys[uid], refused or MailError())
                elif refused is None and readable and moved:
                    record(keys[uid], NotFound())  # the server moved only the others
                elif refused is None and readable and not names_new_ids:
                    record(keys[uid], None)
                # else: gone, but the server did not say clearly that it was moved: unknown

        return change

    def _check_move(self) -> None:
        if not self._client.has_capability("MOVE"):
            # Copying and deleting instead could lose mail.
            raise MailError("The mail server cannot move messages.")

    def _check_junk(
        self,
        ids: Sequence[MessageId],
        folders: list[Folder],
        progress: "Progress | None",
        target: str | None = None,
    ) -> None:
        if progress is None or len(set(ids)) <= MAX_JUNK:
            return
        junk = {
            _canonical(folder.name)
            for folder in folders
            if folder.role == "junk" or _DEFAULT_NAMES.get(folder.name) == "junk"
        }
        if junk & ({_canonical(mid.folder) for mid in ids} | {target}):
            raise InvalidInput(
                f"too_many_for_junk: at most {MAX_JUNK} messages can be moved into or out of "
                "the junk folder in one call. Nothing was changed."
            )

    def _check_sources(self, ids: Sequence[MessageId]) -> None:
        """Refuse to take messages away from others who use the same folder."""
        sources = [Folder(name, None, None, None) for name in {mid.folder for mid in ids}]
        if len(self._own(sources)) < len(sources):
            raise SharedFolder(_SHARED_SOURCE_TEXT)

    def _check_rights(self, name: str) -> None:
        """Refuse a folder where the user may not both insert and read (RFC 4314).

        If the server cannot tell, the right counts as missing.
        """
        data: list[Any] = []

        def ask() -> None:
            folder = self._client._normalise_folder(name)
            data.extend(self._client._command_and_check("myrights", folder))

        rights = b""
        if self._client.has_capability("ACL") and not self._attempt(ask) and data != [None]:
            # Only the second of exactly two is the rights; a name alone must not count.
            answer = parse.parse_response(data)
            if len(answer) == 2 and isinstance(answer[1], bytes):
                rights = answer[1]
        if not (b"i" in rights and b"r" in rights):
            raise SharedFolder(_RIGHT_MISSING_TEXT)

    @_guarded
    def move(
        self,
        ids: Sequence[MessageId],
        target_folder: str,
        *,
        allow_shared: bool = False,
        progress: "Progress | None" = None,
    ) -> list[ItemResult]:
        """Move messages to an existing folder other than Trash.

        Without allow_shared, all folders must be own ones. A selection, which has progress,
        never goes into a folder of others.
        """
        folder_bytes(target_folder)
        self._check_move()
        target = _canonical(target_folder)
        folders = self._folders()
        found = next((f for f in folders if _canonical(f.name) == target), None)
        if found is None or not found.selectable:
            raise NotFound("The target folder does not exist.")
        if found.role == "trash" or _DEFAULT_NAMES.get(found.name) == "trash":
            raise InvalidInput(_TRASH_TARGET_TEXT)
        shared = not self._own([found])
        if shared:
            if not allow_shared or progress is not None:
                raise SharedFolder
            # The server need not mark another person's Trash for this user, so the name counts.
            if self._last_level(target).casefold() == "trash":
                raise InvalidInput(_TRASH_TARGET_TEXT)
            self._check_rights(found.name)
        if not allow_shared:
            self._check_sources(ids)
        self._check_junk(ids, folders, progress, target)
        refuse = {target: "The message is already in the target folder."}
        results = self._organise(ids, self._move_to(target), refuse, progress)
        return [replace(item, shared=True) for item in results] if shared else results

    @_guarded
    def trash(
        self, ids: Sequence[MessageId], *, progress: "Progress | None" = None
    ) -> list[ItemResult]:
        """Move messages from own folders to Trash. Those in any Trash folder are refused."""
        self._check_move()
        folders = self._folders()
        target = self._role_folder(folders, "trash")
        if target is None:
            raise NotFound("This mailbox has no Trash folder. Nothing was changed.")
        self._check_sources(ids)
        self._check_junk(ids, folders, progress)
        text = "The message is already in Trash."
        refuse = {folder.name: text for folder in folders if folder.role == "trash"}
        return self._organise(ids, self._move_to(target), refuse, progress)

    @_guarded
    def _append(self, role: Literal["drafts", "sent"], message: bytes) -> None:
        folder = self._role_folder(self._folders(), role)
        if folder is None:
            raise NotFound(f"This mailbox has no {role.capitalize()} folder.")
        limit = next(
            (
                capability.partition(b"=")[2]
                for capability in self._client.capabilities()
                if capability.upper().startswith(b"APPENDLIMIT")
            ),
            None,
        )
        if limit == b"":  # differs between folders
            limit = self._client.folder_status(folder, "APPENDLIMIT").get(b"APPENDLIMIT")
        if limit is not None and len(message) > int(limit):
            raise TooLarge("The message is larger than the mail server stores.")
        flags = b"(\\Seen \\Draft)" if role == "drafts" else b"(\\Seen)"
        if not message.count(b"\r\n") == message.count(b"\n") == message.count(b"\r"):
            message = re.sub(rb"\r\n?|\n", b"\r\n", message)
        # IMAPClient.append() does that with every message, which takes a lot of memory.
        name = to_bytes(self._client._normalise_folder(folder))
        typ, data = self._client._raw_command(b"APPEND", [name, flags, literal(message)], uid=False)
        self._client._checkok("append", typ, data)

    def append(self, role: Literal["drafts", "sent"], message: bytes) -> str | None:
        """Store a message in Drafts or Sent.

        A draft that could not be stored is an error. A copy for Sent is stored after the
        message was sent, so a failure must not look as if it had not been: it is returned
        as a warning.
        """
        try:
            self._append(role, message)
            return None
        except MailError as error:
            failure = error
        name = role.capitalize()
        if role == "sent":
            text = f"No copy was saved to the {name} folder. {failure.user_message}"
            if self.broken:
                text = f"It is not known whether a copy was saved to the {name} folder."
            return f"{text} Do not send the message again because of this."
        if self.broken and not isinstance(failure, TooLarge):
            failure = TemporaryFailure(
                f"It is not known whether the draft was saved. Check the {name} folder."
            )
        raise failure


# Changes messages of the open folder, given by UID, and records the results. Messages
# without a result count as unknown.
type Progress = Callable[[list[ItemResult]], None]
type _Record = Callable[..., None]
type _Change = Callable[[dict[int, MessageId], _Record], None]


def _canonical(folder: str) -> str:
    return "INBOX" if folder.upper() == "INBOX" else folder


def same_folder(first: str, second: str) -> bool:
    return _canonical(first) == _canonical(second)


def _lower_flags(row: _Row) -> frozenset[bytes]:
    return frozenset(flag.lower() for flag in row.get(b"FLAGS", ()) if isinstance(flag, bytes))


def _keyword(name: str) -> str:
    """Return the keyword for a standard label, or the name itself if it can be a keyword."""
    standard = _LABEL_KEYWORDS.get(name.lower())
    if standard:
        return standard
    # An atom (RFC 3501): no system flag, and nothing that could end the command.
    if name and all("!" <= each <= "~" and each not in '(){%*"\\]' for each in name):
        return name
    raise InvalidInput(_LABEL_UNKNOWN_TEXT.format(", ".join(STANDARD_LABELS)))


def _keywords(flags: Iterable[object]) -> tuple[str, ...]:
    """Return the keywords among flags, without system flags, each once."""
    found = {
        flag.lower(): flag.decode("ascii", "replace")
        for flag in flags
        if isinstance(flag, bytes) and not flag.startswith(b"\\")
    }
    return tuple(found[low] for low in sorted(found))


def split_labels(keywords: Iterable[str]) -> tuple[tuple[str, ...], tuple[str, ...]]:
    """Return the names of the standard labels among keywords, and the other keywords."""
    found, others = set(), []
    for keyword in keywords:
        name = _LABEL_NAMES.get(keyword.lower())
        if name:
            found.add(name)
        else:
            others.append(keyword)
    return tuple(name for name in STANDARD_LABELS if name in found), tuple(others)


def labels_match(flags: frozenset[bytes], add: Sequence[str], remove: Sequence[str]) -> bool:
    """Whether flags, as look_up() returns them, are what set_labels() was asked for."""
    wanted = {_keyword(name).encode(): True for name in add}
    wanted |= {_keyword(name).encode(): False for name in remove}
    return all(_as_wanted(flags, wanted))


def _wanted_flags(read: bool | None, flagged: bool | None) -> dict[bytes, bool]:
    named = ((b"\\Seen", read), (b"\\Flagged", flagged))
    return {flag: value for flag, value in named if value is not None}


def _as_wanted(flags: frozenset[bytes], wanted: dict[bytes, bool]) -> list[bool]:
    """Whether each requested flag is as requested. flags are in lower case."""
    return [(flag.lower() in flags) == value for flag, value in wanted.items()]


def flags_match(flags: frozenset[bytes], read: bool | None, flagged: bool | None) -> bool:
    """Whether flags, as look_up() returns them, are what set_flags() was asked for."""
    return all(_as_wanted(flags, _wanted_flags(read, flagged)))


def _uid_set(text: bytes) -> list[int]:
    """Expand a set such as 1:3,7. Raise ValueError if it is malformed or implausible."""
    uids: list[int] = []
    for item in text.split(b","):
        first, _, last = item.partition(b":")
        span = range(int(first), int(last or first) + 1)
        if not 0 < len(span) <= BLOCK:
            raise ValueError
        uids += span
    return uids


def _copied_uids(answers: list[bytes]) -> tuple[dict[int, tuple[int, int]], bool]:
    """Read COPYUID answers: old UID -> new UIDVALIDITY and UID.

    Return also whether all answers were readable.
    """
    result: dict[int, tuple[int, int]] = {}
    readable = True
    for answer in answers:
        try:
            uidvalidity, old, new = answer.split()
            targets = [(int(uidvalidity), uid) for uid in _uid_set(new)]
            result |= dict(zip(_uid_set(old), targets, strict=True))
        except ValueError:
            readable = False
    return result, readable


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
        self.max_sessions = max_sessions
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
                        lambda: sessions.closed or sessions.busy < self.max_sessions, self._wait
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
