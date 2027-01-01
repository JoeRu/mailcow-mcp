"""Reads and writes the address books and calendars of SOGo, through the gate and mailcow's nginx.

Reading uses only PROPFIND and GET. Writing is PUT and DELETE of one card under a condition on its
ETag, only in a book that writable() has found to be the user's own. The gate is a blind TLS
tunnel, so these limits are kept here. Everything stays below the mailbox's Contacts or Calendar,
and no redirect is followed. Calendars are also read with REPORT, and written one event at a time.
"""

import base64
import http.client
import re
import socket
import ssl
import threading
import time
from collections.abc import Buffer, Callable, Generator, Iterator
from contextlib import closing, suppress
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Literal, Self
from urllib.parse import quote, unquote_to_bytes, urlsplit
from xml.sax.saxutils import escape

from mailcow_mcp import __version__
from mailcow_mcp.config import Settings, is_hostname
from mailcow_mcp.dav import ical, vcard, xml
from mailcow_mcp.dav.vcard import Card
from mailcow_mcp.mail.errors import (
    CalendarNotAllowed,
    CalendarUnavailable,
    CertificateInvalid,
    ChangedMeanwhile,
    Conflict,
    ContactsNotAllowed,
    ContactsUnavailable,
    ForeignCalendar,
    HasParticipants,
    InvalidInput,
    MailError,
    NotFound,
    NotWritable,
    TemporaryFailure,
    TooLarge,
    Uncertain,
    UnsupportedEvent,
    WriteRejected,
)
from mailcow_mcp.mail.imap import check_credentials
from mailcow_mcp.mail.tls import TlsSocket, connect, make_context

PORT = 443
MAX_BOOK, MAX_CARD, MAX_CARDS = 50 * 1024 * 1024, xml.MAX_VALUE, 20_000
BookKind = Literal["own", "domain", "shared"]
MAX_EVENT_READ, MAX_EVENT_WRITE = xml.MAX_VALUE, 256 * 1024
MAX_ANSWER, MAX_CALENDARS, MAX_EVENTS = 20 * 1024 * 1024, 20, 20_000

_PIECE = 64 * 1024  # bytes of an answer that are read at once, at most
_KINDS: tuple[BookKind, ...] = ("own", "domain", "shared")
_NOT_FOUND = "The contact does not exist (any more), or it cannot be read here. Search again."
_TOO_LARGE = "The contact is larger than this server allows."
_UNCHANGEABLE = "This contact cannot be changed here; change it in SOGo."
_UNCERTAIN = "It is not known whether the contact was changed. Check in SOGo before trying again."
_VCARD = {"Content-Type": "text/vcard; charset=utf-8"}

_PROPFIND = (
    b'<?xml version="1.0" encoding="utf-8"?><D:propfind xmlns:D="DAV:" '
    b'xmlns:a="urn:ietf:params:xml:ns:carddav"><D:prop>%s</D:prop></D:propfind>'
)
_CHECK = _PROPFIND % b"<D:resourcetype/>"
_BOOKS = _PROPFIND % b"<D:displayname/><D:owner/>"
_CARDS = _PROPFIND % b"<D:getetag/><a:address-data/>"

# SOGo puts quotes into its database queries, and then answers with the card of somebody else.
# So a card is asked for by name only if that has nothing unusual.
_PLAIN_CARD = re.compile(r"[A-Za-z0-9_@+~-][A-Za-z0-9._@+~-]*")
_BAD_BOOK = re.compile(r"""["'\\/%\0-\x1f\x7f]""")

_NO_EVENT = "The appointment does not exist (any more), or it cannot be read here. Search again."
_EVENT_TOO_LARGE = "The appointment is larger than this server allows."
_TOO_MANY_CALENDARS = "Too many calendars for one request. Ask for fewer."
_EVENT_UNCHANGEABLE = "This appointment cannot be changed here; change it in SOGo."
_EVENT_REJECTED = "The server did not allow this change to the appointment."
_EVENT_UNCERTAIN = (
    "It is not known whether the appointment was changed. Check in SOGo before trying again."
)
_CALENDAR_TYPE = b"urn:ietf:params:xml:ns:caldav|calendar"
_CALENDARS = (
    b'<?xml version="1.0" encoding="utf-8"?><D:propfind xmlns:D="DAV:" '
    b'xmlns:C="urn:ietf:params:xml:ns:caldav"><D:prop><D:displayname/><D:owner/>'
    b"<C:supported-calendar-component-set/><D:current-user-privilege-set/><D:resourcetype/>"
    b"</D:prop></D:propfind>"
)
_REPORT = (
    '<?xml version="1.0" encoding="utf-8"?><C:calendar-%s xmlns:D="DAV:" '
    'xmlns:C="urn:ietf:params:xml:ns:caldav"><D:prop><D:getetag/><C:calendar-data/></D:prop>'
    "%s</C:calendar-%s>"
)
_FILTER = (
    '<C:filter><C:comp-filter name="VCALENDAR"><C:comp-filter name="VEVENT">%s'
    "</C:comp-filter></C:comp-filter></C:filter>"
)
_WRITE_PRIVILEGES = {b"all", b"write", b"write-content", b"bind"}


def is_supported(mailbox: str) -> bool:
    """Whether SOGo can handle the name of a mailbox.

    With a quote, all books are missing, and with "/" the own ones. With "#" or "?" SOGo writes
    some paths unencoded, and with "~" it cannot store or read a card.
    """
    return not any(char in mailbox for char in "'#/?~")


def _step(name: str) -> str:
    return quote(name, safe="-._~@")


def _steps(path: str) -> list[str]:
    """Return the decoded steps of a path or URL, or [] if it cannot be read reliably."""
    path = path.strip()
    # urlsplit() would cut at the first two, and drop the others: another name would remain.
    if any(char in path for char in "#?\t\r\n"):
        return []
    try:
        parts = urlsplit(path).path.strip("/").split("/")
        return [unquote_to_bytes(part).decode() for part in parts]
    except ValueError:
        return []


def _usable(book: str) -> bool:
    try:
        book.encode()  # or quote() would raise an error that holds the name
    except UnicodeEncodeError:
        return False
    return book not in ("", ".", "..") and not _BAD_BOOK.search(book)


class Incomplete(Exception):
    """A book was not read to its end."""

    def __init__(self, reason: Literal["time", "too_large", "failed"]) -> None:
        super().__init__(reason)
        self.reason = reason


@dataclass(frozen=True, slots=True)
class Book:
    name: str = field(repr=False)  # last step of its path, decoded
    title: str = field(repr=False)
    kind: BookKind


@dataclass(frozen=True, slots=True)
class Calendar:
    name: str = field(repr=False)  # last step of its path, decoded
    title: str = field(repr=False)
    kind: BookKind
    writable: bool
    reason: str | None  # why it is not writable
    owner_known: bool = True  # False: it may also be an own one


@dataclass(frozen=True, slots=True)
class RawEvent:
    name: str = field(repr=False)  # of the resource, which need not be the UID
    etag: str
    data: bytes | None = field(repr=False)  # None: cannot be read
    too_large: bool = False


@dataclass(frozen=True, slots=True)
class Found:
    name: str = field(repr=False)
    card: Card | None = field(repr=False)  # None: cannot be read. Distribution lists are left out
    too_large: bool = False


class _Socket(TlsSocket):
    """Looks at the deadline before each read, also inside http.client."""

    left: Callable[[], float]

    def recv_into(self, buffer: Buffer, nbytes: int | None = None, flags: int = 0) -> int:
        self.settimeout(self.left())
        return super().recv_into(buffer, nbytes, flags)


class _Connection(http.client.HTTPSConnection):
    """HTTPS to mailcow's nginx by way of the gate, with one deadline for everything."""

    def __init__(self, settings: Settings, gate: str, timeout: float) -> None:
        self._deadline = time.monotonic() + timeout
        self._interrupted = threading.Event()
        # self.sock is forgotten after an answer with "Connection: close", which is still read.
        self._raw: _Socket | None = None
        self._tls = make_context(settings.tls_ca_file)
        self._tls.sslsocket_class = _Socket
        self._gate, self._hostname = gate, settings.mail_hostname
        super().__init__(settings.mail_hostname, PORT, context=self._tls)

    def left(self) -> float:
        remaining = self._deadline - time.monotonic()
        if remaining <= 0 or self._interrupted.is_set():
            raise TimeoutError
        return remaining

    def expired(self) -> bool:
        return self._interrupted.is_set() or time.monotonic() >= self._deadline

    @property
    def interrupted(self) -> bool:
        return self._interrupted.is_set()

    def connect(self) -> None:
        sock = connect(self._gate, PORT, self.left())
        try:
            wrapped = self._tls.wrap_socket(
                sock, server_hostname=self._hostname, do_handshake_on_connect=False
            )
        except BaseException:
            sock.close()
            raise
        assert isinstance(wrapped, _Socket)
        wrapped.left = self.left
        # Before left() is asked again, so that interrupt() cannot miss the socket.
        self.sock = self._raw = wrapped
        try:
            wrapped.settimeout(self.left())
            wrapped.do_handshake()
        except BaseException:
            self.close()
            raise

    def prepare(self) -> None:
        """Raise TimeoutError if nothing may be sent any more."""
        remaining = self.left()
        if self.sock is not None:
            self.sock.settimeout(remaining)

    def interrupt(self) -> None:
        self._interrupted.set()
        if raw := self._raw:
            with suppress(OSError):
                # Not SSLSocket.shutdown(), which would switch the running call to plain text.
                socket.socket.shutdown(raw, socket.SHUT_RDWR)


class _Session:
    """What contacts and calendar share. Use as a context manager. Blocks, so it belongs in a
    thread. One deadline for all.
    """

    _root: str
    _unavailable: type[MailError]
    _refused: type[MailError]
    _uncertain: str

    def __init__(self, settings: Settings, mailbox: str, password: str, timeout: float) -> None:
        if not is_supported(mailbox) or settings.gate is None:
            raise self._unavailable
        check_credentials(mailbox, password)
        self._mailbox = mailbox
        self._domain = mailbox.partition("@")[2]
        self._steps = ["SOGo", "dav", mailbox, self._root]
        self._home = f"/SOGo/dav/{_step(mailbox)}/{self._root}/"
        login = base64.b64encode(f"{mailbox}:{password}".encode()).decode()
        self._headers = {
            "Authorization": f"Basic {login}",
            "User-Agent": f"mailcow-mcp/{__version__}",
            "Accept-Encoding": "identity",
        }
        self._http = _Connection(settings, settings.gate, timeout)
        self.sent = False
        """Whether a change may have reached the server."""
        self._answer: http.client.HTTPResponse | None = None

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *_: object) -> None:
        self._discard()

    def interrupt(self) -> None:
        """Cut the connection from another thread. No new one is made after that."""
        self._http.interrupt()

    def _propfind(self, path: str, depth: str, body: bytes) -> http.client.HTTPResponse:
        headers = {"Depth": depth, "Content-Type": "text/xml; charset=utf-8"}
        return self._request("PROPFIND", path, headers, body)

    def _request(
        self,
        method: str,
        path: str,
        headers: dict[str, str] | None = None,
        body: bytes | None = None,
        *,
        change: bool = False,
    ) -> http.client.HTTPResponse:
        """Send a request and return the answer, whose body is not read yet.

        A change that was sent and got no answer raises Uncertain.
        """
        if self._answer is not None and not self._answer.isclosed():
            self._discard()  # what was left of it would be in the way
        failure: MailError = TemporaryFailure()
        sent = False
        try:
            if change:  # connected first, so that it is known whether anything was sent
                self._http.close()
                self._http.connect()
            self._http.prepare()
            sent = change  # from here on, the server may have all of it
            self.sent = self.sent or sent
            self._http.request(method, path, body, self._headers | (headers or {}))
            answer = self._http.getresponse()
        except ssl.SSLCertVerificationError:
            failure = CertificateInvalid()
        # TemporaryFailure comes from connect()
        except (TemporaryFailure, OSError, ValueError, http.client.HTTPException):
            if sent:
                failure = Uncertain(self._uncertain)
        else:
            self._answer = answer
            if answer.status != 401:
                return answer
            self._discard()
            raise self._refused
        self._http.close()
        raise failure  # outside the handler, so that __context__ stays empty

    def _discard(self) -> None:
        if self._answer is not None:
            self._answer.close()
            self._answer = None
        self._http.close()

    def _body(self, answer: http.client.HTTPResponse, most: int) -> Generator[bytes]:
        """Yield the body in pieces. Raises Incomplete, after which the connection is closed."""
        size, reason = 0, None
        try:
            # read1() returns what is there, so the deadline is looked at again and again.
            while True:
                self._http.left()
                piece = answer.read1(_PIECE)
                if not piece:
                    break
                size += len(piece)
                if size > most:
                    raise Incomplete("too_large")
                yield piece
            if self._http.interrupted:  # a shut down socket looks like the end
                raise TimeoutError
            if answer.length:  # read1() does not mind a missing rest
                raise Incomplete("failed")
        except TimeoutError:
            reason = Incomplete("time")
        except (OSError, ValueError, http.client.HTTPException):
            reason = Incomplete("time" if self._http.expired() else "failed")
        finally:
            if not answer.isclosed():
                answer.close()
                self._http.close()
        if reason:
            raise reason


class DavSession(_Session):
    """The address books."""

    _root, _uncertain = "Contacts", _UNCERTAIN
    _unavailable, _refused = ContactsUnavailable, ContactsNotAllowed

    def __init__(self, settings: Settings, mailbox: str, password: str, timeout: float) -> None:
        super().__init__(settings, mailbox, password, timeout)
        self._writable: set[str] = set()  # the books that writable() has approved

    def check(self) -> None:
        """Ask whether the password may read contacts."""
        answer = self._collection("0", _CHECK)
        try:
            for _ in self._body(answer, MAX_BOOK):
                pass
        except Incomplete:
            pass
        else:
            return
        raise TemporaryFailure

    def books(self) -> list[Book]:
        """Return the own books, then the domain's list, then those shared with the user."""
        answer = self._collection("1", _BOOKS)
        try:
            with closing(self._body(answer, MAX_BOOK)) as body:
                books = [book for entry in xml.read(body) if (book := self._book(entry))]
        except (Incomplete, xml.BadAnswer):
            pass
        else:
            if books:
                return sorted(books, key=lambda book: _KINDS.index(book.kind))
        raise TemporaryFailure

    def cards(self, book: Book | str) -> Iterator[Found]:
        """Yield the cards of a book as they arrive. Raises Incomplete."""
        try:
            yield from self._read(book.name if isinstance(book, Book) else book)
        except NotFound:
            pass
        else:
            return
        raise Incomplete("failed")

    def card(self, book: str, name: str) -> Card:
        if not _usable(book) or not name:
            raise NotFound(_NOT_FOUND)
        if _PLAIN_CARD.fullmatch(name):
            return self._get(book, name)
        # Not asked for by name: the book is read, and the card with exactly this name taken.
        try:
            with closing(self._read(book)) as cards:
                for found in cards:
                    if found.name != name:
                        continue
                    if found.too_large:
                        raise TooLarge(_TOO_LARGE)
                    if found.card is None:
                        break
                    return found.card
        except Incomplete:
            pass
        else:
            raise NotFound(_NOT_FOUND)
        raise TemporaryFailure

    def writable(self, book: str) -> Book:
        """Return the own book of this name. Only after this can the session write to it."""
        for found in self.books():
            if found.name == book and found.kind == "own":
                self._writable.add(book)
                return found
        raise NotWritable

    def read_for_edit(self, book: str, name: str) -> tuple[bytes, str]:
        """Return a card as it is stored, and the ETag that a change of it needs."""
        answer = self._request("GET", self._path(book, name))
        if answer.status != 200:
            self._discard()
            raise NotFound(_NOT_FOUND) if answer.status == 404 else TemporaryFailure()
        etag = answer.getheader("ETag")
        failure: MailError = TemporaryFailure()
        try:
            data = b"".join(self._body(answer, MAX_CARD))
        except Incomplete as error:
            if error.reason == "too_large":
                failure = TooLarge(_TOO_LARGE)
        else:
            if etag:
                return data, etag
            failure = Conflict()  # never written blind
        raise failure

    def create(self, book: str, name: str, data: bytes) -> None:
        """Store a new card. Raises Conflict if there is one of this name."""
        status = self._write("PUT", book, name, {"If-None-Match": "*"} | _VCARD, data)
        if status not in (200, 201, 204):
            raise TemporaryFailure

    def replace(self, book: str, name: str, data: bytes, etag: str) -> None:
        """Overwrite a card that still has this ETag."""
        status = self._write("PUT", book, name, {"If-Match": etag} | _VCARD, data)
        if status not in (200, 201, 204):
            raise TemporaryFailure

    def remove(self, book: str, name: str, etag: str) -> bool:
        """Delete a card that still has this ETag. False: it was gone already."""
        status = self._write("DELETE", book, name, {"If-Match": etag})
        if status == 404:
            return False
        if status not in (200, 204):
            raise TemporaryFailure
        return True

    def _path(self, book: str, name: str) -> str:
        """Return the path of a card that may be written."""
        if not _usable(book):
            raise NotWritable
        if not _PLAIN_CARD.fullmatch(name):
            raise NotWritable(_UNCHANGEABLE)
        return f"{self._home}{_step(book)}/{_step(name)}"

    def _write(
        self,
        method: Literal["PUT", "DELETE"],
        book: str,
        name: str,
        headers: dict[str, str],
        data: bytes | None = None,
    ) -> int:
        """Send a change and return its status.

        Raises for 412 and 403, and Uncertain if the change may or may not have been made.
        """
        if book not in self._writable:
            raise NotWritable
        status = self._request(method, self._path(book, name), headers, data, change=True).status
        self._discard()  # the body is not needed
        if status == 412:
            raise Conflict
        if status == 403:
            raise WriteRejected
        if status >= 500:
            raise Uncertain(_UNCERTAIN)
        return status

    def _get(self, book: str, name: str) -> Card:
        answer = self._request("GET", f"{self._home}{_step(book)}/{_step(name)}")
        if answer.status != 200:
            self._discard()
            raise NotFound(_NOT_FOUND) if answer.status == 404 else TemporaryFailure()
        failure: MailError = TemporaryFailure()
        try:
            data = b"".join(self._body(answer, MAX_CARD))
        except Incomplete as error:
            if error.reason == "too_large":
                failure = TooLarge(_TOO_LARGE)
        else:
            try:
                card = vcard.parse(data)
            except vcard.BadCard:
                card = None
            if card is not None:
                return card
            failure = NotFound(_NOT_FOUND)
        raise failure

    def _read(self, book: str) -> Generator[Found]:
        """Like cards(), but raises NotFound if the server has no such book."""
        if not _usable(book):
            raise Incomplete("failed")
        reason: Literal["time", "too_large", "failed"]
        try:
            answer = self._propfind(f"{self._home}{_step(book)}/", "1", _CARDS)
        except CertificateInvalid:
            raise
        except TemporaryFailure:
            reason = "time" if self._http.expired() else "failed"
        else:
            if answer.status != 207:
                self._discard()
                if answer.status == 404:
                    raise NotFound(_NOT_FOUND)
                raise Incomplete("failed")
            steps, count = [*self._steps, book], 0
            # Closed when the reading ends early, so that the connection is closed, too.
            with closing(self._body(answer, MAX_BOOK)) as body:
                try:
                    # Piece by piece: the reader holds what it was given at once.
                    for entry in xml.read(body):
                        found = _steps(entry.path)
                        if found == steps:
                            continue  # the book itself
                        count += 1
                        if count > MAX_CARDS:
                            raise Incomplete("too_large")
                        if card := _found(entry, steps, found):
                            yield card
                except xml.BadAnswer:
                    reason = "time" if self._http.expired() else "failed"
                else:
                    return
        raise Incomplete(reason)

    def _book(self, entry: xml.Entry) -> Book | None:
        """Return the book of an entry, or None if it is none for us."""
        steps = _steps(entry.path)
        if steps == self._steps:
            return None  # the collection of the books
        if len(steps) != 5 or steps[:4] != self._steps:
            return Book("", "", "shared")  # not skipped: it cannot be read
        name = steps[4]
        owner = _steps(entry.values.get("owner", b"").decode())
        kind: BookKind
        if name == self._domain:
            kind = "domain"
        elif owner and owner[-1] == self._mailbox:
            kind = "own"
        elif is_hostname(name):
            return None  # the list of another domain
        else:
            kind = "shared"
        return Book(name, entry.values.get("name", b"").decode() or name, kind)

    def _collection(self, depth: str, body: bytes) -> http.client.HTTPResponse:
        """Ask about the collection of the books."""
        answer = self._propfind(self._home, depth, body)
        if answer.status != 207:
            self._discard()
            raise ContactsUnavailable if answer.status == 404 else TemporaryFailure
        return answer


def writable_name(name: str) -> bool:
    """Whether an event of this resource name can be written at all."""
    return _PLAIN_CARD.fullmatch(name) is not None


class CalendarSession(_Session):
    """The calendars. An event is addressed by the name of its resource.

    SOGo ignores If-Match on DELETE, and a PUT with the old ETag of a deleted event creates it
    again. So an event is read directly before it is changed or deleted. A gap remains between
    that and the request.
    """

    _root, _uncertain = "Calendar", _EVENT_UNCERTAIN
    _unavailable, _refused = CalendarUnavailable, CalendarNotAllowed

    def __init__(self, settings: Settings, mailbox: str, password: str, timeout: float) -> None:
        super().__init__(settings, mailbox, password, timeout)
        self._writable: dict[str, bool] = {}  # calendars() found writable: whether they are own
        self._asked: set[str] = set()  # the calendars that were read

    def calendars(self) -> list[Calendar]:
        """Return the own calendars, then the others. The caller limits how many it reads."""
        answer = self._propfind(self._home, "1", _CALENDARS)
        if answer.status != 207:
            self._discard()
            raise CalendarUnavailable if answer.status == 404 else TemporaryFailure
        try:
            with closing(self._body(answer, MAX_ANSWER)) as body:
                found = [each for entry in xml.read(body) if (each := self._calendar(entry))]
        except (Incomplete, xml.BadAnswer):
            pass
        else:
            if found:
                self._writable = {c.name: c.kind == "own" for c in found if c.writable}
                return sorted(found, key=lambda c: _KINDS.index(c.kind))
        raise TemporaryFailure

    def query(self, calendar: str, start: datetime, end: datetime) -> Iterator[RawEvent]:
        """Yield the events of a range as they arrive, series unexpanded. Raises Incomplete."""
        if start.tzinfo is None or end.tzinfo is None:
            raise InvalidInput
        first, last = (each.astimezone(UTC).strftime("%Y%m%dT%H%M%SZ") for each in (start, end))
        span = f'<C:time-range start="{first}" end="{last}"/>'
        yield from self._report(calendar, "query", _FILTER % span)

    def multiget(self, calendar: str, names: list[str]) -> list[RawEvent]:
        """Return the events of these names that exist. Raises Incomplete."""
        plain = [name for name in names if _PLAIN_CARD.fullmatch(name)]
        events: list[RawEvent] = []
        if plain and _usable(calendar):
            base = f"{self._home}{_step(calendar)}/"
            hrefs = "".join(f"<D:href>{escape(base + _step(name))}</D:href>" for name in plain)
            events = [
                each
                for each in self._report(calendar, "multiget", hrefs)
                if each.data is not None or each.etag or each.too_large
            ]
        # Others are not asked for by name (see card()): picked out of all events.
        if unusual := set(names) - set(plain):
            every = self._report(calendar, "query", _FILTER % "")
            events += [each for each in every if each.name in unusual]
        return events

    def get(self, calendar: str, name: str) -> RawEvent:
        """Return an event as it is stored, with the ETag that a change of it needs."""
        if not _usable(calendar) or not name:
            raise NotFound(_NO_EVENT)
        try:
            self._count(calendar)
        except Incomplete:
            raise TooLarge(_TOO_MANY_CALENDARS) from None
        if not _PLAIN_CARD.fullmatch(name):
            try:
                events = self.multiget(calendar, [name])
            except Incomplete:
                raise TemporaryFailure from None
            if not events:
                raise NotFound(_NO_EVENT)
            if events[0].too_large:
                raise TooLarge(_EVENT_TOO_LARGE)
            return events[0]
        answer = self._request("GET", f"{self._home}{_step(calendar)}/{_step(name)}")
        if answer.status != 200:
            self._discard()
            raise NotFound(_NO_EVENT) if answer.status == 404 else TemporaryFailure()
        etag = answer.getheader("ETag")
        failure: MailError = TemporaryFailure()
        try:
            data = b"".join(self._body(answer, MAX_EVENT_READ))
        except Incomplete as error:
            if error.reason == "too_large":
                failure = TooLarge(_EVENT_TOO_LARGE)
        else:
            if etag:
                return RawEvent(name, etag, data)
            failure = ChangedMeanwhile()  # never written blind
        raise failure

    def put(
        self,
        calendar: str,
        name: str,
        text: str,
        *,
        if_match: str | None,
        allow_invite: bool = False,
        allow_shared: bool = False,
    ) -> str:
        """Create (if_match None) or change an event.

        Returns the new ETag, or "" if the event was written but its ETag could not be read.
        """
        path = self._path(calendar, name)
        try:
            data = text.encode()
        except UnicodeEncodeError:
            data = None
        if data is None:
            raise InvalidInput  # outside the handler: the error would hold the text
        if len(data) > MAX_EVENT_WRITE:
            raise TooLarge(_EVENT_TOO_LARGE)
        old: bytes | None = None
        if if_match is not None:
            old = self._unchanged(calendar, name, if_match)
        elif self._exists(calendar, name):  # SOGo may ignore If-None-Match
            raise ChangedMeanwhile
        # The old text too: SOGo mails those that a change removes.
        texts = [data] if old is None else [data, old]
        self._guard(calendar, texts, allow_invite, allow_shared)
        if ical.adds_mail_alarm(data, old or b""):
            raise UnsupportedEvent
        condition = {"If-None-Match": "*"} if if_match is None else {"If-Match": if_match}
        headers = condition | {"Content-Type": "text/calendar; charset=utf-8"}
        answer = self._send("PUT", path, headers, data)
        if etag := answer.getheader("ETag"):
            return etag
        try:
            return self.get(calendar, name).etag
        except MailError:
            return ""

    def delete(
        self,
        calendar: str,
        name: str,
        *,
        if_match: str,
        allow_invite: bool = False,
        allow_shared: bool = False,
    ) -> None:
        """Delete an event that had this ETag directly before. SOGo itself does not check it."""
        path = self._path(calendar, name)
        data = self._unchanged(calendar, name, if_match)
        self._guard(calendar, [data], allow_invite, allow_shared)
        self._send("DELETE", path, {"If-Match": if_match})

    def _guard(
        self, calendar: str, texts: list[bytes], allow_invite: bool, allow_shared: bool
    ) -> None:
        """The last check before a PUT or DELETE, on the bytes that are stored or sent.

        SOGo mails every participant by itself, so no caller may be trusted to have checked.
        """
        if not allow_shared and not self._writable[calendar]:
            raise ForeignCalendar
        for reason in map(ical.why_unchangeable, texts):
            if reason == "has_participants" and allow_invite:
                continue
            if reason == "has_participants":
                raise HasParticipants
            if reason is not None:
                raise UnsupportedEvent

    def _path(self, calendar: str, name: str) -> str:
        """Return the path of an event that may be written."""
        if calendar not in self._writable or not _usable(calendar):
            raise NotWritable("This calendar cannot be written here.")
        if not _PLAIN_CARD.fullmatch(name):
            raise NotWritable(_EVENT_UNCHANGEABLE)
        return f"{self._home}{_step(calendar)}/{_step(name)}"

    def _exists(self, calendar: str, name: str) -> bool:
        try:
            self.get(calendar, name)
        except NotFound:
            return False
        return True

    def _unchanged(self, calendar: str, name: str, etag: str) -> bytes:
        current = self.get(calendar, name)
        if current.etag != etag or current.data is None:
            raise ChangedMeanwhile
        return current.data

    def _send(
        self, method: str, path: str, headers: dict[str, str], data: bytes | None = None
    ) -> http.client.HTTPResponse:
        answer = self._request(method, path, headers, data, change=True)
        status = answer.status
        self._discard()  # the body is not needed
        if status in (200, 201, 204):
            return answer
        if status == 412:
            raise ChangedMeanwhile
        if status == 403:
            raise WriteRejected(_EVENT_REJECTED)
        if status == 404:
            raise NotFound(_NO_EVENT)
        if status >= 500:
            raise Uncertain(_EVENT_UNCERTAIN)
        raise TemporaryFailure

    def _count(self, calendar: str) -> None:
        if calendar not in self._asked and len(self._asked) >= MAX_CALENDARS:
            raise Incomplete("too_large")
        self._asked.add(calendar)

    def _report(self, calendar: str, kind: str, inner: str) -> Iterator[RawEvent]:
        if not _usable(calendar):
            raise Incomplete("failed")
        self._count(calendar)
        headers = {"Depth": "1", "Content-Type": "text/xml; charset=utf-8"}
        body = (_REPORT % (kind, inner, kind)).encode()
        reason: Literal["time", "too_large", "failed"] = "failed"
        try:
            answer = self._request("REPORT", f"{self._home}{_step(calendar)}/", headers, body)
        except CertificateInvalid:
            raise
        except TemporaryFailure:
            if self._http.expired():
                reason = "time"
        else:
            if answer.status != 207:
                self._discard()
                raise Incomplete("failed")
            steps, count = [*self._steps, calendar], 0
            with closing(self._body(answer, MAX_ANSWER)) as pieces:
                try:
                    for entry in xml.read(pieces):
                        count += 1
                        if count > MAX_EVENTS:
                            raise Incomplete("too_large")
                        yield _event(entry, steps)
                except xml.BadAnswer:
                    if self._http.expired():
                        reason = "time"
                else:
                    return
        raise Incomplete(reason)

    def _calendar(self, entry: xml.Entry) -> Calendar | None:
        """Return the calendar of an entry, or None if it is none for events."""
        steps = _steps(entry.path)
        if steps == self._steps:
            return None
        if len(steps) != 5 or steps[:4] != self._steps:
            return Calendar("", "", "shared", False, "It cannot be read here.", False)
        # SOGo lists the exports of a calendar, such as personal.ics, beside it.
        types = entry.values.get("types")
        if types is not None and _CALENDAR_TYPE not in types.split():
            return None
        components = entry.values.get("components")
        if components is not None and b"VEVENT" not in components.split():
            return None
        name = steps[4]
        owner = _steps(entry.values.get("owner", b"").decode())
        kind: BookKind = "own" if owner and owner[-1] == self._mailbox else "shared"
        writable = bool(_WRITE_PRIVILEGES & set(entry.values.get("privileges", b"").split()))
        reason = None if writable else "You may only read this calendar."
        title = entry.values.get("name", b"").decode() or name
        return Calendar(name, title, kind, writable, reason, len(owner) > 2)


def _found(entry: xml.Entry, book: list[str], steps: list[str]) -> Found | None:
    """Return what an entry of a book is, or None for a distribution list."""
    if len(steps) != len(book) + 1 or steps[:-1] != book:
        return Found("", None)  # not skipped: it cannot be read
    name = steps[-1]
    if entry.too_large:
        return Found(name, None, too_large=True)
    if (data := entry.values.get("card")) is None:
        return Found(name, None)
    try:
        card = vcard.parse(data)
    except vcard.BadCard:
        return Found(name, None)
    return None if card is None else Found(name, card)


def _event(entry: xml.Entry, calendar: list[str]) -> RawEvent:
    steps = _steps(entry.path)
    if len(steps) != len(calendar) + 1 or steps[:-1] != calendar:
        return RawEvent("", "", None)  # not skipped: it cannot be read
    etag = entry.values.get("etag", b"").decode()
    return RawEvent(steps[-1], etag, entry.values.get("data"), entry.too_large)
