"""Reads and writes the address books of SOGo, through the gate and mailcow's nginx.

Reading uses only PROPFIND and GET. Writing is PUT and DELETE of one card under a condition on its
ETag, only in a book that writable() has found to be the user's own. The gate is a blind TLS
tunnel, so these limits are kept here. Everything stays below the mailbox's Contacts, and no
redirect is followed.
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
from typing import Literal, Self
from urllib.parse import quote, unquote_to_bytes, urlsplit

from mailcow_mcp import __version__
from mailcow_mcp.config import Settings, is_hostname
from mailcow_mcp.dav import vcard, xml
from mailcow_mcp.dav.vcard import Card
from mailcow_mcp.mail.errors import (
    CertificateInvalid,
    Conflict,
    ContactsNotAllowed,
    ContactsUnavailable,
    MailError,
    NotFound,
    NotWritable,
    TemporaryFailure,
    TooLarge,
    Uncertain,
    WriteRejected,
)
from mailcow_mcp.mail.imap import check_credentials
from mailcow_mcp.mail.tls import connect, make_context

PORT = 443
MAX_BOOK, MAX_CARD, MAX_CARDS = 50 * 1024 * 1024, xml.MAX_VALUE, 20_000
BookKind = Literal["own", "domain", "shared"]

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
class Found:
    name: str = field(repr=False)
    card: Card | None = field(repr=False)  # None: cannot be read. Distribution lists are left out
    too_large: bool = False


class _Socket(ssl.SSLSocket):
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


class DavSession:
    """Use as a context manager. Blocks, so it belongs in a thread. One deadline for all."""

    def __init__(self, settings: Settings, mailbox: str, password: str, timeout: float) -> None:
        if not is_supported(mailbox) or settings.gate is None:
            raise ContactsUnavailable
        check_credentials(mailbox, password)
        self._mailbox = mailbox
        self._domain = mailbox.partition("@")[2]
        self._steps = ["SOGo", "dav", mailbox, "Contacts"]
        self._contacts = f"/SOGo/dav/{_step(mailbox)}/Contacts/"
        login = base64.b64encode(f"{mailbox}:{password}".encode()).decode()
        self._headers = {
            "Authorization": f"Basic {login}",
            "User-Agent": f"mailcow-mcp/{__version__}",
            "Accept-Encoding": "identity",
        }
        self._http = _Connection(settings, settings.gate, timeout)
        self._answer: http.client.HTTPResponse | None = None
        self._writable: set[str] = set()  # the books that writable() has approved

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *_: object) -> None:
        self._discard()

    def interrupt(self) -> None:
        """Cut the connection from another thread. No new one is made after that."""
        self._http.interrupt()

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
        return f"{self._contacts}{_step(book)}/{_step(name)}"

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
        answer = self._request("GET", f"{self._contacts}{_step(book)}/{_step(name)}")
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
            answer = self._propfind(f"{self._contacts}{_step(book)}/", "1", _CARDS)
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
        answer = self._propfind(self._contacts, depth, body)
        if answer.status != 207:
            self._discard()
            raise ContactsUnavailable if answer.status == 404 else TemporaryFailure
        return answer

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
            self._http.request(method, path, body, self._headers | (headers or {}))
            answer = self._http.getresponse()
        except ssl.SSLCertVerificationError:
            failure = CertificateInvalid()
        # TemporaryFailure comes from connect()
        except (TemporaryFailure, OSError, ValueError, http.client.HTTPException):
            if sent:
                failure = Uncertain(_UNCERTAIN)
        else:
            self._answer = answer
            if answer.status != 401:
                return answer
            self._discard()
            raise ContactsNotAllowed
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
