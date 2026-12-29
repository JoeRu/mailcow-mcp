"""The DAV client against a CardDAV server on localhost."""

import base64
import socket
import threading
import time
import traceback
from collections.abc import Callable, Iterator
from contextlib import suppress
from dataclasses import replace
from http.server import BaseHTTPRequestHandler
from pathlib import Path
from typing import Any

import pytest
from dav_server import (
    MAILBOX,
    PASSWORD,
    DavServer,
    card,
    multistatus,
    response,
    session_settings,
)

from mailcow_mcp import __version__
from mailcow_mcp.dav import client
from mailcow_mcp.dav.client import Book, DavSession, Found, Incomplete
from mailcow_mcp.dav.vcard import parse
from mailcow_mcp.mail.errors import (
    AddressChangeForbidden,
    CertificateInvalid,
    Conflict,
    ContactsNotAllowed,
    ContactsUnavailable,
    InvalidInput,
    MailError,
    NotFound,
    NotWritable,
    TemporaryFailure,
    TooLarge,
    Uncertain,
    WriteRejected,
)


@pytest.fixture
def server(certificate: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[DavServer]:
    server = DavServer(certificate)
    monkeypatch.setattr(client, "PORT", server.server_address[1])
    yield server
    server.close()


@pytest.fixture
def session(server: DavServer) -> Iterator[DavSession]:
    with DavSession(session_settings(server), MAILBOX, PASSWORD, 5) as session:
        yield session


def vcard_text(name: str) -> str:
    found = parse(card(name).encode())
    assert found is not None
    return found.name


def raw(status: int, body: bytes, *headers: tuple[str, str]) -> Callable[..., None]:
    def answer(handler: BaseHTTPRequestHandler) -> None:
        handler.send_response(status)
        for name, value in headers:
            handler.send_header(name, value)
        handler.send_header("Content-Length", str(len(body)))
        handler.end_headers()
        handler.wfile.write(body)

    return answer


def chunked(body: bytes, *, cut: bool = False) -> Callable[..., None]:
    def answer(handler: BaseHTTPRequestHandler) -> None:
        handler.send_response(207)
        handler.send_header("Transfer-Encoding", "chunked")
        handler.end_headers()
        for at in range(0, len(body), 100):
            if cut and at >= len(body) // 2:
                handler.wfile.flush()
                handler.connection.shutdown(socket.SHUT_RDWR)
                return
            piece = body[at : at + 100]
            handler.wfile.write(b"%x\r\n%s\r\n" % (len(piece), piece))
        handler.wfile.write(b"0\r\n\r\n")

    return answer


def names(found: Iterator[Found]) -> list[str]:
    return [each.name for each in found]


def test_a_quote_never_reaches_sogo(server: DavServer, session: DavSession) -> None:
    """SOGo would answer with the card of somebody else, and status 200."""
    unusual = ["c7.vcf'x", 'a"b', "a\\b", "a/../b", "%27", "ü.vcf", "a b"]
    server.books["personal"] = (MAILBOX, {"c7.vcf": card("Other"), **{n: card(n) for n in unusual}})
    for name in unusual:
        assert session.card("personal", name).name == vcard_text(name)
    with pytest.raises(NotFound):
        session.card("personal", "gone'.vcf")
    for book in ("per'sonal", 'a"b', "a\\b", "a/b", "..", "", "%27", ".", "a\nb", "a\x7fb"):
        with pytest.raises(NotFound):
            session.card(book, "c7.vcf")
        with pytest.raises(Incomplete):
            list(session.cards(book))
    assert {path for _, path, _ in server.requests} == {f"{server.base}personal/"}


@pytest.mark.parametrize("name", ["", ".", "..", "a\r\nb", "a?b", "a#b", ".hidden", "a.vcf\n"])
def test_only_plain_names_are_asked_for(name: str, server: DavServer, session: DavSession) -> None:
    server.books["personal"] = (MAILBOX, {"a.vcf": card()})
    with pytest.raises(NotFound):
        session.card("personal", name)
    assert all(method == "PROPFIND" for method, _, _ in server.requests)


def test_every_request_names_the_program(server: DavServer, session: DavSession) -> None:
    server.books["personal"] = (MAILBOX, {"a.vcf": card(), "b'.vcf": card()})
    [book] = session.books()
    list(session.cards(book))
    session.card("personal", "a.vcf")
    session.card("personal", "b'.vcf")
    with DavSession(session_settings(server), MAILBOX, PASSWORD, 5) as other:
        other.check()
    assert len(server.requests) == 5
    for _, _, headers in server.requests:
        assert headers["User-Agent"] == f"mailcow-mcp/{__version__}"
        assert headers["Accept-Encoding"] == "identity"
        assert headers["Host"].startswith("mail.example.org")
    methods = [(method, headers.get("Depth")) for method, _, headers in server.requests]
    assert methods == [
        ("PROPFIND", "1"),
        ("PROPFIND", "1"),
        ("GET", None),
        ("PROPFIND", "1"),
        ("PROPFIND", "0"),
    ]
    for method, _, headers in server.requests:
        if method == "PROPFIND":
            assert headers["Content-Type"] == "text/xml; charset=utf-8"


def test_kinds_and_order(server: DavServer, session: DavSession) -> None:
    server.books = {
        "alice_A_example_D_org_personal": ("alice@example.org", {}),
        "example.org": ("nobody", {}),
        "other.example": ("nobody", {}),  # another domain's list
        "my.book": (MAILBOX, {}),
        "personal": (MAILBOX, {}),
    }
    assert [(book.name, book.kind) for book in session.books()] == [
        ("my.book", "own"),
        ("personal", "own"),
        ("example.org", "domain"),
        ("alice_A_example_D_org_personal", "shared"),
    ]


def test_titles_and_owners(server: DavServer, session: DavSession) -> None:
    base = server.base
    server.answers[base] = (
        207,
        multistatus(
            response(base, name="Contacts"),
            response(f"{base}one/", name="Freunde & Familie"),
            response(f"{base}two/"),
        ),
    )
    books = session.books()
    assert [(book.name, book.title, book.kind) for book in books] == [
        ("one", "Freunde & Familie", "shared"),  # no owner
        ("two", "two", "shared"),
    ]
    assert "Freunde" not in repr(books) and "one" not in repr(books)


@pytest.mark.parametrize("mailbox", [f"o{char}neil@example.org" for char in "'#/?~"])
def test_mailbox_that_sogo_cannot_handle(mailbox: str, server: DavServer) -> None:
    with pytest.raises(ContactsUnavailable):
        DavSession(session_settings(server), mailbox, PASSWORD, 5)
    assert server.connections == 0


def test_what_cannot_be_used(server: DavServer) -> None:
    settings = session_settings(server)
    with pytest.raises(ContactsUnavailable):
        DavSession(replace(settings, gate=None), MAILBOX, PASSWORD, 5)
    with pytest.raises(InvalidInput):
        DavSession(settings, MAILBOX, "secret\udcff", 5)
    DavSession(settings, MAILBOX, PASSWORD, 5)
    assert server.connections == 0


@pytest.mark.parametrize(
    ("mailbox", "step"),
    [
        ("a+b@example.org", "a%2Bb@example.org"),
        ("a&b@example.org", "a%26b@example.org"),
        ("a$b@example.org", "a%24b@example.org"),
        ("a|b@example.org", "a%7Cb@example.org"),
    ],
)
def test_mailbox_in_the_path(
    mailbox: str, step: str, certificate: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    server = DavServer(certificate, mailbox)
    monkeypatch.setattr(client, "PORT", server.server_address[1])
    server.books = {"personal": (mailbox, {"a.vcf": card()})}
    try:
        with DavSession(session_settings(server), mailbox, PASSWORD, 5) as session:
            [book] = session.books()
            assert book.kind == "own"
            assert names(session.cards(book)) == ["a.vcf"]
    finally:
        server.close()
    assert server.requests[0][1] == f"/SOGo/dav/{step}/Contacts/"


def test_cards_that_are_left_out_or_unreadable(server: DavServer, session: DavSession) -> None:
    path = f"{server.base}personal/"
    server.answers[path] = (
        207,
        multistatus(
            response(path, name="personal"),
            response(f"{path}list", card="BEGIN:VLIST\r\nEND:VLIST"),
            response(f"{path}junk", card="junk"),
            response(f"{path}none", status="404 Not Found", card=card()),
            response(f"{path}good", card=card("Good")),
        ),
    )
    found = list(session.cards("personal"))
    assert [(each.name, each.card is None, each.too_large) for each in found] == [
        ("junk", True, False),
        ("none", True, False),
        ("good", False, False),
    ]
    assert "Good" not in repr(found) and "good" not in repr(found)
    # asked for by a name that is not plain, so the book is read
    for name in ("gone'", "list'"):
        with pytest.raises(NotFound):
            session.card("personal", name)


def test_characters_that_xml_does_not_allow(server: DavServer, session: DavSession) -> None:
    """SOGo puts them into its answer, raw or as a reference. No card may hide another."""
    path = f"{server.base}personal/"
    notes = {
        "good": "Grüße ]]> <b> & €",
        "control": "a\x01\x0b\x1fb",
        "noncharacter": "a\ufffe\uffffb",
        "references": "aREFb",
        "emoji": "aPAIRb",
        "last": "too",
    }
    body = multistatus(
        *(response(path + name, card=card(name, f"NOTE:{note}")) for name, note in notes.items())
    )
    # as SOGo writes them
    body = body.replace(b"REF", b"&#1;&#xB;&#65534;&#xFFFF;&#56832;&#55357;")
    body = body.replace(b"PAIR", b"&#55357;&#56832;")
    server.answers[path] = (207, body)
    found = {each.name: each.card.note for each in session.cards("personal") if each.card}
    assert found == {
        "good": "Grüße ]]> <b> & €",
        "control": "ab",
        "noncharacter": "ab",
        "references": "ab",
        "emoji": "a\U0001f600b",
        "last": "too",
    }


def test_href_is_split_before_it_is_decoded(server: DavServer, session: DavSession) -> None:
    """ "%2F" is a part of a name, not a step of a path."""
    path = f"{server.base}personal/"
    server.answers[path] = (207, multistatus(response(f"{path}x%2Fy", card=card())))
    assert [(each.name, each.card is None) for each in session.cards("personal")] == [
        ("x/y", False)
    ]


@pytest.mark.parametrize("text", ["junk", "BEGIN:VLIST\r\nEND:VLIST"])
def test_plain_name_that_is_no_card(text: str, server: DavServer, session: DavSession) -> None:
    server.books["personal"] = (MAILBOX, {"a": text, "a'": text})
    for name in ("a", "a'"):
        with pytest.raises(NotFound):
            session.card("personal", name)


# The rows of the table of requests

Use = Callable[[DavSession], object]
REQUESTS: dict[str, tuple[str, Use]] = {
    "check": ("", lambda session: session.check()),
    "books": ("", lambda session: session.books()),
    "cards": ("personal/", lambda session: list(session.cards("personal"))),
    "card": ("personal/a.vcf", lambda session: session.card("personal", "a.vcf")),
    "unusual card": ("personal/", lambda session: session.card("personal", "a'")),
}


def outcome(session: DavSession, request: str) -> BaseException:
    with pytest.raises(Exception) as caught:
        REQUESTS[request][1](session)
    error = caught.value
    text = "".join(traceback.format_exception(error)) + repr(error) + repr(session)
    login = base64.b64encode(f"{MAILBOX}:{PASSWORD}".encode()).decode()
    assert PASSWORD not in text and login not in text
    return error


@pytest.mark.parametrize("request_", REQUESTS)
def test_password_refused(request_: str, server: DavServer, session: DavSession) -> None:
    server.password = "another one"
    assert isinstance(outcome(session, request_), ContactsNotAllowed)


@pytest.mark.parametrize("request_", REQUESTS)
def test_wrong_certificate(request_: str, server: DavServer) -> None:
    settings = replace(session_settings(server), mail_hostname="other.example.org")
    with DavSession(settings, MAILBOX, PASSWORD, 5) as session:
        assert isinstance(outcome(session, request_), CertificateInvalid)
    assert server.requests == []


@pytest.mark.parametrize("request_", REQUESTS)
def test_no_answer(request_: str, server: DavServer, session: DavSession) -> None:
    def hang_up(handler: BaseHTTPRequestHandler) -> None:
        handler.close_connection = True

    server.answers[server.base + REQUESTS[request_][0]] = hang_up
    error = outcome(session, request_)
    if request_ == "cards":
        assert isinstance(error, Incomplete) and error.reason == "failed"
    else:
        assert type(error) is TemporaryFailure


@pytest.mark.parametrize("request_", REQUESTS)
def test_nobody_listens(request_: str, server: DavServer, monkeypatch: pytest.MonkeyPatch) -> None:
    with socket.create_server(("127.0.0.1", 0)) as closed:
        port = closed.getsockname()[1]
    monkeypatch.setattr(client, "PORT", port)
    with DavSession(session_settings(server), MAILBOX, PASSWORD, 5) as session:
        error = outcome(session, request_)
    assert isinstance(error, Incomplete if request_ == "cards" else TemporaryFailure)


@pytest.mark.parametrize(
    ("request_", "status"),
    [
        (request_, status)
        for request_ in REQUESTS
        for status in (200, 207, 404, 500, 503)
        if status != (200 if request_ == "card" else 207)  # that is the good one
    ],
)
def test_status(request_: str, status: int, server: DavServer, session: DavSession) -> None:
    server.answers[server.base + REQUESTS[request_][0]] = (status, b"<html>no</html>")
    error = outcome(session, request_)
    if request_ == "cards":
        assert isinstance(error, Incomplete) and error.reason == "failed"
    elif status == 404 and request_ in ("check", "books"):
        assert type(error) is ContactsUnavailable
    elif status == 404:
        assert type(error) is NotFound
        assert error.user_message == (
            "The contact does not exist (any more), or it cannot be read here. Search again."
        )
    else:
        assert type(error) is TemporaryFailure
    server.answers.clear()
    session.check()  # the next request works


@pytest.mark.parametrize("status", [301, 302, 307, 308])
@pytest.mark.parametrize("request_", REQUESTS)
def test_no_redirect(request_: str, status: int, server: DavServer, session: DavSession) -> None:
    location = ("Location", f"{server.base}elsewhere/")
    server.answers[server.base + REQUESTS[request_][0]] = raw(status, b"", location)
    error = outcome(session, request_)
    assert isinstance(error, Incomplete if request_ == "cards" else TemporaryFailure)
    assert len(server.requests) == 1


@pytest.mark.parametrize("request_", ["books", "cards", "unusual card"])
def test_answer_that_is_not_xml(request_: str, server: DavServer, session: DavSession) -> None:
    server.answers[server.base + REQUESTS[request_][0]] = (207, b"<html>")
    error = outcome(session, request_)
    assert isinstance(error, Incomplete if request_ == "cards" else TemporaryFailure)


def test_one_connection(server: DavServer, session: DavSession) -> None:
    server.books["personal"] = (MAILBOX, {"a": card(), "b": card(), "a'": card()})
    session.check()
    [book] = session.books()
    list(session.cards(book))
    session.card("personal", "a")
    session.card("personal", "a'")
    assert server.connections == 1


@pytest.mark.parametrize("keep", [True, False])
def test_after_an_answer_that_was_not_read(
    keep: bool, server: DavServer, session: DavSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(client, "_PIECE", 500)
    server.books["personal"] = (MAILBOX, {str(n): card() for n in range(20)})
    found = session.cards("personal")
    next(found)
    if not keep:
        del found
    assert len(session.books()) == 1
    assert server.connections == 2
    if keep:
        with pytest.raises(Incomplete) as caught:
            list(found)
        assert caught.value.reason == "failed"
        session.check()
        assert server.connections == 2


def test_paths_as_a_server_may_write_them(server: DavServer, session: DavSession) -> None:
    host = "https://mail.example.org/SOGo/d%61v/user%40example.org"
    path = f"{server.base}personal/"
    server.answers[path] = (
        207,
        multistatus(
            response(f"{host}/Contacts/personal/", name="personal"),
            response(f"{host}/Contacts/person%61l/%61.vcf", card=card()),
            response(f"\n  {path}b.vcf \n ", card=card()),
            response("/SOGo/dav/bob@example.org/Contacts/personal/c", card=card()),
            response(f"{server.base}other/d", card=card()),
            response(f"{path}e/f", card=card()),
            response(f"{path}%ff", card=card()),
        ),
    )
    found = list(session.cards("personal"))
    assert [each.name for each in found] == ["a.vcf", "b.vcf", "", "", "", ""]
    assert [each.card is None for each in found] == [False, False, True, True, True, True]


def test_foreign_path_among_the_books(server: DavServer, session: DavSession) -> None:
    host = "https://mail.example.org/SOGo/dav/user%40example.org"
    server.answers[server.base] = (
        207,
        multistatus(
            response(f"{host}/Contacts/", name="Contacts"),
            response(f"{host}/Contacts/person%61l/"),
            response("/SOGo/dav/bob@example.org/Contacts/secret/"),
        ),
    )
    books = session.books()
    assert [book.name for book in books] == ["personal", ""]
    with pytest.raises(Incomplete):
        list(session.cards(books[1]))
    assert len(server.requests) == 1


def test_no_books_at_all(server: DavServer, session: DavSession) -> None:
    with pytest.raises(TemporaryFailure):
        session.books()


@pytest.mark.parametrize(("limit", "value"), [("MAX_BOOK", 3000), ("MAX_CARDS", 7)])
def test_book_that_is_too_large(
    limit: str, value: int, server: DavServer, session: DavSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(client, limit, value)
    monkeypatch.setattr(client, "_PIECE", 500)
    server.books["personal"] = (MAILBOX, {str(n): card() for n in range(20)})
    found: list[Found] = []
    with pytest.raises(Incomplete) as caught:
        for each in session.cards("personal"):
            found.append(each)
    assert caught.value.reason == "too_large"
    assert 0 < len(found) < 20
    if limit == "MAX_CARDS":
        assert len(found) == 7
    monkeypatch.undo()
    monkeypatch.setattr(client, "PORT", server.server_address[1])
    session.check()


@pytest.mark.parametrize("cut", [False, True])
def test_chunked_answer(cut: bool, server: DavServer, session: DavSession) -> None:
    path = f"{server.base}personal/"
    body = multistatus(*[response(f"{path}{n}", card=card()) for n in range(10)])
    server.answers[path] = chunked(body, cut=cut)
    found: list[Found] = []
    try:
        for each in session.cards("personal"):
            found.append(each)
    except Incomplete as error:
        assert cut and error.reason == "failed" and 0 < len(found) < 10
    else:
        assert not cut and len(found) == 10
        session.check()
        assert server.connections == 1


def test_card_that_is_too_large(server: DavServer, session: DavSession) -> None:
    big = card("Big", "NOTE:" + "x" * 1_200_000)
    server.books["personal"] = (MAILBOX, {"a": big, "a'": big, "b": card()})
    found = list(session.cards("personal"))
    assert [(each.name, each.too_large, each.card is None) for each in found] == [
        ("a", True, True),
        ("a'", True, True),
        ("b", False, False),
    ]
    for name in ("a", "a'"):
        with pytest.raises(TooLarge):
            session.card("personal", name)
    assert session.card("personal", "b").name == "Anna Weber"


@pytest.mark.parametrize("how", ["cut", "silence", "slow"])
def test_part_of_a_book(how: str, server: DavServer) -> None:
    """What has arrived is used, and nobody takes it for everything."""
    path = f"{server.base}personal/"
    body = multistatus(*[response(f"{path}{n}.vcf", card=card()) for n in range(10)])

    def answer(handler: BaseHTTPRequestHandler) -> None:
        handler.send_response(207)
        handler.send_header("Content-Length", str(len(body)))
        handler.end_headers()
        if how == "slow":
            for at in range(0, len(body), 40):
                handler.wfile.write(body[at : at + 40])
                time.sleep(0.05)
            return
        handler.wfile.write(body[:1500])
        handler.wfile.flush()
        if how == "cut":
            handler.connection.shutdown(socket.SHUT_RDWR)
        else:
            time.sleep(3)

    server.answers[path] = answer
    found = []
    started = time.monotonic()
    session = DavSession(session_settings(server), MAILBOX, PASSWORD, 1.5)
    with session, pytest.raises(Incomplete) as caught:
        for each in session.cards("personal"):
            found.append(each)
    assert caught.value.reason == ("failed" if how == "cut" else "time")
    assert found and time.monotonic() - started < 2.5


def trickle(start: bytes, rest: bytes) -> Callable[..., None]:
    """Send one byte after the other, each of them well within any timeout."""

    def answer(handler: BaseHTTPRequestHandler) -> None:
        handler.close_connection = True
        with suppress(OSError):
            handler.wfile.write(start)
            for byte in rest:
                handler.wfile.write(bytes([byte]))
                time.sleep(0.1)

    return answer


@pytest.mark.parametrize(
    "answer",
    [
        trickle(b"HTTP/1.1 207 Multi-Status\r\n", b"X-Slow: " + b"x" * 100),
        trickle(b"HTTP/1.1 207 Multi-Status\r\nTransfer-Encoding: chunked\r\n\r\n", b"0" * 100),
    ],
    ids=["headers", "size of a chunk"],
)
def test_one_deadline_for_every_read(answer: Callable[..., None], server: DavServer) -> None:
    server.answers[server.base] = answer
    started = time.monotonic()
    session = DavSession(session_settings(server), MAILBOX, PASSWORD, 1)
    with session, pytest.raises(TemporaryFailure):
        session.check()
    assert time.monotonic() - started < 2


def test_one_deadline_for_all_requests(server: DavServer) -> None:
    server.books["personal"] = (MAILBOX, {})
    with DavSession(session_settings(server), MAILBOX, PASSWORD, 0.5) as session:
        session.check()
        time.sleep(0.6)
        with pytest.raises(Incomplete) as caught:
            list(session.cards("personal"))
        assert caught.value.reason == "time"
        with pytest.raises(TemporaryFailure):
            session.books()
    assert len(server.requests) == 1 and server.connections == 1


@pytest.mark.parametrize("how", ["no answer", "half an answer", "until the connection closes"])
def test_interrupt(how: str, server: DavServer) -> None:
    path = f"{server.base}personal/"
    body = multistatus(*[response(f"{path}{n}", card=card()) for n in range(10)])
    arrived, over = threading.Event(), threading.Event()

    def answer(handler: BaseHTTPRequestHandler) -> None:
        if how != "no answer":
            handler.send_response(207)
            if how == "half an answer":
                handler.send_header("Content-Length", str(len(body)))
            else:  # http.client forgets the socket of such an answer
                handler.send_header("Connection", "close")
            handler.end_headers()
            handler.wfile.write(body[:1500])
        arrived.set()
        over.wait(10)

    server.answers[path] = answer
    with DavSession(session_settings(server), MAILBOX, PASSWORD, 10) as session:

        def cut() -> None:
            arrived.wait(5)
            time.sleep(0.1)
            session.interrupt()

        thread = threading.Thread(target=cut)
        thread.start()
        started = time.monotonic()
        with pytest.raises(Incomplete):
            list(session.cards("personal"))
        assert time.monotonic() - started < 1.0
        thread.join()
        over.set()
        with pytest.raises(TemporaryFailure):
            session.check()
        with pytest.raises(Incomplete):
            list(session.cards("personal"))
    assert server.connections == 1


def test_many_cards(server: DavServer) -> None:
    server.books["personal"] = (MAILBOX, {f"{n}.vcf": card() for n in range(20_000)})
    path = f"{server.base}personal/"
    server.answers[path] = server.answer("PROPFIND", path, "1")  # made before the time runs
    started = time.monotonic()
    with DavSession(session_settings(server), MAILBOX, PASSWORD, 30) as session:
        assert sum(each.card is not None for each in session.cards("personal")) == 20_000
    assert time.monotonic() - started < 15


def test_book_as_object(server: DavServer, session: DavSession) -> None:
    server.books["personal"] = (MAILBOX, {"a": card()})
    book: Any = Book("personal", "Personal", "own")
    assert names(session.cards(book)) == ["a"]


# "#" and "?" would cut a step, and urlsplit drops tab and line breaks
BROKEN = ["#x", "?x", "\t", "\n", "\r", "a\tb"]


@pytest.mark.parametrize("extra", BROKEN)
@pytest.mark.parametrize("step", ["", "a.vcf"])
def test_href_of_a_card_that_would_be_cut(
    step: str, extra: str, server: DavServer, session: DavSession
) -> None:
    """Not skipped, and not taken for the card with the shorter name."""
    path = f"{server.base}personal/"
    # whitespace at the ends of an href is stripped, so something follows it
    href = f"{path}{step}{extra}" + ("" if extra.strip() == extra else "b")
    server.answers[path] = (
        207,
        multistatus(response(path), response(href, card=card()), response(f"{path}z", card=card())),
    )
    found = list(session.cards("personal"))
    assert [(each.name, each.card is None) for each in found] == [("", True), ("z", False)]


@pytest.mark.parametrize("extra", ["#x", "?x", "a\tb", "a\nb"])
def test_href_of_a_book_that_would_be_cut(
    extra: str, server: DavServer, session: DavSession
) -> None:
    base = server.base
    server.answers[base] = (
        207,
        multistatus(response(base), response(f"{base}{extra}"), response(f"{base}personal/")),
    )
    books = session.books()
    assert sorted(book.name for book in books) == ["", "personal"]
    with pytest.raises(Incomplete):
        list(session.cards(next(book for book in books if not book.name)))
    assert len(server.requests) == 1


def test_book_name_that_cannot_be_encoded(server: DavServer, session: DavSession) -> None:
    name = "secret\udcff"
    for book in (name, Book(name, "title", "own")):
        with pytest.raises(Incomplete) as incomplete:
            list(session.cards(book))
        assert incomplete.value.reason == "failed"
        assert "secret" not in "".join(traceback.format_exception(incomplete.value))
    for card_name in ("a.vcf", "a'"):
        with pytest.raises(NotFound) as caught:
            session.card(name, card_name)
        assert "secret" not in "".join(traceback.format_exception(caught.value))
    assert server.requests == [] and server.connections == 0


def test_percent_in_a_mailbox_is_encoded(
    certificate: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    mailbox = "a%27b@example.org"
    server = DavServer(certificate, mailbox)
    monkeypatch.setattr(client, "PORT", server.server_address[1])
    server.books = {"personal": (mailbox, {"a": card(), "a'": card()})}
    try:
        with DavSession(session_settings(server), mailbox, PASSWORD, 5) as session:
            session.check()
            [book] = session.books()
            list(session.cards(book))
            session.card("personal", "a")
            session.card("personal", "a'")
    finally:
        server.close()
    assert len(server.requests) == 5
    for _, path, _ in server.requests:
        assert path.startswith("/SOGo/dav/a%2527b@example.org/Contacts/")


NEW = b"BEGIN:VCARD\r\nVERSION:3.0\r\nUID:x\r\nFN:A\r\nEND:VCARD\r\n"


def personal(server: DavServer, **cards: str) -> str:
    """Give the fake an own book, and return its path."""
    server.books["personal"] = (MAILBOX, {f"{name}.vcf": text for name, text in cards.items()})
    return f"{server.base}personal/"


def writes_sent(server: DavServer) -> list[str]:
    return [method for method, _, _ in server.requests if method in ("PUT", "DELETE")]


def test_create_puts_with_if_none_match(server: DavServer, session: DavSession) -> None:
    path = personal(server)
    session.writable("personal")
    session.create("personal", "new.vcf", NEW)
    method, asked, headers = server.requests[-1]
    assert (method, asked) == ("PUT", f"{path}new.vcf")
    assert headers["If-None-Match"] == "*"
    assert headers["If-Match"] is None
    assert headers["Content-Type"] == "text/vcard; charset=utf-8"
    assert server.books["personal"][1]["new.vcf"] == NEW.decode()


def test_create_never_overwrites(server: DavServer, session: DavSession) -> None:
    personal(server, c=card())
    session.writable("personal")
    with pytest.raises(Conflict):
        session.create("personal", "c.vcf", NEW)
    assert server.books["personal"][1]["c.vcf"] == card()


def test_replace_sends_if_match_and_conflicts_on_a_change(
    server: DavServer, session: DavSession
) -> None:
    personal(server, c=card())
    session.writable("personal")
    data, etag = session.read_for_edit("personal", "c.vcf")
    assert data == card().encode()
    session.replace("personal", "c.vcf", NEW, etag)
    method, _, headers = server.requests[-1]
    assert (method, headers["If-Match"], headers["If-None-Match"]) == ("PUT", etag, None)
    assert server.books["personal"][1]["c.vcf"] == NEW.decode()
    with pytest.raises(Conflict):  # the ETag is the old one now
        session.replace("personal", "c.vcf", card().encode(), etag)
    assert server.books["personal"][1]["c.vcf"] == NEW.decode()


def test_remove_sends_if_match(server: DavServer, session: DavSession) -> None:
    personal(server, c=card())
    session.writable("personal")
    _, etag = session.read_for_edit("personal", "c.vcf")
    with pytest.raises(Conflict):
        session.remove("personal", "c.vcf", '"stale"')
    assert "c.vcf" in server.books["personal"][1]
    assert session.remove("personal", "c.vcf", etag) is True
    method, _, headers = server.requests[-1]
    assert (method, headers["If-Match"]) == ("DELETE", etag)
    assert server.books["personal"][1] == {}
    assert session.remove("personal", "c.vcf", etag) is False  # already gone


def every_write(session: DavSession) -> list[Callable[[], object]]:
    return [
        lambda: session.create("personal", "c.vcf", NEW),
        lambda: session.replace("personal", "c.vcf", NEW, '"1"'),
        lambda: session.remove("personal", "c.vcf", '"1"'),
    ]


@pytest.mark.parametrize(
    ("status", "error"),
    [
        (403, WriteRejected),
        (412, Conflict),
        (409, TemporaryFailure),
        (302, TemporaryFailure),
        (500, Uncertain),
        (502, Uncertain),
        (504, Uncertain),
    ],
)
def test_a_refused_write(
    status: int, error: type[MailError], server: DavServer, session: DavSession
) -> None:
    server.answers[f"{personal(server)}c.vcf"] = (status, b"")
    session.writable("personal")
    for write in every_write(session):
        with pytest.raises(error) as caught:
            write()
        assert type(caught.value) is error
    assert writes_sent(server) == ["PUT", "PUT", "DELETE"]  # once each, no redirect followed


def test_a_write_without_an_answer_is_uncertain(server: DavServer, session: DavSession) -> None:
    def lost(handler: BaseHTTPRequestHandler) -> None:
        handler.close_connection = True

    server.answers[f"{personal(server)}c.vcf"] = lost
    session.writable("personal")
    for write in every_write(session):
        with pytest.raises(Uncertain) as caught:
            write()
        assert "contact" in caught.value.user_message
        assert caught.value.__context__ is None
    assert writes_sent(server) == ["PUT", "PUT", "DELETE"]


@pytest.mark.parametrize("failure", [TemporaryFailure(), OSError(), TimeoutError()])
def test_a_write_that_was_never_sent_is_not_uncertain(
    failure: Exception,
    server: DavServer,
    session: DavSession,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def unreachable(*_: object) -> socket.socket:
        raise failure

    personal(server, c=card())
    session.writable("personal")
    monkeypatch.setattr(client, "connect", unreachable)
    for write in every_write(session):
        with pytest.raises(TemporaryFailure) as caught:
            write()
        assert type(caught.value) is TemporaryFailure
    assert writes_sent(server) == []


@pytest.mark.parametrize("book", ["team", MAILBOX.partition("@")[2], "personal"])
def test_a_book_that_was_not_approved_is_not_written(
    book: str, server: DavServer, session: DavSession
) -> None:
    personal(server, c=card())
    server.books["team"] = ("other@example.org", {"c.vcf": card()})
    server.books[MAILBOX.partition("@")[2]] = (MAILBOX, {"c.vcf": card()})
    if book != "personal":  # an own book that nobody asked about is refused, too
        with pytest.raises(NotWritable):
            session.writable(book)
        session.writable("personal")  # approves this one only
    writes: list[Callable[[], object]] = [
        lambda: session.create(book, "c.vcf", NEW),
        lambda: session.replace(book, "c.vcf", NEW, '"1"'),
        lambda: session.remove(book, "c.vcf", '"1"'),
    ]
    for write in writes:
        with pytest.raises(NotWritable) as caught:
            write()
        assert caught.value.user_message == NotWritable.default
    assert writes_sent(server) == []


def test_the_new_errors_speak_of_contacts() -> None:
    assert NotWritable().user_message == "Only your own address books can be written here."
    for kind in (Conflict, WriteRejected, NotWritable):
        assert kind.default not in (MailError.default, InvalidInput.default)
    assert "contact" in Conflict().user_message
    assert "contact" in WriteRejected().user_message
    assert "contact" in AddressChangeForbidden().user_message


def test_nothing_is_read_for_editing_without_an_etag(
    server: DavServer, session: DavSession
) -> None:
    server.answers[f"{personal(server)}c.vcf"] = raw(200, NEW)
    with pytest.raises(Conflict):
        session.read_for_edit("personal", "c.vcf")


def test_reading_for_editing_can_fail(
    server: DavServer, session: DavSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = personal(server, c=card())
    with pytest.raises(NotFound):
        session.read_for_edit("personal", "gone.vcf")
    server.answers[f"{path}broken.vcf"] = (500, b"")
    with pytest.raises(TemporaryFailure):
        session.read_for_edit("personal", "broken.vcf")

    monkeypatch.setattr(client, "MAX_CARD", 10)
    with pytest.raises(TooLarge) as caught:
        session.read_for_edit("personal", "c.vcf")
    assert caught.value.__context__ is None
    monkeypatch.setattr(client, "MAX_CARD", client.xml.MAX_VALUE)

    def cut(handler: BaseHTTPRequestHandler) -> None:
        raw(200, b"BEGIN", ("Content-Length", "99"), ("ETag", '"1"'))(handler)
        handler.close_connection = True

    server.answers[f"{path}cut.vcf"] = cut
    with pytest.raises(TemporaryFailure):
        session.read_for_edit("personal", "cut.vcf")


def test_only_own_books_are_writable(server: DavServer, session: DavSession) -> None:
    domain = MAILBOX.partition("@")[2]
    server.books = {
        "personal": (MAILBOX, {}),
        domain: (MAILBOX, {}),  # named like the domain's list: the read side takes it for that
        "team": ("other@example.org", {}),
        "other.example": ("other@other.example", {}),
    }
    assert session.writable("personal").kind == "own"
    for book in (domain, "team", "other.example", "gone", "", "Personal", "personal/"):
        with pytest.raises(NotWritable):
            session.writable(book)
    assert {method for method, _, _ in server.requests} == {"PROPFIND"}


@pytest.mark.parametrize(
    "name", ["", ".", "..", "a b", "a'b", 'a"b', "a\r\nb", "a/b", "%27", "ü.vcf"]
)
def test_an_unusual_card_name_is_never_written(
    name: str, server: DavServer, session: DavSession
) -> None:
    personal(server)
    session.writable("personal")
    writes: list[Callable[[], object]] = [
        lambda: session.read_for_edit("personal", name),
        lambda: session.create("personal", name, NEW),
        lambda: session.replace("personal", name, NEW, '"1"'),
        lambda: session.remove("personal", name, '"1"'),
    ]
    for write in writes:
        with pytest.raises(NotWritable) as caught:
            write()
        assert caught.value.user_message == (
            "This contact cannot be changed here; change it in SOGo."
        )
    assert [method for method, _, _ in server.requests] == ["PROPFIND"]


@pytest.mark.parametrize("book", ["", "..", "per'sonal", "a/b", "a\nb", "\udcff"])
def test_an_unusual_book_name_is_never_written(
    book: str, server: DavServer, session: DavSession
) -> None:
    writes: list[Callable[[], object]] = [
        lambda: session.read_for_edit(book, "c.vcf"),
        lambda: session.create(book, "c.vcf", NEW),
        lambda: session.replace(book, "c.vcf", NEW, '"1"'),
        lambda: session.remove(book, "c.vcf", '"1"'),
    ]
    for write in writes:
        with pytest.raises(NotWritable) as caught:
            write()
        assert caught.value.user_message == NotWritable.default
    assert server.requests == []


def test_reading_never_writes(server: DavServer, session: DavSession) -> None:
    personal(server, c=card())
    server.books["personal"][1]["d'.vcf"] = card()
    session.check()
    [book] = session.books()
    list(session.cards(book))
    session.card("personal", "c.vcf")
    session.card("personal", "d'.vcf")
    assert {method for method, _, _ in server.requests} == {"PROPFIND", "GET"}
