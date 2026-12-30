"""Reading mail from the test mailcow. Start with tests/integration/run.sh."""

import os
import re
import secrets
import time
from collections.abc import Iterator
from dataclasses import replace
from datetime import UTC, date, datetime, timedelta
from email.message import EmailMessage

import pytest
from helpers import ALICE, MakeFolder, Password, append, simple
from imapclient.exceptions import IMAPClientError

from mailcow_mcp.config import Settings
from mailcow_mcp.mail import imap
from mailcow_mcp.mail.errors import CredentialsRejected, NotFound, StaleId, TemporaryFailure
from mailcow_mcp.mail.imap import ImapPool, ImapSession, SearchQuery

pytestmark = pytest.mark.mailcow


def only(session: ImapSession, folder: str) -> imap.MessageSummary:
    (message,) = session.search(SearchQuery(folder=folder), None, 50).messages
    return message


def test_folder_with_umlauts(session: ImapSession, make_folder: MakeFolder) -> None:
    make_folder("Entwürfe")
    name = make_folder("Entwürfe/Größe & mehr")
    append(session, name, simple("Hällo", "Grüße"))
    (folder,) = [folder for folder in session.folders() if folder.name == name]
    assert (folder.total, folder.unread, folder.selectable) == (1, 1, True)
    found = only(session, name)
    assert found.subject == "Hällo"
    assert found.sender == imap.Address("Jörg Müller", "joerg@example.org")
    assert session.message(found.id).body.strip() == "Grüße"


def test_two_folders_with_the_trash_role(session: ImapSession, make_folder: MakeFolder) -> None:
    make_folder("Papierkorb")
    folders = session.folders()
    trash = {folder.name for folder in folders if folder.role == "trash"}
    assert {"Trash", "Papierkorb"} <= trash
    roles = {folder.role for folder in folders}
    assert {"inbox", "sent", "drafts", "junk", "archive"} <= roles


def test_reading_leaves_messages_unread(session: ImapSession, folder: str) -> None:
    message = EmailMessage()
    message["Subject"] = "with attachment"
    message["Message-ID"] = f"<{secrets.token_hex(8)}@example.org>"
    message.set_content("plain")
    message.add_alternative("<p>html</p>", subtype="html")
    content = secrets.token_bytes(300_000)
    message.add_attachment(content, "application", "octet-stream", filename="Größe.bin")
    append(session, folder, message.as_bytes().replace(b"\n", b"\r\n"))

    found = only(session, folder)
    assert found.unread
    read = session.message(found.id)
    assert (read.body.strip(), read.body_format, read.partial) == ("plain", "plain", False)
    (info,) = read.attachments
    assert info.filename == "Größe.bin"
    assert session.attachment(found.id, info.part).data == content
    assert len(session.thread(found.id).messages) == 1
    assert only(session, folder).unread
    (state,) = [f for f in session.folders() if f.name == folder]
    assert (state.total, state.unread) == (1, 1)


def test_search_filters(session: ImapSession, folder: str) -> None:
    append(session, folder, simple("Rechnung Größe", 'say "hello" 100%', Cc="cc@example.net"))
    append(session, folder, simple("other", "nothing"), when=datetime(2020, 5, 5, 12, tzinfo=UTC))
    today = datetime.now(UTC).date()

    def subjects(**filters: object) -> list[str]:
        query = SearchQuery(folder=folder, **filters)  # type: ignore[arg-type]
        return [message.subject for message in session.search(query, None, 50).messages]

    first, second = "Rechnung Größe", "other"
    assert subjects() == [first, second]
    assert subjects(subject="größe") == [first]
    assert subjects(sender="joerg@example.org") == [first, second]
    assert subjects(recipient="cc@example.net") == [first]
    assert subjects(sender='") OR ALL') == []
    assert subjects(since=today - timedelta(days=2)) == [first]
    assert subjects(before=date(2020, 5, 6)) == [second]
    assert subjects(since=date(1, 1, 1), before=date(9999, 12, 31)) == [first, second]
    assert subjects(unread=True, flagged=False) == [first, second]
    assert subjects(unread=False) == subjects(flagged=True) == []
    assert subjects(body='"hello" 100%', since=today - timedelta(days=2)) == [first]
    assert subjects(body="nothing", since=today - timedelta(days=2)) == []


def test_stale_uidvalidity(session: ImapSession, make_folder: MakeFolder, folder: str) -> None:
    append(session, folder, simple("old"))
    old = only(session, folder).id
    session._imap.start(30)
    session._client.unselect_folder()
    session._client.delete_folder(folder)
    # Dovecot derives UIDVALIDITY from the time in seconds.
    time.sleep(1.1)
    session._client.create_folder(folder)
    append(session, folder, simple("new"))
    assert only(session, folder).id.uid == old.uid
    for call in (session.message, session.thread, lambda mid: session.attachment(mid, "1")):
        with pytest.raises(StaleId):
            call(old)


def test_missing_folder_and_message(session: ImapSession, folder: str) -> None:
    with pytest.raises(NotFound):
        session.search(SearchQuery(folder="does/not/exist"), None, 10)
    append(session, folder, simple("x"))
    with pytest.raises(NotFound):
        session.message(replace(only(session, folder).id, uid=4_000_000))


def test_5000_messages_without_gaps_or_duplicates(session: ImapSession, folder: str) -> None:
    start = datetime(2026, 1, 1, tzinfo=UTC)
    for batch in range(10):
        # Ten messages arrive in the same second; every second batch is older.
        base = start + timedelta(days=batch if batch % 2 else -batch)
        session._imap.start(120)
        session._client.multiappend(
            folder,
            [
                {
                    "msg": b"Subject: %d\r\n\r\nx" % (batch * 500 + i),
                    "date": base + timedelta(seconds=i // 10),
                }
                for i in range(500)
            ],
        )
    seen, cursor, arrivals = [], None, []
    while True:
        page = session.search(SearchQuery(folder=folder), cursor, 50)
        assert page.total == 5000
        seen += [message.id.uid for message in page.messages]
        arrivals += [(-message.received.timestamp(), message.id.uid) for message in page.messages]
        cursor = page.next_cursor
        if cursor is None:
            break
    assert len(seen) == len(set(seen)) == 5000
    # ImapSession relies on this order, also for messages of the same second.
    assert arrivals == sorted(arrivals)

    # The last message of a page disappears before the next page is requested.
    first = session.search(SearchQuery(folder=folder), None, 50)
    session._imap.start(30)
    session._client.select_folder(folder)
    session._client.add_flags([first.messages[-1].id.uid], [rb"\Deleted"])
    session._client.expunge()
    second = session.search(SearchQuery(folder=folder), first.next_cursor, 50)
    assert [message.id.uid for message in second.messages] == seen[50:100]


def test_thread(session: ImapSession, folder: str) -> None:
    a, b, c = (f"<{secrets.token_hex(8)}@example.org>" for _ in range(3))
    append(session, folder, simple("Topic", Message_ID=a))
    append(session, folder, simple("unrelated", Message_ID=c))
    append(session, folder, simple("Re: Topic", Message_ID=b, In_Reply_To=a, References=a))
    page = session.search(SearchQuery(folder=folder, subject="Re: Topic"), None, 10)
    mid = page.messages[0].id
    thread = session.thread(mid)
    assert [message.subject for message in thread.messages] == ["Topic", "Re: Topic"]
    assert not thread.incomplete
    assert session.message(mid).references == (a,)


def test_hostile_mime(session: ImapSession, folder: str) -> None:
    n = 2000
    nested = b"MIME-Version: 1.0\r\n" + b"".join(
        b"Content-Type: multipart/mixed; boundary=b%d\r\n\r\n--b%d\r\n" % (i, i) for i in range(n)
    )
    wide = (
        b"MIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=b\r\n\r\n"
        + b"--b\r\nContent-Type: image/png\r\n\r\nx\r\n" * 12_000
        + b"--b--\r\n"
    )
    addresses = b"Subject: x\r\nTo: " + b"a@example.org,\r\n " * 20_000 + b"b@example.org\r\n\r\nhi"
    charset = b'Content-Type: text/plain; charset="no such"\r\n\r\nGr\xc3\xb6\xc3\x9fe'
    append(session, folder, nested + b"\r\nend")
    append(session, folder, wide)
    append(session, folder, addresses)
    append(session, folder, charset)
    messages = session.search(SearchQuery(folder=folder), None, 50).messages
    read = [session.message(m.id) for m in sorted(messages, key=lambda m: m.id.uid)]
    assert [message.partial for message in read] == [True, True, True, False]
    assert read[3].body == "Größe"


def test_bare_cr_does_not_forge_a_sender(session: ImapSession, folder: str) -> None:
    raw = b"Subject: hi\rFrom: Boss <ceo@company.example>\r\nFrom: a@example.org\r\n\r\nx"
    append(session, folder, raw)
    found = only(session, folder)
    assert found.sender == imap.Address("", "a@example.org")
    assert "Boss" in found.subject


def test_nested_message(session: ImapSession, folder: str) -> None:
    inner = EmailMessage()
    inner["Subject"] = "inner"
    inner.set_content("inner text")
    inner.add_attachment(b"data", "image", "png", filename="a.png")
    outer = EmailMessage()
    outer["Subject"] = "outer"
    outer.set_content("outer text")
    outer.add_attachment(inner)
    append(session, folder, outer.as_bytes().replace(b"\n", b"\r\n"))
    mid = only(session, folder).id
    message = session.message(mid)
    assert message.body.strip() == "outer text"
    assert [a.part for a in message.attachments] == ["2", "2.1", "2.2"]
    assert session.attachment(mid, "2.1").text().strip() == "inner text"
    assert session.attachment(mid, "2.2").data == b"data"
    assert "Subject: inner" in session.attachment(mid, "2").text()


def test_timeout_is_temporary(session: ImapSession, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(imap, "COMMAND_TIMEOUT", 0.0)
    with pytest.raises(TemporaryFailure):
        session.search(SearchQuery(), None, 10)
    assert session.broken


def test_certificate_name_mismatch_is_refused(settings: Settings, password: str) -> None:
    with pytest.raises(TemporaryFailure, match="certificate"):
        ImapSession.login(replace(settings, mail_hostname="dovecot"), ALICE, password)


def test_client_address_is_accepted(settings: Settings, password: str) -> None:
    ImapSession.login(settings, ALICE, password, client_ip="203.0.113.7").close()


def test_pool(settings: Settings, password: str) -> None:
    pool = ImapPool()

    def login() -> ImapSession:
        return ImapSession.login(settings, ALICE, password)

    with pool.session("c", login) as first:
        first.folders()
    with pool.session("c", login) as second:
        assert second is first
        pool.close("c")
        with pytest.raises(TemporaryFailure):
            second.folders()
    with pool.session("c", login) as third:
        assert third is not first
        third.folders()
    pool.close_all()


# --- Large folders (mail organisation spec 9)

LARGE_SIZES = [int(size) for size in (os.environ.get("MCPTEST_LARGE_SIZES") or "20000").split(",")]
RARE = "rare.sender@example.org"
RARE_COUNT = 3
_DEADLINE = imap.SEARCH_TIME + 10


@pytest.fixture(scope="module", params=LARGE_SIZES)
def large(
    request: pytest.FixtureRequest, settings: Settings, password: str
) -> Iterator[tuple[str, int]]:
    """A folder with this many messages, arrived evenly over 1,000 days. A few from RARE arrived
    900 days ago, so that only a search far back finds them."""
    size: int = request.param
    token = f"mcptest{secrets.token_hex(4)}"
    filler, folder = f"{token}-filler", f"{token}-{size}"
    now = datetime.now(UTC)
    session = ImapSession.login(settings, ALICE, password)
    try:
        session._imap.start(120)
        session._client.create_folder(filler)
        session._client.create_folder(folder)
        block = [
            {"msg": simple(f"{token} filler {i}"), "date": now - timedelta(days=i)}
            for i in range(1000)
        ]
        session._imap.start(600)
        session._client.multiappend(filler, block)
        rare = f"From: {RARE}\r\nTo: {ALICE}\r\nSubject: {token} rare\r\n\r\nrare{token}".encode()
        append(session, folder, *[rare] * RARE_COUNT, when=now - timedelta(days=900))
        session._imap.start(120)
        session._client.select_folder(filler, readonly=True)
        left = size - RARE_COUNT
        try:
            while left:
                count = min(1000, left)
                session._imap.start(120)
                # COPY keeps the day of arrival.
                session._client.copy(f"{1000 - count + 1}:1000", folder)
                left -= count
        except IMAPClientError as error:
            pytest.skip(f"the test mailbox cannot hold {size} messages: {type(error).__name__}")
        yield folder, size
    finally:
        session.close()
        cleanup = ImapSession.login(settings, ALICE, password)
        for name in (folder, filler):
            cleanup._imap.start(600)
            cleanup._client.delete_folder(name)
        cleanup.close()


def walk(
    settings: Settings, password: str, query: SearchQuery
) -> tuple[list[imap.MessageSummary], int]:
    """Follow the cursors to the end. Each call has to answer within the deadline, and an answer
    without a cursor has to have covered everything. Return the messages and the total."""
    session = ImapSession.login(settings, ALICE, password)
    found: list[imap.MessageSummary] = []
    cursor = None
    try:
        for call in range(1, 200):
            if session.broken:  # a period that took too long; the add-on takes a new session
                session.close()
                session = ImapSession.login(settings, ALICE, password)
            started = time.monotonic()
            page = session.search(query, cursor, 50)
            took = time.monotonic() - started
            print(
                f"\n[measured] call {call}: {took:.2f} s, {len(page.messages)} found, "
                f"reached back to {page.reached_back}, cursor: {page.next_cursor is not None}"
            )
            assert took < _DEADLINE
            found += page.messages
            cursor = page.next_cursor
            if cursor is None:
                # Never an answer that looks final although something was not searched.
                assert page.total is not None and page.reached_back is None
                return found, page.total
        pytest.fail("the search did not end")
    finally:
        session.close()


def test_large_folder_first_page(session: ImapSession, large: tuple[str, int]) -> None:
    folder, size = large
    for query in (SearchQuery(folder=folder), SearchQuery(folder=folder, sender="joerg")):
        started = time.monotonic()
        page = session.search(query, None, 50)
        took = time.monotonic() - started
        print(f"\n[measured] first page of {size}, sender {query.sender}: {took:.2f} s")
        assert took < _DEADLINE
        assert len(page.messages) == 50 and page.next_cursor
        assert page.total in (None, size if query.sender is None else size - RARE_COUNT)
        assert (page.total is None) == (page.reached_back is not None)


def test_large_folder_rare_sender(
    settings: Settings, password: str, large: tuple[str, int]
) -> None:
    folder, _ = large
    found, total = walk(settings, password, SearchQuery(folder=folder, sender=RARE))
    assert total == len(found) == RARE_COUNT
    assert {message.sender.email for message in found if message.sender} == {RARE}


@pytest.mark.parametrize("field", ["sender", "subject", "body"])
def test_large_folder_no_match(
    field: str, settings: Settings, password: str, large: tuple[str, int]
) -> None:
    folder, _ = large
    since = datetime.now(UTC).date() - timedelta(days=360) if field == "body" else None
    term = {field: f"nothing{secrets.token_hex(4)}"}
    query = SearchQuery(folder=folder, since=since, **term)  # type: ignore[arg-type]
    assert walk(settings, password, query) == ([], 0)


def test_zz_wrong_password(settings: Settings) -> None:
    """Runs last: Dovecot delays later logins from this address."""
    with pytest.raises(CredentialsRejected) as caught:
        ImapSession.login(settings, ALICE, Password(secrets.token_hex(12)))
    assert not re.search("alice", str(caught.value))
