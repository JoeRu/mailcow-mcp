"""Reading mail from the test mailcow. Start with tests/integration/run.sh."""

import re
import secrets
import time
from collections.abc import Callable, Iterator
from dataclasses import replace
from datetime import UTC, date, datetime, timedelta
from email.message import EmailMessage
from pathlib import Path

import pytest

from mailcow_mcp.config import Settings
from mailcow_mcp.mail import imap
from mailcow_mcp.mail.errors import CredentialsRejected, NotFound, StaleId, TemporaryFailure
from mailcow_mcp.mail.imap import ImapPool, ImapSession, SearchQuery

pytestmark = pytest.mark.mailcow

ALICE = "alice@mcptest.example"
RUN = Path("/run/mcptest")


class Password(str):
    """Does not show in pytest's output."""

    def __repr__(self) -> str:
        return "<password>"


@pytest.fixture(scope="session")
def password() -> str:
    for line in (RUN / "credentials.env").read_text().splitlines():
        name, _, value = line.partition("=")
        if name == "ALICE_NARROW":
            return Password(value.strip("'\""))
    pytest.fail("ALICE_NARROW is not in credentials.env")


@pytest.fixture(scope="session")
def settings() -> Settings:
    return Settings.from_env(
        {
            "MAILCOW_HOSTNAME": "mail.mcptest.example",
            "MCP_TLS_CA_FILE": str(RUN / "ca.pem"),
            "MCP_ATTACHMENT_MAX_MB": "1",
        }
    )


@pytest.fixture
def session(settings: Settings, password: str) -> Iterator[ImapSession]:
    session = ImapSession.login(settings, ALICE, password)
    yield session
    session.close()


type MakeFolder = Callable[[str], str]


@pytest.fixture
def make_folder(settings: Settings, password: str) -> Iterator[MakeFolder]:
    """Create folders and delete them afterwards."""
    session = ImapSession.login(settings, ALICE, password)
    session._imap.start(600)
    created = []

    def make(name: str) -> str:
        session._client.create_folder(name)
        created.append(name)
        return name

    yield make
    session._imap.start(600)
    for name in reversed(created):
        session._client.delete_folder(name)
    session.close()


@pytest.fixture
def folder(make_folder: MakeFolder) -> str:
    return make_folder(f"mcptest-{secrets.token_hex(4)}")


def append(
    session: ImapSession, folder: str, *messages: bytes, when: datetime | None = None
) -> None:
    session._imap.start(120)
    when = when or datetime.now(UTC)
    session._client.multiappend(folder, [{"msg": m, "date": when} for m in messages])


def simple(subject: str, body: str = "text", **headers: str) -> bytes:
    message = EmailMessage()
    message["From"] = "Jörg Müller <joerg@example.org>"
    message["To"] = ALICE
    message["Subject"] = subject
    for name, value in headers.items():
        message[name.replace("_", "-")] = value
    message.set_content(body)
    return message.as_bytes().replace(b"\n", b"\r\n")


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


def test_thread(session: ImapSession, folder: str, monkeypatch: pytest.MonkeyPatch) -> None:
    a, b, c = (f"<{secrets.token_hex(8)}@example.org>" for _ in range(3))
    append(session, folder, simple("Topic", Message_ID=a))
    append(session, folder, simple("unrelated", Message_ID=c))
    append(session, folder, simple("Re: Topic", Message_ID=b, In_Reply_To=a, References=a))
    page = session.search(SearchQuery(folder=folder, subject="Re: Topic"), None, 10)
    mid = page.messages[0].id
    for _ in range(2):
        thread = session.thread(mid)
        assert [message.subject for message in thread.messages] == ["Topic", "Re: Topic"]
        # Second round: as if the server did not offer THREAD.
        monkeypatch.setattr(session._client, "has_capability", lambda name: name == "LITERAL+")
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


def test_zz_wrong_password(settings: Settings) -> None:
    """Runs last: Dovecot delays later logins from this address."""
    with pytest.raises(CredentialsRejected) as caught:
        ImapSession.login(settings, ALICE, Password(secrets.token_hex(12)))
    assert not re.search("alice", str(caught.value))
