"""Organising and sending mail with the test mailcow. Start with tests/integration/run.sh."""

import asyncio
import base64
import re
import secrets
import time
from collections.abc import Callable, Iterator
from dataclasses import replace
from datetime import UTC, datetime
from email.message import EmailMessage

import pytest
from helpers import ALICE, DOMAIN, MakeFolder, Password, api, append, simple

from mailcow_mcp.config import Settings
from mailcow_mcp.mail.compose import Outgoing, build, envelope_recipients
from mailcow_mcp.mail.errors import (
    CredentialsRejected,
    InvalidInput,
    NotFound,
    RateLimited,
    RecipientRefused,
    SenderRefused,
    TooLarge,
)
from mailcow_mcp.mail.imap import ImapSession, MessageSummary, Original, SearchQuery
from mailcow_mcp.mail.smtp import SendResult, check_login, send

pytestmark = pytest.mark.mailcow

ALIAS = f"alice-alias@{DOMAIN}"
BOB = f"bob@{DOMAIN}"


@pytest.fixture
def bob(settings: Settings, credentials: dict[str, str]) -> Iterator[ImapSession]:
    session = ImapSession.login(settings, BOB, credentials["BOB_NARROW"])
    yield session
    session.close()


@pytest.fixture
def subject(settings: Settings, credentials: dict[str, str]) -> Iterator[str]:
    """A subject of its own for each test. Everything with it is deleted afterwards."""
    token = f"mcptest-{secrets.token_hex(6)}"
    yield f"{token} Größe"
    for mailbox, name in ((ALICE, "ALICE_NARROW"), (BOB, "BOB_NARROW")):
        session = ImapSession.login(settings, mailbox, credentials[name])
        for folder in session.folders():
            session._imap.start(30)
            session._client.select_folder(folder.name)
            if found := session._client.search(["SUBJECT", token]):
                session._client.add_flags(found, [rb"\Deleted"], silent=True)
                session._client.uid_expunge(found)
        session.close()


def find(session: ImapSession, subject: str, folder: str = "INBOX") -> list[MessageSummary]:
    token = subject.split()[0]
    query = SearchQuery(folder=folder, subject=token)
    return list(session.search(query, None, 50).messages)


def wait_for(session: ImapSession, subject: str, sender: str | None = None) -> MessageSummary:
    for _ in range(60):
        for message in find(session, subject):
            if sender is None or (message.sender and message.sender.email == sender):
                return message
        time.sleep(0.5)
    pytest.fail("the message did not arrive")


def raw_header(session: ImapSession, message: MessageSummary) -> str:
    session._imap.start(30)
    session._client.select_folder(message.id.folder, readonly=True)
    data = session._client.fetch([message.id.uid], ["BODY.PEEK[HEADER]"])[message.id.uid]
    return data[b"BODY[HEADER]"].decode()


type Submit = Callable[..., tuple[SendResult, bytes]]


@pytest.fixture
def submit(settings: Settings, credentials: dict[str, str]) -> Submit:
    def submit(
        out: Outgoing, original: Original | None = None, mailbox: str = ALICE, password: str = ""
    ) -> tuple[SendResult, bytes]:
        name = "BOB_NARROW" if mailbox == BOB else "ALICE_NARROW"
        message = build(out, original, datetime.now(UTC), settings)
        recipients = envelope_recipients(out, settings)
        result = asyncio.run(
            send(settings, mailbox, password or credentials[name], message, recipients)
        )
        return result, message

    return submit


# --- sending


def test_check_login(settings: Settings, credentials: dict[str, str]) -> None:
    asyncio.run(check_login(settings, ALICE, credentials["ALICE_NARROW"]))
    with pytest.raises(CredentialsRejected):
        asyncio.run(check_login(settings, ALICE, credentials["ALICE_IMAPONLY"]))


@pytest.mark.parametrize("sender", [ALICE, ALIAS])
def test_from_equals_the_envelope(
    submit: Submit, bob: ImapSession, subject: str, sender: str
) -> None:
    text = "Grüße\n.\n..\nFrom x\n" + "long " * 500
    out = Outgoing(
        sender=sender, sender_name='Älice, "A" <x@y>', to=(BOB,), subject=subject, text=text
    )
    assert submit(out)[0] is SendResult.SENT
    found = wait_for(bob, subject)
    assert found.sender and found.sender.email == sender
    assert found.sender.name == 'Älice, "A" <x@y>'
    assert not found.sender_ambiguous
    assert found.subject == subject
    assert bob.message(found.id).body.rstrip() == text.rstrip()
    header = raw_header(bob, found)
    assert re.findall(r"(?im)^return-path: *<(.*)>", header) == [sender]
    assert not re.search(r"(?im)^(sender|reply-to|bcc|user-agent|x-mailer):", header)


def test_foreign_sender_is_refused(submit: Submit, bob: ImapSession, subject: str) -> None:
    with pytest.raises(SenderRefused):
        submit(Outgoing(sender=BOB, to=(BOB,), subject=subject))
    time.sleep(3)
    assert find(bob, subject) == []


def test_one_refused_recipient_stops_everything(
    submit: Submit, bob: ImapSession, subject: str
) -> None:
    with pytest.raises(RecipientRefused):
        submit(Outgoing(sender=ALICE, to=(BOB, f"nobody-here@{DOMAIN}"), subject=subject))
    time.sleep(3)
    assert find(bob, subject) == []


def test_bcc_is_not_visible(
    submit: Submit, session: ImapSession, bob: ImapSession, subject: str
) -> None:
    out = Outgoing(sender=ALICE, to=(ALICE,), bcc=(BOB,), subject=subject)
    _, message = submit(out)
    assert BOB.encode() not in message
    for box in (session, bob):
        found = wait_for(box, subject)
        assert [address.email for address in found.to] == [ALICE]
        assert "\nbcc:" not in raw_header(box, found).lower()
    assert BOB not in raw_header(session, wait_for(session, subject))


def test_reply_joins_the_thread(
    submit: Submit, session: ImapSession, bob: ImapSession, subject: str
) -> None:
    submit(Outgoing(sender=ALICE, to=(BOB, ALICE), subject=subject, text="Frage?"))
    question = bob.original(wait_for(bob, subject).id, attachments=False)
    reply = Outgoing(sender=BOB, to=(ALICE,), text="Ja", in_reply_to=question.message.summary.id)
    submit(reply, question, BOB)
    answer = wait_for(session, subject, BOB)
    assert answer.subject == f"Re: {subject}"
    assert [m.subject for m in session.thread(answer.id).messages] == [subject, answer.subject]
    received = session.message(answer.id)
    assert received.in_reply_to == question.message.message_id
    assert received.body.startswith("Ja\n\nOn ") and "\n> Frage?" in received.body


def test_forward_keeps_attachments(
    submit: Submit, session: ImapSession, bob: ImapSession, folder: str, subject: str
) -> None:
    inner = EmailMessage()
    inner["Subject"] = "inner"
    inner.set_content("inner text")
    inner.add_attachment(b"nested", "application", "x", filename="nested.bin")
    source = EmailMessage()
    source["From"] = "x@example.org"
    source["Subject"] = subject
    source.set_content("<p>only <b>HTML</b></p>", subtype="html")
    content = secrets.token_bytes(300_000)
    source.add_attachment(content, "application", "pdf", filename="Größe €.pdf")
    source.add_attachment("täxt", filename="t.txt")
    source.add_attachment(inner)
    append(session, folder, source.as_bytes().replace(b"\n", b"\r\n"))

    (found,) = find(session, subject, folder)
    original = session.original(found.id, attachments=True)
    submit(Outgoing(sender=ALICE, to=(BOB,), text="FYI", forward=found.id), original)
    received = bob.message(wait_for(bob, subject).id)
    assert received.summary.subject == f"Fwd: {subject}"
    assert received.body.startswith("FYI\n\n---------- Forwarded message")
    assert "only HTML" in received.body
    files = [bob.attachment(received.summary.id, info.part) for info in received.attachments]
    assert [file.filename for file in files] == ["Größe €.pdf", "t.txt", "attachment.eml"]
    assert files[0].data == content
    assert files[1].text().strip() == "täxt"
    assert b"nested.bin" in files[2].data


def test_large_attachment_is_forwarded(
    submit: Submit, session: ImapSession, bob: ImapSession, folder: str, subject: str
) -> None:
    """12 MiB: more than the limit for reading an attachment, which is 1 MiB here."""
    content = secrets.token_bytes(12 * 1024 * 1024)
    source = EmailMessage()
    source["From"] = "x@example.org"
    source["Subject"] = subject
    source.set_content("text")
    source.add_attachment(content, "application", "octet-stream", filename="big.bin")
    append(session, folder, source.as_bytes().replace(b"\n", b"\r\n"))

    (found,) = find(session, subject, folder)
    (info,) = session.message(found.id).attachments
    with pytest.raises(TooLarge):
        session.attachment(found.id, info.part)
    original = session.original(found.id, attachments=True)
    result, message = submit(Outgoing(sender=ALICE, to=(BOB,), forward=found.id), original)
    assert result is SendResult.SENT
    assert session.append("sent", message) is None
    for box, name in ((bob, "INBOX"), (session, "Sent")):
        received = wait_for(box, subject) if box is bob else find(box, subject, name)[0]
        (file,) = box.original(received.id, attachments=True).attachments
        assert file.data == content


def test_attachment_in_one_long_line(
    settings: Settings, credentials: dict[str, str], bob: ImapSession, subject: str
) -> None:
    """Postfix folds lines of more than 998 characters, anywhere."""
    content = secrets.token_bytes(30_000)
    token = subject.split()[0]
    message = (
        f"From: <{ALICE}>\r\nTo: <{BOB}>\r\nSubject: {token}\r\nMIME-Version: 1.0\r\n"
        'Content-Type: multipart/mixed; boundary="=_x"\r\n\r\n'
        "--=_x\r\nContent-Type: text/plain\r\nContent-Transfer-Encoding: base64\r\n\r\n"
        f"{base64.b64encode(b'0123456789' * 500).decode()}\r\n"
        "--=_x\r\nContent-Type: application/octet-stream\r\n"
        'Content-Disposition: attachment; filename="a.bin"\r\n'
        "Content-Transfer-Encoding: base64\r\n\r\n"
        f"{base64.b64encode(content).decode()}\r\n--=_x--\r\n"
    ).encode()
    assert (
        asyncio.run(send(settings, ALICE, credentials["ALICE_NARROW"], message, (BOB,)))
        is SendResult.SENT
    )
    received = wait_for(bob, subject)
    text = bob.message(received.id)
    assert text.body == "0123456789" * 500 and not text.partial
    (info,) = text.attachments
    assert info.encoded_size > 40_000 + 100  # it was folded
    attachment = bob.attachment(received.id, info.part)
    assert attachment.data == content and not attachment.damaged


def test_full_mailbox_and_rate_limit(
    settings: Settings, submit: Submit, bob: ImapSession, subject: str
) -> None:
    """Uses a mailbox of its own, with 1 MiB of space and one message per hour."""
    user = f"mcptest-{secrets.token_hex(4)}"
    mailbox, password = f"{user}@{DOMAIN}", Password(secrets.token_urlsafe(24) + "aA1")
    main = secrets.token_urlsafe(24) + "aA1"
    new = {"local_part": user, "domain": DOMAIN, "name": user, "quota": 1, "active": 1}
    api(settings, "add/mailbox", new | {"password": main, "password2": main, "force_pw_update": 0})
    try:
        new = {"username": mailbox, "app_name": "t", "active": 1}
        new |= {"app_passwd": password, "app_passwd2": password}
        api(settings, "add/app-passwd", new | {"protocols": ["imap_access", "smtp_access"]})
        limit = {"rl_value": "1", "rl_frame": "h"}
        api(settings, "edit/rl-mbox", {"items": [mailbox], "attr": limit})

        out = Outgoing(sender=mailbox, to=(BOB,), subject=subject, text="x" * 1_500_000)
        result, message = submit(out, None, mailbox, password)
        assert result is SendResult.SENT
        session = ImapSession.login(settings, mailbox, password)
        warning = session.append("sent", message)
        assert warning and "mailbox is full" in warning
        assert not session.broken
        session.close()
        wait_for(bob, subject)

        with pytest.raises(RateLimited):
            submit(replace(out, text="second"), None, mailbox, password)
    finally:
        api(
            settings,
            "edit/rl-mbox",
            {"items": [mailbox], "attr": {"rl_value": "", "rl_frame": "h"}},
        )
        api(settings, "delete/mailbox", [mailbox])


# --- organising


def test_flags(session: ImapSession, folder: str) -> None:
    append(session, folder, simple("one"), simple("two"))
    messages = session.search(SearchQuery(folder=folder), None, 10).messages
    ids = [message.id for message in messages]
    missing = replace(ids[0], uid=4_000_000)
    results = session.set_flags([*ids, missing], read=True, flagged=True)
    assert [result.success for result in results] == [True, True, False]
    query = SearchQuery(folder=folder, unread=False, flagged=True)
    assert session.search(query, None, 10).total == 2
    session.set_flags(ids[:1], read=False, flagged=None)
    (unread,) = session.search(replace(query, unread=True), None, 10).messages
    assert unread.id == ids[0]


def test_move_and_trash(
    session: ImapSession, make_folder: MakeFolder, folder: str, subject: str
) -> None:
    target = make_folder(f"{folder}/Größe & mehr")
    make_folder("Papierkorb")  # a second folder with the Trash role
    append(session, folder, simple(subject), simple(subject), simple(subject))
    ids = sorted((m.id for m in find(session, subject, folder)), key=lambda mid: mid.uid)

    results = session.move([*ids[:2], replace(ids[0], uidvalidity=1)], target)
    assert [result.success for result in results] == [True, True, False]
    moved = [result.new_id for result in results[:2]]
    assert {message.id for message in find(session, subject, target)} == set(moved)
    assert [message.id for message in find(session, subject, folder)] == [ids[2]]
    (again,) = session.move(ids[:1], target)
    assert again.success is False

    assert moved[0] and moved[1]
    results = session.trash([moved[0], ids[2]])
    assert [result.success for result in results] == [True, True]
    trashed = results[0].new_id
    assert trashed and trashed.folder == "Trash"
    assert session.trash([trashed])[0].success is False
    assert len(find(session, subject, "Trash")) == 2

    (back,) = session.move([trashed], "Archive")
    assert back.success and back.new_id
    assert session.message(back.new_id).summary.subject == subject
    for bad, error in (("Papierkorb", InvalidInput), (f"{folder}/none", NotFound)):
        with pytest.raises(error):
            session.move([moved[1]], bad)


def test_drafts_and_sent_copies(session: ImapSession, settings: Settings, subject: str) -> None:
    out = Outgoing(sender=ALICE, subject=subject, text="Grüße")
    data = build(out, None, datetime.now(UTC), settings)
    assert session.append("drafts", data) is None
    assert session.append("sent", data) is None
    for folder, flags in (("Drafts", {rb"\Draft", rb"\Seen"}), ("Sent", {rb"\Seen"})):
        (found,) = find(session, subject, folder)
        assert session.message(found.id).body.strip() == "Grüße"
        session._imap.start(30)
        session._client.select_folder(folder, readonly=True)
        stored = set(session._client.get_flags([found.id.uid])[found.id.uid])
        assert stored - {rb"\Recent"} == flags
