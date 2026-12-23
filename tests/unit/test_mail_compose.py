import email
import random
import re
import threading
import tracemalloc
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from email import policy
from email.message import EmailMessage

import pytest

from mailcow_mcp.config import Settings
from mailcow_mcp.mail import large
from mailcow_mcp.mail.compose import Outgoing, build, check_address, envelope_recipients
from mailcow_mcp.mail.errors import InvalidInput, TemporaryFailure
from mailcow_mcp.mail.ids import MessageId
from mailcow_mcp.mail.imap import Attachment, Message, MessageSummary, Original
from mailcow_mcp.mail.parse import Address

SETTINGS = Settings.from_env({"MAILCOW_HOSTNAME": "mail.example.org", "MCP_MAX_RECIPIENTS": "5"})
NOW = datetime(2026, 12, 23, 10, 0, tzinfo=timezone(timedelta(hours=1)))
MID = MessageId("INBOX", 77, 5)
OUT = Outgoing(sender="user@example.org", to=("a@example.net",), subject="Hi", text="Hello")
REPLY = replace(OUT, subject=None, in_reply_to=MID)
FORWARD = replace(OUT, subject=None, forward=MID)


def original(
    subject: str = "Topic",
    body: str = "line 1\n\n> older",
    message_id: str | None = "<m@x>",
    references: tuple[str, ...] = (),
    in_reply_to: str | None = None,
    sender: Address | None = Address("Jörg", "joerg@example.net"),  # noqa: B008
    to: tuple[Address, ...] = (Address("", "user@example.org"),),
    attachments: tuple[Attachment, ...] = (),
    next_offset: int | None = None,
    body_partial: bool = False,
) -> Original:
    summary = MessageSummary(
        id=MID,
        sender=sender,
        to=to,
        cc=(),
        subject=subject,
        date=NOW,
        received=NOW,
        unread=False,
        flagged=False,
        size=100,
        partial=False,
        sender_ambiguous=False,
    )
    message = Message(
        summary=summary,
        reply_to=(),
        message_id=message_id,
        in_reply_to=in_reply_to,
        references=references,
        body=body,
        body_format="plain",
        body_offset=0,
        next_offset=next_offset,
        attachments=(),
        partial=True,  # for example too many recipients
        body_partial=body_partial,
        attachments_partial=False,
    )
    return Original(message, attachments)


def attachment(
    name: str | None = "a.bin",
    kind: str = "application/x",
    data: bytes = b"data",
    charset: str | None = None,
    damaged: bool = False,
) -> Attachment:
    return Attachment("2", name, kind, charset, data, damaged)


def sent(out: Outgoing, source: Original | None = None) -> EmailMessage:
    """Build a message and read it back as a recipient does."""
    data = build(out, source, NOW, SETTINGS)
    assert data.isascii()
    assert b"\n" not in data.replace(b"\r\n", b"") and b"\r" not in data.replace(b"\r\n", b"")
    lines = data.split(b"\r\n")
    assert max(map(len, lines)) <= 998
    head = data.partition(b"\r\n\r\n")[0]
    for line in head.split(b"\r\n"):
        assert re.match(rb"[A-Za-z-]+: \S| \S", line), line
    result = email.message_from_bytes(data, policy=policy.default)
    assert isinstance(result, EmailMessage)
    return result


def text(message: EmailMessage) -> str:
    body = message.get_body(("plain",))
    assert body is not None
    content: str = body.get_content()
    return content.replace("\r\n", "\n")


def test_new_message() -> None:
    out = replace(
        OUT, cc=("c@example.net", "d@example.net"), bcc=("secret@example.net",), text="Grüße\n"
    )
    message = sent(out)
    assert message.keys() == [
        *("Date", "From", "To", "Cc", "Subject", "Message-ID"),
        *("MIME-Version", "Content-Type", "Content-Transfer-Encoding"),
    ]
    assert message["From"] == "user@example.org"
    assert message["To"] == "a@example.net"
    assert message["Cc"] == "c@example.net, d@example.net"
    assert message["Date"] == "Wed, 23 Dec 2026 09:00:00 +0000"
    assert re.fullmatch(r"<[0-9a-f]{32}@mail\.example\.org>", message["Message-ID"])
    assert text(message) == "Grüße\n"
    assert "secret" not in message.as_string()
    assert message["Message-ID"] != sent(out)["Message-ID"]
    assert "example" not in repr(out)


def test_draft_can_be_without_recipients_and_subject() -> None:
    message = sent(Outgoing(sender="user@example.org"))
    assert not {"To", "Cc", "Subject"} & set(message.keys())
    assert text(message) == "\n"


# --- addresses


@pytest.mark.parametrize(
    ("given", "result"),
    [
        ("First.Last+tag@Example.ORG", "First.Last+tag@example.org"),
        ("a@bücher.example", "a@xn--bcher-kva.example"),
        ("a@BU\u0308CHER.example", "a@xn--bcher-kva.example"),
        ("o'neil@xn--bcher-kva.example", "o'neil@xn--bcher-kva.example"),
    ],
)
def test_valid_addresses(given: str, result: str) -> None:
    assert check_address(given) == result


BAD_ADDRESSES = [
    "",
    "@",
    "a",
    "a@",
    "@example.org",
    "a@localhost",
    "a@example.123",
    "a@[192.0.2.1]",
    "a@192.0.2.1",
    "a@example.org.",
    "a@-x.example",
    "a@example..org",
    ".a@example.org",
    "a..b@example.org",
    "a b@example.org",
    '"a b"@example.org',
    "<a@example.org>",
    "Name <a@example.org>",
    "a@example.org, b@example.org",
    "a@example.org,b@example.org",
    "a@example.org;b@example.org",
    "Team: a@example.org;",
    "@relay.example:a@example.org",
    "a@b@example.org",
    "a@example.org (comment)",
    " a@example.org",
    "a@example.org\n",
    "a@example.org\r\nBcc: b@example.org",
    "a\0@example.org",
    "a@example.org> SIZE=1",
    "x" * 65 + "@example.org",
    "a@" + "x" * 64 + ".example",
    "a@" + "x.y" * 100 + ".example",
    "a@straße.example",  # Python would turn this into strasse.example
    "a@example\u3002org",
    "a@\ud800.example",
    "a@ex\u200bample.org",
    "x" * 1_000_000,
]


@pytest.mark.parametrize("bad", BAD_ADDRESSES, ids=range(len(BAD_ADDRESSES)))
@pytest.mark.parametrize("field", ["sender", "to", "cc", "bcc"])
def test_bad_addresses_are_refused(field: str, bad: str) -> None:
    value = bad if field == "sender" else ("ok@example.org", bad)
    with pytest.raises(InvalidInput) as caught:
        build(replace(OUT, **{field: value}), None, NOW, SETTINGS)  # type: ignore[arg-type]
    assert "example" not in str(caught.value).replace("name@example.org", "")


def test_non_ascii_local_part_has_its_own_error() -> None:
    with pytest.raises(InvalidInput, match="before the @"):
        check_address("jörg@example.org")


def test_recipients_are_counted_together_without_duplicates() -> None:
    out = replace(
        OUT,
        to=("a@example.net", "a@EXAMPLE.net", "b@example.net"),
        cc=("b@example.net", "c@example.net"),
        bcc=("d@example.net", "e@example.net"),
    )
    assert envelope_recipients(out, SETTINGS) == tuple(f"{c}@example.net" for c in "abcde")
    assert sent(out)["To"] == "a@example.net, b@example.net"
    out = replace(out, bcc=(*out.bcc, "f@example.net"))
    for call in (lambda: envelope_recipients(out, SETTINGS), lambda: sent(out)):
        with pytest.raises(InvalidInput, match="at most 5"):
            call()


# --- headers


@pytest.mark.parametrize(
    "bad", ["a\rb", "a\nb", "a\r\nBcc: x@example.org", "a\0b", "a\x0bb", "a\x85b", "a\u2028b"]
)
@pytest.mark.parametrize("field", ["subject", "sender_name"])
def test_control_characters_in_headers_are_refused(field: str, bad: str) -> None:
    with pytest.raises(InvalidInput):
        build(replace(OUT, **{field: bad}), None, NOW, SETTINGS)  # type: ignore[arg-type]


@pytest.mark.parametrize(
    "name",
    [
        "John Doe",
        'Doe, John "JD" \\ x',
        "Boss <ceo@company.example>",
        "ceo@company.example",
        "Jörg Müller, <ceo@company.example>",
        "=?utf-8?q?evil?=",
        "Team: x;",
        "(comment)",
        "€" * 200,
        "x" * 200,
        '"' * 200,
    ],
)
def test_display_names_are_quoted(name: str) -> None:
    message = sent(replace(OUT, sender_name=name))
    (address,) = message["From"].addresses
    assert (address.display_name, address.addr_spec) == (name, "user@example.org")
    assert len(message.get_all("From", [])) == 1


@pytest.mark.parametrize(
    "subject",
    [
        "Größe",
        "Grüße aus Köln, " * 20,
        "😀" * 300,
        "=?utf-8?q?x?=",
        "plain words " * 60,
        "x" * 900,
        "a,b;c",
        "Re: From: x",
    ],
)
def test_subjects_survive(subject: str) -> None:
    assert sent(replace(OUT, subject=subject))["Subject"] == subject.strip()


def test_too_long_headers_are_refused() -> None:
    for values in ({"subject": "x" * 901}, {"sender_name": "x" * 201}):
        with pytest.raises(InvalidInput, match="longer"):
            build(replace(OUT, **values), None, NOW, SETTINGS)  # type: ignore[arg-type]


def test_many_recipients_are_folded() -> None:
    settings = replace(SETTINGS, max_recipients=1000)
    to = tuple(f"{'x' * 60}{i}@example.net" for i in range(100))
    data = build(replace(OUT, to=to), None, NOW, settings)
    assert max(map(len, data.split(b"\r\n"))) < 100
    message = email.message_from_bytes(data, policy=policy.default)
    assert tuple(address.addr_spec for address in message["To"].addresses) == to


# --- text


@pytest.mark.parametrize(
    "body",
    [
        "a\n.\nb",
        ".",
        "From x\n",
        "x" * 5000,
        "ü" * 5000,
        "--=\n--===============\nContent-Type: text/html\n\n<b>x</b>",
        "a\r\nb\rc\nd",
        "tab\tand  spaces  \n\n\nend",
    ],
)
def test_text_survives(body: str) -> None:
    message = sent(replace(OUT, text=body))
    assert text(message).rstrip("\n") == re.sub("\r\n?", "\n", body).rstrip("\n")
    assert not message.is_multipart()


@pytest.mark.parametrize("bad", ["a\0b", "a\ud800b"])
def test_text_that_cannot_be_sent_is_refused(bad: str) -> None:
    with pytest.raises(InvalidInput):
        build(replace(OUT, text=bad), None, NOW, SETTINGS)


# --- replies


def test_reply() -> None:
    source = original(references=("<a@x>", "<b@x>"), next_offset=50_000)
    message = sent(REPLY, source)
    assert message["Subject"] == "Re: Topic"
    assert message["In-Reply-To"] == "<m@x>"
    assert message["References"] == "<a@x> <b@x> <m@x>"
    assert text(message) == (
        "Hello\n\nOn 2026-12-23 10:00 +0100, Jörg <joerg@example.net> wrote:\n"
        "> line 1\n>\n>> older\n> [The original text was shortened.]\n"
    )
    assert message["To"] == "a@example.net"  # recipients come only from the caller


@pytest.mark.parametrize("out", [REPLY, FORWARD])
def test_shortened_text_is_marked_only_if_it_is_short(out: Outgoing) -> None:
    note = "[The original text was shortened.]"
    assert note not in text(sent(out, original()))
    assert note in text(sent(out, original(body_partial=True)))
    assert note in text(sent(out, original(next_offset=50_000)))


@pytest.mark.parametrize(
    ("before", "reply", "forward"),
    [
        ("Topic", "Re: Topic", "Fwd: Topic"),
        ("Re: Topic", "Re: Topic", "Fwd: Re: Topic"),
        ("RE: re:Re[2]: AW: Topic", "Re: Topic", "Fwd: RE: re:Re[2]: AW: Topic"),
        ("Fwd: Topic", "Re: Fwd: Topic", "Fwd: Topic"),
        ("FW: WG: Topic", "Re: FW: WG: Topic", "Fwd: Topic"),
        ("Regarding: x", "Re: Regarding: x", "Fwd: Regarding: x"),
        ("", "Re:", "Fwd:"),
        ("a\r\nBcc: x@example.org", "Re: a Bcc: x@example.org", "Fwd: a Bcc: x@example.org"),
        ("=?utf-8?q?=0D=0ABcc:_x?=", "Re: =?utf-8?q?=0D=0ABcc:_x?=", None),
        ("re: " * 20_000 + "x", "Re: x", None),
        ("x" * 70_000, "Re: " + "x" * 890, None),
    ],
)
def test_subject_prefixes(before: str, reply: str, forward: str | None) -> None:
    assert sent(REPLY, original(subject=before))["Subject"] == reply
    if forward is not None:
        assert sent(FORWARD, original(subject=before))["Subject"] == forward


def test_given_subject_is_kept() -> None:
    assert sent(replace(REPLY, subject="Other"), original())["Subject"] == "Other"


def test_references_without_enough_information() -> None:
    message = sent(REPLY, original(message_id=None, references=("<a@x>",)))
    assert "In-Reply-To" not in message and "References" not in message
    message = sent(REPLY, original(in_reply_to="<p@x>"))
    assert message["References"] == "<p@x> <m@x>"


def test_references_are_capped() -> None:
    many = tuple(f"<{i}@{'x' * 50}>" for i in range(1000))
    message = sent(REPLY, original(references=many))
    references = message["References"].split()
    assert references[0] == many[0]
    assert references[-1] == "<m@x>"
    assert references[1:-1] == list(many[-len(references) + 2 :])
    assert 1000 < len(message["References"]) < 2100
    long = f"<{'y' * 900}>"
    message = sent(REPLY, original(references=(long,) * 3, message_id=f"<{'z' * 900}>"))
    assert message["In-Reply-To"] == f"<{'z' * 900}>"
    assert message["References"].split() == [long, f"<{'z' * 900}>"]


def test_hostile_original_adds_no_headers_or_parts() -> None:
    evil = "\r\nBcc: evil@x.example\r\nContent-Type: text/html\r\n\r\n--b\r\n<b>x</b>"
    source = original(
        subject="s" + evil,
        body="b\u2028x\x85y\x0bz" + evil,
        message_id="<m@x>" + evil,
        references=("<a@x>" + evil, "bad"),
        sender=Address("n" + evil, "e@x.example" + evil),
        to=(Address("t" + evil, ""),),
    )
    plain = sent(REPLY, original())
    message = sent(REPLY, source)
    assert message.keys() == plain.keys()
    assert not message.is_multipart()
    assert message["References"] == "<a@x> <b> </b> <m@x>"  # odd, but only IDs
    quoted = text(message).split("\n\n", 1)[1]
    assert all(line.startswith(">") for line in quoted.rstrip("\n").split("\n")[1:])
    message = sent(FORWARD, source)
    assert set(message.keys()) == set(plain.keys()) - {"In-Reply-To", "References"}
    assert not message.is_multipart()


# --- forwards


def test_forward() -> None:
    people = tuple(Address("", f"p{i}@example.net") for i in range(25))
    message = sent(FORWARD, original(to=people))
    assert message["Subject"] == "Fwd: Topic"
    assert "References" not in message and "In-Reply-To" not in message
    listed = ", ".join(f"p{i}@example.net" for i in range(20))
    assert text(message) == (
        "Hello\n\n---------- Forwarded message ----------\n"
        "From: Jörg <joerg@example.net>\nDate: 2026-12-23 10:00 +0100\nSubject: Topic\n"
        f"To: {listed} and 5 more\n\nline 1\n\n> older\n"
    )


def test_forward_keeps_attachments() -> None:
    files = (
        attachment("Größe €.pdf", "application/pdf", bytes(range(256))),
        attachment("t.txt", "text/plain", "Größe\r\n.\r\n".encode("cp1252"), "windows-1252"),
        attachment(None, "image/png", b""),
    )
    message = sent(FORWARD, original(attachments=files))
    assert message.get_content_type() == "multipart/mixed"
    found = [
        (
            a.get_filename(),
            a.get_content_type(),
            a.get_content_charset(),
            a.get_payload(decode=True),
        )
        for a in message.iter_attachments()
    ]
    assert found == [
        ("Größe €.pdf", "application/pdf", None, bytes(range(256))),
        ("t.txt", "text/plain", "windows-1252", files[1].data),
        ("attachment", "image/png", None, b""),
    ]
    assert text(message).startswith("Hello")
    # A reply does not carry them, whatever the caller passes.
    assert not sent(REPLY, original(attachments=files)).is_multipart()


@pytest.mark.parametrize(
    "kind", ["message/rfc822", "multipart/mixed", "x", "a/b\r\nBcc: x", "a/b; c"]
)
def test_attached_messages_and_odd_types_are_only_bytes(kind: str) -> None:
    data = b"From: x@example.org\r\n\r\n--b\r\ncontent"
    message = sent(FORWARD, original(attachments=(attachment("mail", kind, data),)))
    (found,) = message.iter_attachments()
    assert found.get_content_type() == "application/octet-stream"
    assert found.get_filename() == ("mail.eml" if kind == "message/rfc822" else "mail")
    assert found.get_payload(decode=True) == data


def test_hostile_attachment_names_add_nothing() -> None:
    names = [
        'a"; name="b\r\nBcc: x@example.org\r\n\r\n.pdf',
        "=?utf-8?q?a=0D=0ABcc:_x=22?=.pdf",
        "a\u2028b\x85c.pdf",
        "../../etc/passwd",
        "x" * 100_000 + ".pdf",
        *("".join(random.Random(i).choices("aäö€😀 \"\\;=%*?'\r\n\t", k=150)) for i in range(200)),
    ]
    for name in names:
        message = sent(FORWARD, original(attachments=(attachment(name),)))
        (found,) = message.iter_attachments()
        assert set(found.keys()) == {
            *("Content-Type", "Content-Transfer-Encoding", "Content-Disposition")
        }
        assert found.get_payload(decode=True) == b"data"
        shown = found.get_filename()
        assert shown and "/" not in shown and len(shown) <= 200 and "\n" not in shown


def test_charset_parameter_is_checked() -> None:
    file = attachment("t.txt", "text/plain", b"x", 'utf-8"\r\nBcc: x')
    (found,) = sent(FORWARD, original(attachments=(file,))).iter_attachments()
    assert found.get_content_charset() is None


def test_damaged_attachment_is_not_forwarded() -> None:
    with pytest.raises(InvalidInput, match="damaged"):
        build(FORWARD, original(attachments=(attachment(damaged=True),)), NOW, SETTINGS)


# --- wrong use


def test_original_must_belong_to_the_request() -> None:
    with pytest.raises(InvalidInput, match="not both"):
        build(replace(REPLY, forward=MID), original(), NOW, SETTINGS)
    other = replace(REPLY, in_reply_to=replace(MID, uid=6))
    for out, source in ((OUT, original()), (REPLY, None), (other, original())):
        with pytest.raises(ValueError, match="original"):
            build(out, source, NOW, SETTINGS)


def test_time_is_converted_to_utc() -> None:
    late = datetime(2026, 1, 1, 1, tzinfo=timezone(timedelta(hours=5)))
    assert b"Date: Wed, 31 Dec 2025 20:00:00 +0000\r\n" in build(OUT, None, late, SETTINGS)


# --- large messages


def test_memory_for_a_large_forward() -> None:
    data = random.Random(1).randbytes(12 * 1024 * 1024)
    source = original(attachments=(attachment(data=data),))
    tracemalloc.start()
    try:
        message = build(FORWARD, source, NOW, SETTINGS)
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert peak < 2 * len(message)  # the message itself included
    (found,) = email.message_from_bytes(message, policy=policy.default).iter_attachments()
    assert found.get_payload(decode=True) == data


def test_large_messages_are_built_one_at_a_time(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(large, "WAIT", 0.1)
    big = original(attachments=(attachment(data=bytes(11 * 1024 * 1024)),))
    results: list[object] = []

    def other(source: Original) -> None:
        try:
            results.append(build(FORWARD, source, NOW, SETTINGS))
        except TemporaryFailure as error:
            results.append(error)

    with large.exclusive_in_thread(None):
        for source in (big, original()):
            thread = threading.Thread(target=other, args=(source,))
            thread.start()
            thread.join()
        assert build(FORWARD, big, NOW, SETTINGS)  # the holder itself may
    assert isinstance(results[0], TemporaryFailure) and isinstance(results[1], bytes)
    other(big)
    assert isinstance(results[2], bytes)
