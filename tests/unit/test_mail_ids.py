import base64

import pytest

from mailcow_mcp.mail.errors import InvalidInput
from mailcow_mcp.mail.ids import (
    ContactId,
    EventId,
    MessageId,
    decode,
    decode_contact,
    decode_event,
    encode,
    encode_contact,
    encode_event,
    to_text,
)

IDS = [
    MessageId("INBOX", 1, 1),
    MessageId("Entwürfe/Größe & mehr", 1_766_500_000, 42),
    MessageId('a"b\\c/{5}/%*', 2**32 - 1, 2**32 - 1),
    MessageId("ä" * 2000, 7, 7),
]


@pytest.mark.parametrize("mid", IDS)
def test_round_trip_is_url_safe(mid: MessageId) -> None:
    text = encode(mid)
    assert decode(text) == mid
    assert text.replace("-", "").replace("_", "").isalnum()


def test_every_altered_character_is_rejected() -> None:
    text = encode(IDS[1])
    for i, char in enumerate(text):
        for other in "AB_":
            if other != char:
                with pytest.raises(InvalidInput):
                    decode(text[:i] + other + text[i + 1 :])


def test_every_truncation_is_rejected() -> None:
    text = encode(IDS[1])
    for i in range(len(text)):
        with pytest.raises(InvalidInput):
            decode(text[:i])


@pytest.mark.parametrize("extra", ["A", "=", "==", "\n", " ", "ü", "\0"])
def test_additions_are_rejected(extra: str) -> None:
    text = encode(IDS[0])
    for changed in (text + extra, extra + text):
        with pytest.raises(InvalidInput):
            decode(changed)


def test_oversized_input_is_rejected() -> None:
    with pytest.raises(InvalidInput):
        decode("A" * 10_000_000)


@pytest.mark.parametrize(
    "mid",
    [
        MessageId("", 1, 1),
        MessageId("INBOX", 0, 1),
        MessageId("INBOX", 1, 0),
        MessageId("INBOX", 2**32, 1),
        MessageId("INBOX", 1, 2**32),
        MessageId("a\r\nb", 1, 1),
        MessageId("a\0b", 1, 1),
        MessageId("\ud800", 1, 1),
        MessageId("x" * 4097, 1, 1),
    ],
)
def test_impossible_ids_are_not_encoded(mid: MessageId) -> None:
    with pytest.raises(InvalidInput):
        encode(mid)


def test_error_does_not_repeat_the_input() -> None:
    text = base64.urlsafe_b64encode(b"private folder").decode()
    with pytest.raises(InvalidInput) as caught:
        decode(text)
    assert text not in str(caught.value)
    assert caught.value.__context__ is None


def test_repr_hides_the_folder() -> None:
    assert "Entw" not in repr(IDS[1])


CONTACTS = [
    ContactId("personal", "A1-B2.vcf"),
    ContactId("example.org", "a.weber@example.org"),
    ContactId("Freunde & Größe", "x'y\"z\\/%.vcf"),
    ContactId("b" * 999, "c" * 1000),
]


@pytest.mark.parametrize("contact", CONTACTS)
def test_contact_round_trip(contact: ContactId) -> None:
    text = encode_contact(contact)
    assert decode_contact(text) == contact
    assert text.replace("-", "").replace("_", "").isalnum()


@pytest.mark.parametrize("step", ["", ".", "..", "a\0b", "a\r\n", "a\x7f", "a\x85", "\ud800"])
def test_steps_that_no_contact_can_have(step: str) -> None:
    for contact in (ContactId(step, "a"), ContactId("a", step)):
        with pytest.raises(InvalidInput):
            encode_contact(contact)


def test_contact_that_is_too_long() -> None:
    with pytest.raises(InvalidInput):
        encode_contact(ContactId("b" * 1000, "c" * 1000))


@pytest.mark.parametrize(
    "payload",
    [b"", bytes(4), bytes(4) + b"a", bytes(4) + b"\0a", bytes(4) + b"a\0..", bytes(4) + b"a\0\xff"],
)
def test_contact_ids_that_were_made_up(payload: bytes) -> None:
    with pytest.raises(InvalidInput):
        decode_contact(to_text(payload))


def test_message_and_contact_ids_are_not_taken_for_each_other() -> None:
    for contact in CONTACTS:
        with pytest.raises(InvalidInput):
            decode(encode_contact(contact))
    for mid in IDS:
        with pytest.raises(InvalidInput):
            decode_contact(encode(mid))


def test_repr_hides_the_contact() -> None:
    assert "vcf" not in repr(CONTACTS[0]) and "personal" not in repr(CONTACTS[0])


def test_event_ids() -> None:
    event = EventId("personal", "A1-B2.ics")
    text = encode_event(event)
    assert decode_event(text) == event and "personal" not in repr(event)
    contact = encode_contact(ContactId("personal", "A1-B2.ics"))
    for wrong, read in ((contact, decode_event), (text, decode_contact), (text, decode)):
        with pytest.raises(InvalidInput):
            read(wrong)
    with pytest.raises(InvalidInput):
        encode_event(EventId("..", "a"))
