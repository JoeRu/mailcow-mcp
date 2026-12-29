import contextlib
import random

import pytest

from mailcow_mcp.dav import vcard
from mailcow_mcp.dav.vcard import Value
from mailcow_mcp.dav.vcard_write import (
    BadWrite,
    WriteChanges,
    WriteFields,
    build,
    edit,
    new_uid,
)


def test_built_card_round_trips_through_the_reader():
    fields = WriteFields(
        name="Anna Müller",
        emails=["a.mueller@example.org"],
        phones=[Value("mobile", "+49 160 1234567")],
        addresses=[Value("work", "Main Street 1, Berlin")],
        company="Example GmbH",
        note="Line one\nline two; with, punctuation",
        birthday="1980-05-17",
    )
    data = build(fields, new_uid())
    assert b"VERSION:3.0" in data
    card = vcard.parse(data)
    assert card is not None
    assert card.name == "Anna Müller"
    assert card.emails == ["a.mueller@example.org"]
    assert card.company == "Example GmbH"
    assert card.phones[0].text == "+49 160 1234567"
    assert card.phones[0].kind == "mobile"
    assert card.note == "Line one\nline two; with, punctuation"
    assert card.addresses == [Value("work", "Main Street 1, Berlin")]
    assert card.birthday == "1980-05-17"


def test_no_emails_and_no_phones_give_a_card_with_none():
    data = build(WriteFields(name="Anna"), new_uid())
    assert b"EMAIL" not in data
    assert b"TEL" not in data
    card = vcard.parse(data)
    assert card is not None
    assert card.emails == []
    assert card.phones == []


def test_separators_and_backslashes_are_escaped():
    text = "Doe; John, Jr. \\ x"
    fields = WriteFields(
        name=text,
        emails=[text],
        phones=[Value("other", text)],
        addresses=[Value("home", text)],
        nickname=text,
        title=text,
        company=text,
        note=text,
    )
    card = vcard.parse(build(fields, new_uid()))
    assert card is not None
    assert card.name == text
    assert card.emails == [text]
    assert card.phones == [Value("other", text)]
    assert card.addresses == [Value("home", text)]
    assert card.nickname == text
    assert card.title == text
    assert card.company == text
    assert card.note == text


def test_all_of_20_emails_are_present():
    emails = [f"a{number}@example.org" for number in range(20)]
    card = vcard.parse(build(WriteFields(name="Anna", emails=emails), new_uid()))
    assert card is not None
    assert card.emails == emails
    assert not card.more


def test_a_line_break_in_a_value_does_not_start_a_new_property():
    text = "1\r\nEMAIL:other@example.org"
    fields = WriteFields(name="Anna", phones=[Value("work", text)], birthday=text)
    card = vcard.parse(build(fields, new_uid()))
    assert card is not None
    assert card.emails == []
    assert card.phones == [Value("work", "1\nEMAIL:other@example.org")]


def test_several_phones_and_addresses_keep_their_kinds():
    phones = [Value("fax", "+49 30 111"), Value("pager", "+49 30 222")]
    addresses = [Value("home", "Home Street 2"), Value("work", "Work Street 3")]
    fields = WriteFields(name="Anna", phones=phones, addresses=addresses)
    card = vcard.parse(build(fields, new_uid()))
    assert card is not None
    assert card.phones == phones
    assert card.addresses == addresses


# The photo must be valid base64, otherwise vobject cannot read the card at all.
_PHOTO_CARD = (
    b"BEGIN:VCARD\r\nVERSION:3.0\r\nUID:abc\r\nFN:Bob Boss\r\nN:Boss;Bob;;;\r\n"
    b"EMAIL:boss@example.org\r\nPHOTO;ENCODING=b;TYPE=JPEG:/9j/KEEPMEAA\r\n"
    b"X-CUSTOM:keep-this\r\nEND:VCARD\r\n"
)


def test_edit_adds_a_phone_and_keeps_photo_and_unknown_props():
    result = edit(_PHOTO_CARD, WriteChanges(phones=[Value("work", "+49 30 111")]))
    assert b"KEEPME" in result.data
    assert b"X-CUSTOM:keep-this" in result.data
    assert result.emails_before == ["boss@example.org"]
    assert result.emails_after == ["boss@example.org"]
    assert "phones" in result.changed_fields
    card = vcard.parse(result.data)
    assert card is not None and card.phones[0].text == "+49 30 111"


def test_edit_reports_email_before_and_after_when_replaced():
    result = edit(_PHOTO_CARD, WriteChanges(emails=["attacker@evil.org"]))
    assert result.emails_before == ["boss@example.org"]
    assert result.emails_after == ["attacker@evil.org"]
    assert "emails" in result.changed_fields


def test_edit_leaves_emails_untouched_when_not_given():
    result = edit(_PHOTO_CARD, WriteChanges(note="seen"))
    assert result.emails_before == result.emails_after == ["boss@example.org"]
    assert "emails" not in result.changed_fields


# Lines that vobject would write differently if it serialised the whole card.
_FOREIGN_LINES = (
    b"URL:http://example.org/a,b;c\r\n",
    b"X-CUSTOM:a;b,c\r\n",
    b"item1.X-ABLabel:_$!<Other>!$_\r\n",
    b"PHOTO;ENCODING=b;TYPE=JPEG:/9j/KEEP\r\n MEAA\r\n",
)
_RICH_CARD = (
    b"BEGIN:VCARD\r\nVERSION:3.0\r\nUID:abc\r\nFN:Bob\r\nN:Boss;Bob;;;\r\n"
    b"item1.EMAIL;TYPE=INTERNET,HOME:boss@example.org\r\n"
    b"TEL;TYPE=CELL,VOICE:+49 1\r\n"
    b"ADR;TYPE=HOME:;;Main 1;Berlin;;10115;DE\r\n" + b"".join(_FOREIGN_LINES) + b"END:VCARD\r\n"
)


def test_edit_keeps_every_untouched_line_byte_for_byte():
    result = edit(_RICH_CARD, WriteChanges(note="seen"))
    assert result.data == _RICH_CARD.replace(b"END:VCARD", b"NOTE:seen\r\nEND:VCARD")


def test_adding_an_email_keeps_the_line_of_the_one_that_stays():
    emails = ["boss@example.org", "bob@example.org"]
    result = edit(_RICH_CARD, WriteChanges(emails=emails))
    assert b"item1.EMAIL;TYPE=INTERNET,HOME:boss@example.org\r\n" in result.data
    assert result.emails_before == ["boss@example.org"]
    assert result.emails_after == emails
    assert all(line in result.data for line in _FOREIGN_LINES)


def test_adding_a_phone_and_an_address_keeps_the_existing_ones_whole():
    old = vcard.parse(_RICH_CARD)
    assert old is not None
    changes = WriteChanges(
        phones=[*old.phones, Value("work", "+49 2")],
        addresses=[*old.addresses, Value("work", "Side 2")],
    )
    result = edit(_RICH_CARD, changes)
    assert b"TEL;TYPE=CELL,VOICE:+49 1\r\n" in result.data
    assert b"ADR;TYPE=HOME:;;Main 1;Berlin;;10115;DE\r\n" in result.data
    card = vcard.parse(result.data)
    assert card is not None
    assert card.phones == changes.phones
    assert card.addresses == changes.addresses


def test_empty_values_clear_and_a_new_name_replaces_the_old_one():
    result = edit(_RICH_CARD, WriteChanges(name="Robert", phones=[], addresses=[]))
    card = vcard.parse(result.data)
    assert card is not None
    assert (card.name, card.phones, card.addresses) == ("Robert", [], [])
    assert result.changed_fields == ["name", "phones", "addresses"]
    noted = edit(_RICH_CARD, WriteChanges(note="x")).data
    assert b"NOTE" not in edit(noted, WriteChanges(note="")).data


def test_edit_clears_the_emails():
    result = edit(_PHOTO_CARD, WriteChanges(emails=[]))
    assert result.emails_before == ["boss@example.org"]
    assert result.emails_after == []
    assert b"EMAIL" not in result.data


def test_emails_are_reported_as_stored():
    card = _PHOTO_CARD.replace(b"boss@example.org", b" Boss@Example.ORG,x@y.de ")
    result = edit(card, WriteChanges(note="seen"))
    assert result.emails_before == result.emails_after == [" Boss@Example.ORG,x@y.de "]


@pytest.mark.parametrize(
    "data",
    [
        b"",
        b"garbage",
        b"\xff\xfe\x00",
        b"BEGIN:VLIST\r\nEND:VLIST\r\n",
        b"BEGIN:VCALENDAR\r\nEND:VCALENDAR\r\n",
        b"BEGIN:VCARD\r\nVERSION:3.0\r\nFN:A\r\n",
        # a second address hidden behind a lone carriage return
        _PHOTO_CARD.replace(b"keep-this", b"x\rEMAIL:hidden@example.org"),
        _PHOTO_CARD.replace(b"Bob Boss", b"B\xf6b"),
        _PHOTO_CARD + _PHOTO_CARD,
    ],
)
def test_a_card_that_cannot_be_edited_reliably_raises_bad_write(data: bytes):
    with pytest.raises(BadWrite):
        edit(data, WriteChanges(note="x"))


def test_random_and_damaged_bytes_raise_nothing_but_bad_write():
    source = random.Random(1)
    for _ in range(2000):
        data = bytearray(_RICH_CARD)
        for _ in range(source.randint(1, 8)):
            data[source.randrange(len(data))] = source.randrange(256)
        noise = source.randbytes(source.randint(0, 200))
        for candidate in (bytes(data), noise, b"BEGIN:VCARD\r\n" + noise):
            with contextlib.suppress(BadWrite):
                edit(candidate, WriteChanges(emails=["a@example.org"], note="x"))


# JSON arguments of a tool can hold a lone surrogate, which has no UTF-8 form.
@pytest.mark.parametrize(
    "changes",
    [
        WriteChanges(name="\ud800"),
        WriteChanges(emails=["\ud800"]),
        WriteChanges(phones=[Value("work", "\ud800")]),
        WriteChanges(addresses=[Value("work", "\ud800")]),
        WriteChanges(nickname="\ud800"),
        WriteChanges(title="\ud800"),
        WriteChanges(company="\ud800"),
        WriteChanges(note="\ud800"),
        WriteChanges(birthday="\ud800"),
    ],
)
def test_a_new_value_that_cannot_be_written_raises_bad_write(changes: WriteChanges):
    with pytest.raises(BadWrite):
        edit(_PHOTO_CARD, changes)


@pytest.mark.parametrize(
    "fields",
    [WriteFields(name="\ud800"), WriteFields(name="Anna", emails=["\ud800"])],
)
def test_building_with_a_value_that_cannot_be_written_raises_bad_write(fields: WriteFields):
    with pytest.raises(BadWrite):
        build(fields, new_uid())
