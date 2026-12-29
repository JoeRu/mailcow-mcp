from mailcow_mcp.dav import vcard
from mailcow_mcp.dav.vcard import Value
from mailcow_mcp.dav.vcard_write import WriteFields, build, new_uid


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
