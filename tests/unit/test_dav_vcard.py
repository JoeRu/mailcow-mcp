import contextlib
import random
import time
import tracemalloc

import pytest
from dav_server import card as vcard
from dav_server import multistatus, response

from mailcow_mcp.dav.vcard import MAX_LINE, MAX_VALUES, BadCard, Card, Value, parse
from mailcow_mcp.dav.xml import read as read_answer


def read(*lines: str, end: str = "\r\n") -> Card:
    card = parse(end.join(["BEGIN:VCARD", "VERSION:3.0", *lines, "END:VCARD"]).encode())
    assert card is not None
    return card


@pytest.mark.parametrize("end", ["\r\n", "\n"])
def test_everything(end: str) -> None:
    card = read(
        "FN:Weber\\, Anna",
        "N:Web\\;er;Anna;;;",
        'item1.EMAIL;TYPE="a:b;c",WORK;X-A=1:a@b.example',
        "TEL;TYPE=WORK,FAX:1",
        "TEL;CELL:2",
        "tel;type=home;type=pref:3",
        "ADR;TYPE=home:;;Str. 1;Ort;;123;DE",
        "NOTE:Zeile\\, mit",
        "  Komma\\nneu\\\\n",
        "ORG:Firma;Abt;",
        "PHOTO;ENCODING=b:AAA",
        " BBB",
        end=end,
    )
    assert (card.name, card.sorted_name) == ("Weber, Anna", "Anna Web;er")
    assert card.emails == ["a@b.example"] and card.company == "Firma, Abt" and card.has_photo
    assert card.phones == [Value("fax", "1"), Value("mobile", "2"), Value("home", "3")]
    assert card.addresses == [Value("home", "Str. 1, Ort, 123, DE")]
    assert card.note == "Zeile, mit Komma\nneu\\n"


def test_fold_within_a_character() -> None:
    data = "BEGIN:VCARD\r\nFN:Ä".encode()
    card = parse(data[:-1] + b"\r\n " + data[-1:])
    assert card is not None and card.name == "Ä"


def test_name_without_fn() -> None:
    assert read("N:Weber;Anna").name == "Anna Weber"
    assert read("X:1").name == ""


def test_other_fields_and_control_characters() -> None:
    card = read(
        "FN:A\x00n\x1bn\ta\x7f",
        "NICKNAME:Anni",
        "TITLE:Chefin",
        "BDAY:1980-02-29",
        "TEL;TYPE=pager,cell:1",
        "TEL;TYPE=voice:2",
        "TEL;TYPE=x-secret,WORK:3",
    )
    assert (card.name, card.nickname, card.title) == ("Ann\ta", "Anni", "Chefin")
    assert card.birthday == "1980-02-29" and not card.has_photo and not card.more
    assert card.phones == [Value("pager", "1"), Value("other", "2"), Value("work", "3")]


def test_fax_before_pager() -> None:
    assert read("TEL;TYPE=fax,pager:1", "TEL;TYPE=pager,fax:2").phones == [
        Value("fax", "1"),
        Value("fax", "2"),
    ]


@pytest.mark.parametrize(
    "line",
    [
        "LOGO;ENCODING=b:AAA",
        "KEY;ENCODING=B:AAA",
        "sound;encoding=base64:AAA",
        "item1.KEY;TYPE=X509;BASE64:AAA",
        "PHOTO;ENCODING=BASE64:AAA",
    ],
)
def test_binary_property_is_passed_over(line: str) -> None:
    card = read("FN:Anna", line, " BBB", "TITLE:after")
    photo = line.startswith("PHOTO")
    assert card == Card(name="Anna", title="after", has_photo=photo)


@pytest.mark.parametrize(
    "line",
    [
        "EMAIL;ENCODING=b:AAA",
        "NOTE;BASE64:AAA",
        "PHOTO;ENCODING=QUOTED-PRINTABLE:=41",
        "PHOTO;QUOTED-PRINTABLE:=41",
        'LOGO;ENCODING="quoted-printable":=41',
        "KEY;ENCODING=b;ENCODING=QUOTED-PRINTABLE:=41",
        "KEY;ENCODING=x-unknown:AAA",
        "PHOTO;X-A=1;\r\n ENCODING=QUOTED-PRINTABLE:=41",
    ],
)
def test_refused_encoding(line: str) -> None:
    with pytest.raises(BadCard):
        read("FN:Anna", line)


@pytest.mark.parametrize("begin", ["BEGIN:VCRD", "BEGIN:", "BEGIN:VCALENDAR"])
def test_garbled_begin(begin: str) -> None:
    with pytest.raises(BadCard):
        parse(f"{begin}\r\nFN:Anna\r\nEND:VCARD".encode())


def test_distribution_list_is_no_card() -> None:
    assert parse(b"BEGIN:VLIST\r\nFN:Team\r\nEND:VLIST") is None


@pytest.mark.parametrize(
    "data",
    [
        *(b"", b"x", b"FN:a", b"BEGIN:VCARD\n:x", b"BEGIN:VCARD\nFN", b"BEGIN:VCARD\nFN:\xff"),
        *(b"BEGIN:VCARD\nFN;ENCODING=QUOTED-PRINTABLE:=41", b"BEGIN:VCARD\nBEGIN:VCARD"),
        *(b"BEGIN:VCARD\nFN;QUOTED-PRINTABLE:=41", b"BEGIN:VCARD\nX-A;ENCODING=b:AA"),
        *(b"BEGIN:VCARD\nX-A", b"BEGIN:VCARD\nFN x:a", b'BEGIN:VCARD\nFN;A=":a'),
    ],
)
def test_broken(data: bytes) -> None:
    with pytest.raises(BadCard):
        parse(data)


@pytest.mark.parametrize(
    ("line", "field"),
    [("EMAIL:a@b.example", "emails"), ("TEL:1", "phones"), ("ADR:;;Str.", "addresses")],
)
def test_too_many_values(line: str, field: str) -> None:
    card = read(*[line] * MAX_VALUES)
    assert len(getattr(card, field)) == MAX_VALUES and not card.more
    card = read(*[line] * (MAX_VALUES + 1))
    assert len(getattr(card, field)) == MAX_VALUES and card.more


def test_long_note_is_cut() -> None:
    card = read("NOTE:" + "ä" * 100_000, "TITLE:after")
    assert card.note == "ä" * ((MAX_LINE - 1) // 2)
    assert card.title == "after"


def test_long_folded_note_is_cut() -> None:
    card = read("NOTE:", *[" " + "a" * 1000] * 100, *[" "] * 100_000, "TITLE:after")
    assert card.note == "a" * (MAX_LINE - 1)
    assert card.title == "after"


def test_random_input() -> None:
    tokens = [
        *("BEGIN:VCARD", "END:VCARD", "VLIST", "\r\n", "\n", "\r", " ", "\t", ":", ";", ","),
        *("\\", "=", '"', ".", "item1.", "FN", "N", "ORG", "EMAIL", "TEL", "ADR", "NOTE"),
        *("PHOTO", "TYPE", "ENCODING", "work", "a", "Ä", "\x00"),
    ]
    encoded = [token.encode() for token in tokens] + [b"\xff", b"\xc3"]
    chance = random.Random(1)
    started = time.monotonic()
    for number in range(20_000):
        data = b"".join(chance.choices(encoded, k=chance.randrange(30)))
        if number % 2:
            data = b"BEGIN:VCARD\n" + data
        try:
            card = parse(data)
        except BadCard:
            continue
        assert card is None or isinstance(card, Card)
    assert time.monotonic() - started < 10


@pytest.mark.parametrize("token", [",", "a,", ";a", ";", "\\", '"'])
@pytest.mark.parametrize(
    "start",
    ["NOTE:", "N:", "ORG:", "ADR:", "TEL:", "TEL;", "TEL;TYPE=", 'TEL;TYPE="'],
)
def test_long_lines_are_fast(start: str, token: str) -> None:
    data = ("BEGIN:VCARD\n" + start + token * 200_000 + "\nEND:VCARD").encode()
    started = time.monotonic()
    with contextlib.suppress(BadCard):
        parse(data)
    assert time.monotonic() - started < 1


@pytest.mark.parametrize(
    "lines",
    [
        ("PHOTO;ENCODING=b:" + "A" * 74, *[" " + "A" * 74] * 13_400),
        ("NOTE:" + "ä" * 524_000,),
    ],
    ids=["photo", "note"],
)
def test_memory_of_a_large_card(lines: tuple[str, ...]) -> None:
    data = multistatus(response("/a/x", card=vcard("Anna", *lines)))
    assert len(data) > 1_000_000
    tracemalloc.start()
    try:
        pieces = (data[at : at + 65536] for at in range(0, len(data), 65536))
        entries = list(read_answer(pieces))
        card = parse(entries[0].values["card"])
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
    assert card is not None and card.name == "Anna" and not entries[0].too_large
    assert peak < 2.5 * 1024 * 1024, peak
