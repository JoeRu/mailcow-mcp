import base64
import random
import time
from datetime import UTC, datetime

import pytest

from mailcow_mcp.mail import parse
from mailcow_mcp.mail.errors import TooLarge
from mailcow_mcp.mail.parse import (
    Address,
    clean_filename,
    decode_text,
    decode_transfer,
    html_to_text,
    parse_addresses,
    parse_date,
    parse_headers,
    parse_response,
    parse_sender,
    read_structure,
)


def structure(text: str) -> parse.Structure:
    (value,) = parse_response([text.encode()])
    return read_structure(value)


def leaf(kind: str = "plain", extra: str = "NIL NIL NIL NIL", params: str = "NIL") -> str:
    return f'("text" "{kind}" {params} NIL NIL "7bit" 10 1 {extra})'


PNG = '("image" "png" ("name" "a.png") NIL NIL "base64" 400 NIL NIL NIL NIL)'


def body_numbers(plan: parse.Plan) -> list[object]:
    return [
        [body_numbers(option) for option in item] if isinstance(item, tuple) else item.number
        for item in plan
    ]


# --- IMAP responses


def test_response_values() -> None:
    records = [
        (b'1 (UID 5 X "a \\"q\\" \\\\" BODY[HEADER.FIELDS (TO CC)]<0> {5}', b"a)\r\n("),
        b' FLAGS (\\Seen $x) N NIL Q "NIL" D "12")',
        b"2 (UID 6)",
    ]
    assert parse_response(records) == [
        1,
        [
            *(b"UID", 5, b"X", b'a "q" \\', b"BODY[HEADER.FIELDS (TO CC)]<0>", b"a)\r\n("),
            *(b"FLAGS", [b"\\Seen", b"$x"], b"N", None, b"Q", b"NIL", b"D", b"12"),
        ],
        2,
        [b"UID", 6],
    ]


@pytest.mark.parametrize("raw", [b"(", b")", b'"open', b"(a", b"a {3}"])
def test_broken_response_is_an_error(raw: bytes) -> None:
    with pytest.raises(ValueError):
        parse_response([raw])


# --- structure


def test_single_part() -> None:
    result = structure(leaf(params='("charset" "utf-8")'))
    assert body_numbers(result.body) == ["1"]
    assert result.parts["1"].charset == "utf-8"
    assert result.attachments == ()
    assert not result.partial


def test_alternative_prefers_plain_text() -> None:
    result = structure(f'({leaf("html")}{leaf()} "alternative" NIL NIL NIL)')
    assert body_numbers(result.body) == [[["2"], ["1"]]]


def test_mixed_with_related_and_attachment() -> None:
    related = f'({leaf("html")}{PNG} "related" NIL NIL NIL)'
    alternative = f'({leaf()}{related} "alternative" NIL NIL NIL)'
    result = structure(f'({alternative}{PNG}{leaf()} "mixed" NIL NIL NIL)')
    assert body_numbers(result.body) == [[["1.1"], ["1.2.1"]], "3"]
    assert [a.number for a in result.attachments] == ["1.2.2", "2"]
    assert result.attachments[1].filename == "a.png"


def test_text_marked_as_attachment_is_not_body() -> None:
    attached = leaf(extra='NIL ("attachment" ("filename" "notes.txt")) NIL NIL')
    result = structure(f'({leaf()}{attached} "mixed" NIL NIL NIL)')
    assert body_numbers(result.body) == ["1"]
    assert [a.filename for a in result.attachments] == ["notes.txt"]


def test_no_text_part() -> None:
    result = structure(PNG)
    assert result.body == ()
    assert [a.number for a in result.attachments] == ["1"]


def test_nested_message_is_an_attachment_with_numbered_parts() -> None:
    envelope = "(" + "NIL " * 9 + "NIL)"
    inner = f'({leaf()}{PNG} "mixed" NIL NIL NIL)'

    def message(content: str) -> str:
        return f'("message" "rfc822" NIL NIL NIL "7bit" 900 {envelope} {content} 20 NIL NIL NIL)'

    result = structure(f'({leaf()}{message(inner)}{message(leaf())} "mixed" NIL NIL NIL)')
    assert body_numbers(result.body) == ["1"]
    assert [a.number for a in result.attachments] == ["2", "2.1", "2.2", "3", "3.1"]
    assert result.attachments[0].content_type == "message/rfc822"


@pytest.mark.parametrize("kind", ["multipart", "message"])
def test_10000_nested_parts_do_not_exhaust_recursion(kind: str) -> None:
    n = 10_000
    if kind == "multipart":
        text = "(" * n + leaf() + ' "mixed" NIL NIL NIL)' * n
    else:
        text = '("message" "rfc822" NIL NIL NIL "7bit" 9 NIL ' * n + leaf() + " 1)" * n
    assert structure(text).partial


def test_10000_sibling_parts_are_capped() -> None:
    result = structure("(" + PNG * 10_000 + ' "mixed" NIL NIL NIL)')
    assert result.partial
    assert len(result.parts) == parse.MAX_PARTS


@pytest.mark.parametrize("text", ["()", "(NIL)", '("text")', '(() "mixed")', "(1 2 3 4 5 6 7 8 9)"])
def test_odd_structures_do_not_crash(text: str) -> None:
    structure(text)


def test_content_type_is_validated() -> None:
    result = structure('("a b" "c\\"d" NIL NIL NIL "7bit" 1 NIL NIL NIL NIL)')
    assert result.attachments[0].content_type == "application/octet-stream"


# --- file names


@pytest.mark.parametrize(
    ("params", "expected"),
    [
        ('"filename" "=?utf-8?B?R3LDtsOfZS5wZGY=?="', "Größe.pdf"),
        ('"filename" "=?iso-8859-1?Q?Gr=F6=DFe_1?= =?iso-8859-1?Q?.pdf?="', "Größe 1.pdf"),
        ('"filename*" "utf-8\'de\'Gr%C3%B6%C3%9Fe.pdf"', "Größe.pdf"),
        (
            '"filename*1*" "%B6%C3%9Fe" "filename*0*" "UTF-8\'\'Gr%C3" "filename*2" ".pdf"',
            "Größe.pdf",
        ),
        ('"filename*0" "long " "filename*1" "name.txt"', "long name.txt"),
        ('"filename*" "nonsense\'\'a%FFb"', "aÿb"),
        ('"filename*x" "y"', None),
        ('"filename" "../../etc/passwd"', "_.._etc_passwd"),
    ],
)
def test_attachment_names(params: str, expected: str | None) -> None:
    text = f'("image" "png" NIL NIL NIL "base64" 4 NIL ("attachment" ({params})) NIL NIL)'
    assert structure(text).attachments[0].filename == expected


@pytest.mark.parametrize(
    ("name", "expected"),
    [
        ("..", None),
        ("", None),
        ("C:\\temp\\x.exe", "C:_temp_x.exe"),
        ("a\0\r\n\tb.txt", "a b.txt"),
        ("invoice\u202efdp.exe", "invoicefdp.exe"),
    ],
)
def test_clean_filename(name: str, expected: str | None) -> None:
    assert clean_filename(name) == expected


def test_long_filename_keeps_its_extension() -> None:
    name = clean_filename("x" * 5000 + ".pdf")
    assert name is not None and len(name) <= 200 and name.endswith(".pdf")


# --- text decoding


@pytest.mark.parametrize(
    ("data", "charset"),
    [
        ("Größe".encode(), "utf-8"),
        ("Größe".encode(), None),
        ("Größe".encode(), "no-such-charset"),
        ("Größe".encode(), "us-ascii"),
        ("Größe".encode(), "iso-8859-1"),
        ("Größe".encode("latin-1"), "utf-8"),
        ("Größe".encode("latin-1"), None),
        ("Größe".encode("latin-1"), "us-ascii"),
        ("Größe".encode("latin-1"), "ISO-8859-1"),
        ("Größe".encode("utf-16"), "utf-16"),
        ("Größe".encode(), "zlib_codec"),
        ("Größe".encode(), "punycode"),
        ("Größe".encode(), "../../x\0"),
    ],
)
def test_text_is_readable_with_any_charset(data: bytes, charset: str | None) -> None:
    assert decode_text(data, charset) == "Größe"


def test_one_broken_byte_does_not_spoil_utf8() -> None:
    assert decode_text("Größe".encode() + b"\xff!", "utf-8") == "Größe\ufffd!"


def test_character_cut_at_the_end_is_dropped() -> None:
    assert decode_text("aö".encode()[:-1], "utf-8") == "a"


def test_transfer_encodings() -> None:
    def decode(data: bytes, encoding: str, limit: int = 1000) -> bytes:
        chunks = [data[i : i + 3] for i in range(0, len(data), 3)]
        decoded, damaged = decode_transfer(chunks, encoding, limit)
        assert not damaged
        return decoded

    assert decode(b"SGVs\r\nbG8g\r\nd29ybGQ=\r\n", "base64") == b"Hello world"
    assert decode(b"SGVsbG8gd29ybA", "base64") == b"Hello worl"
    assert decode(b"Gr=C3=B6=\r\n=C3=9Fe = \r\nx=", "quoted-printable").startswith("Größe".encode())
    assert decode(b"raw \xff", "8bit") == b"raw \xff"


@pytest.mark.parametrize("encoding", ["base64", "quoted-printable", "7bit"])
def test_decoded_size_is_limited(encoding: str) -> None:
    seen = []

    def chunks():  # type: ignore[no-untyped-def]
        for i in range(100):
            seen.append(i)
            yield b"QUFB" * 99 + b"\r\n"

    with pytest.raises(TooLarge):
        decode_transfer(chunks(), encoding, 1000)
    assert len(seen) < 10


# --- headers


def test_headers_are_unfolded_and_decoded() -> None:
    raw = (
        b"Subject: =?utf-8?q?Gr=C3?=\r\n =?utf-8?q?=B6=C3=9Fe?= and\r\n\tmore\r\n"
        b"broken line\r\nX-Raw: Gr\xc3\xb6\xc3\x9fe\r\nsubject: second\r\n\r\n"
    )
    headers = parse_headers(raw)
    assert headers["subject"] == ["=?utf-8?q?Gr=C3?= =?utf-8?q?=B6=C3=9Fe?= and more", "second"]
    assert parse.header_text(headers["subject"][0]) == "Größe and more"
    assert headers["x-raw"] == ["Größe"]


@pytest.mark.parametrize(
    "value", ["=?utf-8?b?!!!?=", "=?x?q?a?=", "=?utf-8?q?", "=?=?=?", "=??q??=", "=?utf-8?b?A?="]
)
def test_broken_encoded_words_do_not_crash(value: str) -> None:
    parse.header_text(value)


def test_header_text_has_no_control_characters() -> None:
    assert parse.header_text("=?utf-8?q?a=0D=0AFrom:_x=00=E2=80=AEb?=") == "a From: xb"


def test_addresses() -> None:
    value = (
        '"Doe, \\"J\\" (x)" <john@example.org>, plain@example.org, '
        "=?utf-8?q?J=C3=B6rg=2C_=3Cfake=40example=2Ecom=3E?= <joerg@example.org>, "
        "old@example.org (Old (nested) Style), Team: a@example.org, b@example.org;, "
        "undisclosed-recipients:;"
    )
    addresses, more = parse_addresses([value], 100)
    assert addresses == (
        Address('Doe, "J" (x)', "john@example.org"),
        Address("", "plain@example.org"),
        Address("Jörg, <fake@example.com>", "joerg@example.org"),
        Address("Old (nested) Style", "old@example.org"),
        Address("", "a@example.org"),
        Address("", "b@example.org"),
    )
    assert not more


def test_address_count_is_capped() -> None:
    addresses, more = parse_addresses(["a@example.org," * 1000], 100)
    assert len(addresses) == 100
    assert more


def test_dates() -> None:
    assert parse_date("Wed, 23 Dec 2026 10:00:00 +0000") == datetime(2026, 12, 23, 10, tzinfo=UTC)
    for bad in (
        "",
        "x",
        "Wed, 99 Dec 99999 99:99:99 +9999",
        "1 Jan 2026 10:00 +999999",
        "0" * 9999,
    ):
        assert parse_date(bad) is None


# --- HTML


def test_html_to_text() -> None:
    html = """<html><head><title>T</title><style>p{x}</style></head><body>
    <h1>Hello &amp; welcome</h1><p>One<br>two   three</p>
    <script>evil("</p>")</script><!-- comment <p>no</p> -->
    <ul><li>first<li>second</ul>
    <table><tr><td>a<td>b</tr><tr><td>c</td></tr></table>
    <a href="https://example.org/?a=1&amp;b=2">click <b>here</b></a>
    <a href='https://example.org/'>https://example.org/</a>
    <a href="javascript:alert(1)">js</a> <img src="https://t.example/p.gif" alt="logo">
    </body></html>"""
    text, partial = html_to_text(html)
    assert text == (
        "Hello & welcome\n\nOne\ntwo three\n\n- first\n- second\n\na b\nc\n\n"
        "click here <https://example.org/?a=1&b=2> https://example.org/ js [logo]"
    )
    assert not partial


@pytest.mark.parametrize(
    "tag",
    [
        "<div hidden>",
        '<div style="color:red; DISPLAY : none !important">',
        "<div style='visibility:hidden'>",
        "<div style=display:none>",
        '<div style="font-size:0px">',
        '<div style="opacity:0">',
        '<div style="mso-hide:all">',
        '<div style="display&#58;none">',
        '<div style="color:#fff">',
        '<div style="color:WHITE">',
        '<div style="color:rgb(254, 255,250)">',
        '<div style="color:transparent">',
        '<div style="color:rgba(0,0,0,0)">',
        '<div style="color:#12345600">',
        '<div style="background-color:#222;color:#232323">',
        '<div style="background:black;color:#000">',
        '<font color="#ffffff">',
        '<div style="font-size:1px">',
        '<div style="font-size:.1em">',
        '<div style="opacity:0.01">',
        '<div style="height:0;overflow:hidden">',
        '<div style="width:1px;height:1px;overflow:hidden">',
        '<div style="position:absolute;left:-9999px">',
        '<div style="position:absolute; clip: rect(1px, 1px, 1px, 1px)">',
        '<div style="text-indent:-9999px">',
        "<template>",
        "<head><title>",
        "<style>",
        "<script>",
    ],
)
def test_hidden_content_is_dropped(tag: str) -> None:
    name = tag.strip("<>").split()[0]
    if name == "head><title":
        name = "title"
    text, _ = html_to_text(f"a {tag}secret<p>secret <i>x</i></p></{name}> b")
    assert "secret" not in text
    assert text.split() == ["a", "b"]


@pytest.mark.parametrize(
    "tag",
    [
        '<p style="font-size:0.9em;opacity:0.5;display:block">',
        '<p style="font-size:3px;color:#eee">',
        '<p style="background:#000;color:#fff">',
        '<p style="background:url(x.png);color:#fff">',
        '<p style="background-image:url(x.png);color:#fff">',
        '<p style="background:linear-gradient(red,blue);color:#fff">',
        '<p style="color:var(--x)">',
        '<p style="color:#fff9;background:#333">',
        '<p style="position:absolute;left:-20px;height:0">',
        '<p style="text-indent:-2em">',
        '<div bgcolor="#000000"><p style="color:#fff">',
        '<div background="x.png"><font color="white">',
        '<div style="color:#fff"><a href="x">',  # links have a colour of their own
        '<div style="color:#fff"><p style="color:#000">',
        '<div style="color:#000;background:#fff"><p style="color:inherit">',
        "<style>.x{background:#000}</style><div class=x><p style='color:#fff'>",
        "<style>td{background:#000}</style><p style='color:#fff'>",
        "<style>body{background:#000}</style><p style='color:#fff'>",
        "<p style='color:#fff'><style>.a .b{background:#000}</style>",
        "<style>@media (max-width:600px){.x{display:none}}</style><p class=x>",
        "<style>/* .x{display:none} */ .y{display:none}</style><p class=x>",
        "<!--[if mso]><style>.x{display:none}</style><![endif]--><p class=x>",
        "<style>.x{display:none}</style><p class=x style='display:block'>",
        "<style>.x .y{display:none} p:hover{display:none}</style><p class='x y'>",
    ],
)
def test_visible_styles_are_kept(tag: str) -> None:
    """Text that the user sees must not be missing. If in doubt, it stays."""
    assert html_to_text(f"{tag}a</p>")[0] == "a"


@pytest.mark.parametrize(
    "rule",
    [
        ".x{display:none}",
        "p{color:red} p.x , .other { DISPLAY : none !important }",
        "#i{font-size:0}",
        "p{display:none}",
        "div.x{color:red}.x{color:#fff;}",
        "<!-- .x{opacity:0} -->",
        "/* } */ .x{visibility:hidden}",
        "@charset 'utf-8'; .x{display:none}",
        "@media print{p{color:red}} .x{display:none}",
        "body{background:#123456}.x{color:#123456}",
        ".x{display:block}.x{display:none}",
    ],
)
@pytest.mark.parametrize("before", [True, False])
def test_text_hidden_by_a_rule_is_dropped(rule: str, before: bool) -> None:
    text = "<p class='y X' id=i>secret</p><div>a</div>"
    style = f"<style type='text/css'>{rule}</style>"
    assert html_to_text(style + text if before else text + style)[0] == "a"


@pytest.mark.parametrize(
    ("text", "clean"),
    [
        ("a\U000e0100b\U000e01efc", "abc"),
        ("a" + "\u200d\u200c" * 20 + "b", "ab"),
        ("a" + "\ufe00\ufe0f\u034f" * 9 + "b", "ab"),
        ("a" + "\u200d\u200c\u200b" * 40 + "b", "ab"),  # with one that is always removed
        ("a" + "\ufe00\U000e0100" * 9 + "b", "ab"),
        ("\u2764\ufe0f\u200d\U0001f525 \U0001f469\u200d\U0001f4bb", None),
        ("\u0645\u06cc\u200c\u062e\u0648\u0627\u0647\u0645", None),  # Persian
        ("\u0915\u094d\u200d\u0937 Zei\xadlen 1\ufe0f\u20e3", None),
    ],
)
def test_long_runs_of_invisible_characters_are_removed(text: str, clean: str | None) -> None:
    assert parse.clean_text(text) == (text if clean is None else clean)
    assert parse.header_text(text) == (text if clean is None else clean)


@pytest.mark.parametrize(
    "html",
    ["1 < 2 & 3", "<", "</", "<a href=", '<a href="x', "<!--", "<!", "<p", "</>", "<script>"],
)
def test_broken_html_does_not_crash(html: str) -> None:
    html_to_text(html)


def test_text_after_stray_less_than_is_kept() -> None:
    assert html_to_text("1 < 2 and 3 <4")[0] == "1 < 2 and 3 <4"


SIZE = 1 << 20
HOSTILE = {
    "nested": "<div>",
    "nested-p": "<div><p>",
    "unmatched": "<x></q>",
    "formatting": "<font size=1><b><p>x",
    "tables": "<table>x<tr>x",
    "links": '<a href="',
    "quotes": "<a '\"",
    "comments": "<!--",
    "less-than": "<",
    "entities": "&amp;",
    "spaces": "<p>  </p>   ",
    "closed": "<b></b>",
    "attributes": "<p a a=b ",
    "style": "<p style='display :  : ",
    "rules": "<style>.a,.b,p{color:red}</style><p class='a b a'>x",
    "braces": "<style>{{{{}}/*",
    "one-style": "a{{,/*",
}


@pytest.mark.parametrize("name", [*HOSTILE, "many-attributes", "one-text", "newlines"])
def test_html_conversion_is_linear(name: str) -> None:
    if name == "many-attributes":
        html = "<p " + " ".join(f"a{i}=1" for i in range(SIZE // 8)) + ">x"
    elif name == "one-style":
        html = "<style>" + HOSTILE[name] * (SIZE // 6) + "</style><p class=x>x"
    elif name == "one-text":
        html = "<p>" + " x" * (SIZE // 2)
    elif name == "newlines":
        html = "<pre>" + "\n" * SIZE
    else:
        html = HOSTILE[name] * (SIZE // len(HOSTILE[name]))
    start = time.process_time()
    html_to_text(html)
    # Quadratic versions of these need minutes.
    assert time.process_time() - start < 8


@pytest.mark.parametrize(
    "unit", ["(", '"', '\\"', "<", "=?", "=?a?q?", "a,", ":", ";", "=?a?q?b?= ", " ", "<a", '"\\']
)
def test_header_parsing_is_linear(unit: str) -> None:
    value = unit * (parse.MAX_HEADER_BYTES // len(unit))
    start = time.process_time()
    parse_headers(b"To: " + value.encode())
    parse_addresses([value], 100)
    parse_sender([value])
    parse.header_text(value)
    parse.message_ids(value)
    assert time.process_time() - start < 2


def test_repr_shows_no_content() -> None:
    assert "x@example.org" not in repr(Address("Name", "x@example.org"))


def test_size_and_visibility_can_be_set_back_inside() -> None:
    # Common in newsletters: the cell has no font size, its content does.
    html = '<td style="font-size:0">x<div style="font-size:13px">text</div></td>'
    assert html_to_text(html)[0] == "text"
    html = '<p style="visibility:hidden">x<b style="visibility:visible">text</b></p>'
    assert html_to_text(html)[0] == "text"


def test_badly_nested_end_tag_does_not_reveal_hidden_text() -> None:
    assert html_to_text('a <span style="display:none">x</font>secret</span> b')[0] == "a b"


def test_too_deep_html_is_marked_as_partial() -> None:
    text, partial = html_to_text("start" + "<div>" * 1000 + "end")
    assert text == "start"
    assert partial


# --- limits against hostile mail


def test_unknown_charsets_are_never_looked_up(monkeypatch: pytest.MonkeyPatch) -> None:
    # Python tries to import a module for each unknown name.
    def lookup(name: str) -> None:
        raise AssertionError(name)

    monkeypatch.setattr(parse.codecs, "lookup", lookup)
    monkeypatch.setattr(parse.codecs, "getincrementaldecoder", lookup)
    for name in ("x1", "cp99999", "iso8859-99", "mac-x", "punycode", "aliases", "utf-9"):
        assert parse._codec(name) is None


@pytest.mark.parametrize(
    ("name", "text"),
    [
        *(("UTF-8", "ö"), ("utf8", "ö"), ("ISO-8859-15", "€"), ("iso8859-15", "€")),
        *(("windows-1251", "Ж"), ("KOI8-R", "Ж"), ("Shift_JIS", "日"), ("ISO-2022-JP", "日")),
        *(("GB2312", "中"), ("gb18030", "中"), ("Big5", "中"), ("EUC-KR", "한")),
        *(("ks_c_5601-1987", "한"), ("macintosh", "ö"), ("cp874", "ก"), ("latin2", "ő")),
    ],
)
def test_common_charsets_are_known(name: str, text: str) -> None:
    codec = parse._codec(name)
    assert codec is not None
    assert text.encode(codec).decode(codec) == text
    assert decode_text(text.encode(codec), name) == text


def test_hostile_charset_names_are_cheap() -> None:
    subject = "".join(f"=?c{i:x}?q?a?=" for i in range(1300))
    start = time.process_time()
    for _ in range(50):
        parse.header_text(subject)
    name = "".join(f"=?d{i:x}?q?a?=" for i in range(150_000))
    structure(f'("image" "png" NIL NIL NIL "base64" 4 NIL ("attachment" ("filename" "{name}")))')
    assert time.process_time() - start < 2


def test_encoded_words_per_header_are_capped() -> None:
    text = parse.header_text("=?utf-8?q?a?= " * 1000)
    assert text.startswith("a" * 200)
    assert text.count("=?utf-8?q?a?=") == 800


def test_long_parameters_are_cut_before_decoding() -> None:
    parameters = {"name": b"x" * 100_000, "a*": b"utf-8''" + b"y" * 100_000}
    parameters |= {f"b*{i}": b"z" * 1000 for i in range(400)}
    for name in ("name", "a", "b"):
        value = parse._parameter(parameters, name)
        assert value is not None and len(value) <= 4096


def test_header_lines_end_only_at_lf() -> None:
    for char in ("\r", "\x0b", "\x0c", "\x1c", "\x1d", "\x1e", "\x85", "\u2028", "\u2029"):
        raw = f"Subject: hi{char}From: x@example.org\r\nTo: a@example.org\n\r\n".encode()
        headers = parse_headers(raw)
        assert headers.keys() == {"subject", "to"}
        assert parse.header_text(headers["subject"][0]).split() == ["hi", "From:", "x@example.org"]
    assert parse_headers(b"From\x0b: x@example.org\r\n").keys() == {"from\x0b"}


def test_joined_base64_blocks_are_decoded() -> None:
    data = b"QQ==\r\nQkM=\r\nREVG\r\nRw=="
    for size in (1, 2, 3, 5, 100):
        chunks = [data[i : i + size] for i in range(0, len(data), size)]
        assert decode_transfer(chunks, "base64", 100) == (b"ABCDEFG", False)


@pytest.mark.parametrize(
    "tail",
    [
        b"\r\nThis is a footer\r\n",  # letters only, but not base64
        b"\r\nRegards\r\n",
        b"\r\n--\r\nQkJC\r\n",
        b"\r\nQ=\r\n",
        b"\r\nQkJC\xff\r\n",
    ],
)
@pytest.mark.parametrize("size", [1, 7, 1000])
def test_text_after_base64_is_damage_not_data(tail: bytes, size: int) -> None:
    data = b"QUFB\r\nQQ==" + tail
    chunks = [data[i : i + size] for i in range(0, len(data), size)]
    assert decode_transfer(chunks, "base64", 100) == (b"AAAA", True)


def test_joined_base64_in_one_long_line() -> None:
    data = b"QQ==" + b"QUFB" * 100_000 + b"QkI="
    chunks = [data[i : i + 1000] for i in range(0, len(data), 1000)]
    assert decode_transfer(chunks, "base64", 10**6) == (b"A" * 300_001 + b"BB", False)


@pytest.mark.parametrize("unit", [b"A=", b"QQ==", b"QQ==\r\n", b"QUE=", b"QQ==\r\nQUFB", b"="])
def test_many_joined_base64_blocks_are_cheap(unit: bytes) -> None:
    size = 10 * 1024 * 1024
    data = unit * (size // len(unit))
    chunks = [data[i : i + 1024 * 1024] for i in range(0, len(data), 1024 * 1024)]
    start = time.process_time()
    decoded, damaged = decode_transfer(chunks, "base64", size)
    assert time.process_time() - start < 1
    assert len(decoded) < 100_000
    assert damaged or unit == b"="  # nothing but padding


def test_quoted_printable_in_one_line_is_decoded_in_chunks() -> None:
    seen = []

    def chunks():  # type: ignore[no-untyped-def]
        for i in range(100):
            seen.append(i)
            yield b"=41B" * 100

    with pytest.raises(TooLarge):
        decode_transfer(chunks(), "quoted-printable", 1000)
    assert len(seen) < 10
    data = b"=C3=B6x=\r\ny=3D= " * 20
    whole, _ = decode_transfer([data], "quoted-printable", 1000)
    for size in range(1, 9):
        pieces = [data[i : i + size] for i in range(0, len(data), size)]
        assert decode_transfer(pieces, "quoted-printable", 1000) == (whole, False)


# --- sender


@pytest.mark.parametrize(
    ("value", "sender"),
    [
        ("a@example.org", Address("", "a@example.org")),
        ("John Q. Doe <a@example.org>", Address("John Q. Doe", "a@example.org")),
        ('"Doe, John: x@y" < a@example.org >', Address("Doe, John: x@y", "a@example.org")),
        ("=?utf-8?q?J=C3=B6rg?= <a@example.org> (home)", Address("Jörg", "a@example.org")),
        ("Jörg <a@example.org>", Address("Jörg", "a@example.org")),
        ("a@example.org (John (Q.) Doe)", Address("John (Q.) Doe", "a@example.org")),
        ("<a@[192.0.2.1]>", Address("", "a@[192.0.2.1]")),
    ],
)
def test_one_complete_mailbox_is_a_clear_sender(value: str, sender: Address) -> None:
    assert parse_sender([value]) == (sender, False)


@pytest.mark.parametrize(
    "value",
    [
        "a@x.example From: Boss <ceo@company.example>",
        "<ceo@company.example> <evil@x.example>",
        "Boss <ceo@company.example>: evil@x.example",
        "a@x.example, b@x.example",
        "a@x.example; b@x.example",
        "a@x.example,",
        "Team: a@x.example;",
        "<evil@x.example> ceo@company.example",
        "Boss <ceo@company.example",
        "Boss (<ceo@company.example>",
        '"Boss <ceo@company.example>',
        "<@company.example:evil@x.example>",
        "<ceo@company.example@x.example>",
        '"ceo@company.example"@x.example',
        "ceo@company.example evil@x.example",
        "ceo@company.example(x)evil@x.example",
        "<ceo@company.example>>",
        "<<ceo@company.example>",
        "<ceo@company.example evil@x.example>",
        "Boss",
        "Boss <>",
        "",
    ],
)
def test_anything_else_is_an_ambiguous_sender(value: str) -> None:
    assert parse_sender([value])[1]


def test_number_of_sender_headers() -> None:
    assert parse_sender([]) == (None, False)
    sender = Address("", "a@example.org")
    assert parse_sender(["a@example.org", "b@example.org"]) == (sender, True)


# --- addresses that look like another one


@pytest.mark.parametrize(
    "value",
    [
        "ceo@company\x01.example",
        "Boss <ceo@company\x00.example>",
        "ceo@comp\u200bany.example",
        "ceo@comp\u00adany.example",
        "Boss <ceo@comp\u00adany.example>",
        "c\u00adeo@company.example",
        "ceo@company\u3164.example",  # a letter by category, but blank
        *(f"ceo@comp{char}any.example" for char in "\u115f\u1160\u3164\uffa0\u034f\u17b4\ufe0f"),
        *(f'"c{char}eo"@company.example' for char in "\u115f\u1160\u3164\uffa0\u034f\ufe0f"),
        "a" * 65 + "@company.example",
        '"' + "a b" * 22 + '"@company.example',
        "ceo@" + "a" * 64 + ".example",
        "ceo@" + "ü" * 64 + ".example",
        "ceo@" + "a." * 124 + "abcdef",  # 254 characters
        "ceo@" + "ü." * 60 + "example",  # only 127 before the conversion
        "ceo@[1]",
        "ceo@[1.2.3.256]",
        "ceo@[01.2.3.4]",
        "ceo@[2001:db8::1]",
        "ceo@[IPv6:1.2.3.4]",
        "ceo@[IPv6:1::2::3]",
        "ceo@company\u3002example",
        "ceo@company.example\u0338x.example",  # looks like a slash
        "ceo@company.\u0338example",
        "ceo@\u0903company.example",
        "ceo@company\u2024example",
        'ceo@"company.example"',
        '<ceo@company.example"      .evil.example">',
        '"Boss"evil@x.example',
        'evil"Boss"@x.example',
        "ceo@company_x.example",
        "ceo@-company.example",
        "ceo@company..example",
        "ceo@company.example.",
        "ceo@[company.example]",
        "ceo@straße.example",
        "jörg@example.org",
        ".a@example.org",
        "=?utf-8?q?ceo@company.example?=@x.example",
        "<=?utf-8?q?ceo@company.example?=@x.example>",
        "=?utf-8?q?ceo?= , evil@x.example",
        "ceo@company.example <evil@x.example>",
        '"a"@x.example <"b"@x.example>',
        "ceo@\u212aompany.example <ceo@kompany.example>",  # Kelvin sign, lower case is k
    ],
)
def test_misleading_address_is_ambiguous(value: str) -> None:
    assert parse_sender([value])[1]


@pytest.mark.parametrize(
    ("value", "sender"),
    [
        ("a@x.example <a@x.example>", Address("a@x.example", "a@x.example")),
        ("A@X.example <a@x.example>", Address("A@X.example", "a@x.example")),
        (
            '"ceo@company.example" <evil@x.example>',
            Address("ceo@company.example", "evil@x.example"),
        ),
        ("a@bücher.example", Address("", "a@bücher.example")),
        ("a@bu\u0308cher.example", Address("", "a@bu\u0308cher.example")),
        ("Boss <a@हिन्दी.भारत>", Address("Boss", "a@हिन्दी.भारत")),
        ("a@தமிழ்.இந்தியா", Address("", "a@தமிழ்.இந்தியா")),
        ("Boss <root@localhost>", Address("Boss", "root@localhost")),
        ("<a@[IPv6:2001:db8::1]>", Address("", "a@[IPv6:2001:db8::1]")),
        ("a@[192.0.2.1]", Address("", "a@[192.0.2.1]")),
        ("a" * 64 + "@x.example", Address("", "a" * 64 + "@x.example")),
        ("a@" + "b" * 63 + ".example", Address("", "a@" + "b" * 63 + ".example")),
        ("a@" + "b." * 123 + "example", Address("", "a@" + "b." * 123 + "example")),
        ('"john doe"@x.example', Address("", "john doe@x.example")),
        ("=?utf-8?q?Doe,_J:_a@b?= <a@x.example>", Address("Doe, J: a@b", "a@x.example")),
        ("=?utf-8?q?Doe,?= =?utf-8?Q?_J?= <a@x.example>", Address("Doe, J", "a@x.example")),
        ('"\u2764\ufe0f Shop" <a@x.example>', Address("\u2764\ufe0f Shop", "a@x.example")),
        ("B\u00adoss <a@x.example>", Address("B\u00adoss", "a@x.example")),
    ],
)
def test_usual_senders_stay_clear(value: str, sender: Address) -> None:
    assert parse_sender([value]) == (sender, False)


# --- damaged transfer encodings


@pytest.mark.parametrize("size", [1, 5, 1000])
@pytest.mark.parametrize(
    ("data", "result"),
    [
        (b"QUJDR", b"ABC"),  # cut off
        (b"QUJDRk", b"ABCF"),  # the unused bits are not zero, so something is missing
        (b"QUJD\r\n-- \r\nQUJD\r\n", b"ABC"),
        (b"QUJDQQ\r\nBest regards, x\r\n", b"ABCA"),
        (b"QUJDR\r\nBest regards, x\r\n", b"ABC"),
    ],
)
def test_unpadded_base64_that_is_damaged(data: bytes, result: bytes, size: int) -> None:
    chunks = [data[i : i + size] for i in range(0, len(data), size)]
    assert decode_transfer(chunks, "base64", 100) == (result, True)


@pytest.mark.parametrize("size", [1, 5, 1000])
@pytest.mark.parametrize(
    ("data", "result"),
    [
        (b"QUJDRA", b"ABCD"),  # only the padding is missing
        (b"QUJDQ\r\nUJDQU\r\nJD\r\n", b"ABCABCABC"),  # odd line length
        (b"QUJDQUJD\r\nQUJD\r\nQUJDQUJD\r\n\r\n", b"ABC" * 5),
        (b"Q\r\nQ\r\n=\r\n=\r\nQ\r\n\r\nk\tM=\r\n", b"ABC"),  # joined blocks
        (b" QUJD \r\n\tQQ=\r\n=\r\n", b"ABCA"),
    ],
)
def test_unusual_base64_that_is_complete(data: bytes, result: bytes, size: int) -> None:
    chunks = [data[i : i + size] for i in range(0, len(data), size)]
    assert decode_transfer(chunks, "base64", 100) == (result, False)


@pytest.mark.parametrize(
    "unit", [b"A\n", b"\n", b" \n", b"QUFB\r\n", b"QUFB\r\nQUFBQUFB\r\n", b"QUFB", b"A\nAA\n"]
)
def test_base64_lines_are_cheap(unit: bytes) -> None:
    data = b"QUFBQUFB\r\nQUFB\r\n" * (unit == b"QUFB\r\n") + unit * (10 * 1024 * 1024 // len(unit))
    chunks = [data[i : i + 1024 * 1024] for i in range(0, len(data), 1024 * 1024)]
    start = time.process_time()
    decode_transfer(chunks, "base64", len(data))
    assert time.process_time() - start < 8


@pytest.mark.parametrize(
    ("data", "decoded"),
    [
        (b"QUJD\r\nThis is a footer\r\n", True),
        (b"QUJDQUJD\r\nQQ\r\nRegards\r\n", True),
        (b"QUJDQUJD\r\nQQ\r\ntest\r\n", True),
        (b"QUJD\r\nRegards\r\n", False),  # could be data, so it is
    ],
)
def test_letters_after_unpadded_base64(data: bytes, decoded: bool) -> None:
    result, damaged = decode_transfer([data], "base64", 100)
    assert result.startswith(b"ABC")
    assert damaged == decoded


def folded(line: bytes, first: int, others: int) -> bytes:
    """Break a line like Postfix does before it hands a message on."""
    rest = range(first, len(line), others)
    return b"\r\n ".join([line[:first], *(line[i : i + others] for i in rest)]) + b"\r\n"


@pytest.mark.parametrize("size", [1000, 30_000, 30_001, 30_002, 200_000])
@pytest.mark.parametrize("chunk", [100, 1000, 64 * 1024, 10**6])
def test_base64_folded_by_a_mail_server(size: int, chunk: int) -> None:
    content = random.Random(size).randbytes(size)
    data = folded(base64.b64encode(content), 998, 997)
    chunks = [data[i : i + chunk] for i in range(0, len(data), chunk)]
    assert decode_transfer(chunks, "base64", size) == (content, False)


def test_base64_with_any_line_breaks() -> None:
    for seed in range(3000):
        rng = random.Random(seed)
        content = rng.randbytes(rng.randrange(300))
        encoded = base64.b64encode(content)
        longest = rng.choice([1, 2, 5, 80, 1000])
        data = b""
        while encoded:
            length = rng.randint(1, longest)
            data += encoded[:length] + rng.choice(
                [b"\r\n", b"\n", b"\r\n\r\n", b" ", b"\t", b"\r\n ", b" \r\n"]
            )
            encoded = encoded[length:]
        if rng.random() < 0.2:
            data = data.rstrip()
        size = rng.choice([1, 3, 50, 5000])
        chunks = [data[i : i + size] for i in range(0, len(data), size)]
        assert base64.b64decode(data) == content
        assert decode_transfer(chunks, "base64", 300) == (content, False), seed


def test_unknown_transfer_encoding_is_damage() -> None:
    assert decode_transfer([b"begin 644 a"], "x-uuencode", 100) == (b"begin 644 a", True)
    for encoding in ("", "7bit", "8bit", "binary"):
        assert decode_transfer([b"a"], encoding, 100) == (b"a", False)


def test_long_sender_domain_is_cheap() -> None:
    start = time.process_time()
    assert parse_sender(["a@" + "ü" * 200_000 + ".example"])[1]
    assert time.process_time() - start < 1
