import gc
import tracemalloc

import pytest
from dav_server import card, multistatus, response

from mailcow_mcp.dav.xml import MAX_VALUE, BadAnswer, Entry, read


def test_cut_anywhere() -> None:
    data = multistatus(
        response("/a/x", card=card("Änna")), response("/a/y", "404 Not Found", card=card())
    )
    whole = list(read([data]))
    assert b"FN:\xc3\x84nna\n" in whole[0].values["card"] and whole[1].values == {}
    for at in range(1, len(data)):
        assert list(read([data[:at], data[at:]])) == whole
    assert list(read([data[at : at + 1] for at in range(len(data))])) == whole


def test_refused() -> None:
    good = multistatus(response("/a/x", card=card()))
    for bad in (
        *(b"", b"<a/>", good[:-5], good + b"<x/>", good.replace(b"Anna", b"\xff")),
        *(b"<!DOCTYPE a>" + good[39:], b'<!DOCTYPE a [<!ENTITY b "c">]>' + good[39:]),
        *(good.replace(b"Anna", b"&b;"), b'<D:multistatus xmlns:D="DAV:">' + b"<x>" * 30),
    ):
        with pytest.raises(BadAnswer):
            list(read([bad]))


def test_twenty_levels_at_most() -> None:
    def nested(levels: int) -> bytes:
        inside = "<x>" * (levels - 1) + "</x>" * (levels - 1)
        return f'<D:multistatus xmlns:D="DAV:">{inside}</D:multistatus>'.encode()

    assert list(read([nested(20)])) == []
    with pytest.raises(BadAnswer):
        list(read([nested(21)]))


def test_latin_1_is_refused() -> None:
    data = multistatus(response("/a/x", name="Änna")).decode()
    for text in (data, data.replace('encoding="utf-8"', 'encoding="iso-8859-1"')):
        with pytest.raises(BadAnswer):
            list(read([text.encode("latin-1")]))


def test_a_refusal_keeps_no_part_of_the_answer() -> None:
    """A UnicodeDecodeError would carry the bytes, and with them a contact."""
    data = multistatus(response("/a/x", name="Anna")).replace(b"Anna", b"Anna\xff")
    for pieces in ([data], [data[: data.index(b"\xff")] + b"\xc3"]):
        with pytest.raises(BadAnswer) as caught:
            list(read(pieces))
        assert caught.value.__context__ is None and caught.value.__cause__ is None


def test_characters_cut_anywhere() -> None:
    """Also between the two halves of a surrogate pair and inside a character."""
    data = multistatus(response("/a/x", name="ü€PAIR.CR&#1;\x01"))
    data = data.replace(b"PAIR", b"&#55357;&#56832;&#xD83D;&#xde00;&#55357;x&#1;")
    data = data.replace(b"CR", b"&#13;")  # a legal reference stays one
    expected = "ü€\U0001f600\U0001f600x.\r&#1;"
    for pieces in (
        *([data[:at], data[at:]] for at in range(len(data))),
        [data[at : at + 1] for at in range(len(data))],
    ):
        [entry] = read(pieces)
        assert entry.values["name"].decode() == expected


def test_several_propstat() -> None:
    def propstat(status: str, properties: str, status_first: bool) -> str:
        parts = [f"<D:status>HTTP/1.1 {status}</D:status>", f"<D:prop>{properties}</D:prop>"]
        return "<D:propstat>" + "".join(parts if status_first else parts[::-1]) + "</D:propstat>"

    for status_first in (True, False):
        data = multistatus(
            "<D:response><D:href>/a%20b/</D:href>"
            + propstat("200 OK", "<D:displayname>Book</D:displayname>", status_first)
            + propstat("404 Not Found", "<a:address-data>no</a:address-data>", status_first)
            + propstat("200 OK", "<D:owner><D:href>/users/a/</D:href></D:owner>", status_first)
            + "</D:response>"
        )
        assert list(read([data])) == [Entry("/a%20b/", {"name": b"Book", "owner": b"/users/a/"})]


def test_owner_and_empty_name() -> None:
    data = multistatus(
        response("/a/", owner="\n <D:href>/users/a/</D:href>\n ", name=""),
        response("/b/", owner="<D:unauthenticated/>"),
    )
    assert list(read([data])) == [
        Entry("/a/", {"owner": b"/users/a/", "name": b""}),
        Entry("/b/", {}),
    ]


@pytest.mark.parametrize("size", [65536, 10_000_000])
def test_too_large(size: int) -> None:
    data = multistatus(
        response("/a/x", card="x" * 1_200_000, name="kept"),
        response("/a/y", card="x" * MAX_VALUE),
        response("/a/z", "404 Not Found", card="x" * 1_200_000),
    )
    first, second, third = read(data[at : at + size] for at in range(0, len(data), size))
    assert first == Entry("/a/x", {"name": b"kept"}, too_large=True)
    assert second == Entry("/a/y", {"card": b"x" * MAX_VALUE})
    assert third == Entry("/a/z")


def test_reader_is_freed_without_the_garbage_collector() -> None:
    data = multistatus(response("/a/x", card="x" * 1_000_000))

    def answer(end: int) -> list[Entry]:
        # in pieces, as they arrive: expat buffers a piece as a whole
        return list(read(data[at : min(at + 65536, end)] for at in range(0, end, 65536)))

    gc.disable()
    tracemalloc.start()
    try:
        for number in range(8):
            if number % 2:
                with pytest.raises(BadAnswer):
                    answer(len(data) - 5)
            else:
                assert len(answer(len(data))) == 1
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
        gc.enable()
    assert peak < 3 * 1024 * 1024, peak
