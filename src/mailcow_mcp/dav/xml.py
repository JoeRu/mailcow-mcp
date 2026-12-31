"""Reads the multistatus answer of a CardDAV or CalDAV server while it arrives."""

import codecs
import re
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from io import BytesIO
from xml.parsers import expat

MAX_VALUE = 1024 * 1024  # bytes of one property
_MAX_DEPTH = 20

# expat joins namespace and local name with the separator given to the parser
_MULTISTATUS = "DAV: multistatus"
_RESPONSE = "DAV: response"
_PROPSTAT = "DAV: propstat"
_PROP = "DAV: prop"
_HREF = "DAV: href"
_STATUS = "DAV: status"
_OWNER = "DAV: owner"
_PROPERTIES = {
    "DAV: displayname": "name",
    _OWNER: "owner",
    "urn:ietf:params:xml:ns:carddav address-data": "card",
    "urn:ietf:params:xml:ns:caldav calendar-data": "data",
    "DAV: getetag": "etag",
}
# Properties whose value is the names of what they hold, separated by spaces
_LISTS = {
    "urn:ietf:params:xml:ns:caldav supported-calendar-component-set": "components",
    "DAV: current-user-privilege-set": "privileges",
    "DAV: resourcetype": "types",
}
_PRIVILEGE = "DAV: privilege"

# SOGo writes what XML does not allow, as it is or as a reference, and a character beyond U+FFFF
# as two references, one for each half of its surrogate pair.
_NOT_XML = "[^\t\n\r\x20-\ud7ff\ue000-\ufffd\U00010000-\U0010ffff]"
_ILLEGAL = re.compile(_NOT_XML)
_HIGH = r"&#(5(?:5(?:29[6-9]|[3-9]\d\d)|6(?:[0-2]\d\d|3[01]\d))|x[Dd][89ABab][0-9A-Fa-f]{2});"
_LOW = (
    r"&#(5(?:6(?:3[2-9]\d|[4-9]\d\d)|7(?:[0-2]\d\d|3(?:[0-3]\d|4[0-3])))"
    r"|x[Dd][C-Fc-f][0-9A-Fa-f]{2});"
)
_PAIR = re.compile(_HIGH + _LOW)
_REFERENCE = re.compile("&#(x[0-9A-Fa-f]{1,8}|[0-9]{1,10});")
# What could change with the next piece: the beginning of a reference, and a first half before it.
_UNFINISHED = re.compile(rf"(?:{_HIGH})?(?:&#?x?[0-9A-Fa-f]{{0,8}})?\Z")
_LONGEST = 24  # characters that may have to wait for the next piece


def _number(reference: str) -> int:
    return int(reference[1:], 16) if reference.startswith("x") else int(reference)


def _join(pair: re.Match[str]) -> str:
    high, low = _number(pair[1]), _number(pair[2])
    return f"&#{0x10000 + (high - 0xD800) * 0x400 + low - 0xDC00};"


def _allowed(reference: re.Match[str]) -> str:
    number = _number(reference[1])
    return "" if number > 0x10FFFF or _ILLEGAL.match(chr(number)) else reference[0]


class _Cleaner:
    """Takes out of an answer what would make the parser refuse all of it: characters and
    references that XML does not allow. That adds no "<" and no "&", so no markup can come out
    of it. What is not UTF-8 raises UnicodeDecodeError.
    """

    def __init__(self) -> None:
        self._decoder = codecs.getincrementaldecoder("utf-8")()
        self._waiting = ""

    def feed(self, piece: bytes, final: bool = False) -> bytes:
        text = self._waiting + self._decoder.decode(piece, final)
        cut = len(text)
        if not final:
            found = _UNFINISHED.search(text, max(0, cut - _LONGEST))
            assert found is not None  # it also matches nothing
            cut = found.start()
        text, self._waiting = text[:cut], text[cut:]
        if "&#" in text:
            text = _REFERENCE.sub(_allowed, _PAIR.sub(_join, text))
        return _ILLEGAL.sub("", text).encode()


class BadAnswer(Exception):
    """The answer is not a complete and harmless multistatus document."""


@dataclass(slots=True)
class Entry:
    path: str = ""  # percent-encoded, as the server wrote it
    # "name", "owner", "card", "data", "etag", "components", "privileges", "types"; status 200
    values: dict[str, bytes] = field(default_factory=dict)
    too_large: bool = False


def _refuse(*args: object) -> None:
    # A DTD or an entity: no server needs them, and they can blow up memory.
    raise BadAnswer


class _Reader:
    def __init__(self) -> None:
        # UTF-8 whatever the document declares
        self.parser = expat.ParserCreate("utf-8", " ")
        self.parser.buffer_text = True
        self.parser.StartDoctypeDeclHandler = _refuse
        self.parser.EntityDeclHandler = _refuse
        self.parser.StartElementHandler = self._start
        self.parser.EndElementHandler = self._end
        self.parser.CharacterDataHandler = self._data
        self.done: list[Entry] = []
        self._open: list[str] = []
        self._entry = Entry()
        # of the current propstat: they count only if its status is 200
        self._values: dict[str, bytes] = {}
        self._status = b""
        self._large = False
        # The text being collected, what it is, and the depth of its element. Bytes, as a str
        # takes up to four times as much.
        self._text: BytesIO | None = None
        self._target = ""
        self._depth = 0

    def _collect(self, target: str) -> None:
        self._text, self._target, self._depth = BytesIO(), target, len(self._open)

    def _start(self, name: str, attributes: dict[str, str]) -> None:
        if not self._open and name != _MULTISTATUS:
            raise BadAnswer
        self._open.append(name)
        depth = len(self._open)
        if depth > _MAX_DEPTH:
            raise BadAnswer
        if depth < 2 or self._open[1] != _RESPONSE:
            return
        if depth == 2:
            self._entry = Entry()
        elif depth == 3 and name == _HREF and not self._entry.path:
            self._collect("href")
        elif depth == 3 and name == _PROPSTAT:
            self._values, self._status, self._large = {}, b"", False
        elif depth < 4 or self._open[2] != _PROPSTAT:
            return
        elif depth == 4 and name == _STATUS:
            self._collect("status")
        elif depth < 5 or self._open[3] != _PROP:
            return
        elif depth == 5 and name in _LISTS:
            self._values[_LISTS[name]] = b""
        elif depth == 5 and _PROPERTIES.get(name) in ("name", "card", "data", "etag"):
            self._collect(_PROPERTIES[name])
        elif (
            depth == 6 and self._open[4] == _OWNER and name == _HREF and "owner" not in self._values
        ):
            self._collect("owner")
        elif depth == 6 and _LISTS.get(self._open[4]) == "types":
            self._add("types", name.replace(" ", "|"))
        elif depth == 6 and _LISTS.get(self._open[4]) == "components":
            self._add("components", attributes.get("name", ""))
        elif (
            depth == 7 and _LISTS.get(self._open[4]) == "privileges" and self._open[5] == _PRIVILEGE
        ):
            self._add("privileges", name.rpartition(" ")[2])

    def _add(self, key: str, word: str) -> None:
        value = self._values.get(key, b"")
        if len(value) + len(word) <= MAX_VALUE:
            self._values[key] = value + word.encode() + b" "

    def _data(self, text: str) -> None:
        if self._text is None:
            return
        raw = text.encode()
        if self._text.tell() + len(raw) <= MAX_VALUE:
            self._text.write(raw)
            return
        # dropped while it arrives
        self._text = None
        if self._target == "href":
            self._entry.too_large = True
        else:
            self._large = True

    def _end(self, name: str) -> None:
        depth = len(self._open)
        if self._text is not None and depth == self._depth:
            value = self._text.getvalue()
            self._text = None
            if self._target == "href":
                self._entry.path = value.decode()
            elif self._target == "status":
                self._status = value
            else:
                self._values[self._target] = value
        if depth == 3 and name == _PROPSTAT and self._open[1] == _RESPONSE:
            if self._status.split()[1:2] == [b"200"]:
                self._entry.values.update(self._values)
                self._entry.too_large |= self._large
            self._values = {}
        elif depth == 2 and name == _RESPONSE:
            self.done.append(self._entry)
        self._open.pop()

    def close(self) -> None:
        # The parser holds methods of this object. Without this, only the garbage collector
        # would free both, and with them the last entry.
        self.parser.StartElementHandler = None
        self.parser.EndElementHandler = None
        self.parser.CharacterDataHandler = None
        self._entry, self._values, self._text, self.done = Entry(), {}, None, []

    def take(self) -> list[Entry]:
        done, self.done = self.done, []
        return done


def read(pieces: Iterable[bytes]) -> Iterator[Entry]:
    """Yield one entry for each response, as soon as it is complete.

    Raises BadAnswer, also after entries were yielded: only the end of the iteration shows that
    the answer was complete.
    """
    reader, cleaner = _Reader(), _Cleaner()
    try:
        for piece in pieces:
            reader.parser.Parse(cleaner.feed(piece), False)
            yield from reader.take()
        reader.parser.Parse(cleaner.feed(b"", final=True), True)
        yield from reader.take()
    except expat.ExpatError as error:
        raise BadAnswer from error
    except UnicodeDecodeError:
        pass  # it holds the bytes, so it must not be chained
    else:
        return
    finally:
        reader.close()
    raise BadAnswer
