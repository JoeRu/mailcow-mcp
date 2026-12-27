"""Reads the multistatus answer of a CardDAV server while it arrives."""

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
}


class BadAnswer(Exception):
    """The answer is not a complete and harmless multistatus document."""


@dataclass(slots=True)
class Entry:
    path: str = ""  # percent-encoded, as the server wrote it
    # "name", "owner", "card"; status 200 only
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
        elif depth == 5 and _PROPERTIES.get(name) in ("name", "card"):
            self._collect(_PROPERTIES[name])
        elif (
            depth == 6 and self._open[4] == _OWNER and name == _HREF and "owner" not in self._values
        ):
            self._collect("owner")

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
    reader = _Reader()
    try:
        for piece in pieces:
            reader.parser.Parse(piece, False)
            yield from reader.take()
        reader.parser.Parse(b"", True)
        yield from reader.take()
    except expat.ExpatError as error:
        raise BadAnswer from error
    finally:
        reader.close()
