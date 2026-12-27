"""Reads one vCard. Never writes one."""

import re
from collections.abc import Iterator
from dataclasses import dataclass, field
from typing import Literal

Kind = Literal["work", "home", "mobile", "fax", "pager", "other"]
MAX_VALUES = 20
MAX_LINE = 64 * 1024  # bytes of one property; the rest is left out
_PHOTO_HEAD = 1024  # bytes of a photo that are looked at, for its parameters

_NAME = re.compile(rb"(?:[A-Za-z0-9-]+\.)?([A-Za-z0-9-]+)")
# All repetitions are possessive: a hostile line must not make the matcher go back.
_HEAD = re.compile(r'((?:;(?:[^;:"]++|"[^"]*+")*+)*+):')
_PARAMETER = re.compile(r';((?:[^;"]++|"[^"]*+")*+)')
_PART = re.compile(r"(?:[^\\;]++|\\.?)*+", re.DOTALL)
_WORD = re.compile(r'[^,"]++')
_ESCAPE = re.compile(r"\\(.)", re.DOTALL)
_CONTROL = re.compile("[\x00-\x08\x0b-\x1f\x7f-\x9f]")
# 2.1 also writes an encoding without "ENCODING="
_ENCODINGS = frozenset({"ENCODING", "QUOTED-PRINTABLE", "BASE64"})
# the first that fits is the kind of a number
_KINDS: tuple[tuple[str, Kind], ...] = (
    ("fax", "fax"),
    ("pager", "pager"),
    ("cell", "mobile"),
    ("mobile", "mobile"),
    ("work", "work"),
    ("home", "home"),
)
_TYPES = frozenset(word for word, _ in _KINDS)
# Only these may be binary. Base64 cannot make up a line of its own, unlike quoted-printable.
_BINARY = frozenset({"PHOTO", "LOGO", "KEY", "SOUND"})
_BASE64 = frozenset({"b", "base64"})


class BadCard(Exception):
    """The card cannot be read reliably."""


@dataclass(frozen=True, slots=True)
class Value:
    kind: Kind
    text: str


@dataclass(slots=True)
class Card:
    name: str = ""  # FN, else from N
    sorted_name: str = ""  # "given family" from N, only for searching
    nickname: str = ""
    company: str = ""
    title: str = ""
    emails: list[str] = field(default_factory=list)
    phones: list[Value] = field(default_factory=list)
    addresses: list[Value] = field(default_factory=list)
    birthday: str = ""
    note: str = ""
    has_photo: bool = False
    more: bool = False  # values were left out because of MAX_VALUES


def _lines(data: bytes) -> Iterator[tuple[str, bytes]]:
    """Yield name and rest of each property, unfolded and cut at MAX_LINE.

    A photo can be most of a card. Only its beginning is copied, never the picture.
    """
    name, rest, limit, start = "", bytearray(), MAX_LINE, 0
    while start < len(data):
        end = data.find(b"\n", start)
        end = len(data) if end < 0 else end
        stop = end - 1 if end > start and data[end - 1] == 13 else end
        if data[start] in b" \t":
            rest += data[start + 1 : min(stop, start + 1 + limit - len(rest))]
        elif stop > start:
            if name:
                yield name, bytes(rest)
            found = _NAME.match(data, start, stop)
            if found is None:
                raise BadCard
            name = found[1].decode().upper()
            limit = _PHOTO_HEAD if name == "PHOTO" else MAX_LINE
            rest = bytearray(data[found.end() : min(stop, found.end() + limit)])
        start = end + 1
    if name:
        yield name, bytes(rest)


def _split_line(name: str, rest: bytes) -> tuple[str, str]:
    """Return parameters and value of what follows the name of a property."""
    try:
        # The end of a long line may be in the middle of a character.
        # A photo is not text, and not used.
        cut = name == "PHOTO" or len(rest) >= MAX_LINE
        line = rest.decode(errors="ignore" if cut else "strict")
    except UnicodeDecodeError:
        raise BadCard from None
    head = _HEAD.match(line)
    if head is None:
        raise BadCard
    return head[1], line[head.end() :]


def _types(name: str, parameters: str) -> set[str]:
    """Return the known types. Raises BadCard for an encoding that could hide lines."""
    types = set[str]()
    for found in _PARAMETER.finditer(parameters):
        key, equals, value = found[1].partition("=")
        key = key.strip().upper()
        if key in _ENCODINGS:
            encoding = (value if equals else key).strip(' "').lower()
            if name not in _BINARY or encoding not in _BASE64:
                raise BadCard
            continue
        if not equals:
            value = key
        elif key != "TYPE":
            continue
        for word in _WORD.finditer(value):
            if (known := word[0].strip().lower()) in _TYPES:
                types.add(known)
    return types


def _clean(text: str) -> str:
    text = _ESCAPE.sub(lambda found: "\n" if found[1] in "nN" else found[1], text)
    return _CONTROL.sub("", text)


def _parts(value: str) -> Iterator[str]:
    """Split at each semicolon that is not escaped, and resolve the escapes."""
    start = 0
    while True:
        found = _PART.match(value, start)
        assert found is not None  # it also matches nothing
        yield _clean(found[0])
        if found.end() >= len(value):
            return
        start = found.end() + 1


def _text(value: str) -> str:
    return _clean(value).strip()


def _joined(value: str) -> str:
    return ", ".join(part.strip() for part in _parts(value) if part.strip())


def _kind(types: set[str]) -> Kind:
    return next((kind for word, kind in _KINDS if word in types), "other")


def _add[T](card: Card, values: list[T], value: T) -> None:
    if len(values) < MAX_VALUES:
        values.append(value)
    else:
        card.more = True


def parse(data: bytes) -> Card | None:
    """Return the card, or None for something else, such as a VLIST."""
    card = Card()
    began = False
    for name, rest in _lines(data):
        parameters, value = _split_line(name, rest)
        types = _types(name, parameters)
        if not began:
            if name != "BEGIN":
                raise BadCard
            kind = value.strip().upper()
            if kind == "VLIST":
                return None
            if kind != "VCARD":
                raise BadCard  # a damaged card must not vanish silently
            began = True
        elif name == "BEGIN":
            raise BadCard
        elif name == "PHOTO":
            card.has_photo = True
        elif name == "FN":
            card.name = card.name or _text(value)
        elif name == "N" and not card.sorted_name:
            parts = _parts(value)
            family = next(parts).strip()
            given = next(parts, "").strip()
            card.sorted_name = f"{given} {family}".strip()
        elif name == "NICKNAME":
            card.nickname = card.nickname or _text(value)
        elif name == "ORG":
            card.company = card.company or _joined(value)
        elif name == "TITLE":
            card.title = card.title or _text(value)
        elif name == "BDAY":
            card.birthday = card.birthday or _text(value)
        elif name == "NOTE":
            card.note = card.note or _text(value)
        elif name == "EMAIL":
            if email := _text(value):
                _add(card, card.emails, email)
        elif name == "TEL":
            if number := _text(value):
                _add(card, card.phones, Value(_kind(types), number))
        elif name == "ADR" and (address := _joined(value)):
            _add(card, card.addresses, Value(_kind(types), address))
    if not began:
        raise BadCard
    card.name = card.name or card.sorted_name
    return card
