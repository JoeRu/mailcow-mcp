"""Builds and edits one vCard 3.0 with vobject. The read side does not use this.

An edit does not serialise the whole card again, because vobject would rewrite lines such as a URL
with a comma. Only changed properties are written; all other lines keep their bytes.
"""

import re
from dataclasses import dataclass, field
from uuid import uuid4

import vobject

from mailcow_mcp.dav import vcard
from mailcow_mcp.dav.vcard import Kind, Value

_TYPE: dict[Kind, str] = {
    "work": "WORK",
    "home": "HOME",
    "mobile": "CELL",
    "fax": "FAX",
    "pager": "PAGER",
    "other": "",
}
# before each line that does not continue the one above; blank lines stay with the one above
_PROPERTY = re.compile(rb"(?<=\n)(?![ \t\r\n])")
_NAME = re.compile(rb"(?:[A-Za-z0-9-]+\.)?([A-Za-z0-9-]+)")


@dataclass
class WriteFields:
    name: str
    emails: list[str] = field(default_factory=list)
    phones: list[Value] = field(default_factory=list)
    addresses: list[Value] = field(default_factory=list)
    nickname: str = ""
    title: str = ""
    company: str = ""
    note: str = ""
    birthday: str = ""


def new_uid() -> str:
    return uuid4().hex


def build(fields: WriteFields, uid: str) -> bytes:
    card = vobject.vCard()  # version 3.0 by default
    card.add("uid").value = uid
    _apply(card, fields)
    try:
        text: str = card.serialize()
        return text.encode()
    except Exception as error:  # such as a lone surrogate, which has no UTF-8 form
        raise BadWrite from error


def _apply(card: "vobject.base.Component", fields: WriteFields) -> None:
    card.add("fn").value = fields.name
    n = card.add("n")
    n.value = vobject.vcard.Name(family=fields.name)
    for email in fields.emails:
        card.add("email").value = email
    for phone in fields.phones:
        tel = card.add("tel")
        tel.value = phone.text
        if kind := _TYPE[phone.kind]:
            tel.type_param = kind
    for address in fields.addresses:
        adr = card.add("adr")
        adr.value = vobject.vcard.Address(street=address.text)
        if kind := _TYPE[address.kind]:
            adr.type_param = kind
    for name, value in (
        ("nickname", fields.nickname),
        ("title", fields.title),
        ("org", fields.company),
        ("note", fields.note),
        ("bday", fields.birthday),
    ):
        if value:
            card.add(name).value = [value] if name == "org" else value


@dataclass
class WriteChanges:
    """None leaves a property as it is; an empty value removes it. An empty name is ignored."""

    name: str | None = None
    emails: list[str] | None = None
    phones: list[Value] | None = None
    addresses: list[Value] | None = None
    nickname: str | None = None
    title: str | None = None
    company: str | None = None
    note: str | None = None
    birthday: str | None = None


@dataclass
class EditResult:
    data: bytes
    emails_before: list[str]  # as stored, for the caller to compare
    emails_after: list[str]
    changed_fields: list[str]


class BadWrite(Exception):
    """The card cannot be edited reliably, or a new value cannot be written."""


def edit(existing: bytes, changes: WriteChanges) -> EditResult:
    blocks = _PROPERTY.split(existing)
    before = _emails(existing, blocks)
    changed: list[str] = []
    new = vobject.vCard()  # only makes the new lines, is never serialised as a whole
    if changes.name:
        _replace(blocks, "FN", [_line(new, "fn", changes.name)])
        _replace(blocks, "N", [_line(new, "n", vobject.vcard.Name(family=changes.name))])
        changed.append("name")
    for attr, name in (
        ("nickname", "nickname"),
        ("title", "title"),
        ("company", "org"),
        ("note", "note"),
        ("birthday", "bday"),
    ):
        value: str | None = getattr(changes, attr)
        if value is not None:
            lines = [_line(new, name, [value] if name == "org" else value)] if value else []
            _replace(blocks, name.upper(), lines)
            changed.append(attr)
    if changes.emails is not None:
        old = _old_lines(blocks, "EMAIL")
        emails = [_take(old, email) or _line(new, "email", email) for email in changes.emails]
        _replace(blocks, "EMAIL", emails)
        changed.append("emails")
    if changes.phones is not None:
        old = _old_lines(blocks, "TEL")
        phones = [
            _take(old, phone) or _line(new, "tel", phone.text, phone.kind)
            for phone in changes.phones
        ]
        _replace(blocks, "TEL", phones)
        changed.append("phones")
    if changes.addresses is not None:
        old = _old_lines(blocks, "ADR")
        addresses = [
            _take(old, address)
            or _line(new, "adr", vobject.vcard.Address(street=address.text), address.kind)
            for address in changes.addresses
        ]
        _replace(blocks, "ADR", addresses)
        changed.append("addresses")
    data = b"".join(blocks)
    return EditResult(data, before, _emails(data, _PROPERTY.split(data)), changed)


def _emails(data: bytes, blocks: list[bytes]) -> list[str]:
    """Return the addresses of a card. Raises BadWrite if its lines cannot be told apart."""
    try:
        if vcard.parse(data) is None:  # the read side's checks are stricter than vobject's
            raise BadWrite
        card = vobject.readOne(data.decode())
    except Exception as error:  # vobject raises several unrelated types
        raise BadWrite from error
    properties = [name for block in blocks if (name := _name(block))]
    # vobject also breaks lines at a lone CR, which would hide a property from the edit.
    if len(properties) - 2 != sum(map(len, card.contents.values())) or properties[-1] != "END":
        raise BadWrite
    return [item.value for item in card.contents.get("email", [])]


def _name(block: bytes) -> str:
    found = _NAME.match(block)
    return found[1].decode().upper() if found else ""


def _line(card: "vobject.base.Component", name: str, value: object, kind: Kind = "other") -> bytes:
    item = card.add(name)
    item.value = value
    if parameter := _TYPE[kind]:
        item.type_param = parameter
    try:
        text: str = item.serialize()
        return text.encode()
    except Exception as error:  # such as a lone surrogate, which has no UTF-8 form
        raise BadWrite from error


def _old_lines(blocks: list[bytes], name: str) -> list[tuple[str | Value, bytes]]:
    """Return each property of this name with its value as the read side shows it."""
    old: list[tuple[str | Value, bytes]] = []
    for block in blocks:
        if _name(block) == name:
            card = vcard.parse(b"BEGIN:VCARD\r\n" + block)
            assert card is not None
            values: list[str | Value] = [*card.emails, *card.phones, *card.addresses]
            old += [(value, block) for value in values]
    return old


def _take(old: list[tuple[str | Value, bytes]], wanted: str | Value) -> bytes | None:
    """Use an old line again for a value that stays, so that its parameters and group stay."""
    for index, (value, block) in enumerate(old):
        if value == wanted:
            del old[index]
            return block
    return None


def _replace(blocks: list[bytes], name: str, lines: list[bytes]) -> None:
    """Put the lines where the first property of this name was, else before END."""
    found = [index for index, block in enumerate(blocks) if _name(block) == name]
    at = found[0] if found else max(i for i, block in enumerate(blocks) if _name(block) == "END")
    for index in reversed(found):
        del blocks[index]
    blocks[at:at] = lines
