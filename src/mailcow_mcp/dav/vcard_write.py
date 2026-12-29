"""Builds and edits one vCard 3.0 with vobject. The read side does not use this."""

from dataclasses import dataclass, field
from uuid import uuid4

import vobject

from mailcow_mcp.dav.vcard import Kind, Value

_TYPE: dict[Kind, str] = {
    "work": "WORK",
    "home": "HOME",
    "mobile": "CELL",
    "fax": "FAX",
    "pager": "PAGER",
    "other": "",
}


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
    text: str = card.serialize()
    return text.encode()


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
