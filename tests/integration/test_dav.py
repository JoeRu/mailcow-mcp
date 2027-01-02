"""The DAV client against the real SOGo, after stack.sh sogo on.

The tests run in mailcow's network, so nginx itself stands for the gate. They write with books.py,
and take back what they wrote. The one thing that stays is the domain with umlauts, see there.
"""

import base64
import os
import secrets
from collections.abc import Iterator
from dataclasses import replace

import books
import pytest
from helpers import ALICE, BOB, DOMAIN, Password, _call, api

from mailcow_mcp.config import Settings
from mailcow_mcp.dav import xml
from mailcow_mcp.dav.client import DavSession, Found, is_supported
from mailcow_mcp.mail.errors import ContactsNotAllowed, NotFound

pytestmark = [pytest.mark.mailcow, pytest.mark.sogo]

UMLAUT_DOMAIN = "xn--bcher-kva.example"  # bücher.example
_PROPFIND = (
    '<?xml version="1.0" encoding="utf-8"?><D:propfind xmlns:D="DAV:" '
    'xmlns:a="urn:ietf:params:xml:ns:carddav"><D:prop>{}</D:prop></D:propfind>'
)


@pytest.fixture(scope="module")
def dav(settings: Settings) -> Settings:
    return replace(settings, gate="nginx")


@pytest.fixture(autouse=True)
def restore() -> Iterator[None]:
    yield
    books.restore()


@pytest.fixture(scope="module")
def alice(credentials: dict[str, str]) -> str:
    return credentials["ALICE_DAV"]


@pytest.fixture
def book(dav: Settings, alice: str) -> str:
    """A book of Alice's of its own, deleted afterwards."""
    name = f"mcptest-{secrets.token_hex(4)}"
    books.make_book(dav, ALICE, alice, name)
    return name


def vcard(name: str, extra: str = "") -> str:
    escaped = name.replace("\\", "\\\\")
    return f"BEGIN:VCARD\r\nVERSION:3.0\r\nUID:{name}\r\nFN:{escaped}\r\n{extra}END:VCARD\r\n"


def cards(settings: Settings, mailbox: str, password: str, book: str) -> list[Found]:
    with DavSession(settings, mailbox, password, 30) as session:
        return list(session.cards(book))


def kinds(settings: Settings, mailbox: str, password: str) -> dict[str, str]:
    with DavSession(settings, mailbox, password, 30) as session:
        return {each.name: each.kind for each in session.books()}


def entries(
    settings: Settings, mailbox: str, password: str, props: str, *steps: str
) -> list[xml.Entry]:
    """What SOGo itself writes, for the collection of the books or for one book."""
    status, body = books.request(
        settings,
        mailbox,
        password,
        "PROPFIND",
        books.path(mailbox, *steps) + "/",
        _PROPFIND.format(props),
        {"Depth": "1", "Content-Type": "text/xml; charset=utf-8"},
    )
    assert status == 207
    return list(xml.read([body]))


def owners(settings: Settings, mailbox: str, password: str) -> dict[str, str]:
    """The owner of each book, by the last step of its path, as SOGo writes both."""
    found = entries(settings, mailbox, password, "<D:owner/>")
    return {
        entry.path.rstrip("/").rsplit("/", 1)[1]: entry.values["owner"].decode() for entry in found
    }


@pytest.mark.parametrize("who", ["dav", "narrow", "wrong"])
def test_check(who: str, dav: Settings, credentials: dict[str, str]) -> None:
    password = {
        "dav": credentials["ALICE_DAV"],
        "narrow": credentials["ALICE_NARROW"],
        "wrong": Password(secrets.token_hex(16)),
    }[who]
    with DavSession(dav, ALICE, password, 30) as session:
        if who == "dav":
            session.check()
            return
        with pytest.raises(ContactsNotAllowed):
            session.check()


def test_a_quote_gives_no_other_card(dav: Settings, alice: str) -> None:
    books.put(dav, ALICE, alice, "personal", "q1.vcf", vcard("q1"))
    with DavSession(dav, ALICE, alice, 30) as session:
        assert session.card("personal", "q1.vcf").name == "q1"
        with pytest.raises(NotFound):
            session.card("personal", "q1.vcf'x")


def test_sogo_no_longer_answers_a_quote_with_another_card(
    dav: Settings, alice: str, book: str
) -> None:
    """Without the client. Up to SOGo 5.12.14 (mailcow 2026-12a) the answer was the first card of
    the book by name, somebody else's. 5.12.15 (2026-12c) says 404. The client keeps its
    protection for installations with an older mailcow. The book is a new one, because the old
    answer could also be a deleted card.
    """
    books.put(dav, ALICE, alice, book, "a.vcf", vcard("somebody else"))
    books.put(dav, ALICE, alice, book, "q1.vcf", vcard("q1"))
    target = books.path(ALICE, book) + "/q1.vcf%27x"
    status, body = books.request(dav, ALICE, alice, "GET", target)
    assert status == 404
    assert b"UID:somebody else" not in body


def test_a_shared_book(dav: Settings, alice: str, book: str, credentials: dict[str, str]) -> None:
    bob = credentials["BOB_DAV"]
    books.put(dav, ALICE, alice, book, "s.vcf", vcard("shared card"))
    before = kinds(dav, BOB, bob)
    books.share(dav, ALICE, alice, book, BOB)
    books.subscribe(dav, ALICE, book, BOB, bob)
    added = {name: kind for name, kind in kinds(dav, BOB, bob).items() if name not in before}
    assert list(added.values()) == ["shared"]
    [name] = added
    [found] = cards(dav, BOB, bob, name)
    assert found.card is not None and found.card.name == "shared card"
    with DavSession(dav, BOB, bob, 30) as session:
        assert session.card(name, "s.vcf").name == "shared card"
    # Ruling 5: the owner is not the reader
    assert owners(dav, BOB, bob)[name] == f"/SOGo/dav/{ALICE}/"


def test_owner_of_the_domain_list(dav: Settings, alice: str) -> None:
    found = owners(dav, ALICE, alice)
    assert found[DOMAIN] == "/SOGo/dav/nobody/"
    assert found["personal"] == f"/SOGo/dav/{ALICE}/"
    assert kinds(dav, ALICE, alice)[DOMAIN] == "domain"


def test_without_a_user_agent_sogo_shows_one_book(dav: Settings, alice: str) -> None:
    status, body = books.request(
        dav,
        ALICE,
        alice,
        "PROPFIND",
        books.path(ALICE) + "/",
        _PROPFIND.format("<D:displayname/>"),
        {"Depth": "1", "Content-Type": "text/xml; charset=utf-8"},
        agent=None,
    )
    assert status == 207
    assert b"/Contacts/personal/" in body
    assert f"/Contacts/{DOMAIN}/".encode() not in body


# SOGo cannot handle these: with "#" and "?" it writes the path of the collections and the owner
# unencoded, so the own book looks shared. With "/" there is no personal book. With "~" SOGo
# answers 201 to a PUT and keeps nothing, also through its web interface.
@pytest.mark.parametrize("char", list("#/?~"))
def test_mailbox_that_is_refused(char: str) -> None:
    assert not is_supported(f"mcp{char}x@{DOMAIN}")


# The other characters that an address may have and that could mean something in a path
@pytest.mark.parametrize("char", list("$&+=^_{|}-`"))
def test_mailbox_with_a_special_character(char: str, dav: Settings) -> None:
    local = f"mcp{char}{secrets.token_hex(3)}"
    address = f"{local}@{DOMAIN}"
    password = Password(secrets.token_hex(16))
    data = {
        "local_part": local,
        "domain": DOMAIN,
        "name": "mcptest",
        "password": password,
        "password2": password,
        "quota": 10,
        "active": 1,
        "force_pw_update": 0,
    }
    books.later(lambda: api(dav, "delete/mailbox", [address]))
    api(dav, "add/mailbox", data)
    assert is_supported(address)
    found = kinds(dav, address, password)
    assert found == {"personal": "own", DOMAIN: "domain"}
    books.put(dav, address, password, "personal", "a.vcf", vcard("mine"))
    [card] = cards(dav, address, password, "personal")
    assert card.name == "a.vcf" and card.card is not None
    with DavSession(dav, address, password, 30) as session:
        assert session.card("personal", "a.vcf").name == "mine"


# Card names, and how SOGo writes each in a path
NAMES = {
    "ü ä.vcf": "%C3%BC%20%C3%A4.vcf",
    "a b.vcf": "a%20b.vcf",
    "a&b#c.vcf": "a%26b%23c.vcf",
    "a?b.vcf": "a%3Fb.vcf",
}


def test_unusual_card_names(dav: Settings, alice: str, book: str) -> None:
    for name in NAMES:
        books.put(dav, ALICE, alice, book, name, vcard(name))
    paths = [entry.path for entry in entries(dav, ALICE, alice, "<D:getetag/>", book)]
    assert sorted(path.rsplit("/", 1)[1] for path in paths if not path.endswith("/")) == sorted(
        NAMES.values()
    )
    assert {found.name for found in cards(dav, ALICE, alice, book)} == set(NAMES)
    with DavSession(dav, ALICE, alice, 30) as session:
        for name in NAMES:
            assert session.card(book, name).name == name


def photo(size: int) -> str:
    data = base64.b64encode(os.urandom(size)).decode()
    lines = "\r\n ".join(data[at : at + 74] for at in range(0, len(data), 74))
    return f"PHOTO;ENCODING=b;TYPE=JPEG:{lines}\r\n"


def test_list_photo_and_brackets(dav: Settings, alice: str, book: str) -> None:
    books.put(dav, ALICE, alice, book, "plain.vcf", vcard("plain"))
    books.put(dav, ALICE, alice, book, "photo.vcf", vcard("photo", photo(300 * 1024)))
    books.put(dav, ALICE, alice, book, "note.vcf", vcard("note", "NOTE:a ]]> <b> & c\r\n"))
    a_list = (
        "BEGIN:VLIST\r\nUID:list\r\nVERSION:1.0\r\nFN:A list\r\n"
        "CARD;EMAIL=a@example.org;FN=plain:plain.vcf\r\nEND:VLIST\r\n"
    )
    books.put(dav, ALICE, alice, book, "list.vlf", a_list)
    # SOGo sends the list with the others, the client leaves it out
    sent = entries(dav, ALICE, alice, "<a:address-data/>", book)
    assert any(entry.values.get("card", b"").startswith(b"BEGIN:VLIST") for entry in sent)
    found = {each.name: each.card for each in cards(dav, ALICE, alice, book)}
    assert set(found) == {"plain.vcf", "photo.vcf", "note.vcf"}
    assert all(found.values())
    assert found["photo.vcf"].has_photo  # type: ignore[union-attr]
    assert found["note.vcf"].note == "a ]]> <b> & c"  # type: ignore[union-attr]


CONTROL = "NOTE:x\x01y\x0bz\x1f ]]> end\r\n"


def test_control_characters_by_name(dav: Settings, alice: str, book: str) -> None:
    books.put(dav, ALICE, alice, book, "ctl.vcf", vcard("ctl", CONTROL))
    with DavSession(dav, ALICE, alice, 30) as session:
        assert session.card(book, "ctl.vcf").note == "xyz ]]> end"


def test_control_characters_in_a_book(dav: Settings, alice: str, book: str) -> None:
    """SOGo writes these into its XML, which does not allow them: control characters as they are,
    U+FFFF and each half of an emoji as a reference. The book is read all the same."""
    notes = {
        "a.vcf": "Grüße ]]> <b> & c",
        "ctl.vcf": "x\x01y\x0bz\x1f\ufffe\uffff end",
        "emoji.vcf": "party \U0001f600",
        "z.vcf": "after them",
    }
    for name, note in notes.items():
        books.put(dav, ALICE, alice, book, name, vcard(name, f"NOTE:{note}\r\n"))
    found = {each.name: each.card for each in cards(dav, ALICE, alice, book)}
    assert {name: card.note for name, card in found.items() if card} == notes | {
        "ctl.vcf": "xyz end"
    }


def test_collected_addresses(dav: Settings, alice: str) -> None:
    before = kinds(dav, ALICE, alice)
    assert "collected" not in before
    books.collect_addresses(dav, ALICE, alice)
    assert kinds(dav, ALICE, alice) == before | {"collected": "own"}


def test_domain_with_umlauts(dav: Settings) -> None:
    """SOGo learns of a domain only when it starts. So the domain stays, and the test is skipped
    until SOGo was started once with it."""
    if not _call(dav, "GET", f"get/domain/{UMLAUT_DOMAIN}"):
        domain = {
            "domain": UMLAUT_DOMAIN,
            "description": "mailcow-mcp test",
            "aliases": 10,
            "mailboxes": 5,
            "defquota": 10,
            "maxquota": 100,
            "quota": 500,
            "active": 1,
            "restart_sogo": 0,
        }
        api(dav, "add/domain", domain)
    local = f"mcp-{secrets.token_hex(3)}"
    address = f"{local}@{UMLAUT_DOMAIN}"
    password = Password(secrets.token_hex(16))
    data = {
        "local_part": local,
        "domain": UMLAUT_DOMAIN,
        "name": "mcptest",
        "password": password,
        "password2": password,
        "quota": 10,
        "active": 1,
        "force_pw_update": 0,
    }
    books.later(lambda: api(dav, "delete/mailbox", [address]))
    api(dav, "add/mailbox", data)
    status, _ = books.request(
        dav, address, password, "PROPFIND", books.path(address) + "/", headers={"Depth": "0"}
    )
    if status == 403:  # SOGo does not know the domain
        pytest.skip("SOGo was not started with the domain yet: docker restart it, then run again")
    found = kinds(dav, address, password)
    assert found == {"personal": "own", UMLAUT_DOMAIN: "domain"}
