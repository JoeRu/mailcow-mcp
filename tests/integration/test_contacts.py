"""Sign-in and the tools for contacts, reading and writing, with the real SOGo, after stack.sh
sogo on.

Runs in mailcow's network like test_dav.py, so nginx itself stands for the gate. What needs
Docker, such as stopping SOGo or reading mailcow's log, is in test_contacts_deploy.py.
"""

import asyncio
import base64
import hashlib
import json
import re
import secrets
import tempfile
import time
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from dataclasses import replace
from pathlib import Path
from typing import Any
from urllib.parse import urlencode

import books
import kinds
import pytest
from helpers import ALICE, BOB, DOMAIN, Password, _call, api
from mcp_site import CALLBACK, MODES, Storage, data, error, oauth, running
from test_server import Server

from mailcow_mcp.config import Grant, Permission, Settings
from mailcow_mcp.dav.client import DavSession
from mailcow_mcp.mail import errors, ids
from mailcow_mcp.signin.method import AppPasswordMethod, SignInFailed, SignInForm
from mailcow_mcp.tools import contacts as contact_tools
from mailcow_mcp.tools.access import Known
from mailcow_mcp.tools.contacts import (
    CreateContact,
    FindContacts,
    OneContact,
    UpdateContact,
    create_contact,
    delete_contact,
    find_contacts,
    get_contact,
    update_contact,
)
from mailcow_mcp.tools.results import Answer

pytestmark = [
    pytest.mark.mailcow,
    pytest.mark.sogo,
    pytest.mark.usefixtures("postfix_after_reload"),
]

ALIAS_DOMAIN = "alias.example"
NOTE = "Prefers a call in the morning"


@pytest.fixture(scope="module")
def dav(settings: Settings) -> Settings:
    return replace(settings, gate="nginx")


@pytest.fixture(autouse=True)
def restore() -> Iterator[None]:
    yield
    books.restore()


def address() -> str:
    """A documentation address. Dovecot delays logins of an address with failures."""
    return f"203.0.113.{secrets.randbelow(254) + 1}"


def sign_in(
    settings: Settings,
    mailbox: str,
    password: str,
    *,
    contacts: bool,
    filters: bool = False,
    permission: Permission = Permission.READ,
) -> str:
    """Return "ok" or the reason of the refusal."""
    form = SignInForm(mailbox, Password(password), Grant(permission, filters, contacts))
    started = time.monotonic()
    try:
        asyncio.run(AppPasswordMethod(settings).verify(form, address()))
    except SignInFailed as error:
        return error.reason
    finally:
        assert time.monotonic() - started < 52
    return "ok"


@pytest.mark.parametrize("permission", [Permission.READ, Permission.SEND])
@pytest.mark.parametrize(
    ("name", "filters", "with_tick", "without"),
    [
        ("ALICE_DAV", False, "ok", "ok"),
        ("ALICE_NARROW", False, "dav_not_allowed", "ok"),
        ("ALICE_BROAD", False, "main_password", "main_password"),
        ("ALICE_MAIN", False, "main_password", "main_password"),
        ("ALICE_SIEVE_DAV", True, "ok", "ok"),
        ("ALICE_SIEVE_DAV", False, "sieve_not_ticked", "sieve_not_ticked"),  # as in 0.4.0
    ],
)
def test_sign_in(
    permission: Permission,
    name: str,
    filters: bool,
    with_tick: str,
    without: str,
    dav: Settings,
    credentials: dict[str, str],
) -> None:
    password = credentials[name]
    options: dict[str, Any] = {"filters": filters, "permission": permission}
    assert sign_in(dav, ALICE, password, contacts=True, **options) == with_tick
    assert sign_in(dav, ALICE, password, contacts=False, **options) == without


def new_mailbox(settings: Settings, local: str) -> tuple[str, str]:
    """A mailbox of DOMAIN and an app password of it with DAV. restore() removes the mailbox."""
    mailbox, main = f"{local}@{DOMAIN}", Password(secrets.token_urlsafe(24) + "aA1")
    books.later(lambda: api(settings, "delete/mailbox", [mailbox]))
    new = {"local_part": local, "domain": DOMAIN, "name": "mcptest", "quota": 10, "active": 1}
    api(settings, "add/mailbox", new | {"password": main, "password2": main, "force_pw_update": 0})
    password = Password(secrets.token_urlsafe(24) + "aA1")
    app = {"username": mailbox, "app_name": "dav", "active": 1}
    app |= {"app_passwd": password, "app_passwd2": password}
    api(settings, "add/app-passwd", app | {"protocols": ["imap_access", "dav_access"]})
    return mailbox, password


def test_mailbox_with_a_quote_in_its_name(dav: Settings) -> None:
    other, password = new_mailbox(dav, f"mcp-{secrets.token_hex(3)}")
    for contacts in (True, False):  # the same without a quote signs in
        assert sign_in(dav, other, password, contacts=contacts) == "ok"
    mailbox, password = new_mailbox(dav, "o'neil")
    assert sign_in(dav, mailbox, password, contacts=True) == "contacts_unavailable"
    # mailcow creates such a mailbox, but its Dovecot takes no "'" in a user name
    # (auth_username_chars). So without the tick the answer is that of IMAP, as in 0.4.0. If
    # this becomes "ok", mailcow has changed.
    assert sign_in(dav, mailbox, password, contacts=False) == "bad_credentials"


# --- The tools


class Direct:
    """What the tools need of a call: a DAV session of the mailbox, and for those that write the
    grant and the note of a change that has begun."""

    def __init__(
        self, settings: Settings, mailbox: str, password: str, grant: Grant | None = None
    ) -> None:
        self._arguments = settings, mailbox, password
        self.grant = grant
        self.known = Known()

    def begin(self, answer: Answer) -> None:
        self.known.begin(answer)

    async def contacts(self, use: Any) -> Any:
        with DavSession(*self._arguments, 30) as session:
            return use(session)


def find(settings: Settings, mailbox: str, password: str, query: str) -> dict[str, Any]:
    arguments = FindContacts(query=query, limit=25)
    call: Any = Direct(settings, mailbox, password)
    answer = asyncio.run(find_contacts(call, arguments))
    return dict(answer.result.model_dump(mode="json"))


def read(settings: Settings, mailbox: str, password: str, contact: str) -> dict[str, Any]:
    call: Any = Direct(settings, mailbox, password)
    answer = asyncio.run(get_contact(call, OneContact(id=contact)))
    return dict(answer.result.model_dump(mode="json"))


def vcard(name: str, email: str, extra: str = "") -> str:
    return (
        f"BEGIN:VCARD\r\nVERSION:3.0\r\nUID:{secrets.token_hex(8)}\r\nFN:{name}\r\n"
        f"EMAIL;TYPE=work:{email}\r\n{extra}END:VCARD\r\n"
    )


def test_two_users_and_a_shared_book(dav: Settings, credentials: dict[str, str]) -> None:
    alice, bob = credentials["ALICE_DAV"], credentials["BOB_DAV"]
    token = f"mcptest{secrets.token_hex(4)}"
    book = f"mcptest-{secrets.token_hex(4)}"
    books.make_book(dav, ALICE, alice, book)
    details = f"ORG:Example Trading\r\nTEL;TYPE=cell:+49 151 1234567\r\nNOTE:{NOTE}\r\n"
    books.put(dav, BOB, bob, "personal", "b.vcf", vcard(f"{token} Own", "own@example.org"))
    shared = vcard(f"{token} Shared", "shared@example.org", details)
    books.put(dav, ALICE, alice, book, "s.vcf", shared)

    found = find(dav, ALICE, alice, token)
    assert [each["untrusted_name"] for each in found["contacts"]] == [f"{token} Shared"]
    # Bob sees only his own card until Alice shares her book and he subscribes to it
    before = find(dav, BOB, bob, token)
    assert [each["book_kind"] for each in before["contacts"]] == ["own"]
    books.share(dav, ALICE, alice, book, BOB)
    books.subscribe(dav, ALICE, book, BOB, bob)
    found = find(dav, BOB, bob, token)
    assert [(each["untrusted_name"], each["book_kind"]) for each in found["contacts"]] == [
        (f"{token} Own", "own"),
        (f"{token} Shared", "shared"),
    ]
    assert found["domain_list"] == "searched" and found["incomplete"] == [] and not found["more"]

    contact = read(dav, BOB, bob, found["contacts"][1]["id"])
    assert contact["untrusted_note"] == NOTE and contact["untrusted_company"] == "Example Trading"
    assert contact["untrusted_phones"] == [{"kind": "mobile", "untrusted_text": "+49 151 1234567"}]


def test_domain_list(dav: Settings, credentials: dict[str, str]) -> None:
    bob = credentials["BOB_DAV"]
    found = find(dav, BOB, bob, ALICE)
    assert found["domain_list"] == "searched"
    [alice] = [each for each in found["contacts"] if each["book_kind"] == "domain"]
    assert ALICE in alice["untrusted_emails"]
    assert read(dav, BOB, bob, alice["id"])["untrusted_emails"] == alice["untrusted_emails"]


@pytest.fixture
def alias_domain(dav: Settings) -> Iterator[None]:
    new = {"alias_domain": ALIAS_DOMAIN, "target_domain": DOMAIN, "active": 1}
    if _call(dav, "GET", f"get/alias-domain/{ALIAS_DOMAIN}"):
        api(dav, "delete/alias-domain", [ALIAS_DOMAIN])  # left by a run that was cut off
    api(dav, "add/alias-domain", new)
    yield
    api(dav, "delete/alias-domain", [ALIAS_DOMAIN])


@pytest.mark.usefixtures("alias_domain")
def test_alias_domain(dav: Settings, credentials: dict[str, str]) -> None:
    other = f"alice@{ALIAS_DOMAIN}"
    for name in ("ALICE_DAV", "ALICE_MAIN"):  # an app password and the main password
        assert sign_in(dav, other, credentials[name], contacts=True) == "bad_credentials", name
    found = find(dav, BOB, credentials["BOB_DAV"], ALICE)
    [alice] = [each for each in found["contacts"] if each["book_kind"] == "domain"]
    assert {ALICE, other} <= set(alice["untrusted_emails"])


# --- Writing. SOGo itself is what these tests are about: the unit tests have a server that
# behaves as the add-on expects it to.

WRITE = Grant(Permission.READ, contacts=True, write=True)
ALL_WRITE = replace(WRITE, write_address=True, write_delete=True)
_STARTS = re.compile(rb"(?<=\n)(?![ \t\r\n])")  # before each line that does not continue one


def _photo_line(card: bytes) -> bytes:
    [line] = [b for b in _STARTS.split(card) if b.startswith(b"PHOTO")]
    return re.sub(rb"\r?\n[ \t]", b"", line)  # undo the line folding first


def _photo_params(card: bytes) -> set[bytes]:
    """The PHOTO parameters as a set, so a reordering by SOGo does not matter."""
    return set(_photo_line(card).split(b":", 1)[0].split(b";")[1:])


def _photo_bytes(card: bytes) -> bytes:
    """The decoded image, with the line folding undone."""
    value = _photo_line(card).split(b":", 1)[1]
    return base64.b64decode(re.sub(rb"\s", b"", value))


def write(
    tool: Any, settings: Settings, mailbox: str, password: str, grant: Grant, arguments: Any
) -> dict[str, Any]:
    call: Any = Direct(settings, mailbox, password, grant)
    answer = asyncio.run(tool(call, arguments))
    return dict(answer.result.model_dump(mode="json"))


def stored(
    settings: Settings, mailbox: str, password: str, book: str, name: str
) -> tuple[int, bytes]:
    """What SOGo has of a card."""
    return books.request(settings, mailbox, password, "GET", books.path(mailbox, book, name))


def card_id(book: str, name: str) -> str:
    return ids.encode_contact(ids.ContactId(book, name))


def new_book(settings: Settings, mailbox: str, password: str) -> str:
    """A book of its own, which restore() deletes with all that is in it."""
    book = f"mcptest-{secrets.token_hex(4)}"
    books.make_book(settings, mailbox, password, book)
    return book


@pytest.fixture
def requests(monkeypatch: pytest.MonkeyPatch) -> list[tuple[str, dict[str, str]]]:
    """Every request that a DavSession sends from now on, with its headers but not the login."""
    seen: list[tuple[str, dict[str, str]]] = []
    real = DavSession._request

    def spy(
        self: DavSession,
        method: str,
        path: str,
        headers: dict[str, str] | None = None,
        body: bytes | None = None,
        *,
        change: bool = False,
    ) -> Any:
        seen.append((method, dict(headers or {})))
        return real(self, method, path, headers, body, change=change)

    monkeypatch.setattr(DavSession, "_request", spy)
    return seen


def after_the_read(monkeypatch: pytest.MonkeyPatch, meanwhile: Any) -> list[str]:
    """Run meanwhile between the read of a card and the write, as another client would. Return
    the ETags that were read, as they come."""
    read_etags: list[str] = []
    real = DavSession.read_for_edit

    def read_for_edit(self: DavSession, book: str, name: str) -> tuple[bytes, str]:
        found = real(self, book, name)
        read_etags.append(found[1])
        meanwhile()
        return found

    monkeypatch.setattr(DavSession, "read_for_edit", read_for_edit)
    return read_etags


def photo_card(name: str) -> str:
    """A card with a photo, folded as clients write it."""
    photo = base64.b64encode(b"\xff\xd8\xff" + hashlib.sha512(name.encode()).digest() * 8)
    lines = [photo[at : at + 74].decode() for at in range(0, len(photo), 74)]
    folded = "\r\n ".join(lines)
    extra = f"ORG:Old Company\r\nPHOTO;ENCODING=b;TYPE=JPEG:{folded}\r\n"
    return vcard(name, f"photo-{secrets.token_hex(4)}@example.org", extra)


def test_an_edit_keeps_the_photo(dav: Settings, credentials: dict[str, str]) -> None:
    alice = credentials["ALICE_DAV"]
    book = new_book(dav, ALICE, alice)
    books.put(dav, ALICE, alice, book, "p.vcf", photo_card("Photo Person"))
    status, before = stored(dav, ALICE, alice, book, "p.vcf")
    assert status == 200
    original = read(dav, ALICE, alice, card_id(book, "p.vcf"))

    arguments = UpdateContact(id=card_id(book, "p.vcf"), company="New Company", note="Called")
    result = write(update_contact, dav, ALICE, alice, WRITE, arguments)
    assert result["changed_fields"] == ["company", "note"]

    status, after = stored(dav, ALICE, alice, book, "p.vcf")
    assert status == 200
    # SOGo re-serialises every card it stores: it may reorder a property's parameters and re-fold a
    # long value, so the PHOTO line is not byte-identical across a write (verified against the real
    # server 2026-12-30). What must hold is that the add-on leaves the photo untouched: the same
    # parameters (in any order) and the same image bytes. (vcard_write.edit() keeps the PHOTO block
    # byte-for-byte; the reordering is SOGo's, not the add-on's.)
    assert _photo_params(before) == _photo_params(after)
    assert _photo_bytes(before) == _photo_bytes(after)
    contact = read(dav, ALICE, alice, card_id(book, "p.vcf"))
    assert contact["has_photo"] and contact["untrusted_company"] == "New Company"
    assert contact["untrusted_note"] == "Called"
    # the fields that were not to change survived the edit, unchanged
    assert contact["untrusted_name"] == original["untrusted_name"] == "Photo Person"
    assert contact["untrusted_emails"] == original["untrusted_emails"]


@pytest.mark.parametrize("change", ["update", "delete"])
def test_a_change_between_read_and_write(
    change: str,
    dav: Settings,
    credentials: dict[str, str],
    monkeypatch: pytest.MonkeyPatch,
    requests: list[tuple[str, dict[str, str]]],
) -> None:
    alice = credentials["ALICE_DAV"]
    book = new_book(dav, ALICE, alice)
    books.put(dav, ALICE, alice, book, "c.vcf", vcard("Before", "c@example.org"))
    other = vcard("Changed in SOGo", "c@example.org")
    etags = after_the_read(monkeypatch, lambda: books.put(dav, ALICE, alice, book, "c.vcf", other))

    identifier = card_id(book, "c.vcf")

    if change == "update":
        # SOGo enforces If-Match on a PUT to an existing card, so a concurrent change is caught
        # (verified against the real server 2026-12-30): the write is refused and nothing changes.
        with pytest.raises(errors.Conflict):
            write(
                update_contact,
                dav,
                ALICE,
                alice,
                ALL_WRITE,
                UpdateContact(id=identifier, title="Never written"),
            )
        # books.put() is not a DavSession, so only the add-on's own requests are here.
        [sent] = [headers for seen, headers in requests if seen == "PUT"]
        [etag] = etags  # filled by read_for_edit inside the write
        assert sent["If-Match"] == etag
        status, text = stored(dav, ALICE, alice, book, "c.vcf")
        assert status == 200 and b"Changed in SOGo" in text and b"Never written" not in text
    else:
        # Against the real server (2026-12-30) the delete raised no Conflict: SOGo does not enforce
        # If-Match on a DELETE. The add-on still sends the If-Match of the card it read, but SOGo
        # removes the card regardless of the concurrent change. This test pins that the delete goes
        # through (no conflict) and that the card is gone afterwards; a stale If-Match that SOGo had
        # honoured would instead give a 412 and raise Conflict.
        result = write(delete_contact, dav, ALICE, alice, ALL_WRITE, OneContact(id=identifier))
        assert result["deleted"]  # a real delete, not already_gone
        [sent] = [headers for seen, headers in requests if seen == "DELETE"]
        [etag] = etags  # filled by read_for_edit inside the write
        assert sent["If-Match"] == etag
        status, _ = stored(dav, ALICE, alice, book, "c.vcf")
        assert status == 404  # the card is gone despite the concurrent change


def test_create_over_an_existing_name(
    dav: Settings,
    credentials: dict[str, str],
    monkeypatch: pytest.MonkeyPatch,
    requests: list[tuple[str, dict[str, str]]],
) -> None:
    alice = credentials["ALICE_DAV"]
    book = new_book(dav, ALICE, alice)
    uid = secrets.token_hex(16)
    books.put(dav, ALICE, alice, book, f"{uid}.vcf", vcard("Was there", "w@example.org"))
    monkeypatch.setattr(contact_tools.vcard_write, "new_uid", lambda: uid)
    # SOGo ignores If-None-Match:* and overwrites the existing card (verified against the real
    # server 2026-12-30). create_contact still sends the header as defence in depth; in practice a
    # collision cannot occur because the UID is random, so the UID is forced here to observe SOGo.
    result = write(
        create_contact, dav, ALICE, alice, WRITE, CreateContact(name="Over it", book=book)
    )
    assert result["created"]
    [sent] = [headers for method, headers in requests if method == "PUT"]
    assert sent["If-None-Match"] == "*"
    status, text = stored(dav, ALICE, alice, book, f"{uid}.vcf")
    assert status == 200 and b"FN:Over it" in text and b"Was there" not in text


def test_create_under_the_name_of_a_deleted_card(
    dav: Settings, credentials: dict[str, str], monkeypatch: pytest.MonkeyPatch
) -> None:
    """SOGo keeps a note of a deleted card. The name must still be free."""
    alice = credentials["ALICE_DAV"]
    book = new_book(dav, ALICE, alice)
    uid = secrets.token_hex(16)
    monkeypatch.setattr(contact_tools.vcard_write, "new_uid", lambda: uid)
    identifier = card_id(book, f"{uid}.vcf")
    for name in ("First", "Second"):
        arguments = CreateContact(name=name, book=book)
        assert write(create_contact, dav, ALICE, alice, WRITE, arguments)["id"] == identifier
        status, text = stored(dav, ALICE, alice, book, f"{uid}.vcf")
        assert status == 200 and f"FN:{name}".encode() in text
        result = write(delete_contact, dav, ALICE, alice, ALL_WRITE, OneContact(id=identifier))
        assert result["deleted"]
        assert stored(dav, ALICE, alice, book, f"{uid}.vcf")[0] == 404


def test_replace_right_after_the_card_was_deleted(
    dav: Settings, credentials: dict[str, str], monkeypatch: pytest.MonkeyPatch
) -> None:
    """With If-Match, a server should answer 412. SOGo may answer 201 and make the card anew.
    Either way, what the add-on says must be what SOGo has."""
    alice = credentials["ALICE_DAV"]
    book = new_book(dav, ALICE, alice)
    books.put(dav, ALICE, alice, book, "r.vcf", vcard("Deleted meanwhile", "r@example.org"))
    after_the_read(monkeypatch, lambda: books.delete(dav, ALICE, alice, book, "r.vcf"))
    arguments = UpdateContact(id=card_id(book, "r.vcf"), title="Written after")
    try:
        result = write(update_contact, dav, ALICE, alice, WRITE, arguments)
    except errors.Conflict:
        answered = "conflict"
        assert stored(dav, ALICE, alice, book, "r.vcf")[0] == 404
    else:
        answered = "made anew"
        assert result["changed_fields"] == ["title"]
        status, text = stored(dav, ALICE, alice, book, "r.vcf")
        assert status == 200 and b"TITLE:Written after" in text
    with kinds.visible():
        print(f"\nSOGo, replace of a deleted card: {answered}")


def test_only_own_books_are_written(
    dav: Settings,
    credentials: dict[str, str],
    requests: list[tuple[str, dict[str, str]]],
) -> None:
    alice, bob = credentials["ALICE_DAV"], credentials["BOB_DAV"]
    token = f"mcptest{secrets.token_hex(4)}"
    book = new_book(dav, ALICE, alice)
    books.put(dav, ALICE, alice, book, "s.vcf", vcard(f"{token} Shared", "s@example.org"))
    books.share(dav, ALICE, alice, book, BOB)
    books.subscribe(dav, ALICE, book, BOB, bob)
    [shared] = find(dav, BOB, bob, token)["contacts"]
    listed = find(dav, BOB, bob, ALICE)["contacts"]
    [domain] = [each for each in listed if each["book_kind"] == "domain"]
    assert shared["book_kind"] == "shared"
    shared_book = ids.decode_contact(shared["id"]).book
    before = stored(dav, ALICE, alice, book, "s.vcf")

    refused: list[tuple[Any, Any]] = [
        (create_contact, CreateContact(name="No", book=each))
        # the list of another domain, which the user is not in, has no book to write to either
        for each in (DOMAIN, shared_book, ALIAS_DOMAIN, "big.example")
    ]
    for each in (shared, domain):
        refused.append((update_contact, UpdateContact(id=each["id"], title="No")))
        refused.append((delete_contact, OneContact(id=each["id"])))
    requests.clear()
    for tool, arguments in refused:
        with pytest.raises(errors.NotWritable):
            write(tool, dav, BOB, bob, ALL_WRITE, arguments)
    # Only the books were asked for: nothing was read for a change, and nothing written.
    assert {method for method, _ in requests} == {"PROPFIND"}
    assert stored(dav, ALICE, alice, book, "s.vcf") == before

    # A book of one's own stays writable, also with a name that looks like another domain.
    own = f"mcptest-{secrets.token_hex(4)}.example"
    books.make_book(dav, BOB, bob, own)
    arguments = CreateContact(name="Own after all", book=own)
    result = write(create_contact, dav, BOB, bob, WRITE, arguments)
    assert ids.decode_contact(result["id"]).book == own


# --- Writing through the add-on: the sign-in, the rights and the log

WRITE_TOOLS = {"create_contact", "update_contact", "delete_contact"}
BOXES = ("write", "write_address", "write_delete")


class Addon:
    """The real process. words: what none of its output may have."""

    def __init__(self, server: Server) -> None:
        self.server = server
        self.words: set[str] = set()
        self.log = ""

    def token(self, password: str, *levels: str) -> str:
        storage = Storage()
        auth = oauth(self.server, storage, None, ALICE, password, *levels)
        self.server.client(lambda client: client.list_tools(), MODES[0], auth)
        assert storage.tokens
        token = storage.tokens.access_token
        self.words.update({password, token})
        return token

    def call(self, token: str, tool: str, **arguments: Any) -> Any:
        return self.server.call(token, tool, arguments)

    def tool_names(self, token: str) -> set[str]:
        listed = self.server.client(lambda client: client.list_tools(), MODES[0], token)
        return {each.name for each in listed.tools}

    def signin_page(self) -> str:
        async def run() -> str:
            async with self.server.http() as browser:
                client = {"client_name": "Test", "redirect_uris": [CALLBACK]}
                client["token_endpoint_auth_method"] = "none"
                registered = await browser.post("/mcp/register", json=client)
                query = {
                    "response_type": "code",
                    "client_id": registered.json()["client_id"],
                    "redirect_uri": CALLBACK,
                    "code_challenge": "a" * 43,
                    "code_challenge_method": "S256",
                    "resource": self.server.url,
                    "state": "mcptest-state",
                }
                started = await browser.get(f"/mcp/authorize?{urlencode(query)}")
                return (await browser.get(started.headers["location"])).text

        return asyncio.run(run())

    def calls(self) -> list[tuple[str, str]]:
        """Tool and outcome of each call that was logged."""
        events = [json.loads(line) for line in self.log.splitlines() if line.startswith("{")]
        return [(e["tool"], e["outcome"]) for e in events if e["event"] == "tool_call"]


@contextmanager
def addon(write_allowed: bool) -> Iterator[Addon]:
    """Start the process with contacts on. At the end its log is kept in .log."""
    with tempfile.TemporaryDirectory() as directory:
        server = Server(Path(directory))
        # Without the two hosts, mail would go to the gate as well, which nginx here does not serve.
        server.env |= {"MCP_IMAP_HOST": "dovecot", "MCP_SMTP_HOST": "postfix"}
        server.env |= {"MCP_GATE": "nginx", "MCP_ALLOW_CONTACTS": "true"}
        server.env["MCP_ALLOW_CONTACT_WRITE"] = "true" if write_allowed else "false"
        found = Addon(server)
        # Read all the time: the server waits if a pipe is full.
        with ThreadPoolExecutor(2) as reader:
            with running(server.env) as process:
                assert process.stdout and process.stderr
                out = reader.submit(process.stdout.read)
                err = reader.submit(process.stderr.read)
                yield found
            found.log = out.result() + err.result()


def assert_nothing_private(found: Addon) -> None:
    folded = found.log.casefold()
    assert f'"mailbox":"{ALICE}"' in found.log  # so the search can find something
    # The words are not shown, so that a failure does not print them.
    assert sum(word.casefold() in folded for word in found.words) == 0


def test_write_through_the_addon(dav: Settings, credentials: dict[str, str]) -> None:
    alice = credentials["ALICE_DAV"]
    token = f"mcptest{secrets.token_hex(4)}"
    name, renamed = f"{token} Wilhelmine", f"{token} Guinevere"
    first, second, third = (f"{token}-{n}@example.org" for n in ("first", "second", "third"))
    company, note_text = f"{token} Trading", f"{token} calls late"
    phone = f"+49 30 {secrets.randbelow(10**8):08d}"

    with addon(write_allowed=True) as found:
        found.words.update({token, first, second, third, company, note_text, phone, BOB})
        page = found.signin_page()
        assert all(f'value="{box}"' in page for box in BOXES)
        base = found.token(alice, "contacts", "write")
        address_right = found.token(alice, "contacts", "write", "write_address")
        delete_right = found.token(alice, "contacts", "write", "write_delete")
        assert found.tool_names(base) >= {"create_contact", "update_contact"}
        assert "delete_contact" not in found.tool_names(base)
        assert found.tool_names(delete_right) >= WRITE_TOOLS

        made = data(found.call(base, "create_contact", name=name, emails=[first]))
        identifier = made["id"]
        contact = ids.decode_contact(identifier)
        books.later(lambda: books.delete(dav, ALICE, alice, contact.book, contact.card))
        found.words.update({identifier, contact.card})
        assert made["created"] and contact.book == "personal"
        [hit] = data(found.call(base, "find_contacts", query=token))["contacts"]
        assert (hit["id"], hit["untrusted_emails"]) == (identifier, [first])

        changed = data(
            found.call(
                base,
                "update_contact",
                id=identifier,
                name=renamed,
                company=company,
                note=note_text,
                phones=[{"kind": "mobile", "text": phone}],
            )
        )
        assert set(changed["changed_fields"]) == {"name", "company", "note", "phones"}
        assert changed["untrusted_emails_after"] == [first]
        read_back = data(found.call(base, "get_contact", id=identifier))
        assert read_back["untrusted_name"] == renamed
        assert read_back["untrusted_company"] == company
        assert read_back["untrusted_note"] == note_text
        assert read_back["untrusted_phones"] == [{"kind": "mobile", "untrusted_text": phone}]

        added = data(found.call(base, "update_contact", id=identifier, emails=[first, second]))
        assert added["untrusted_emails_after"] == [first, second]

        before = stored(dav, ALICE, alice, contact.book, contact.card)
        for emails in ([third, second], [first], [], [third, first, second], [second, first]):
            text = error(found.call(base, "update_contact", id=identifier, emails=emails))
            assert "existing e-mail address" in text, emails
        assert "Delete a contact" in error(found.call(base, "delete_contact", id=identifier))
        assert stored(dav, ALICE, alice, contact.book, contact.card) == before

        changed = data(
            found.call(address_right, "update_contact", id=identifier, emails=[third, second])
        )
        assert changed["untrusted_emails_after"] == [third, second]
        removed = data(found.call(address_right, "update_contact", id=identifier, emails=[third]))
        assert removed["untrusted_emails_after"] == [third]
        assert data(found.call(base, "get_contact", id=identifier))["untrusted_emails"] == [third]
        refusal = error(found.call(address_right, "delete_contact", id=identifier))
        assert "Delete a contact" in refusal

        # The list of the domain, through the whole add-on
        listed = data(found.call(base, "find_contacts", query=BOB))["contacts"]
        [domain] = [each for each in listed if each["book_kind"] == "domain"]
        found.words.add(domain["id"])
        refusal = error(found.call(delete_right, "delete_contact", id=domain["id"]))
        assert "own address books" in refusal

        gone = data(found.call(delete_right, "delete_contact", id=identifier))
        assert gone["deleted"] and gone["untrusted_name"] == renamed
        assert stored(dav, ALICE, alice, contact.book, contact.card)[0] == 404
        again = data(found.call(delete_right, "delete_contact", id=identifier))
        assert again["already_gone"] and not again["deleted"]

    outcomes = found.calls()
    assert ("update_contact", "address_change_forbidden") in outcomes
    assert ("delete_contact", "permission_denied") in outcomes
    assert ("delete_contact", "not_writable") in outcomes
    assert_nothing_private(found)


def test_write_switched_off(dav: Settings, credentials: dict[str, str]) -> None:
    alice = credentials["ALICE_DAV"]
    token = f"mcptest{secrets.token_hex(4)}"
    book = new_book(dav, ALICE, alice)
    books.put(dav, ALICE, alice, book, "o.vcf", vcard(f"{token} Stays", f"{token}@example.org"))
    before = stored(dav, ALICE, alice, book, "o.vcf")
    identifier = card_id(book, "o.vcf")

    with addon(write_allowed=False) as found:
        found.words.update({token, book, identifier})
        page = found.signin_page()
        assert 'value="contacts"' in page
        assert not any(f'value="{box}"' in page for box in BOXES)
        # Ticked anyway, as a forged form would: reading is what is left.
        signed_in = found.token(alice, "contacts", *BOXES)
        names = found.tool_names(signed_in)
        assert "find_contacts" in names and not names & WRITE_TOOLS
        for tool, arguments in (
            ("create_contact", {"name": f"{token} Never"}),
            ("update_contact", {"id": identifier, "title": "Never"}),
            ("delete_contact", {"id": identifier}),
        ):
            assert "MCP_ALLOW_CONTACT_WRITE" in error(found.call(signed_in, tool, **arguments))
        [hit] = data(found.call(signed_in, "find_contacts", query=token))["contacts"]
        assert hit["id"] == identifier

    assert stored(dav, ALICE, alice, book, "o.vcf") == before
    assert {(tool, "permission_denied") for tool in WRITE_TOOLS} <= set(found.calls())
    assert_nothing_private(found)
