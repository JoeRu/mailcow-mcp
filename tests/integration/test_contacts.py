"""Sign-in and the two tools for contacts with the real SOGo, after stack.sh sogo on.

Runs in mailcow's network like test_dav.py, so nginx itself stands for the gate. What needs
Docker, such as stopping SOGo or reading mailcow's log, is in test_contacts_deploy.py.
"""

import asyncio
import secrets
import time
from collections.abc import Iterator
from dataclasses import replace
from typing import Any

import books
import pytest
from helpers import ALICE, BOB, DOMAIN, Password, _call, api

from mailcow_mcp.config import Grant, Permission, Settings
from mailcow_mcp.dav.client import DavSession
from mailcow_mcp.signin.method import AppPasswordMethod, SignInFailed, SignInForm
from mailcow_mcp.tools.contacts import FindContacts, OneContact, find_contacts, get_contact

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
    """What the tools need of a call: a DAV session of the mailbox."""

    def __init__(self, settings: Settings, mailbox: str, password: str) -> None:
        self._arguments = settings, mailbox, password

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
