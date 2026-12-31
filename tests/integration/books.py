"""Writes to the address books of SOGo, which the add-on itself must never do. For the tests.

Everything that is made here is noted, and restore() takes it back, the last first.
"""

import base64
import http.client
import json
import socket
from collections.abc import Callable, Iterable
from concurrent.futures import ThreadPoolExecutor
from contextlib import suppress
from typing import Any
from urllib.parse import quote

from mailcow_mcp import __version__
from mailcow_mcp.config import Settings
from mailcow_mcp.mail import tls

NS = 'xmlns="urn:inverse:params:xml:ns:inverse-dav"'
_HEAD = '<?xml version="1.0" encoding="utf-8"?>'
_XML = "application/xml; charset=utf-8"
# SOGo lists only the personal book to a client without a User-Agent, and refuses to save a list.
_AGENT = f"mailcow-mcp/{__version__}"

_undo: list[Callable[[], object]] = []


class _Connection(http.client.HTTPSConnection):
    """To settings.gate, with the certificate checked against mail_hostname."""

    def __init__(self, settings: Settings) -> None:
        self._tls = tls.make_context(settings.tls_ca_file)
        assert settings.gate is not None
        self._gate = settings.gate
        super().__init__(settings.mail_hostname, timeout=60)

    def connect(self) -> None:
        sock = socket.create_connection((self._gate, 443), 60)
        self.sock = self._tls.wrap_socket(sock, server_hostname=self.host)


def path(mailbox: str, *steps: str) -> str:
    """Return the path of a book or a card. A step is a name, not yet encoded."""
    parts = (quote(step, safe="-._~@") for step in (mailbox, "Contacts", *steps))
    return "/SOGo/dav/" + "/".join(parts)


def request(
    settings: Settings,
    mailbox: str,
    password: str,
    method: str,
    target: str,
    body: str | None = None,
    headers: dict[str, str] | None = None,
    agent: str | None = _AGENT,
) -> tuple[int, bytes]:
    """Send one request as it is, and return status and body."""
    login = base64.b64encode(f"{mailbox}:{password}".encode()).decode()
    web = _Connection(settings)
    try:
        headers = {"Authorization": f"Basic {login}", **(headers or {})}
        if agent:
            headers["User-Agent"] = agent
        web.request(method, target, None if body is None else body.encode(), headers)
        answer = web.getresponse()
        return answer.status, answer.read()
    finally:
        web.close()


def _send(
    settings: Settings,
    mailbox: str,
    password: str,
    method: str,
    target: str,
    body: str | None = None,
    content_type: str = _XML,
) -> None:
    headers = {"Content-Type": content_type}
    status, _ = request(settings, mailbox, password, method, target, body, headers)
    if status >= 300:
        raise AssertionError(f"{method} answered {status}")


def put(settings: Settings, mailbox: str, password: str, book: str, name: str, text: str) -> None:
    kind = "vlist" if text.startswith("BEGIN:VLIST") else "vcard"
    target = path(mailbox, book, name)
    _undo.append(lambda: delete(settings, mailbox, password, book, name))
    _send(settings, mailbox, password, "PUT", target, text, f"text/{kind}; charset=utf-8")


def fill(settings: Settings, mailbox: str, password: str, book: str, cards: Iterable[str]) -> None:
    """Put many cards into a book, a few at a time. They are not noted for restore(), so the book
    should be one of make_book()."""

    def one(numbered: tuple[int, str]) -> None:
        number, text = numbered
        target = path(mailbox, book, f"{number}.vcf")
        headers = {"Content-Type": "text/vcard; charset=utf-8"}
        status, _ = request(settings, mailbox, password, "PUT", target, text, headers)
        if status >= 300:
            raise AssertionError(f"PUT answered {status}")

    with ThreadPoolExecutor(8) as pool:
        list(pool.map(one, enumerate(cards)))


def delete(
    settings: Settings, mailbox: str, password: str, book: str, name: str | None = None
) -> None:
    """Delete a card, or without a name the whole book. What is gone already is fine."""
    steps = (book,) if name is None else (book, name)
    status, _ = request(settings, mailbox, password, "DELETE", path(mailbox, *steps))
    if status >= 300 and status != 404:
        raise AssertionError(f"DELETE answered {status}")


def make_book(settings: Settings, mailbox: str, password: str, book: str) -> None:
    _undo.append(lambda: delete(settings, mailbox, password, book))
    _send(settings, mailbox, password, "MKCOL", path(mailbox, book) + "/")


def share(settings: Settings, owner: str, password: str, book: str, reader: str) -> None:
    """Let the reader see a book of the owner. password is the owner's."""
    target = path(owner, book)
    body = (
        f'{_HEAD}<acl-query {NS}><set-roles user="{reader}"><ObjectViewer/></set-roles></acl-query>'
    )
    drop = f'{_HEAD}<acl-query {NS}><delete-user user="{reader}"/></acl-query>'
    _undo.append(lambda: request(settings, owner, password, "POST", target, drop, _type()))
    _send(settings, owner, password, "POST", target, body)


def subscribe(settings: Settings, owner: str, book: str, reader: str, password: str) -> None:
    """Add a shared book to the reader's books. password is the reader's."""
    target = path(owner, book)
    body = f"{_HEAD}<subscribe {NS}/>"
    drop = f"{_HEAD}<unsubscribe {NS}/>"
    _undo.append(lambda: request(settings, reader, password, "POST", target, drop, _type()))
    _send(settings, reader, password, "POST", target, body)


def _type() -> dict[str, str]:
    return {"Content-Type": _XML}


def save_preferences(
    mailbox: str, password: str, preferences: dict[str, object], host: str = "sogo"
) -> None:
    """Save preferences as SOGo's web interface does."""
    _webmail(mailbox, password, "Preferences/save", {"defaults": preferences}, host)


def webmail(mailbox: str, password: str, target: str, host: str = "sogo") -> Any:
    """Read from SOGo what its web interface reads, such as Preferences/jsonDefaults."""
    return json.loads(_webmail(mailbox, password, target, None, host))


def webmail_post(mailbox: str, password: str, target: str, body: object, host: str = "sogo") -> Any:
    """Ask SOGo what its web interface asks with a body, such as the headers of messages."""
    return json.loads(_webmail(mailbox, password, target, body, host))


def _webmail(mailbox: str, password: str, target: str, body: object, host: str) -> bytes:
    """Ask SOGo itself, and tell it the user like mailcow's nginx does it: nginx allows no
    password there. Without a body it is a GET."""
    login = base64.b64encode(f"{mailbox}:{password}".encode()).decode()
    headers = {
        "Authorization": f"Basic {login}",
        "Content-Type": "application/json",
        "x-webobjects-remote-user": mailbox,
        "x-webobjects-auth-type": "Basic",
        "x-webobjects-server-url": "https://mail.mcptest.example",
        "x-webobjects-server-port": "443",
        "x-webobjects-server-name": "mail.mcptest.example",
        "x-webobjects-server-protocol": "HTTP/1.0",
    }
    web = http.client.HTTPConnection(host, 20000, timeout=60)
    try:
        sent = None if body is None else json.dumps(body)
        web.request(
            "GET" if body is None else "POST", f"/SOGo/so/{mailbox}/{target}", sent, headers
        )
        answer = web.getresponse()
        content = answer.read()
    finally:
        web.close()
    if answer.status != 200:
        raise AssertionError(f"SOGo answered {answer.status} for {target}")
    return content


def collect_addresses(settings: Settings, mailbox: str, password: str) -> None:
    """Switch on that SOGo keeps the addresses written to, which makes the book "collected"."""

    def off() -> None:
        save_preferences(
            mailbox,
            password,
            {"SOGoMailAddOutgoingAddresses": 0, "SOGoSelectedAddressBook": "personal"},
        )
        delete(settings, mailbox, password, "collected")

    _undo.append(off)
    save_preferences(
        mailbox,
        password,
        {"SOGoMailAddOutgoingAddresses": 1, "SOGoSelectedAddressBook": "collected"},
    )


def later(undo: Callable[[], object]) -> None:
    """Note something else that restore() has to take back."""
    _undo.append(undo)


def restore() -> None:
    """Remove what was made. One step that fails does not keep the others from running."""
    failed = 0
    while _undo:
        with suppress(Exception):
            _undo.pop()()
            continue
        failed += 1
    if failed:
        raise AssertionError(f"{failed} steps of restore() failed")
