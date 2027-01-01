import http.client
import json
import re
import socket
import ssl
import time
from collections.abc import Callable
from datetime import UTC, datetime
from email.message import EmailMessage
from pathlib import Path
from typing import Any

import pytest

from mailcow_mcp.config import Settings
from mailcow_mcp.mail import tls
from mailcow_mcp.mail.imap import ImapSession, MessageSummary, SearchQuery

DOMAIN = "mcptest.example"
ALICE = f"alice@{DOMAIN}"
BOB = f"bob@{DOMAIN}"
RUN = Path("/run/mcptest")
POSTFIX_LINES = 2000

type MakeFolder = Callable[[str], str]


class Password(str):
    """Does not show in pytest's output."""

    def __repr__(self) -> str:
        return "<password>"


def append(
    session: ImapSession, folder: str, *messages: bytes, when: datetime | None = None
) -> None:
    session._imap.start(120)
    when = when or datetime.now(UTC)
    session._client.multiappend(folder, [{"msg": m, "date": when} for m in messages])


def simple(subject: str, body: str = "text", **headers: str) -> bytes:
    message = EmailMessage()
    message["From"] = "Jörg Müller <joerg@example.org>"
    message["To"] = ALICE
    message["Subject"] = subject
    for name, value in headers.items():
        message[name.replace("_", "-")] = value
    message.set_content(body)
    return message.as_bytes().replace(b"\n", b"\r\n")


class _Web(http.client.HTTPSConnection):
    """Connects to the nginx container under the public name of the server."""

    def __init__(self, settings: Settings) -> None:
        self._tls: ssl.SSLContext = tls.make_context(settings.tls_ca_file)
        super().__init__(settings.mail_hostname, timeout=60)

    def connect(self) -> None:
        sock = socket.create_connection(("nginx", 443), 60)
        self.sock = self._tls.wrap_socket(sock, server_hostname=self.host)


def _call(settings: Settings, method: str, path: str, data: object = None) -> Any:
    name, _, key = (RUN / "api-header").read_text().strip().partition(": ")
    web = _Web(settings)
    headers = {name: key, "Content-Type": "application/json"}
    web.request(method, f"/api/v1/{path}", json.dumps(data) if data else None, headers)
    answer = json.loads(web.getresponse().read())
    web.close()
    return answer


def app_passwords(settings: Settings, mailbox: str) -> dict[str, int]:
    """Return the IDs by name."""
    found = _call(settings, "GET", f"get/app-passwd/all/{mailbox}")
    return {each["name"]: each["id"] for each in found}


def dovecot_log(settings: Settings) -> list[str]:
    """Return the latest messages of Dovecot as the mailcow UI shows them."""
    return [message for _, message in dovecot_entries(settings)]


def dovecot_entries(settings: Settings) -> list[tuple[str, str]]:
    """The same with their times, because messages can be equal."""
    entries = _call(settings, "GET", "get/logs/dovecot/200")
    return [(entry["time"], entry["message"]) for entry in entries]


def postfix_mails(settings: Settings) -> tuple[set[tuple[str, str]], dict[str, int]]:
    """Return the latest lines of Postfix's log with their times, and the queue IDs of the
    messages in it with the time of their line. A line can take seconds to get into this log.
    Each message gets a line of cleanup, whoever sends it and to whom, also if it is not
    delivered or refused afterwards."""
    entries = _call(settings, "GET", f"get/logs/postfix/{POSTFIX_LINES}")
    lines, mails = set(), {}
    for entry in entries:
        lines.add((entry["time"], entry["message"]))
        found = re.match(r"(\w+): (?:resent-)?message-id=", entry["message"])
        if found and entry["program"].endswith("/cleanup"):
            mails[found[1]] = int(entry["time"])
    return lines, mails


def api(settings: Settings, path: str, data: object) -> None:
    """Change something through the API of the test mailcow."""
    answers = _call(settings, "POST", path, data)
    # Deleting a mailbox gives an additional warning, because the test stack has no dockerapi.
    kinds = [answer["type"] for answer in answers]
    assert "success" in kinds and not {"danger", "error"} & set(kinds), f"API {path}: {kinds}"


def find(session: ImapSession, subject: str, folder: str = "INBOX") -> list[MessageSummary]:
    token = subject.split()[0]
    query = SearchQuery(folder=folder, subject=token)
    return list(session.search(query, None, 50).messages)


def wait_for(session: ImapSession, subject: str, sender: str | None = None) -> MessageSummary:
    for _ in range(60):
        for message in find(session, subject):
            if sender is None or (message.sender and message.sender.email == sender):
                return message
        time.sleep(0.5)
    pytest.fail("the message did not arrive")
