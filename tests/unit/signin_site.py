"""The sign-in page with the real OAuth endpoints and faked checks, for tests over HTTP."""

import asyncio
import html
import re
import sqlite3
import threading
from pathlib import Path
from typing import Any

from oauth_server import ORIGIN, PASSWORD, OAuthServer

from mailcow_mcp.config import Permission
from mailcow_mcp.signin.method import (
    Reason,
    SignInFailed,
    SignInForm,
    SignInMethod,
    VerifiedMailbox,
)
from mailcow_mcp.signin.page import signin_routes

IP = "203.0.113.7"
MAILBOX = "user@example.org"
SAME = {"Origin": ORIGIN}


class Method(SignInMethod):
    def __init__(self) -> None:
        self.calls: list[tuple[str, str, Permission, str]] = []
        self.filters: list[bool] = []
        self.contacts: list[bool] = []
        self.reason: Reason | None = None
        self.reasons: dict[str, Reason] = {}
        """Refusals for certain passwords."""
        self.meanwhile: Any = lambda: None
        self.gate: threading.Event | None = None
        """Checks wait for it."""

    async def verify(self, form: SignInForm, client_ip: str) -> VerifiedMailbox:
        self.calls.append((form.mailbox, form.password, form.grant.permission, client_ip))
        self.filters.append(form.grant.filters)
        self.contacts.append(form.grant.contacts)
        if self.gate:
            await asyncio.to_thread(self.gate.wait, 10)
        self.meanwhile()
        if reason := self.reasons.get(form.password, self.reason):
            raise SignInFailed(reason)
        return VerifiedMailbox(form.mailbox, form.password)


class Site(OAuthServer):
    def __init__(self, directory: Path, **changes: Any) -> None:
        super().__init__(directory, **changes)
        self.method = Method()
        self.serve(list(signin_routes(self.provider, self.method, self.settings, self.clock)))

    def open(self, **changes: str | None) -> tuple[str, str, str]:
        """Start a sign-in. Return the path of the page, its CSRF token and the verifier."""
        pending, verifier = self.start(**changes)
        path = f"/mcp/signin?id={pending}"
        answer = self.http.get(path)
        assert answer.status_code == 200, answer.text
        return path, token_in(answer.text), verifier

    def submit(self, path: str, token: str | None, **fields: Any) -> Any:
        data = {"csrf": token, "mailbox": MAILBOX, "password": PASSWORD} | fields
        data = {name: value for name, value in data.items() if value is not None}
        return self.http.post(path, data=data, headers=SAME)

    def rows(self, table: str) -> int:
        with sqlite3.connect(self.path) as db:
            count: int = db.execute(f"SELECT count(*) FROM {table}").fetchone()[0]
        db.close()
        return count


def token_in(page: str) -> str:
    tokens = set(re.findall(r'name="csrf" value="([0-9a-f]{64})"', page))
    assert len(tokens) == 1
    token: str = tokens.pop()
    return token


def ticked(page: str) -> set[str]:
    boxes = re.findall(r'<input type="checkbox"[^>]*name="permission"[^>]*>', page)
    return {
        found[1] for box in boxes if "checked" in box and (found := re.search('value="(.*?)"', box))
    }


def check_headers(answer: Any) -> None:
    assert answer.headers["cache-control"] == "no-store"
    assert answer.headers["referrer-policy"] == "no-referrer"
    assert answer.headers["x-content-type-options"] == "nosniff"
    policy = answer.headers["content-security-policy"]
    assert "default-src 'none'" in policy and "frame-ancestors 'none'" in policy
    assert answer.headers["vary"] == "Accept-Language"
    assert answer.headers["content-language"] in ("en", "de")


def returned(answer: Any) -> str:
    """Check the page that leads back to the application, and return where it leads."""
    assert answer.status_code == 200, answer.text
    check_headers(answer)
    assert "location" not in answer.headers
    assert "form-action 'none'" in answer.headers["content-security-policy"]
    assert "<script" not in answer.text
    [link] = re.findall(r'<a href="([^"]*)"', answer.text)
    assert f'<meta http-equiv="refresh" content="0;url={link}">' in answer.text
    assert "max-age=0" in answer.headers["set-cookie"].lower()
    return html.unescape(link)
