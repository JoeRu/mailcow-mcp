"""The authorization server with the endpoints mounted, for tests over HTTP."""

import base64
import hashlib
import json
import re
import secrets
import time
from collections.abc import Awaitable, Callable
from dataclasses import replace
from html import unescape
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, parse_qsl, urlsplit

import pytest
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import PlainTextResponse, RedirectResponse, Response
from starlette.routing import Route
from starlette.testclient import TestClient

from mailcow_mcp.config import Grant, Permission, Settings
from mailcow_mcp.oauth.browser import (
    cookie_name,
    csrf_token,
    csrf_valid,
    delete_signin_cookie,
    signin_secret,
)
from mailcow_mcp.oauth.cimd import MetadataFetcher
from mailcow_mcp.oauth.clients import Client
from mailcow_mcp.oauth.errors import Rejected
from mailcow_mcp.oauth.provider import Provider, SignInExpired
from mailcow_mcp.oauth.routes import oauth_routes
from mailcow_mcp.store import Store

ORIGIN = "https://mail.example.org"
URL = f"{ORIGIN}/mcp"
CALLBACK = "https://app.example.com/cb"
CLIENT_URL = "https://app.example.com/client.json"
MAILBOX = "user@example.org"
PASSWORD = "correct horse battery staple"
SERVER_SECRET = b"s" * 32
RETENTION = 90 * 86400.0


class Clock:
    def __init__(self) -> None:
        # Close to the real time, because the SDK's token check reads the real clock.
        self.now = float(int(time.time()))

    def __call__(self) -> float:
        return self.now


class Documents(MetadataFetcher):
    """Client ID metadata documents without a network."""

    def __init__(self) -> None:
        super().__init__(lambda host: [])
        self.clients = {CLIENT_URL: Client(CLIENT_URL, "Example", (CALLBACK,))}
        self.lifetime = 3600
        self.fetched: list[str] = []

    async def fetch(self, url: str) -> tuple[Client, int]:
        self.fetched.append(url)
        if url not in self.clients:
            raise Rejected("client_unreachable")
        return self.clients[url], self.lifetime


def signin_page(provider: Provider) -> Callable[[Request], Awaitable[Response]]:
    """Return a sign-in page without credential checks. It uses the provider as Task 7 will."""

    async def page(request: Request) -> Response:
        pending_id = request.query_params.get("id", "")
        secret = signin_secret(request, pending_id)
        if secret is None or await provider.pending(pending_id, secret) is None:
            return PlainTextResponse("expired", 404)
        if request.method == "GET":
            return PlainTextResponse(csrf_token(secret))
        form = await request.form()
        if not csrf_valid(secret, form.get("csrf")):
            return PlainTextResponse("csrf", 403)
        try:
            if "cancel" in form:
                url = await provider.cancel_signin(pending_id, secret)
            else:
                url = await provider.finish_signin(
                    pending_id, secret, MAILBOX, PASSWORD, Grant(Permission.READ)
                )
        except SignInExpired:
            return PlainTextResponse("expired", 404)
        response = RedirectResponse(url, 303)
        delete_signin_cookie(response, pending_id)
        return response

    return page


class OAuthServer:
    def __init__(self, directory: Path, **changes: Any) -> None:
        settings = Settings.from_env({"MAILCOW_HOSTNAME": "mail.example.org"})
        self.settings = replace(settings, **changes)
        self.path = directory / "mailcow-mcp.db"
        self.clock = Clock()
        self.store = Store(self.path, self.clock)
        self.documents = Documents()
        self.provider = self.make_provider(self.settings)
        page = Route("/mcp/signin", signin_page(self.provider), methods=["GET", "POST"])
        self.serve([page])

    def serve(self, pages: list[Route]) -> None:
        """Mount the endpoints together with other pages."""
        self.app = Starlette(routes=[*oauth_routes(self.provider, self.settings), *pages])
        self.http = self.browser()

    def browser(self) -> TestClient:
        """Return a browser of its own. Its requests come through nginx."""
        nginx = ("10.249.77.7", 40000)
        http = TestClient(self.app, base_url=ORIGIN, follow_redirects=False, client=nginx)
        http.headers["X-Real-IP"] = "203.0.113.7"
        return http

    def make_provider(self, settings: Settings, secret: bytes = SERVER_SECRET) -> Provider:
        return Provider(settings, self.store, secret, self.documents, self.clock)

    def call[T](self, function: Callable[..., Awaitable[T]], *args: Any) -> T:
        """Run a coroutine function in the application's event loop."""
        assert self.http.portal
        return self.http.portal.call(function, *args)

    def register(self, **metadata: object) -> Any:
        body = {"client_name": "App", "redirect_uris": [CALLBACK]} | metadata
        return self.http.post("/mcp/register", json=body)

    def authorize(self, verifier: str, **changes: str | None) -> Any:
        digest = hashlib.sha256(verifier.encode()).digest()
        params: dict[str, str | None] = {
            "client_id": CLIENT_URL,
            "redirect_uri": CALLBACK,
            "response_type": "code",
            "code_challenge": base64.urlsafe_b64encode(digest).decode().rstrip("="),
            "code_challenge_method": "S256",
            "state": "st&te=ü",
            "resource": URL,
        }
        params |= changes
        sent = {name: value for name, value in params.items() if value is not None}
        return self.http.get("/mcp/authorize", params=sent)

    def start(self, **changes: str | None) -> tuple[str, str]:
        """Return a pending sign-in and the code verifier."""
        verifier = secrets.token_urlsafe(32)
        answer = self.authorize(verifier, **changes)
        assert answer.status_code == 302, answer.text
        location = answer.headers["location"]
        assert location.startswith(f"{URL}/signin?id="), location
        return location.partition("=")[2], verifier

    def sign_in(
        self, permission: Permission = Permission.SEND, **changes: str | None
    ) -> tuple[str, str]:
        """Return an authorization code and the code verifier."""
        pending, verifier = self.start(**changes)
        return query(self.finish(pending, permission))["code"], verifier

    def finish(self, pending: str, permission: Permission = Permission.READ) -> str:
        """Finish a sign-in and return the URL to redirect to."""
        secret = self.secret(pending)
        return self.call(
            self.provider.finish_signin, pending, secret, MAILBOX, PASSWORD, Grant(permission)
        )

    def secret(self, pending: str) -> str | None:
        """Return the browser's cookie for a sign-in."""
        return self.http.cookies.get(cookie_name(pending))

    def token(self, **changes: str | None) -> Any:
        params: dict[str, str | None] = {"client_id": CLIENT_URL, "resource": URL} | changes
        sent = {name: value for name, value in params.items() if value is not None}
        return self.http.post("/mcp/token", data=sent)

    def redeem(self, code: str, verifier: str, /, **changes: str | None) -> Any:
        params: dict[str, str | None] = {
            "grant_type": "authorization_code",
            "code": code,
            "code_verifier": verifier,
            "redirect_uri": CALLBACK,
        }
        return self.token(**(params | changes))

    def refresh(self, token: str, **changes: str | None) -> Any:
        params: dict[str, str | None] = {"grant_type": "refresh_token", "refresh_token": token}
        return self.token(**(params | changes))

    def tokens(self, permission: Permission = Permission.SEND) -> dict[str, Any]:
        """Return the token response of a complete sign-in."""
        answer = self.redeem(*self.sign_in(permission))
        assert answer.status_code == 200, answer.text
        result: dict[str, Any] = answer.json()
        return result

    def alive(self, tokens: dict[str, Any]) -> bool:
        return self.call(self.provider.verify_token, tokens["access_token"]) is not None


def query(url: str) -> dict[str, str]:
    """Return the query parameters of url, which must not repeat."""
    assert all(len(values) == 1 for values in parse_qs(urlsplit(url).query).values())
    return dict(parse_qsl(urlsplit(url).query, strict_parsing=True))


def return_link(answer: Any) -> str:
    """Return the only link of the error page."""
    assert "location" not in answer.headers
    links = re.findall(r'href="([^"]*)"', answer.text)
    assert len(links) == 1, answer.text
    return unescape(links[0])


ROUTINE = {
    *("connection_created", "connection_refreshed"),
    *("client_document_fetched", "client_document_refused"),
}
"""Events that go with others. test_app.py and test_oauth_routes.py check them."""


def events(capsys: pytest.CaptureFixture[str], routine: bool = False) -> list[dict[str, Any]]:
    """Return the events logged since the last call, without their time.

    Those in ROUTINE are left out unless asked for.
    """
    lines = [json.loads(line) for line in capsys.readouterr().out.splitlines()]
    return [
        {k: v for k, v in line.items() if k != "time"}
        for line in lines
        if routine or line["event"] not in ROUTINE
    ]


def rejected(reason: str) -> list[dict[str, Any]]:
    return [{"event": "oauth_rejected", "ip": "203.0.113.7", "reason": reason}]
