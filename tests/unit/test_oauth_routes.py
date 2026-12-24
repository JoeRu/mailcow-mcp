import asyncio
import base64
import json
import sqlite3
from collections.abc import Callable, Iterator
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from threading import Barrier, Event
from typing import Any
from urllib.parse import parse_qsl, urlsplit

import httpx2
import pytest
from mcp.client.auth import OAuthClientProvider
from mcp.server import MCPServer
from mcp.server.transport_security import TransportSecuritySettings
from mcp.shared.auth import (
    AuthorizationCodeResult,
    OAuthClientInformationFull,
    OAuthClientMetadata,
    OAuthToken,
)
from oauth_server import (
    CALLBACK,
    CLIENT_URL,
    MAILBOX,
    ORIGIN,
    PASSWORD,
    RETENTION,
    URL,
    OAuthServer,
    events,
    query,
    rejected,
    return_link,
    signin_page,
)
from starlette.routing import Route
from starlette.testclient import TestClient

from mailcow_mcp.config import Permission
from mailcow_mcp.oauth.cimd import MetadataFetcher
from mailcow_mcp.oauth.clients import Client
from mailcow_mcp.oauth.errors import REASONS, Rejected
from mailcow_mcp.oauth.metadata import auth_settings, server_metadata
from mailcow_mcp.oauth.provider import Provider
from mailcow_mcp.oauth.routes import oauth_routes

Capture = pytest.CaptureFixture[str]


@pytest.fixture
def server(tmp_path: Path) -> Iterator[OAuthServer]:
    server = OAuthServer(tmp_path)
    with server.http:
        yield server
    server.store.close()


# Metadata


def test_metadata_is_served_where_clients_look(server: OAuthServer) -> None:
    answer = server.http.get(
        "/.well-known/oauth-authorization-server/mcp", headers={"Origin": "https://a.example"}
    )
    assert answer.status_code == 200
    assert answer.json() == server_metadata(server.settings)
    assert answer.headers["access-control-allow-origin"] == "*"


# The whole flow


def test_full_flow(server: OAuthServer, capsys: Capture) -> None:
    code, verifier = server.sign_in(Permission.ORGANISE)
    answer = server.redeem(code, verifier)
    assert answer.status_code == 200
    assert answer.headers["cache-control"] == "no-store"
    tokens = answer.json()
    assert tokens == {
        "access_token": tokens["access_token"],
        "token_type": "Bearer",
        "expires_in": 3600,
        "refresh_token": tokens["refresh_token"],
        "scope": "mail:read mail:organise",
    }
    assert min(len(tokens["access_token"]), len(tokens["refresh_token"])) >= 43
    assert server.alive(tokens)

    answer = server.refresh(tokens["refresh_token"])
    assert answer.status_code == 200
    assert answer.headers["cache-control"] == "no-store"
    rotated = answer.json()
    assert rotated["scope"] == "mail:read mail:organise"
    assert rotated["refresh_token"] != tokens["refresh_token"]
    assert server.alive(rotated)
    credentials = server.provider.credentials(rotated["access_token"])
    assert (credentials.mailbox, credentials.password) == (MAILBOX, PASSWORD)
    assert server.refresh(rotated["refresh_token"]).status_code == 200
    assert events(capsys) == []


@pytest.mark.parametrize("scope", [None, "", "mail:read", "mail:send", "unknown offline_access"])
def test_requested_scopes_change_nothing(scope: str | None, server: OAuthServer) -> None:
    code, verifier = server.sign_in(Permission.ORGANISE, scope=scope)
    tokens = server.redeem(code, verifier, scope=scope).json()
    assert tokens["scope"] == "mail:read mail:organise"
    assert server.refresh(tokens["refresh_token"], scope=scope).json()["scope"] == tokens["scope"]


def mounted(server: OAuthServer) -> Any:
    """Return the application as Task 8 combines it."""
    mcp = MCPServer("test", token_verifier=server.provider, auth=auth_settings(server.settings))

    @mcp.tool()
    def ping() -> str:
        return "pong"

    app = mcp.streamable_http_app(
        stateless_http=True,
        json_response=True,
        transport_security=TransportSecuritySettings(allowed_hosts=["mail.example.org"]),
    )
    app.router.routes.extend(oauth_routes(server.provider, server.settings))
    app.router.routes.append(
        Route("/mcp/signin", signin_page(server.provider), methods=["GET", "POST"])
    )
    return app


@pytest.mark.parametrize("client_url", [CLIENT_URL, None])
def test_sdk_client_signs_in_and_calls_the_mcp_endpoint(
    client_url: str | None, server: OAuthServer
) -> None:
    class Storage:
        tokens: OAuthToken | None = None
        client: OAuthClientInformationFull | None = None

        async def get_tokens(self) -> OAuthToken | None:
            return self.tokens

        async def set_tokens(self, tokens: OAuthToken) -> None:
            self.tokens = tokens

        async def get_client_info(self) -> OAuthClientInformationFull | None:
            return self.client

        async def set_client_info(self, client_info: OAuthClientInformationFull) -> None:
            self.client = client_info

    async def run() -> None:
        app = mounted(server)
        redirects: list[str] = []
        transport = httpx2.ASGITransport(app=app)

        async def browse(url: str) -> None:
            async with httpx2.AsyncClient(transport=transport) as browser:
                page = (await browser.get(url)).headers["location"]
                token = (await browser.get(page)).text
                answer = await browser.post(page, data={"csrf": token})
                redirects.append(answer.headers["location"])

        async def callback() -> AuthorizationCodeResult:
            return AuthorizationCodeResult(**query(redirects[-1]))

        storage = Storage()
        auth = OAuthClientProvider(
            URL,
            OAuthClientMetadata(client_name="SDK", redirect_uris=[CALLBACK]),  # type: ignore[list-item]
            storage,
            browse,
            callback,
            client_metadata_url=client_url,
        )
        message = {"jsonrpc": "2.0", "id": 1, "method": "ping"}
        accept = {"Accept": "application/json, text/event-stream"}
        async with (
            app.router.lifespan_context(app),
            httpx2.AsyncClient(transport=transport, auth=auth, headers=accept) as http,
        ):
            answer = await http.post(URL, json=message)
            assert answer.status_code == 200, answer.text
        assert storage.tokens and storage.tokens.scope == "mail:read"
        assert storage.client and (storage.client.client_id == client_url or not client_url)

    asyncio.run(run())


def test_mcp_endpoint_asks_for_a_token(server: OAuthServer) -> None:
    async def run() -> None:
        transport = httpx2.ASGITransport(app=mounted(server))
        async with httpx2.AsyncClient(transport=transport) as http:
            answer = await http.post(URL, json={})
            assert answer.status_code == 401
            metadata = f"{ORIGIN}/.well-known/oauth-protected-resource/mcp"
            assert f'resource_metadata="{metadata}"' in answer.headers["www-authenticate"]
            document = (await http.get(metadata)).json()
            assert document["resource"] == URL
            assert document["authorization_servers"] == [URL]
            assert "offline_access" not in document["scopes_supported"]

    asyncio.run(run())


# Authorization


@pytest.mark.parametrize(
    ("changes", "reason"),
    [
        ({"client_id": None}, "client_unknown"),
        ({"client_id": "unknown"}, "client_unknown"),
        ({"client_id": "https://down.example.com/client.json"}, "client_unreachable"),
        ({"redirect_uri": "https://evil.example/cb"}, "redirect_uri_refused"),
        ({"redirect_uri": CALLBACK + "/"}, "redirect_uri_refused"),
        ({"redirect_uri": "javascript:alert(1)"}, "redirect_uri_refused"),
    ],
)
def test_no_redirect_without_a_valid_client_and_uri(
    changes: dict[str, str | None], reason: str, server: OAuthServer, capsys: Capture
) -> None:
    answer = server.authorize("v", response_type="bad", **changes)
    assert answer.status_code == 400
    assert "location" not in answer.headers
    assert answer.headers["content-type"] == "text/html; charset=utf-8"
    assert answer.headers["cache-control"] == "no-store"
    assert "default-src 'none'" in answer.headers["content-security-policy"]
    assert "frame-ancestors 'none'" in answer.headers["content-security-policy"]
    assert answer.headers["referrer-policy"] == "no-referrer"
    assert answer.headers["x-content-type-options"] == "nosniff"
    assert "evil.example" not in answer.text
    assert events(capsys) == rejected(reason)


@pytest.mark.parametrize(
    ("changes", "error", "reason"),
    [
        ({"response_type": None}, "invalid_request", "request_malformed"),
        ({"response_type": "token"}, "unsupported_response_type", "response_type_unsupported"),
        ({"code_challenge": None}, "invalid_request", "pkce_refused"),
        ({"code_challenge": "short"}, "invalid_request", "pkce_refused"),
        ({"code_challenge": "=" * 43}, "invalid_request", "pkce_refused"),
        ({"code_challenge_method": "plain"}, "invalid_request", "pkce_refused"),
        ({"code_challenge_method": None}, "invalid_request", "pkce_refused"),  # means plain
        ({"resource": "https://other.example/mcp"}, "invalid_target", "resource_unknown"),
        ({"resource": URL + "/"}, "invalid_target", "resource_unknown"),
        ({"resource": URL + "#a"}, "invalid_target", "resource_unknown"),
        ({"resource": ORIGIN}, "invalid_target", "resource_unknown"),
    ],
)
def test_other_errors_are_shown_with_a_link_back(
    changes: dict[str, str | None],
    error: str,
    reason: str,
    server: OAuthServer,
    capsys: Capture,
) -> None:
    answer = server.authorize("v", **changes)
    assert answer.status_code == 400
    assert answer.headers["cache-control"] == "no-store"
    assert answer.headers["referrer-policy"] == "no-referrer"
    assert "default-src 'none'" in answer.headers["content-security-policy"]
    assert "frame-ancestors 'none'" in answer.headers["content-security-policy"]
    assert "<strong>app.example.com</strong>" in answer.text
    assert "Return to the application" in answer.text
    link = return_link(answer)
    assert link.startswith(f"{CALLBACK}?")
    values = query(link)
    assert values.pop("error_description") == REASONS[reason][1]
    assert values == {"error": error, "state": "st&te=ü", "iss": URL}
    assert events(capsys) == rejected(reason)


@pytest.mark.parametrize("host", ["127.0.0.1", "localhost", "[::1]"])
def test_errors_are_redirected_to_loopback_only(host: str, server: OAuthServer) -> None:
    client_id = server.register(redirect_uris=[f"http://{host}/cb"]).json()["client_id"]
    uri = f"http://{host}:51234/cb"
    answer = server.authorize("v", client_id=client_id, redirect_uri=uri, resource="x")
    assert answer.status_code == 302
    location = answer.headers["location"]
    assert location.startswith(f"{uri}?")
    values = query(location)
    assert (values["error"], values["state"], values["iss"]) == ("invalid_target", "st&te=ü", URL)


@pytest.mark.parametrize("uri", ["https://localhost.evil.example/cb", "https://evil.example/cb"])
def test_a_registered_client_cannot_use_us_as_a_redirector(uri: str, server: OAuthServer) -> None:
    client_id = server.register(redirect_uris=[uri]).json()["client_id"]
    answer = server.authorize("v", client_id=client_id, redirect_uri=uri, response_type="x")
    assert answer.status_code == 400
    assert return_link(answer).startswith(uri)


def test_error_page_escapes_everything(server: OAuthServer) -> None:
    uri = "https://app.example.com/cb?a='x'&amp;=1"
    client_id = server.register(redirect_uris=[uri]).json()["client_id"]
    answer = server.authorize(
        "v", client_id=client_id, redirect_uri=uri, resource="x", state="\"><script>'"
    )
    assert "<script" not in answer.text
    assert "'x'" not in answer.text
    link = return_link(answer)
    assert link.startswith(f"{uri}&error=")
    assert dict(parse_qsl(urlsplit(link).query))["state"] == "\"><script>'"


@pytest.mark.parametrize("resource", [None, "", URL, "HTTPS://MAIL.Example.org/mcp"])
def test_missing_resource_means_ours(resource: str | None, server: OAuthServer) -> None:
    code, verifier = server.sign_in(resource=resource)
    answer = server.redeem(code, verifier, resource=resource)
    assert answer.status_code == 200
    assert server.alive(answer.json())
    assert server.refresh(answer.json()["refresh_token"], resource=resource).status_code == 200


def test_repeated_parameters_are_refused(server: OAuthServer, capsys: Capture) -> None:
    location = server.authorize("v").headers["location"]
    assert location.startswith(f"{URL}/signin")
    base = httpx2.QueryParams(
        client_id=CLIENT_URL, redirect_uri=CALLBACK, response_type="code", state="s"
    )
    for name in ("client_id", "redirect_uri"):
        answer = server.http.get("/mcp/authorize", params=base.add(name, base[name]))
        assert answer.status_code == 400
        assert events(capsys) == rejected("request_malformed")
    answer = server.http.get("/mcp/authorize", params=base.add("scope", "a").add("scope", "b"))
    assert query(return_link(answer))["error"] == "invalid_request"
    assert query(return_link(answer))["state"] == "s"
    answer = server.http.get("/mcp/authorize", params=base.add("state", "t"))
    assert "state" not in query(return_link(answer))


def test_authorization_request_can_be_posted(server: OAuthServer) -> None:
    location = server.authorize("v").request.url
    answer = server.http.post("/mcp/authorize", data=dict(location.params))
    assert answer.status_code == 302
    assert answer.headers["location"].startswith(f"{URL}/signin?id=")


def test_very_long_state_is_refused(server: OAuthServer, capsys: Capture) -> None:
    """It would be stored for ten minutes."""
    assert query(server.authorize("v", state="x" * 4096).headers["location"])["id"]
    refused = server.authorize("v", state="x" * 4097)
    assert refused.status_code == 400 and "state" not in query(return_link(refused))
    assert events(capsys) == rejected("request_malformed")


def test_too_many_documents_at_once_is_no_mistake_of_the_client(
    server: OAuthServer, monkeypatch: pytest.MonkeyPatch, capsys: Capture
) -> None:
    async def fetch(url: str) -> None:
        raise Rejected("client_fetches_busy")

    monkeypatch.setattr(server.provider._fetcher, "fetch", fetch)
    answer = server.authorize("v")
    assert answer.status_code == 503 and "try again" in answer.text.lower()
    assert events(capsys) == rejected("client_fetches_busy")


def test_undecodable_and_oversized_requests_are_refused(
    server: OAuthServer, capsys: Capture
) -> None:
    assert server.http.get("/mcp/authorize?client_id=%ff").status_code == 400
    assert events(capsys) == rejected("request_malformed")
    assert server.authorize("v", state="x" * 17_000).status_code == 413
    assert events(capsys) == rejected("request_too_large")
    assert server.token(grant_type="x" * 17_000).status_code == 413
    assert events(capsys) == rejected("request_too_large")


def test_registered_query_is_kept(server: OAuthServer) -> None:
    uri = "https://app.example.com/cb?tenant=a%2Fb&empty="
    client_id = server.register(redirect_uris=[uri]).json()["client_id"]
    answer = server.authorize("v", client_id=client_id, redirect_uri=uri, resource="x")
    assert return_link(answer).startswith(f"{uri}&error=invalid_target&")


def test_loopback_port_may_vary(server: OAuthServer) -> None:
    client_id = server.register(redirect_uris=["http://127.0.0.1/cb"]).json()["client_id"]
    uri = "http://127.0.0.1:51234/cb"
    pending, verifier = server.start(client_id=client_id, redirect_uri=uri)
    url = server.finish(pending)
    assert url.startswith(f"{uri}?code=")
    code = query(url)["code"]
    wrong = server.redeem(code, verifier, client_id=client_id, redirect_uri="http://127.0.0.1/cb")
    assert wrong.json()["error"] == "invalid_grant"
    assert server.redeem(code, verifier, client_id=client_id, redirect_uri=uri).status_code == 200


def test_redirect_uri_may_be_left_out_if_only_one_is_registered(server: OAuthServer) -> None:
    code, verifier = server.sign_in(redirect_uri=None)
    assert server.redeem(code, verifier, redirect_uri=None).status_code == 200
    two = Client(CLIENT_URL, "Two", (CALLBACK, "https://b.example/"))
    server.documents.clients[CLIENT_URL] = two
    server.clock.now += 3600
    assert server.authorize("v", redirect_uri=None).status_code == 400


def test_failed_storage_is_reported_to_the_client(
    server: OAuthServer, monkeypatch: pytest.MonkeyPatch, capsys: Capture
) -> None:
    def fail(*args: object) -> None:
        raise sqlite3.OperationalError("database or disk is full")

    with monkeypatch.context() as patch:
        patch.setattr(server.store, "put_pending", fail)
        answer = server.authorize("v")
        assert answer.status_code == 503
        values = query(return_link(answer))
        assert (values["error"], values["iss"]) == ("server_error", URL)
        assert events(capsys) == rejected("storage_unavailable")
        patch.setattr(server.store, "get_client", fail)
        assert server.authorize("v").status_code == 503


# Client ID metadata documents


def test_document_is_cached_until_it_expires(server: OAuthServer) -> None:
    server.start()
    server.clock.now += 3599
    server.start()
    assert server.documents.fetched == [CLIENT_URL]
    server.clock.now += 1
    server.start()
    assert server.documents.fetched == [CLIENT_URL] * 2
    server.clock.now += 3600
    del server.documents.clients[CLIENT_URL]
    assert server.authorize("v").status_code == 400


def test_failed_fetches_are_not_cached(server: OAuthServer) -> None:
    url = "https://late.example.com/client.json"
    assert server.authorize("v", client_id=url).status_code == 400
    server.documents.clients[url] = Client(url, "Late", (CALLBACK,))
    assert server.authorize("v", client_id=url).status_code == 302


def test_tokens_live_on_after_the_document_expired(server: OAuthServer) -> None:
    tokens = server.tokens()
    server.clock.now += 7200
    server.store.purge(RETENTION)
    del server.documents.clients[CLIENT_URL]
    answer = server.refresh(tokens["refresh_token"])
    assert answer.status_code == 200
    assert server.documents.fetched == [CLIENT_URL]


def test_cached_clients_never_wait_for_slow_documents(tmp_path: Path) -> None:
    server = OAuthServer(tmp_path)
    waiting = 0
    all_waiting = Event()

    async def hang(address: str, host: str) -> Any:
        nonlocal waiting
        waiting += 1
        if waiting == 16:
            all_waiting.set()
        await asyncio.Event().wait()

    fetcher = MetadataFetcher(lambda host: ["93.184.216.34"], hang, 2)
    provider = Provider(server.settings, server.store, b"s" * 32, fetcher, server.clock)
    server.app.router.routes[:] = oauth_routes(provider, server.settings)
    cached = Client(CLIENT_URL, "Example", (CALLBACK,))
    server.store.put_client(CLIENT_URL, "cimd", cached.to_json(), server.clock.now + 3600)
    with server.http, ThreadPoolExecutor(20) as pool:
        slow = [
            pool.submit(server.authorize, "v", client_id=f"https://h{n}.example.com/client.json")
            for n in range(20)
        ]
        assert all_waiting.wait(10)
        assert server.authorize("v").status_code == 302
        assert waiting == 16
        assert not any(future.done() for future in slow)
        assert {future.result().status_code for future in slow} == {400}
    server.store.close()


# Registration


def test_registers_public_clients(server: OAuthServer) -> None:
    answer = server.register(token_endpoint_auth_method="client_secret_post", client_name="A\u202e")
    assert answer.status_code == 201
    assert answer.headers["cache-control"] == "no-store"
    body = answer.json()
    assert body == {
        "client_id": body["client_id"],
        "client_id_issued_at": server.clock.now,
        "client_name": "A",
        "redirect_uris": [CALLBACK],
        "grant_types": ["authorization_code", "refresh_token"],
        "response_types": ["code"],
        "token_endpoint_auth_method": "none",
    }
    code, verifier = server.sign_in(client_id=body["client_id"])
    assert server.redeem(code, verifier, client_id=body["client_id"]).status_code == 200


def test_what_anybody_can_store_is_small(server: OAuthServer) -> None:
    """The number of rows has a limit, so their size must have one, too."""
    uri = "https://a.example/" + "a" * 2000
    client_id = server.register(redirect_uris=[uri] * 2, client_name="\U0001f600" * 200).json()[
        "client_id"
    ]
    for state in ("\U0001f600" * 1100, "\u20ac" * 1400, '"' * 4096):
        assert server.authorize("v", client_id=client_id, redirect_uri=uri, state=state).url
    for table, most in (("clients", 5000), ("pending", 12_000)):
        sizes = server.store._row(f"SELECT max(octet_length(data)), count(*) FROM {table}")
        assert sizes[1] and sizes[0] < most


def test_registration_is_logged(server: OAuthServer, capsys: Capture) -> None:
    client_id = server.register(client_name="a private name").json()["client_id"]
    (event,) = events(capsys)
    assert event == {"event": "client_registered", "ip": event["ip"], "client_id": client_id}


@pytest.mark.parametrize(
    ("metadata", "error", "reason"),
    [
        (
            {"redirect_uris": ["http://example.com/cb"]},
            "invalid_redirect_uri",
            "registration_redirect_uri_refused",
        ),
        (
            {"grant_types": ["implicit"]},
            "invalid_client_metadata",
            "registration_invalid",
        ),
    ],
)
def test_bad_registrations_are_refused(
    metadata: dict[str, object], error: str, reason: str, server: OAuthServer, capsys: Capture
) -> None:
    answer = server.register(**metadata)
    assert answer.status_code == 400
    assert answer.json() == {"error": error, "error_description": REASONS[reason][1]}
    assert events(capsys) == rejected(reason)


def test_registration_size_is_limited(server: OAuthServer, capsys: Capture) -> None:
    assert server.register(client_name="x" * 17_000).status_code == 413
    assert events(capsys) == rejected("request_too_large")

    def endless() -> Iterator[bytes]:
        for _ in range(100):
            yield b"x" * 1000

    assert server.http.post("/mcp/register", content=endless()).status_code == 413


def registered(server: OAuthServer) -> list[str]:
    with sqlite3.connect(server.path) as db:
        rows = db.execute("SELECT id FROM clients WHERE source = 'dcr'").fetchall()
    db.close()
    return [row[0] for row in rows]


def test_only_a_finished_signin_keeps_a_registration(server: OAuthServer) -> None:
    unused, used, opened = (server.register().json()["client_id"] for _ in range(3))
    server.clock.now += 86399
    server.sign_in(client_id=used)
    server.start(client_id=opened)
    server.clock.now += 1
    for client_id in (unused, opened):
        assert server.authorize("v", client_id=client_id).status_code == 400
    server.store.purge(RETENTION)
    assert registered(server) == [used]
    server.start(client_id=used)


def test_signin_is_refused_if_the_registration_ended_meanwhile(server: OAuthServer) -> None:
    client_id = server.register().json()["client_id"]
    server.clock.now += 86399
    pending, _ = server.start(client_id=client_id)
    server.clock.now += 1
    with pytest.raises(Rejected, match="client_unknown"):
        server.finish(pending)
    with sqlite3.connect(server.path) as db:
        assert db.execute("SELECT count(*) FROM connections").fetchone() == (0,)
    db.close()


def test_signin_may_outlast_the_cached_document(server: OAuthServer) -> None:
    server.documents.lifetime = 300
    pending, verifier = server.start()
    server.clock.now += 301
    server.store.purge(RETENTION)
    code = query(server.finish(pending))["code"]
    assert server.redeem(code, verifier).status_code == 200


def test_failed_token_requests_do_not_keep_a_registration(server: OAuthServer) -> None:
    client_id = server.register().json()["client_id"]
    server.refresh("wrong", client_id=client_id)
    server.clock.now += 86400
    assert server.refresh("wrong", client_id=client_id).status_code == 401


def test_refresh_keeps_the_registration_in_use(server: OAuthServer) -> None:
    client_id = server.register().json()["client_id"]
    code, verifier = server.sign_in(client_id=client_id)
    tokens = server.redeem(code, verifier, client_id=client_id).json()
    server.clock.now += 80 * 86400
    assert server.refresh(tokens["refresh_token"], client_id=client_id).status_code == 200
    row = sqlite3.connect(server.path)
    assert row.execute("SELECT last_used_at FROM clients").fetchone() is not None
    used = row.execute("SELECT last_used_at FROM clients WHERE id = ?", (client_id,)).fetchone()
    row.close()
    assert used == (server.clock.now,)


def test_registration_can_be_switched_off(tmp_path: Path) -> None:
    server = OAuthServer(tmp_path, allow_dcr=False)
    with server.http:
        assert server.register().status_code == 404
        assert server.redeem(*server.sign_in()).status_code == 200


# Token requests


@pytest.mark.parametrize(
    ("changes", "status", "error", "reason"),
    [
        ({"grant_type": None}, 400, "invalid_request", "request_malformed"),
        ({"grant_type": "password"}, 400, "unsupported_grant_type", "grant_type_unsupported"),
        ({"code": None}, 400, "invalid_request", "request_malformed"),
        ({"code": "wrong"}, 400, "invalid_grant", "code_unknown"),
        ({"code_verifier": None}, 400, "invalid_request", "request_malformed"),
        ({"code_verifier": "a" * 42}, 400, "invalid_request", "request_malformed"),
        ({"code_verifier": "a" * 129}, 400, "invalid_request", "request_malformed"),
        ({"code_verifier": "ü" * 43}, 400, "invalid_request", "request_malformed"),
        ({"code_verifier": "a" * 43}, 400, "invalid_grant", "verifier_mismatch"),
        ({"redirect_uri": CALLBACK + "/"}, 400, "invalid_grant", "redirect_uri_mismatch"),
        ({"resource": "https://other.example/"}, 400, "invalid_target", "resource_unknown"),
        ({"client_id": None}, 401, "invalid_client", "client_unknown"),
        ({"client_id": "unknown"}, 401, "invalid_client", "client_unknown"),
        (
            {"client_id": "https://other.example.com/client.json"},
            400,
            "invalid_grant",
            "code_wrong_client",
        ),
        ({"client_secret": "x"}, 401, "invalid_client", "client_authentication_refused"),
        ({"client_assertion": "x"}, 401, "invalid_client", "client_authentication_refused"),
    ],
)
def test_refused_code_exchange_leaves_the_code_usable(
    changes: dict[str, str | None],
    status: int,
    error: str,
    reason: str,
    server: OAuthServer,
    capsys: Capture,
) -> None:
    code, verifier = server.sign_in()
    answer = server.redeem(code, verifier, **changes)
    assert answer.status_code == status
    assert answer.json() == {"error": error, "error_description": REASONS[reason][1]}
    assert answer.headers["cache-control"] == "no-store"
    assert events(capsys) == rejected(reason)
    assert server.redeem(code, verifier).status_code == 200


def test_descriptions_do_not_tell_whether_a_token_exists() -> None:
    texts = {text for error, text in REASONS.values() if error == "invalid_grant"}
    assert len(texts) == 2  # the other one is for revocation, where RFC 7009 asks for it


def test_longest_verifier_works(server: OAuthServer) -> None:
    verifier = "aZ09-._~" * 16
    pending = server.authorize(verifier).headers["location"].partition("=")[2]
    url = server.finish(pending)
    assert server.redeem(query(url)["code"], verifier).status_code == 200


def test_code_expires_after_60_seconds(server: OAuthServer, capsys: Capture) -> None:
    code, verifier = server.sign_in()
    server.clock.now += 60
    assert server.redeem(code, verifier).json()["error"] == "invalid_grant"
    assert events(capsys) == rejected("code_expired")
    code, verifier = server.sign_in()
    server.clock.now += 59
    assert server.redeem(code, verifier).status_code == 200


def test_reused_code_ends_the_connection(server: OAuthServer, capsys: Capture) -> None:
    code, verifier = server.sign_in()
    tokens = server.redeem(code, verifier).json()
    connection_id = server.provider.credentials(tokens["access_token"]).connection_id

    # Another client cannot end it.
    answer = server.redeem(code, verifier, client_id="https://other.example.com/client.json")
    assert answer.json()["error"] == "invalid_grant"
    assert server.alive(tokens)
    assert events(capsys) == rejected("code_wrong_client")

    assert server.redeem(code, verifier).json()["error"] == "invalid_grant"
    assert not server.alive(tokens)
    assert server.refresh(tokens["refresh_token"]).status_code == 400
    assert events(capsys) == [
        {"event": "connection_ended", "connection": connection_id, "reason": "code_reused"},
        *rejected("code_reused"),
        *rejected("refresh_unknown"),
    ]


def repeated(server: OAuthServer, tokens: dict[str, Any]) -> list[dict[str, Any]]:
    """The event names the connection, so that one can look for a stolen token."""
    [event] = rejected("refresh_repeated")
    connection = server.provider.credentials(tokens["access_token"]).connection_id
    return [event | {"connection": connection}]


def test_old_refresh_token_is_only_refused_for_30_seconds(
    server: OAuthServer, capsys: Capture
) -> None:
    old = server.tokens()
    new = server.refresh(old["refresh_token"]).json()
    server.clock.now += 30
    assert server.refresh(old["refresh_token"]).json()["error"] == "invalid_grant"
    assert events(capsys) == repeated(server, old)
    assert server.alive(new)

    server.clock.now += 1
    other = "https://other.example.com/client.json"
    assert server.refresh(old["refresh_token"], client_id=other).status_code == 400
    assert events(capsys) == rejected("refresh_wrong_client")
    assert server.alive(new)

    assert server.refresh(old["refresh_token"]).json()["error"] == "invalid_grant"
    assert [event["reason"] for event in events(capsys)] == ["refresh_reused"] * 2
    assert not server.alive(new)
    assert server.refresh(new["refresh_token"]).json()["error"] == "invalid_grant"


@pytest.mark.parametrize("used", ["access", "refresh"])
def test_processes_of_one_client_refresh_at_the_same_time(
    used: str, server: OAuthServer, capsys: Capture
) -> None:
    """They share the stored tokens. The first may use the new ones before the second asks."""
    old = server.tokens()
    new = server.refresh(old["refresh_token"]).json()
    if used == "refresh":
        new = server.refresh(new["refresh_token"]).json()
    assert server.alive(new)
    for seconds in (0, 10):
        server.clock.now += seconds
        assert server.refresh(old["refresh_token"]).json()["error"] == "invalid_grant"
        assert events(capsys) == repeated(server, old)
        assert server.alive(new)
    assert server.refresh(new["refresh_token"]).status_code == 200


@pytest.mark.parametrize("used", ["access", "refresh"])
def test_repeated_refresh_after_its_tokens_were_used(
    used: str, server: OAuthServer, capsys: Capture
) -> None:
    """After 10 seconds, neither a lost answer nor a second process can be the reason."""
    old = server.tokens()
    new = server.refresh(old["refresh_token"]).json()
    server.clock.now += 11
    for _ in range(2):  # neither the old access token nor a repetition counts as such a use
        assert server.alive(old)
        assert server.refresh(old["refresh_token"]).status_code == 400
        assert events(capsys) == repeated(server, old)
    if used == "access":
        assert server.alive(new)
        newest = new
    else:
        newest = server.refresh(new["refresh_token"]).json()
    assert server.refresh(old["refresh_token"]).json()["error"] == "invalid_grant"
    assert [event["reason"] for event in events(capsys)] == ["refresh_reused"] * 2
    assert not server.alive(newest)


def test_use_of_an_access_token_is_written_once(server: OAuthServer) -> None:
    tokens = server.tokens()
    assert server.alive(tokens)
    before = server.store._db.total_changes
    assert server.alive(tokens) and server.store._db.total_changes == before


def test_refresh_token_lifetime_starts_anew(server: OAuthServer, capsys: Capture) -> None:
    token = server.tokens()["refresh_token"]
    for _ in range(3):
        server.clock.now += 90 * 86400 - 1
        token = server.refresh(token).json()["refresh_token"]
    server.clock.now += 90 * 86400
    assert server.refresh(token).json()["error"] == "invalid_grant"
    assert events(capsys) == rejected("refresh_expired")


def test_refresh_needs_a_token(server: OAuthServer, capsys: Capture) -> None:
    assert server.token(grant_type="refresh_token").json()["error"] == "invalid_request"
    assert events(capsys) == rejected("request_malformed")
    access = server.tokens()["access_token"]
    assert server.refresh(access).json()["error"] == "invalid_grant"


def test_basic_authentication_is_refused_with_a_challenge(server: OAuthServer) -> None:
    code, verifier = server.sign_in()
    header = "Basic " + base64.b64encode(b"client:secret").decode()
    answer = server.http.post(
        "/mcp/token",
        data={"grant_type": "authorization_code", "code": code, "code_verifier": verifier},
        headers={"Authorization": header},
    )
    assert answer.status_code == 401
    assert answer.headers["www-authenticate"].startswith("Basic ")


@pytest.mark.parametrize("path", ["/mcp/token", "/mcp/revoke"])
def test_only_form_bodies_are_read(path: str, server: OAuthServer, capsys: Capture) -> None:
    for request in (
        {"json": {"client_id": CLIENT_URL}},
        {"data": {"client_id": CLIENT_URL}, "files": {"token": b"x"}},
        {"data": {"client_id": [CLIENT_URL, CLIENT_URL]}},
        {
            "content": b"client_id=\xff",
            "headers": {"Content-Type": "application/x-www-form-urlencoded"},
        },
    ):
        answer = server.http.post(path, **request)
        assert answer.status_code == 400
        assert answer.json()["error"] == "invalid_request"
        assert events(capsys) == rejected("request_malformed")
    assert server.http.get(path).status_code == 405


def test_failed_deletion_is_an_error(
    server: OAuthServer, monkeypatch: pytest.MonkeyPatch, capsys: Capture
) -> None:
    code, verifier = server.sign_in()
    tokens = server.redeem(code, verifier).json()

    def fail(connection_id: str) -> bool:
        raise sqlite3.OperationalError("database or disk is full")

    with monkeypatch.context() as patch:
        patch.setattr(server.store, "delete_connection", fail)
        for answer in (server.redeem(code, verifier), revoke(server, tokens["access_token"])):
            assert answer.status_code == 503
            assert answer.json()["error"] == "server_error"
        assert events(capsys) == rejected("storage_unavailable") * 2
    assert revoke(server, tokens["access_token"]).status_code == 200


# Parallel requests


def parallel(count: int, request: Callable[[], Any]) -> list[Any]:
    barrier = Barrier(count)

    def run() -> Any:
        barrier.wait()
        return request()

    with ThreadPoolExecutor(count) as pool:
        return [future.result() for future in [pool.submit(run) for _ in range(count)]]


def test_parallel_refreshes_give_one_success_and_a_living_connection(server: OAuthServer) -> None:
    tokens = server.tokens()
    for _ in range(10):
        old = tokens["refresh_token"]
        answers = parallel(6, lambda old=old: server.refresh(old))  # type: ignore[misc]
        assert sorted(answer.status_code for answer in answers) == [200] + [400] * 5
        assert {a.json()["error"] for a in answers if a.status_code == 400} == {"invalid_grant"}
        tokens = next(answer.json() for answer in answers if answer.status_code == 200)
        assert server.alive(tokens)


def meet(server: OAuthServer, monkeypatch: pytest.MonkeyPatch) -> None:
    """Make two requests read the same unused secret before either exchanges it."""
    barrier = Barrier(2)
    exchange = server.store.exchange

    def wait(*args: Any) -> bool:
        barrier.wait(10)
        return exchange(*args)

    monkeypatch.setattr(server.store, "exchange", wait)


def test_refreshes_that_read_the_same_state(
    server: OAuthServer, monkeypatch: pytest.MonkeyPatch, capsys: Capture
) -> None:
    old = server.tokens()["refresh_token"]
    with monkeypatch.context() as patch:
        meet(server, patch)
        answers = parallel(2, lambda: server.refresh(old))
    assert sorted(answer.status_code for answer in answers) == [200, 400]
    [event] = events(capsys)
    assert event["reason"] == "refresh_repeated" and len(event["connection"]) == 32
    assert server.alive(next(a.json() for a in answers if a.status_code == 200))


def test_code_exchanges_that_read_the_same_state(
    server: OAuthServer, monkeypatch: pytest.MonkeyPatch, capsys: Capture
) -> None:
    code, verifier = server.sign_in()
    with monkeypatch.context() as patch:
        meet(server, patch)
        answers = parallel(2, lambda: server.redeem(code, verifier))
    assert sorted(answer.status_code for answer in answers) == [200, 400]
    assert [event["reason"] for event in events(capsys)] == ["code_reused"] * 2
    assert not server.alive(next(a.json() for a in answers if a.status_code == 200))


def test_connection_deleted_during_a_refresh(
    server: OAuthServer, monkeypatch: pytest.MonkeyPatch, capsys: Capture
) -> None:
    tokens = server.tokens()
    exchange = server.store.exchange

    def delete_first(*args: Any) -> bool:
        server.store.delete_connection(
            server.provider.credentials(tokens["access_token"]).connection_id
        )
        return exchange(*args)

    monkeypatch.setattr(server.store, "exchange", delete_first)
    assert server.refresh(tokens["refresh_token"]).json()["error"] == "invalid_grant"
    assert events(capsys) == rejected("refresh_unknown")


# Revocation


def revoke(server: OAuthServer, token: str, **changes: str) -> Any:
    return server.http.post("/mcp/revoke", data={"client_id": CLIENT_URL, "token": token} | changes)


@pytest.mark.parametrize("kind", ["access_token", "refresh_token"])
@pytest.mark.parametrize("hint", ["access_token", "refresh_token", "other"])
def test_revoking_any_token_ends_the_connection(
    kind: str, hint: str, server: OAuthServer, capsys: Capture
) -> None:
    tokens, other = server.tokens(), server.tokens()
    connection_id = server.provider.credentials(tokens["access_token"]).connection_id
    answer = revoke(server, tokens[kind], token_type_hint=hint)
    assert answer.status_code == 200
    assert answer.headers["cache-control"] == "no-store"
    assert not server.alive(tokens)
    assert server.alive(other)
    assert events(capsys) == [
        {"event": "connection_ended", "connection": connection_id, "reason": "revoked"}
    ]
    assert revoke(server, tokens[kind]).status_code == 200
    assert events(capsys) == []


def test_revocation_by_another_client_is_refused(server: OAuthServer, capsys: Capture) -> None:
    tokens = server.tokens()
    other = "https://other.example.com/client.json"
    answer = revoke(server, tokens["refresh_token"], client_id=other)
    assert (answer.status_code, answer.json()["error"]) == (400, "invalid_grant")
    assert events(capsys) == rejected("revocation_wrong_client")
    assert server.alive(tokens)
    assert revoke(server, tokens["refresh_token"], client_id="unknown").status_code == 401
    assert server.alive(tokens)


def test_revocation_needs_a_token(server: OAuthServer) -> None:
    assert revoke(server, "").json()["error"] == "invalid_request"
    assert revoke(server, "unknown").status_code == 200


# Cross-origin requests and logging


def test_browser_clients_may_call_everything_but_the_page(server: OAuthServer) -> None:
    origin = {"Origin": "https://inspector.example"}
    preflight = origin | {
        "Access-Control-Request-Method": "POST",
        "Access-Control-Request-Headers": "content-type, mcp-protocol-version",
    }
    for path in ("/mcp/token", "/mcp/register", "/mcp/revoke"):
        assert server.http.options(path, headers=preflight).status_code == 200
        answer = server.http.post(path, headers=origin)
        assert answer.headers["access-control-allow-origin"] == "*"
        assert "access-control-allow-credentials" not in answer.headers
    assert server.http.options("/mcp/authorize", headers=preflight).status_code == 405
    answer = server.http.get("/mcp/authorize", headers=origin)
    assert "access-control-allow-origin" not in answer.headers


@pytest.mark.parametrize(
    "path",
    [
        "/mcp/token",
        "/mcp/register",
        "/mcp/revoke",
        "/.well-known/oauth-authorization-server/mcp",
    ],
)
def test_plain_options_runs_no_handler(path: str, server: OAuthServer, capsys: Capture) -> None:
    for headers in ({}, {"Origin": "https://a.example"}):
        answer = server.http.request("OPTIONS", path, headers=headers, content=b"x=1")
        assert answer.status_code == 204
        assert answer.content == b""
        assert "OPTIONS" in answer.headers["allow"]
    assert events(capsys) == []


def test_head_does_not_start_a_signin(server: OAuthServer) -> None:
    url = server.authorize("v").request.url
    server.documents.fetched.clear()
    server.clock.now += 3600
    answer = server.http.head(str(url))
    assert answer.status_code == 405
    assert "set-cookie" not in answer.headers
    assert server.documents.fetched == []


@pytest.mark.parametrize(
    ("header", "logged"),
    [("2001:db8::7", "2001:db8::7"), ("not an address", None), (None, None)],
)
def test_logs_only_a_valid_address_from_nginx(
    header: str | None, logged: str | None, server: OAuthServer, capsys: Capture
) -> None:
    del server.http.headers["X-Real-IP"]
    headers = {"X-Forwarded-For": "198.51.100.1"} | ({"X-Real-IP": header} if header else {})
    server.http.post("/mcp/token", headers=headers)
    assert [event["ip"] for event in events(capsys)] == [logged]


def test_address_counts_only_from_a_private_peer(server: OAuthServer, capsys: Capture) -> None:
    browser = TestClient(server.app, base_url=ORIGIN, client=("8.8.8.8", 1))
    browser.post("/mcp/token", headers={"X-Real-IP": "203.0.113.7"})
    assert [event["ip"] for event in events(capsys)] == [None]


def test_error_page_in_german(server: OAuthServer) -> None:
    server.http.headers["Accept-Language"] = "de"
    answer = server.authorize("v", response_type="x")
    assert '<html lang="de">' in answer.text and "Zurück zur Anwendung" in answer.text
    assert answer.headers["content-language"] == "de"
    assert answer.headers["vary"] == "Accept-Language"
    assert "viewport" in answer.text and "Only the type code is supported" in answer.text


# Log


def test_log_follows_a_connection(server: OAuthServer, capsys: Capture) -> None:
    tokens = server.tokens(Permission.ORGANISE)
    server.refresh(tokens["refresh_token"])
    form = {"client_id": CLIENT_URL, "token": tokens["refresh_token"]}
    server.http.post("/mcp/revoke", data=form)
    fetched, created, refreshed, ended = events(capsys, routine=True)
    assert fetched == {"event": "client_document_fetched", "client": "app.example.com"}
    connection = created["connection"]
    assert created == {
        "event": "connection_created",
        "connection": connection,
        "mailbox": MAILBOX,
        "permission": "organise",
        "client": "app.example.com",
    }
    assert refreshed == {"event": "connection_refreshed", "connection": connection}
    assert (ended["event"], ended["connection"]) == ("connection_ended", connection)
    # The ID is of no use to anybody who reads the log.
    assert all(connection not in value for value in tokens.values() if isinstance(value, str))
    assert server.call(server.provider.verify_token, connection) is None


def test_log_calls_registered_clients_unverified(server: OAuthServer, capsys: Capture) -> None:
    client_id = server.register(client_name="Known\nCompany").json()["client_id"]
    server.sign_in(client_id=client_id)
    output = capsys.readouterr().out
    assert '"client":"unverified"' in output and "Known" not in output
    registered, created = (json.loads(line) for line in output.splitlines())
    assert registered["event"] == "client_registered"
    assert created["client_id"] == registered["client_id"] == client_id


def test_log_of_documents_that_cannot_be_used(server: OAuthServer, capsys: Capture) -> None:
    server.authorize("v", client_id="https://down.example.com/client.json?PRIVATE")
    server.authorize("v", client_id="https://down.example.com/PRIVATE.json")
    logged = events(capsys, routine=True)
    refused = [event for event in logged if event["event"] == "client_document_refused"]
    assert refused[-1] == {
        "event": "client_document_refused",
        "client": "down.example.com",
        "reason": "client_unreachable",
    }
    assert "PRIVATE" not in str(logged)


def test_log_says_when_something_gave_way(
    server: OAuthServer, capsys: Capture, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("mailcow_mcp.store._MAX_UNUSED", 1)

    def reasons() -> list[tuple[str, int]]:
        logged = events(capsys)
        return [(e["reason"], e["count"]) for e in logged if e["event"] == "storage_limit_reached"]

    server.register()
    server.start()
    assert reasons() == []
    server.register()
    assert reasons() == [("registrations", 1)]
    server.start()
    assert reasons() == [("signins", 1)]
    # A flood must not push everything else out of the log, but its size is reported.
    for _ in range(5):
        server.register()
        server.start()
    server.clock.now += 59
    server.register()
    assert reasons() == []
    server.clock.now += 1
    server.register()
    assert reasons() == [("registrations", 7)]
    assert server.provider.purge()  # says what is left
    assert reasons() == [("signins", 5)]
    server.register()
    server.clock.now += 3600
    assert server.provider.purge()
    assert reasons() == [("registrations", 1)]
    assert server.provider.purge()
    assert reasons() == []
