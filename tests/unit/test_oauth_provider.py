import asyncio
import json
import socket
import sqlite3
from collections.abc import Iterator
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest
from oauth_server import (
    CALLBACK,
    CLIENT_URL,
    MAILBOX,
    PASSWORD,
    SERVER_SECRET,
    URL,
    OAuthServer,
    events,
    query,
)

from mailcow_mcp.config import Grant, Permission
from mailcow_mcp.oauth.errors import Rejected
from mailcow_mcp.oauth.provider import (
    InvalidCredentials,
    InvalidToken,
    PendingView,
    Provider,
    SignInExpired,
)
from mailcow_mcp.vault import token_hash, unseal, unwrap_key


@pytest.fixture
def server(tmp_path: Path) -> Iterator[OAuthServer]:
    server = OAuthServer(tmp_path)
    with server.http:
        yield server
    server.store.close()


def test_page_sees_who_asks(server: OAuthServer) -> None:
    pending, _ = server.start()
    assert server.call(server.provider.pending, pending, server.secret(pending)) == PendingView(
        client_name="Example",
        client_id_host="app.example.com",
        redirect_host="app.example.com",
        loopback=False,
        expires_at=server.clock.now + 600,
    )


def test_registered_clients_have_no_client_id_host(server: OAuthServer) -> None:
    uri = "http://[::1]:4000/cb"
    client_id = server.register(redirect_uris=[uri], client_name=None).json()["client_id"]
    pending, _ = server.start(client_id=client_id, redirect_uri=uri)
    view = server.call(server.provider.pending, pending, server.secret(pending))
    assert view is not None
    assert (view.client_name, view.client_id_host, view.redirect_host) == (None, None, "[::1]")
    assert view.loopback


def test_pending_signin_ends_after_ten_minutes(server: OAuthServer) -> None:
    pending, _ = server.start()
    server.clock.now += 599
    assert server.call(server.provider.pending, pending, server.secret(pending))
    server.clock.now += 1
    assert server.call(server.provider.pending, pending, server.secret(pending)) is None
    with pytest.raises(SignInExpired):
        server.finish(pending)
    pending, _ = server.start()
    server.clock.now += 600
    with pytest.raises(SignInExpired):
        server.call(server.provider.cancel_signin, pending, server.secret(pending))


def test_signin_finishes_only_once(server: OAuthServer) -> None:
    pending, _ = server.start()
    url = server.finish(pending)
    assert url.startswith(f"{CALLBACK}?")
    assert query(url) == {"code": query(url)["code"], "state": "st&te=ü", "iss": URL}
    for _ in range(2):
        with pytest.raises(SignInExpired):
            server.finish(pending)
    assert server.call(server.provider.pending, pending, server.secret(pending)) is None


def test_cancelled_signin_reports_access_denied(server: OAuthServer) -> None:
    pending, _ = server.start(state=None)
    url = server.call(server.provider.cancel_signin, pending, server.secret(pending))
    assert url.startswith(f"{CALLBACK}?")
    assert query(url) == {
        "error": "access_denied",
        "error_description": "The user refused access",
        "iss": URL,
    }
    assert server.call(server.provider.pending, pending, server.secret(pending)) is None


def test_permission_above_the_maximum_is_a_programming_error(tmp_path: Path) -> None:
    server = OAuthServer(tmp_path, max_permission=Permission.ORGANISE)
    with server.http:
        pending, _ = server.start()
        with pytest.raises(ValueError):
            server.finish(pending, Permission.SEND)
        assert server.call(server.provider.pending, pending, server.secret(pending))


@pytest.mark.parametrize(
    ("mailbox", "password"), [(MAILBOX, PASSWORD + "\ud800"), ("\udfff@example.org", PASSWORD)]
)
def test_invalid_unicode_ends_nothing_and_shows_nothing(
    mailbox: str, password: str, server: OAuthServer
) -> None:
    pending, _ = server.start()
    with pytest.raises(InvalidCredentials) as caught:
        server.call(
            server.provider.finish_signin,
            pending,
            server.secret(pending),
            mailbox,
            password,
            Grant(Permission.READ),
        )
    error: BaseException | None = caught.value
    while error:  # also what "from None" only hides
        assert PASSWORD not in repr(error) + str(error)
        error = error.__context__
    assert server.finish(pending)


def test_verified_token_describes_the_grant(server: OAuthServer) -> None:
    tokens = server.tokens(Permission.ORGANISE)
    access = server.call(server.provider.verify_token, tokens["access_token"])
    assert access is not None
    assert access.token == tokens["access_token"]
    assert access.client_id == CLIENT_URL
    assert access.scopes == ["mail:read", "mail:organise"]
    assert access.expires_at == server.clock.now + 3600
    assert access.resource == URL
    assert access.subject == MAILBOX


def test_access_token_ends_after_one_hour(server: OAuthServer) -> None:
    tokens = server.tokens()
    server.clock.now += 3599
    assert server.alive(tokens)
    server.clock.now += 1
    assert not server.alive(tokens)
    with pytest.raises(InvalidToken):
        server.provider.credentials(tokens["access_token"])


@pytest.mark.parametrize("token", ["", "unknown", "\ud800", "\x00", "ü"])
def test_unknown_tokens_are_invalid(token: str, server: OAuthServer) -> None:
    assert server.call(server.provider.verify_token, token) is None
    with pytest.raises(InvalidToken):
        server.provider.credentials(token)


def test_only_access_tokens_give_access(server: OAuthServer) -> None:
    code, _ = server.sign_in()
    for token in (code, server.tokens()["refresh_token"]):
        assert server.call(server.provider.verify_token, token) is None
        with pytest.raises(InvalidToken):
            server.provider.credentials(token)


def test_token_for_another_resource_is_refused(server: OAuthServer) -> None:
    tokens = server.tokens()
    moved = replace(server.settings, public_url="https://other.example.org/mcp")
    provider = server.make_provider(moved)
    assert server.call(provider.verify_token, tokens["access_token"]) is None
    with pytest.raises(InvalidToken):
        provider.credentials(tokens["access_token"])
    with pytest.raises(Rejected, match="refresh_unknown"):
        server.call(provider.refresh, CLIENT_URL, tokens["refresh_token"])
    assert server.alive(tokens)


def test_lower_maximum_applies_to_existing_tokens(server: OAuthServer) -> None:
    tokens = server.tokens(Permission.SEND)
    provider = server.make_provider(replace(server.settings, max_permission=Permission.READ))
    access = server.call(provider.verify_token, tokens["access_token"])
    assert access is not None and access.scopes == ["mail:read"]
    refreshed = server.call(provider.refresh, CLIENT_URL, tokens["refresh_token"])
    assert refreshed["scope"] == "mail:read"
    # The grant itself is unchanged.
    access = server.call(server.provider.verify_token, str(refreshed["access_token"]))
    assert access is not None and access.scopes == list(Permission.SEND.scopes)


def test_token_without_any_permission_is_invalid(server: OAuthServer) -> None:
    tokens = server.tokens()
    with sqlite3.connect(server.path) as db:
        db.execute("UPDATE connections SET scopes = 'mail:send'")
    db.close()
    assert not server.alive(tokens)
    answer = server.refresh(tokens["refresh_token"])
    assert answer.json()["error"] == "invalid_grant"


def test_credentials_open_only_with_a_live_token(server: OAuthServer) -> None:
    tokens = server.tokens()
    credentials = server.provider.credentials(tokens["access_token"])
    assert (credentials.mailbox, credentials.password) == (MAILBOX, PASSWORD)
    assert PASSWORD not in repr(credentials)

    row = server.store.get_secret(token_hash(tokens["access_token"]), "access")
    connection = server.store.get_connection(credentials.connection_id)
    assert row and connection
    key = unwrap_key(row.wrapped_key, tokens["access_token"], SERVER_SECRET, "access")
    context = f"password|{credentials.connection_id}|{MAILBOX}"
    assert unseal(key, connection.sealed_password, context) == PASSWORD.encode()


def test_new_server_secret_ends_all_tokens(server: OAuthServer) -> None:
    tokens = server.tokens()
    code, verifier = server.sign_in()
    provider = server.make_provider(server.settings, b"t" * 32)
    assert server.call(provider.verify_token, tokens["access_token"]) is None
    with pytest.raises(InvalidToken):
        provider.credentials(tokens["access_token"])
    with pytest.raises(Rejected, match="refresh_unknown"):
        server.call(provider.refresh, CLIENT_URL, tokens["refresh_token"])
    with pytest.raises(Rejected, match="code_unknown"):
        server.call(provider.exchange_code, CLIENT_URL, code, verifier, CALLBACK)


def test_dropped_connection_ends_its_tokens(
    server: OAuthServer, capsys: pytest.CaptureFixture[str]
) -> None:
    tokens, other = server.tokens(), server.tokens()
    connection_id = server.provider.credentials(tokens["access_token"]).connection_id
    capsys.readouterr()
    server.provider.drop_connection(connection_id)
    server.provider.drop_connection(connection_id)
    assert events(capsys) == [
        {
            "event": "connection_ended",
            "connection": connection_id,
            "reason": "credentials_rejected",
        }
    ]
    assert not server.alive(tokens)
    assert server.refresh(tokens["refresh_token"]).status_code == 400
    assert server.alive(other)


def test_failed_storage_is_not_an_invalid_token(
    server: OAuthServer, monkeypatch: pytest.MonkeyPatch
) -> None:
    tokens = server.tokens()

    def fail(*args: object) -> None:
        raise sqlite3.OperationalError("disk I/O error")

    monkeypatch.setattr(server.store, "get_secret", fail)
    with pytest.raises(Rejected, match="storage_unavailable"):
        server.call(server.provider.verify_token, tokens["access_token"])


def test_nothing_secret_is_stored_or_logged(
    server: OAuthServer, capfd: pytest.CaptureFixture[str]
) -> None:
    code, verifier = server.sign_in()
    first = server.redeem(code, verifier).json()
    second = server.refresh(first["refresh_token"]).json()
    pending, _ = server.start()
    cookie = server.secret(pending)
    assert cookie
    server.refresh("wrong-token-value")
    server.http.post("/mcp/revoke", data={"client_id": CLIENT_URL, "token": code})
    files = b"".join(path.read_bytes() for path in server.path.parent.glob("mailcow-mcp.db*"))
    logged = "".join(capfd.readouterr())
    for secret in (
        PASSWORD,
        code,
        verifier,
        "wrong-token-value",
        cookie,
        *(tokens[name] for tokens in (first, second) for name in ("access_token", "refresh_token")),
    ):
        assert secret.encode() not in files
        assert secret not in logged
    assert pending not in logged
    # The mailbox is named once, like in signin_ok.
    named = [json.loads(line)["event"] for line in logged.splitlines() if MAILBOX in line]
    assert named == ["connection_created"]


def tokens_with_filters(server: OAuthServer) -> dict[str, str]:
    pending, verifier = server.start()
    grant = Grant(Permission.ORGANISE, True)
    url = server.call(
        server.provider.finish_signin, pending, server.secret(pending), MAILBOX, PASSWORD, grant
    )
    tokens: dict[str, str] = server.redeem(query(url)["code"], verifier).json()
    return tokens


def scopes_of(server: OAuthServer, provider: Provider, token: str) -> list[str]:
    access = server.call(provider.verify_token, token)
    assert access is not None
    return access.scopes


def test_connection_of_an_earlier_version_has_no_filters(server: OAuthServer) -> None:
    tokens = server.tokens(Permission.SEND)
    with sqlite3.connect(server.path) as db:  # what 0.2.0 stored
        db.execute("UPDATE connections SET scopes = 'mail:read mail:organise mail:send'")
    db.close()
    scopes = scopes_of(server, server.provider, tokens["access_token"])
    assert scopes == ["mail:read", "mail:organise", "mail:send"]
    refreshed = server.refresh(tokens["refresh_token"]).json()
    assert refreshed["scope"] == "mail:read mail:organise mail:send"


def test_switching_filters_off_applies_to_existing_connections(
    server: OAuthServer, capsys: pytest.CaptureFixture[str]
) -> None:
    tokens = tokens_with_filters(server)
    created = [e for e in events(capsys, routine=True) if e["event"] == "connection_created"]
    assert [(e["permission"], e["filters"]) for e in created] == [("organise", True)]
    full = ["mail:read", "mail:organise", "mail:filters"]
    assert scopes_of(server, server.provider, tokens["access_token"]) == full
    off = server.make_provider(replace(server.settings, allow_filters=False))
    assert scopes_of(server, off, tokens["access_token"]) == full[:2]
    refreshed = server.call(off.refresh, CLIENT_URL, tokens["refresh_token"])
    assert refreshed["scope"] == "mail:read mail:organise"
    # The grant itself is unchanged.
    assert scopes_of(server, server.provider, str(refreshed["access_token"])) == full


CONTACTS = {"allow_contacts": True, "gate": "gate"}


def tokens_with_contacts(server: OAuthServer) -> dict[str, str]:
    pending, verifier = server.start()
    grant = Grant(Permission.READ, contacts=True)
    url = server.call(
        server.provider.finish_signin, pending, server.secret(pending), MAILBOX, PASSWORD, grant
    )
    tokens: dict[str, str] = server.redeem(query(url)["code"], verifier).json()
    return tokens


def test_connection_of_an_earlier_version_has_no_contacts(tmp_path: Path) -> None:
    server = OAuthServer(tmp_path, **CONTACTS)
    with server.http:
        tokens = tokens_with_filters(server)  # what 0.4.0 stored
        scopes = scopes_of(server, server.provider, tokens["access_token"])
        assert scopes == ["mail:read", "mail:organise", "mail:filters"]
        refreshed = server.refresh(tokens["refresh_token"]).json()
        assert refreshed["scope"] == "mail:read mail:organise mail:filters"
    server.store.close()


@pytest.mark.parametrize(
    ("address", "delete"), [(False, False), (True, False), (False, True), (True, True)]
)
def test_log_says_which_write_rights_a_connection_got(
    address: bool, delete: bool, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    server = OAuthServer(tmp_path, **CONTACTS, allow_contact_write=True)
    with server.http:
        pending, _ = server.start()
        grant = Grant(
            Permission.READ,
            contacts=True,
            write=True,
            write_address=address,
            write_delete=delete,
        )
        signin = (pending, server.secret(pending), MAILBOX, PASSWORD)
        server.call(server.provider.finish_signin, *signin, grant)
        (created,) = [e for e in events(capsys, routine=True) if e["event"] == "connection_created"]
    server.store.close()
    # Booleans only: nothing of an address book, and no address besides the mailbox.
    assert created["contacts_write"] is True
    assert created["contacts_write_address"] is address
    assert created["contacts_write_delete"] is delete
    assert set(created) == {
        "event",
        "connection",
        "mailbox",
        "permission",
        "filters",
        "contacts",
        "contacts_write",
        "contacts_write_address",
        "contacts_write_delete",
        "calendar",
        "calendar_shared",
        "calendar_invite",
        "client",
    }
    assert [name for name, value in created.items() if "@" in str(value)] == ["mailbox"]


@pytest.mark.parametrize("gone", [{"allow_contacts": False}, {"gate": None}])
def test_contacts_that_are_switched_off_apply_to_existing_connections(
    gone: dict[str, Any], tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    server = OAuthServer(tmp_path, **CONTACTS)
    with server.http:
        tokens = tokens_with_contacts(server)
        created = [e for e in events(capsys, routine=True) if e["event"] == "connection_created"]
        assert [(e["filters"], e["contacts"]) for e in created] == [(False, True)]
        full = ["mail:read", "contacts:read"]
        assert tokens["scope"] == " ".join(full)
        assert scopes_of(server, server.provider, tokens["access_token"]) == full
        off = server.make_provider(replace(server.settings, **gone))
        assert scopes_of(server, off, tokens["access_token"]) == full[:1]
        refreshed = server.call(off.refresh, CLIENT_URL, tokens["refresh_token"])
        assert refreshed["scope"] == "mail:read"
        # The grant itself is unchanged.
        assert scopes_of(server, server.provider, str(refreshed["access_token"])) == full
    server.store.close()


@pytest.mark.parametrize("changes", [{}, {"allow_contacts": True}, {"gate": "gate"}])
def test_contacts_that_are_not_active_are_a_programming_error(
    changes: dict[str, Any], tmp_path: Path
) -> None:
    server = OAuthServer(tmp_path, **changes)
    with server.http:
        pending, _ = server.start()
        with pytest.raises(ValueError):
            signin = (pending, server.secret(pending), MAILBOX, PASSWORD)
            grant = Grant(Permission.READ, contacts=True)
            server.call(server.provider.finish_signin, *signin, grant)
        assert server.call(server.provider.pending, pending, server.secret(pending))
    server.store.close()


def test_filters_that_are_not_allowed_are_a_programming_error(tmp_path: Path) -> None:
    server = OAuthServer(tmp_path, allow_filters=False)
    with server.http:
        pending, _ = server.start()
        with pytest.raises(ValueError):
            signin = (pending, server.secret(pending), MAILBOX, PASSWORD)
            server.call(server.provider.finish_signin, *signin, Grant(Permission.READ, True))
        assert server.call(server.provider.pending, pending, server.secret(pending))
    server.store.close()


def test_without_a_gate_the_fetcher_connects_itself(server: OAuthServer) -> None:
    provider = Provider(server.settings, server.store, SERVER_SECRET)
    assert provider._fetcher._way is None


def test_with_a_gate_the_fetcher_goes_through_it(
    server: OAuthServer, monkeypatch: pytest.MonkeyPatch
) -> None:
    """It looks up the gate's name and not the host of the document."""
    looked_up: list[tuple[str, int]] = []

    def lookup(host: str, port: int, *_: object, **__: object) -> None:
        looked_up.append((host, port))
        raise socket.gaierror

    monkeypatch.setattr(socket, "getaddrinfo", lookup)
    settings = replace(server.settings, gate="mailcow-mcp-gate")
    provider = Provider(settings, server.store, SERVER_SECRET)
    with pytest.raises(Rejected, match="client_unreachable"):
        asyncio.run(provider._fetcher.fetch(CLIENT_URL))
    assert looked_up == [("mailcow-mcp-gate", 3128)]
