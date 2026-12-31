"""State of the authorization server: sign-ins, connections, codes and tokens (spec 4.5).

It issues tokens to clients that the user allowed on the sign-in page, and checks them for
the MCP endpoint. The HTTP side is in routes.py. The SDK's OAuthAuthorizationServerProvider
is not implemented on purpose: with it, the SDK would serve its own handlers, which check
less than these (see routes.py).

Everything that uses the store blocks and runs in worker threads. If the store fails, the
methods raise Rejected("storage_unavailable"), except where stated otherwise.
"""

import base64
import hashlib
import hmac
import json
import secrets
import sqlite3
import ssl
import threading
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from typing import Any, Literal, NoReturn
from urllib.parse import urlencode

from mcp.server.auth.provider import AccessToken
from starlette.concurrency import run_in_threadpool

from mailcow_mcp.config import Grant, Settings
from mailcow_mcp.logging import EndReason, StorageReason, log_event
from mailcow_mcp.oauth.browser import PENDING_SECONDS
from mailcow_mcp.oauth.cimd import MetadataFetcher, client_url_host, gate_way, is_client_url
from mailcow_mcp.oauth.clients import Client, is_loopback, redirect_host
from mailcow_mcp.oauth.errors import Rejected
from mailcow_mcp.store import Connection, Kind, SecretRow, Store
from mailcow_mcp.vault import (
    VaultError,
    new_connection_key,
    seal,
    token_hash,
    unseal,
    unwrap_key,
    wrap_key,
)

CONNECTION = "connection"
"""The claim of an access token with the ID of its connection, for the log."""
_CODE_SECONDS = 60
_DROPPED_SECONDS = 60
_ACCESS_SECONDS = 3600
_UNUSED_CLIENT_SECONDS = 24 * 3600
# Processes of one client that share the stored tokens may refresh at the same moment, and a
# client that lost the answer may repeat a refresh. That is no sign of a stolen token.
_SAME_MOMENT_SECONDS = 10
_REPEAT_SECONDS = 30


class SignInExpired(Exception):
    """The sign-in cannot go on, and the user must start again.

    It is unknown, finished, older than 10 minutes or belongs to another browser. Callers
    cannot tell which.
    """


class InvalidCredentials(Exception):
    """Mailbox or password is not valid Unicode, so the mail server cannot have accepted them."""


class InvalidToken(Exception):
    """The access token does not give access any more. The user must sign in again."""


@dataclass(frozen=True, slots=True)
class StartedSignIn:
    url: str
    """URL of the sign-in page."""
    pending_id: str
    secret: str = field(repr=False)
    """For the browser's cookie. Only its hash is stored."""


@dataclass(frozen=True, slots=True)
class PendingView:
    """What the sign-in page shows about a request. The client chose all of it."""

    client_name: str | None
    client_id_host: str | None
    """Host that published the client's metadata. None for a registered client."""
    redirect_host: str
    loopback: bool
    """Whether the answer goes to a program on the user's own computer."""
    expires_at: float


@dataclass(frozen=True, slots=True)
class Credentials:
    connection_id: str
    mailbox: str
    password: str = field(repr=False)


def _response_url(redirect_uri: str, **params: str | None) -> str:
    """Add response parameters to a redirect URI and keep the rest of it unchanged."""
    query = urlencode({name: value for name, value in params.items() if value is not None})
    return f"{redirect_uri}{'&' if '?' in redirect_uri else '?'}{query}"


class _Dropped:
    """Logs what gave way to something new, at most once a minute for each reason.

    So a flood does not push everything else out of the log.
    """

    def __init__(self, clock: Callable[[], float]) -> None:
        self._clock = clock
        self._lock = threading.Lock()
        self._counts: dict[StorageReason, int] = {}  # since the last event
        self._logged_at: dict[StorageReason, float] = {}

    def add(self, reason: StorageReason) -> None:
        with self._lock:
            self._counts[reason] = self._counts.get(reason, 0) + 1
            last = self._logged_at.get(reason)
            if last is None or self._clock() - last >= _DROPPED_SECONDS:
                self._log(reason)

    def flush(self) -> None:
        with self._lock:
            for reason in list(self._counts):
                self._log(reason)

    def _log(self, reason: StorageReason) -> None:
        self._logged_at[reason] = self._clock()
        log_event("storage_limit_reached", reason=reason, count=self._counts.pop(reason))


def _is_unicode(text: str) -> bool:
    try:
        text.encode()
    except UnicodeEncodeError:
        return False
    return True


def _context(connection_id: str, mailbox: str) -> str:
    return f"password|{connection_id}|{mailbox}"


class Provider:
    """The authorization server. Also the SDK's TokenVerifier."""

    def __init__(
        self,
        settings: Settings,
        store: Store,
        server_secret: bytes,
        fetcher: MetadataFetcher | None = None,
        clock: Callable[[], float] = time.time,
        on_end: Callable[[str], None] = lambda _: None,
    ) -> None:
        """clock must be the store's clock.

        on_end is called in a worker thread with the ID of a connection that was ended, for
        whatever reason, or that could not be ended because the store failed.
        """
        self._url = settings.public_url
        self._max_grant = settings.max_grant
        self._refresh_seconds = settings.refresh_token_days * 24 * 3600
        self._store = store
        self._server_secret = server_secret
        if fetcher is None:
            way = gate_way(settings.gate, ssl.create_default_context()) if settings.gate else None
            fetcher = MetadataFetcher(way=way)
        self._fetcher = fetcher
        self._clock = clock
        self._on_end = on_end
        self._dropped = _Dropped(clock)

    async def _run[T](self, function: Callable[[], T]) -> T:
        try:
            return await run_in_threadpool(function)
        except sqlite3.Error:
            raise Rejected("storage_unavailable") from None

    # Clients

    async def client(self, client_id: str) -> Client:
        """Return a client for an authorization request. Raises Rejected.

        The metadata document of a client ID that is a URL is fetched unless it is cached.
        """
        data = await self._run(lambda: self._store.get_client(client_id))
        if data is not None:
            return Client.from_json(client_id, data)
        if not is_client_url(client_id):
            raise Rejected("client_unknown")
        host = client_url_host(client_id)
        try:
            client, lifetime = await self._fetcher.fetch(client_id)
        except Rejected as error:
            log_event("client_document_refused", client=host, reason=error.reason)
            raise
        log_event("client_document_fetched", client=host)
        expires_at = self._clock() + lifetime
        await self._run(
            lambda: self._store.put_client(client_id, "cimd", client.to_json(), expires_at)
        )
        return client

    async def register(self, client: Client) -> int:
        """Store a client from parse_registration and return the time of registration."""
        now = self._clock()
        expires_at = now + _UNUSED_CLIENT_SECONDS
        if await self._run(
            lambda: self._store.put_client(client.id, "dcr", client.to_json(), expires_at)
        ):
            self._dropped.add("registrations")
        return int(now)

    # Sign-ins

    async def authorize(
        self, client: Client, redirect_uri: str, state: str | None, code_challenge: str
    ) -> StartedSignIn:
        """Start a sign-in. Raises Rejected.

        redirect_uri must be a result of client.redirect_uri(), and code_challenge valid.
        """
        pending_id, secret = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
        data = json.dumps(
            {
                "client_id": client.id,
                "client_name": client.name,
                "redirect_uri": redirect_uri,
                "state": state,
                "code_challenge": code_challenge,
                "expires_at": self._clock() + PENDING_SECONDS,
                "browser": token_hash(secret),
            },
            ensure_ascii=False,  # up to six times smaller
        )

        def start() -> None:
            # Keeps the document in the cache. A registration counts as used only when a
            # user has signed in, because anyone can open this URL.
            if is_client_url(client.id):
                self._store.mark_client_used(client.id)
            if self._store.put_pending(pending_id, data, self._clock() + PENDING_SECONDS):
                self._dropped.add("signins")

        await self._run(start)
        return StartedSignIn(f"{self._url}/signin?id={pending_id}", pending_id, secret)

    def error_url(self, redirect_uri: str, state: str | None, error: str, description: str) -> str:
        """Return the URL that reports an error to the client. redirect_uri must be valid."""
        return _response_url(
            redirect_uri, error=error, error_description=description, state=state, iss=self._url
        )

    def _load_pending(self, pending_id: str, secret: str | None) -> dict[str, Any] | None:
        """Return a sign-in if secret is the one of the browser that started it."""
        if secret is None or not _is_unicode(pending_id):
            return None
        data = self._store.get_pending(pending_id)
        if data is None:
            return None
        values: dict[str, Any] = json.loads(data)
        try:
            matches = hmac.compare_digest(token_hash(secret), values["browser"])
        except VaultError:
            return None
        return values if matches else None

    def _take_pending(self, pending_id: str, secret: str | None) -> dict[str, Any]:
        """Return a sign-in and end it. Raises SignInExpired and then changes nothing."""
        values = self._load_pending(pending_id, secret)
        # Only one of several parallel requests gets it.
        if values is None or self._store.take_pending(pending_id) is None:
            raise SignInExpired
        return values

    async def pending(self, pending_id: str, secret: str | None) -> PendingView | None:
        """Return what the page shows, or None if the sign-in cannot go on.

        secret is the result of browser.signin_secret(), here and below.
        """
        values = await self._run(lambda: self._load_pending(pending_id, secret))
        if values is None:
            return None
        client_id = values["client_id"]
        return PendingView(
            client_name=values["client_name"],
            client_id_host=client_url_host(client_id) if is_client_url(client_id) else None,
            redirect_host=redirect_host(values["redirect_uri"]),
            loopback=is_loopback(values["redirect_uri"]),
            expires_at=values["expires_at"],
        )

    async def cancel_signin(self, pending_id: str, secret: str | None) -> str:
        """End a sign-in and return the URL to redirect to. Raises SignInExpired."""
        values = await self._run(lambda: self._take_pending(pending_id, secret))
        return self.error_url(
            values["redirect_uri"], values["state"], "access_denied", "The user refused access"
        )

    async def finish_signin(
        self,
        pending_id: str,
        secret: str | None,
        mailbox: str,
        password: str,
        grant: Grant,
    ) -> str:
        """Create a connection and return the URL to redirect to.

        The credentials must be verified, and mailbox in its canonical spelling. Raises
        SignInExpired, Rejected if the client's registration ended meanwhile, and
        InvalidCredentials, which leaves the sign-in open.
        """
        if grant.limited(self._max_grant) != grant:
            raise ValueError("the grant exceeds the maximum")
        # Checked first, because the exceptions of encode() contain the text.
        if not _is_unicode(mailbox) or not _is_unicode(password):
            raise InvalidCredentials
        code = secrets.token_urlsafe(32)

        def finish() -> dict[str, Any]:
            values = self._take_pending(pending_id, secret)
            client_id = values["client_id"]
            # A document may expire meanwhile, but a registration must still exist.
            if not is_client_url(client_id) and not self._store.mark_client_used(client_id):
                raise Rejected("client_unknown")
            now = self._clock()
            key = new_connection_key()
            connection_id = secrets.token_hex(16)
            connection = Connection(
                id=connection_id,
                mailbox=mailbox,
                client_id=client_id,
                scopes=grant.scopes,
                sealed_password=seal(key, password.encode(), _context(connection_id, mailbox)),
                created_at=now,
            )
            bound = {name: values[name] for name in ("redirect_uri", "code_challenge")}
            name, row = self._new_secret("code", code, connection_id, key, _CODE_SECONDS, bound)
            self._store.create_connection(connection, name, row)
            verified = is_client_url(client_id)
            log_event(
                "connection_created",
                connection=connection_id,
                mailbox=mailbox,
                permission=grant.permission.name.lower(),
                filters=grant.filters,
                contacts=grant.contacts,
                contacts_write=grant.write,
                contacts_write_address=grant.write_address,
                contacts_write_delete=grant.write_delete,
                calendar=grant.calendar,
                calendar_shared=grant.calendar_shared,
                calendar_invite=grant.calendar_invite,
                client=client_url_host(client_id) if verified else "unverified",
                **({} if verified else {"client_id": client_id}),  # as in client_registered
            )
            return values

        values = await self._run(finish)
        return _response_url(
            values["redirect_uri"], code=code, state=values["state"], iss=self._url
        )

    # Codes and tokens

    def _new_secret(
        self,
        kind: Kind,
        token: str,
        connection_id: str,
        key: bytes,
        seconds: int,
        data: Mapping[str, str] | None = None,
    ) -> tuple[str, SecretRow]:
        """Return the hash of a new code or token and what to store under it."""
        return token_hash(token), SecretRow(
            kind=kind,
            connection_id=connection_id,
            wrapped_key=wrap_key(key, token, self._server_secret, kind),
            expires_at=self._clock() + seconds,
            used_at=None,
            data=json.dumps({"resource": self._url, **(data or {})}),
        )

    def _find(self, token: str, kind: Kind) -> tuple[SecretRow, Connection] | None:
        """Return a stored code or token, even if it is used or expired."""
        try:
            row = self._store.get_secret(token_hash(token), kind)
        except VaultError:
            return None
        connection = self._store.get_connection(row.connection_id) if row else None
        return (row, connection) if row and connection else None

    def _open(
        self, row: SecretRow, connection: Connection, token: str
    ) -> tuple[bytes, tuple[str, ...]] | None:
        """Return connection key and effective scopes, or None if the token gives no access."""
        if json.loads(row.data)["resource"] != self._url:
            return None
        granted = Grant.from_scopes(connection.scopes)
        if granted is None:
            return None
        try:
            key = unwrap_key(row.wrapped_key, token, self._server_secret, row.kind)
        except VaultError:  # for example after the server secret was replaced
            return None
        return key, granted.limited(self._max_grant).scopes

    def _end(self, connection_id: str, reason: EndReason) -> None:
        try:
            if self._store.delete_connection(connection_id):
                log_event("connection_ended", connection=connection_id, reason=reason)
        finally:
            self._on_end(connection_id)

    def _refuse_used(self, token: str, row: SecretRow) -> NoReturn:
        """Refuse a used code or refresh token. It may be stolen, so the connection ends.

        Not if a refresh is repeated at almost the same moment, nor if it is repeated soon and
        nobody has used its new tokens. After that, two different parties have the token, and
        one of them stole it.
        """
        assert row.used_at is not None
        age = self._clock() - row.used_at
        if row.kind == "refresh" and (
            age <= _SAME_MOMENT_SECONDS
            or (age <= _REPEAT_SECONDS and not self._store.successor_used(token_hash(token)))
        ):
            # The only trace if it was a thief after all.
            raise Rejected("refresh_repeated", connection=row.connection_id)
        reason: EndReason = "refresh_reused" if row.kind == "refresh" else "code_reused"
        self._end(row.connection_id, reason)
        raise Rejected(reason)

    def _check_client(self, client_id: str) -> None:
        # A client ID that is a URL needs no lookup: codes and tokens are bound to it.
        if not is_client_url(client_id) and self._store.get_client(client_id) is None:
            raise Rejected("client_unknown")

    def _exchange(
        self,
        kind: Literal["code", "refresh"],
        token: str,
        client_id: str,
        check: Callable[[Mapping[str, str]], None] = lambda data: None,
    ) -> dict[str, str | int]:
        """Exchange a code or refresh token for new tokens. check may refuse its data."""
        self._check_client(client_id)
        found = self._find(token, kind)
        if found is None:
            raise Rejected(f"{kind}_unknown")
        row, connection = found
        if connection.client_id != client_id:
            raise Rejected(f"{kind}_wrong_client")
        if row.used_at is not None:
            self._refuse_used(token, row)
        if row.expires_at <= self._clock():
            raise Rejected(f"{kind}_expired")
        opened = self._open(row, connection, token)
        if opened is None:
            raise Rejected(f"{kind}_unknown")
        key, scopes = opened
        check(json.loads(row.data))
        # Only now, so that a failed request does not keep an unused registration.
        if not is_client_url(client_id) and not self._store.mark_client_used(client_id):
            raise Rejected("client_unknown")

        access, refresh = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
        parent = {"parent": token_hash(token)}
        new = [
            self._new_secret("access", access, connection.id, key, _ACCESS_SECONDS, parent),
            self._new_secret("refresh", refresh, connection.id, key, self._refresh_seconds, parent),
        ]
        if not self._store.exchange(token_hash(token), kind, new):
            # Something happened since the checks, usually a parallel request.
            found = self._find(token, kind)
            if found and found[0].used_at is not None:
                self._refuse_used(token, found[0])
            raise Rejected(f"{kind}_unknown")
        if kind == "refresh":
            log_event("connection_refreshed", connection=connection.id)
        return {
            "access_token": access,
            "token_type": "Bearer",
            "expires_in": _ACCESS_SECONDS,
            "refresh_token": refresh,
            "scope": " ".join(scopes),
        }

    async def exchange_code(
        self, client_id: str, code: str, code_verifier: str, redirect_uri: str | None
    ) -> dict[str, str | int]:
        """Return the token response for an authorization code. Raises Rejected."""

        def check(data: Mapping[str, str]) -> None:
            # OAuth 2.1 clients leave the URI out, because PKCE protects the code. If it is
            # there, it must be the one of the authorization request.
            if redirect_uri is not None and redirect_uri != data["redirect_uri"]:
                raise Rejected("redirect_uri_mismatch")
            digest = hashlib.sha256(code_verifier.encode()).digest()
            challenge = base64.urlsafe_b64encode(digest).rstrip(b"=")
            if not hmac.compare_digest(challenge, data["code_challenge"].encode()):
                raise Rejected("verifier_mismatch")

        return await self._run(lambda: self._exchange("code", code, client_id, check))

    async def refresh(self, client_id: str, refresh_token: str) -> dict[str, str | int]:
        """Return the token response for a refresh token. Raises Rejected."""
        return await self._run(lambda: self._exchange("refresh", refresh_token, client_id))

    async def revoke(self, client_id: str, token: str) -> None:
        """End the connection of an access or refresh token. Raises Rejected.

        Used and expired tokens count too, as long as they are known. Unknown ones are
        ignored (RFC 7009).
        """

        def end() -> None:
            self._check_client(client_id)
            found = self._find(token, "access") or self._find(token, "refresh")
            if found is None:
                return
            if found[1].client_id != client_id:
                raise Rejected("revocation_wrong_client")
            self._end(found[1].id, "revoked")

        await self._run(end)

    # Access for the MCP endpoint

    def _access(
        self, access_token: str
    ) -> tuple[SecretRow, Connection, bytes, tuple[str, ...]] | None:
        found = self._find(access_token, "access")
        if found is None or found[0].expires_at <= self._clock():
            return None
        opened = self._open(*found, access_token)
        return (*found, *opened) if opened else None

    async def verify_token(self, token: str) -> AccessToken | None:
        """Return the client, mailbox (as subject) and scopes of a valid access token."""

        def use() -> tuple[SecretRow, Connection, bytes, tuple[str, ...]] | None:
            access = self._access(token)
            if access and access[0].used_at is None:
                self._store.mark_secret_used(token_hash(token))
            return access

        access = await self._run(use)
        if access is None:
            return None
        row, connection, _, scopes = access
        return AccessToken(
            token=token,
            client_id=connection.client_id,
            scopes=list(scopes),
            expires_at=int(row.expires_at),
            resource=self._url,
            subject=connection.mailbox,
            claims={CONNECTION: connection.id},
        )

    def credentials(self, access_token: str) -> Credentials:
        """Return the credentials that an access token opens. Raises InvalidToken.

        Blocks, so call it from a worker thread. If the store fails, it raises sqlite3.Error.
        """
        access = self._access(access_token)
        if access is None:
            raise InvalidToken
        _, connection, key, _ = access
        try:
            password = unseal(
                key, connection.sealed_password, _context(connection.id, connection.mailbox)
            )
        except VaultError:
            raise InvalidToken from None
        return Credentials(connection.id, connection.mailbox, password.decode())

    def is_connected(self, connection_id: str) -> bool:
        """Whether a connection still exists. Blocks and raises like credentials()."""
        return self._store.get_connection(connection_id) is not None

    def purge(self) -> bool:
        """Delete what has expired. Return False if traces of it remain; then call it again.

        Blocks and raises like credentials(). Connections end here if nobody used them for
        the lifetime of a refresh token.
        """

        def expired(connection_id: str) -> None:
            reason: EndReason = "expired"
            log_event("connection_ended", connection=connection_id, reason=reason)
            self._on_end(connection_id)

        self._dropped.flush()
        return self._store.purge(self._refresh_seconds, expired)

    def drop_connection(self, connection_id: str) -> None:
        """Delete a connection whose credentials the mail server rejected.

        Blocks, so call it from a worker thread. If the store fails, it raises sqlite3.Error,
        and the connection may still exist.
        """
        self._end(connection_id, "credentials_rejected")
