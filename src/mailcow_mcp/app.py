"""Puts everything together: one HTTP application, its background jobs and its shutdown."""

import asyncio
import socket
import sqlite3
import time
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from dataclasses import dataclass
from types import FrameType
from typing import Any

import uvicorn
from mcp.server.auth.routes import create_protected_resource_routes
from mcp.server.streamable_http_manager import StreamableHTTPSessionManager
from mcp.server.transport_security import TransportSecuritySettings
from pydantic import AnyHttpUrl
from starlette.applications import Starlette
from starlette.concurrency import run_in_threadpool
from starlette.middleware import Middleware
from starlette.routing import Route
from uvicorn.protocols.http.h11_impl import H11Protocol

from mailcow_mcp.config import ConfigError, Settings
from mailcow_mcp.endpoint import ABORT, MAX_BODY, MAX_HEADERS, MCP_PATH, Front, McpEndpoint
from mailcow_mcp.limits import Limits
from mailcow_mcp.logging import PurgeReason, log_event, log_internal_error
from mailcow_mcp.mail.imap import ImapPool
from mailcow_mcp.mail.tls import make_context
from mailcow_mcp.memory import Memory
from mailcow_mcp.oauth.cimd import MetadataFetcher
from mailcow_mcp.oauth.provider import Provider
from mailcow_mcp.oauth.routes import oauth_routes
from mailcow_mcp.signin.forwarding import Forwarding
from mailcow_mcp.signin.method import AppPasswordMethod, SignInMethod
from mailcow_mcp.signin.page import signin_routes
from mailcow_mcp.store import Store, StoreError
from mailcow_mcp.tools import access
from mailcow_mcp.tools.selections import Selections
from mailcow_mcp.tools.server import make_server
from mailcow_mcp.vault import VaultError, load_server_secret

DATABASE = "mailcow-mcp.db"
FIRST_CHECK_SECONDS = 5.0
"""How long the first check of the address forwarding may delay the start."""
FINISH_SECONDS = 25.0
"""How long calls may go on after the signal to stop. Then clients are told what is known."""
GRACE_SECONDS = 30
"""When uvicorn cancels what is still open. By then, all calls have been answered."""


@dataclass(frozen=True, slots=True)
class Services(access.Services):
    store: Store
    pool: ImapPool
    copies: ImapPool
    forwarding: Forwarding


class Jobs:
    """Background jobs. Each goes on after its own errors."""

    def __init__(
        self, services: Services, sleep: Callable[[float], Awaitable[None]] = asyncio.sleep
    ) -> None:
        self._services = services
        self._sleep = sleep
        self.checked = asyncio.Event()
        """Set after the first check of the address forwarding."""

    async def _survive(self, work: Callable[[], Awaitable[object]]) -> None:
        try:
            await work()
        except Exception as error:
            log_internal_error(error)

    async def check_forwarding(self) -> None:
        while True:
            await self._survive(self._services.forwarding.refresh)
            self.checked.set()
            await self._sleep(300)

    async def close_sessions(self) -> None:
        async def close() -> None:
            await run_in_threadpool(self._services.pool.close_expired)
            self._services.mailboxes.selections.sweep(time.monotonic())

        while True:
            await self._survive(close)
            await self._sleep(15)

    async def purge(self) -> None:
        while True:
            complete = False
            try:
                complete = await run_in_threadpool(self._services.provider.purge)
                if not complete:  # deleted, but traces are still in the file
                    blocked: PurgeReason = "blocked"
                    log_event("purge_incomplete", reason=blocked)
            except sqlite3.Error:
                failed: PurgeReason = "failed"
                log_event("purge_incomplete", reason=failed)
            except Exception as error:
                log_internal_error(error)
            await self._sleep(3600 if complete else 60)


@asynccontextmanager
async def _running(services: Services) -> AsyncIterator[None]:
    jobs = Jobs(services)
    tasks = [
        asyncio.create_task(job())
        for job in (jobs.check_forwarding, jobs.close_sessions, jobs.purge)
    ]
    try:
        await asyncio.wait([asyncio.create_task(jobs.checked.wait())], timeout=FIRST_CHECK_SECONDS)
        yield
    finally:
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        services.stopping.begin(FINISH_SECONDS)  # if another server than HttpServer runs this
        await services.unfinished.wait(FINISH_SECONDS + access.ABORT_SECONDS + 1)
        await run_in_threadpool(services.pool.close_all)
        await run_in_threadpool(services.copies.close_all)
        await run_in_threadpool(services.store.close)
        services.stopping.finished = True


def _open_store(settings: Settings, clock: Callable[[], float]) -> Store:
    try:
        settings.data_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        return Store(settings.data_dir / DATABASE, clock)
    except StoreError as error:
        raise ConfigError(f"MCP_DATA_DIR: {error}") from None
    except (sqlite3.Error, OSError):
        raise ConfigError(
            f"MCP_DATA_DIR: the database in {settings.data_dir} cannot be opened or written"
        ) from None


def create_app(
    settings: Settings,
    *,
    fetcher: MetadataFetcher | None = None,
    method: SignInMethod | None = None,
    clock: Callable[[], float] = time.time,
) -> Starlette:
    """Return the application. Raises ConfigError. The other arguments are for tests.

    The application can be started once. It closes the database when it stops.
    """
    make_context(settings.tls_ca_file)
    try:
        secret = load_server_secret(settings.secret_dir)
    except VaultError as error:
        raise ConfigError(f"MCP_SECRET_DIR: {error}") from None
    except OSError as error:
        raise ConfigError(f"MCP_SECRET_DIR cannot be used: {error.strerror}") from None
    store = _open_store(settings, clock)

    pool = ImapPool()
    # For copies of sent messages: no session waits for another one or is kept.
    copies = ImapPool(max_sessions=access.COPY_THREADS, max_idle=0)

    def on_end(connection_id: str) -> None:
        mailboxes.end(connection_id)
        pool.close(connection_id)
        copies.close(connection_id)

    provider = Provider(settings, store, secret, fetcher, clock, on_end=on_end)
    mailboxes = access.Mailboxes(settings, provider, pool, copies, clock, Selections())
    services = Services(
        settings=settings,
        provider=provider,
        limits=Limits(store, settings),
        mailboxes=mailboxes,
        unfinished=access.Unfinished(),
        stopping=access.Stopping(),
        memory=Memory(),
        store=store,
        pool=pool,
        copies=copies,
        forwarding=Forwarding(settings),
    )
    manager = StreamableHTTPSessionManager(
        make_server(services),
        json_response=True,
        stateless=True,
        max_request_body_size=MAX_BODY,
        # McpEndpoint and Front check Host and Origin, for all routes and with our log.
        security_settings=TransportSecuritySettings(enable_dns_rebinding_protection=False),
    )

    @asynccontextmanager
    async def lifespan(_: Starlette) -> AsyncIterator[None]:
        async with _running(services), manager.run():
            yield

    url = AnyHttpUrl(settings.public_url)
    endpoint: Any = McpEndpoint(manager, provider, settings, services.memory)
    app = Starlette(
        routes=[
            Route(MCP_PATH, endpoint),
            *create_protected_resource_routes(url, [url], list(settings.max_grant.scopes)),
            *oauth_routes(provider, settings),
            *signin_routes(provider, method or AppPasswordMethod(settings), settings),
        ],
        middleware=[Middleware(Front, settings=settings)],
        lifespan=lifespan,
    )
    app.router.redirect_slashes = False
    app.state.services = services
    return app


class HttpServer(uvicorn.Server):
    """uvicorn that tells the application when it begins to stop.

    uvicorn itself does so only after it has cancelled the open requests. A second signal
    does not cancel them either, but ends the waiting time, so that clients get an answer.
    """

    def __init__(
        self,
        app: Starlette,
        settings: Settings,
        on_shutdown: Callable[[], None] = lambda: None,
    ) -> None:
        super().__init__(server_config(app, settings))
        self._stopping: access.Stopping = app.state.services.stopping
        self._on_shutdown = on_shutdown

    async def shutdown(self, sockets: list[socket.socket] | None = None) -> None:
        self._on_shutdown()
        self._stopping.begin(FINISH_SECONDS)
        await super().shutdown(sockets)

    def handle_exit(self, sig: int, frame: FrameType | None) -> None:
        if self.should_exit:
            self._stopping.hurry()
        else:
            super().handle_exit(sig, frame)


_SEND_BUFFER = 128 * 1024


class _Protocol(H11Protocol):
    """Lets the application cut a connection, for which ASGI has no message."""

    def connection_made(self, transport: asyncio.Transport) -> None:  # type: ignore[override]
        super().connection_made(transport)
        # The kernel would keep up to 4 MB for a client that does not read, and that counts
        # as memory of the container.
        sock = transport.get_extra_info("socket")
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, _SEND_BUFFER)
        self.app_state = {**self.app_state, ABORT: transport.abort}


def server_config(app: Starlette, settings: Settings) -> uvicorn.Config:
    """Return the settings of the HTTP server. nginx passes answers on without a buffer."""
    return uvicorn.Config(
        app,
        host=settings.listen_host,
        port=settings.listen_port,
        http=_Protocol,  # h11 is the only one with a limit for the headers
        h11_max_incomplete_event_size=MAX_HEADERS,
        ws="none",
        lifespan="on",
        limit_concurrency=1024,  # connections; Front limits requests, but not /healthz
        timeout_keep_alive=30,
        timeout_graceful_shutdown=GRACE_SECONDS,
        proxy_headers=False,  # client_ip() decides whom to believe
        server_header=False,
        access_log=False,
        log_config=None,
    )
