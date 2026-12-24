"""Puts everything together: one HTTP application, its background jobs and its shutdown."""

import asyncio
import sqlite3
import time
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from dataclasses import dataclass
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

from mailcow_mcp.config import ConfigError, Settings
from mailcow_mcp.endpoint import MAX_BODY, MAX_HEADERS, MCP_PATH, Front, McpEndpoint
from mailcow_mcp.limits import Limits
from mailcow_mcp.logging import log_event, log_internal_error
from mailcow_mcp.mail.imap import ImapPool
from mailcow_mcp.mail.tls import make_context
from mailcow_mcp.oauth.cimd import MetadataFetcher
from mailcow_mcp.oauth.provider import Provider
from mailcow_mcp.oauth.routes import oauth_routes
from mailcow_mcp.signin.forwarding import Forwarding
from mailcow_mcp.signin.method import AppPasswordMethod, SignInMethod
from mailcow_mcp.signin.page import signin_routes
from mailcow_mcp.store import Store, StoreError
from mailcow_mcp.tools import access
from mailcow_mcp.tools.server import make_server
from mailcow_mcp.vault import VaultError, load_server_secret

DATABASE = "mailcow-mcp.db"
FIRST_CHECK_SECONDS = 5.0
"""How long the first check of the address forwarding may delay the start."""
FINISH_SECONDS = 20.0
"""How long the shutdown waits for messages that are being sent."""


@dataclass(frozen=True, slots=True)
class Services(access.Services):
    store: Store
    pool: ImapPool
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

        while True:
            await self._survive(close)
            await self._sleep(15)

    async def purge(self) -> None:
        while True:
            complete = False
            try:
                complete = await run_in_threadpool(self._services.provider.purge)
                if not complete:  # deleted, but traces are still in the file
                    log_event("purge_incomplete", reason="blocked")
            except sqlite3.Error:
                log_event("purge_incomplete", reason="failed")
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
        await services.unfinished.wait(FINISH_SECONDS)
        await run_in_threadpool(services.pool.close_all)
        await run_in_threadpool(services.store.close)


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
    provider = Provider(settings, store, secret, fetcher, clock, on_end=pool.close)
    services = Services(
        settings=settings,
        provider=provider,
        limits=Limits(store, settings),
        mailboxes=access.Mailboxes(settings, provider, pool),
        unfinished=access.Unfinished(),
        store=store,
        pool=pool,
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
    endpoint: Any = McpEndpoint(manager, provider, settings)
    app = Starlette(
        routes=[
            Route(MCP_PATH, endpoint),
            *create_protected_resource_routes(url, [url], list(settings.max_permission.scopes)),
            *oauth_routes(provider, settings),
            *signin_routes(provider, method or AppPasswordMethod(settings), settings),
        ],
        middleware=[Middleware(Front, settings=settings)],
        lifespan=lifespan,
    )
    app.router.redirect_slashes = False
    app.state.services = services
    return app


def server_config(app: Starlette, settings: Settings) -> uvicorn.Config:
    """Return the settings of the HTTP server, which nginx protects from slow clients."""
    return uvicorn.Config(
        app,
        host=settings.listen_host,
        port=settings.listen_port,
        http="h11",  # the only one with a limit for the headers
        h11_max_incomplete_event_size=MAX_HEADERS,
        ws="none",
        lifespan="on",
        limit_concurrency=256,
        timeout_keep_alive=30,
        timeout_graceful_shutdown=10,
        proxy_headers=False,  # client_ip() decides whom to believe
        server_header=False,
        access_log=False,
        log_config=None,
    )
