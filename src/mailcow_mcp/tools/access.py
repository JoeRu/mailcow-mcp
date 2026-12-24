"""What applies to every tool call: permission, credentials, threads, errors and the log."""

import asyncio
import sqlite3
import threading
import time
from collections.abc import Awaitable, Callable, Coroutine
from dataclasses import dataclass, field
from typing import Any

from anyio import CapacityLimiter, to_thread
from mcp_types import CallToolResult, ToolAnnotations
from starlette.concurrency import run_in_threadpool

from mailcow_mcp.config import Permission, Settings
from mailcow_mcp.limits import Limits
from mailcow_mcp.logging import Outcome, log_event, log_internal_error
from mailcow_mcp.mail import errors
from mailcow_mcp.mail.imap import ImapPool, ImapSession
from mailcow_mcp.oauth.errors import Rejected
from mailcow_mcp.oauth.provider import Credentials, InvalidToken, Provider
from mailcow_mcp.tools import results
from mailcow_mcp.tools.results import Answer, Arguments, Result

THREADS = 32
"""For mail. Token checks and the sign-in page use others."""
ATTACHMENT_THREADS = 4
"""For reading attachments, which take several times their size in memory: with as many as
THREADS at once next to a large message, the container would need more than its 512 MB."""
COPY_THREADS = 8
"""For saving copies of sent messages, so that nothing else can hold them up."""
COPIES_PER_CONNECTION = 2
"""How many of these threads one connection can use. Its other copies wait."""
ABORT_SECONDS = 3.0
"""How long a call may take to end after it was cancelled, before it is answered."""
MAX_CALLS = 10
"""At the same time for one connection, so that it cannot use up the threads."""

SIGN_IN_AGAIN = (
    "This connection has ended because the mail server rejected its app password or the user "
    "ended it. The user needs to sign in again: connect this server again in the AI application."
)
_NOT_ENDED = (
    "The mail server rejected the app password of this connection, but the connection could "
    "not be ended because this server's storage failed. The administrator needs to look at it."
)
_STORAGE = "This server's storage is not available at the moment. Try again later."
_INTERNAL = "An internal error occurred. The administrator can find it in the log."
_PERMISSIONS = {
    Permission.READ: "Read",
    Permission.ORGANISE: "Organise",
    Permission.SEND: "Send",
}
# The most specific class first.
_OUTCOMES: list[tuple[type[errors.MailError], Outcome]] = [
    (errors.CertificateInvalid, "certificate"),
    (errors.RateLimited, "rate_limited"),
    (errors.TemporaryFailure, "temporary"),
    (errors.InvalidInput, "invalid_input"),
    (errors.CredentialsRejected, "signed_out"),
    (errors.StaleId, "stale_id"),
    (errors.NotFound, "not_found"),
    (errors.TooLarge, "too_large"),
    (errors.OverQuota, "over_quota"),
    (errors.SenderRefused, "sender_refused"),
    (errors.RecipientRefused, "recipient_refused"),
]


class ToolError(Exception):
    """Ends a call. The text is shown to the client and must be written by us."""

    def __init__(self, outcome: Outcome, text: str) -> None:
        super().__init__(outcome)
        self.outcome: Outcome = outcome
        self.text = text


class ConnectionEnded(Exception):
    """The connection was deleted while a call was running."""


class _Abandoned(Exception):
    """Nobody waits for the call any more. Not a MailError, so the pool drops the session."""


def outcome_of(error: errors.MailError) -> Outcome:
    return next((outcome for kind, outcome in _OUTCOMES if isinstance(error, kind)), "refused")


def permission_of(scopes: list[str]) -> Permission | None:
    """Return the permission of a token, whose scopes are already capped to the maximum."""
    return Permission.from_scopes(scopes)


def require(permission: Permission, granted: Permission | None, maximum: Permission) -> None:
    """Raise ToolError if a connection does not have a permission."""
    if granted is not None and granted >= permission:
        return
    name = _PERMISSIONS[permission]
    if permission > maximum:
        text = (
            f"This tool needs the permission '{name}', which the administrator of this server "
            "does not allow (MCP_MAX_PERMISSION)."
        )
    else:
        text = (
            f"This connection does not have the permission '{name}'. To allow it, the user has "
            "to disconnect this server in the AI application, connect it again and choose "
            f"'{name}' on the sign-in page."
        )
    raise ToolError("permission_denied", text)


# --- Work that goes on without its client


def _look_at(task: asyncio.Task[Any]) -> None:
    if not task.cancelled():
        task.exception()  # else asyncio reports that nobody did


class Unfinished:
    """Keeps tasks that must not end with the request that started them."""

    def __init__(self) -> None:
        self.tasks: set[asyncio.Task[Any]] = set()

    async def run[T](self, work: Coroutine[Any, Any, T]) -> T:
        """Wait for work. If the caller is cancelled, work goes on."""
        task = asyncio.create_task(work)
        self.tasks.add(task)
        task.add_done_callback(self._done)
        return await asyncio.shield(task)

    def _done(self, task: asyncio.Task[Any]) -> None:
        self.tasks.discard(task)
        _look_at(task)

    async def wait(self, seconds: float) -> None:
        if self.tasks:
            await asyncio.wait(self.tasks, timeout=seconds)


class Stopped(Exception):
    """The server stops, and there was no time left for the call."""


class Stopping:
    """Ends all calls some time after the server was told to stop.

    They end here and not when uvicorn cancels the requests, because then every client gets
    an answer that says what is known. With an error 500, it could send a message twice.
    """

    def __init__(self) -> None:
        self.begun = False
        self.finished = False
        """Set when everything is closed. The process can then be killed without harm."""
        self._now = asyncio.Event()
        self._loop: asyncio.AbstractEventLoop | None = None
        self._hurried = False

    def begin(self, seconds: float) -> None:
        """End all calls in some seconds. Only the first time counts."""
        if self.begun:
            return
        self.begun = True
        self._loop = asyncio.get_running_loop()
        self._loop.call_later(0 if self._hurried else seconds, self._now.set)

    def hurry(self) -> None:
        """Do not wait any longer. Can be called from other threads and signal handlers."""
        self._hurried = True
        if self._loop:
            self._loop.call_soon_threadsafe(self._now.set)

    async def guard[T](self, work: Coroutine[Any, Any, T]) -> T:
        """Wait for work. Raise Stopped if it is not done when time runs out."""
        task = asyncio.create_task(work)
        stop = asyncio.create_task(self._now.wait())
        try:
            await asyncio.wait({task, stop}, return_when=asyncio.FIRST_COMPLETED)
            if not task.done():
                task.cancel()
                await asyncio.wait({task}, timeout=ABORT_SECONDS)
            if not task.done() or task.cancelled():
                raise Stopped
            return task.result()
        finally:
            stop.cancel()
            task.cancel()
            task.add_done_callback(_look_at)


# --- Mailboxes


class _Lent:
    """A session in use, which can be cut from the event loop."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._session: ImapSession | None = None
        self._abandoned = False

    def use(self, session: ImapSession | None) -> None:
        with self._lock:
            self._session = session
            if self._abandoned:
                raise _Abandoned

    def abandon(self) -> None:
        with self._lock:
            self._abandoned = True
            if self._session:
                self._session.interrupt()


class _Queue:
    """Lets the copies of one connection wait for each other."""

    def __init__(self) -> None:
        self.places = asyncio.Semaphore(COPIES_PER_CONNECTION)
        self.users = 0


class Mailboxes:
    """Runs blocking work with an IMAP session in threads of its own."""

    def __init__(
        self, settings: Settings, provider: Provider, pool: ImapPool, copies: ImapPool
    ) -> None:
        self._settings = settings
        self._provider = provider
        self._pool = pool
        self._copies = copies
        self._threads = CapacityLimiter(THREADS)
        self._attachment_threads = CapacityLimiter(ATTACHMENT_THREADS)
        self._copy_threads = CapacityLimiter(COPY_THREADS)
        self._calls = Unfinished()
        self.running: dict[str, int] = {}
        """Number of calls by connection, also of those that nobody waits for."""
        self.copying: dict[str, _Queue] = {}
        """By connection, only while it has copies to save."""
        self.rejected: set[str] = set()
        """Connections whose password was rejected for a copy. Their next call ends them."""

    def _login(self, credentials: Credentials) -> ImapSession:
        def check() -> None:
            if not self._provider.is_connected(credentials.connection_id):
                raise ConnectionEnded

        check()
        session = ImapSession.login(self._settings, credentials.mailbox, credentials.password)
        try:
            check()
        except BaseException:
            session.close()
            raise
        return session

    async def run[T](
        self,
        credentials: Credentials,
        use: Callable[[ImapSession], T],
        *,
        attachment: bool = False,
    ) -> T:
        """Call use with a session. Cancelling this cuts the session, which is not reused."""
        threads = self._attachment_threads if attachment else self._threads
        connection_id = credentials.connection_id
        if self.running.get(connection_id, 0) >= MAX_CALLS:
            raise errors.TemporaryFailure(
                "Too many requests for this mailbox are running. Try again shortly."
            )

        async def counted() -> T:
            try:
                login = lambda: self._login(credentials)  # noqa: E731
                return await self._run(credentials, use, self._pool, threads, lent, login)
            finally:
                self.running[connection_id] -= 1
                if not self.running[connection_id]:
                    del self.running[connection_id]

        lent = _Lent()
        self.running[connection_id] = self.running.get(connection_id, 0) + 1
        return await self._watched(counted(), lent)

    async def run_apart[T](
        self,
        credentials: Credentials,
        use: Callable[[ImapSession], T],
        on_login: Callable[[], None] = lambda: None,
    ) -> T:
        """Like run(), but with a new session that is closed afterwards.

        Neither the limit of calls nor other calls of the connection can get in the way.
        Only a few of these run at the same time for one connection; the others wait here,
        without a thread. on_login is called in a thread when the login begins.
        """
        connection_id = credentials.connection_id

        def login() -> ImapSession:
            on_login()
            try:
                return self._login(credentials)
            except errors.CredentialsRejected:
                self._remember_rejected(connection_id)
                raise

        async def in_turn() -> T:
            queue = self.copying.setdefault(connection_id, _Queue())
            queue.users += 1
            try:
                async with queue.places:
                    return await self._run(
                        credentials, use, self._copies, self._copy_threads, lent, login
                    )
            finally:
                queue.users -= 1
                if not queue.users:
                    del self.copying[connection_id]

        lent = _Lent()
        return await self._watched(in_turn(), lent)

    def _remember_rejected(self, connection_id: str) -> None:
        """Let the next call end the connection. Forgotten when the connection ends."""
        self.rejected.add(connection_id)
        connected = False
        try:
            connected = self._provider.is_connected(connection_id)
        finally:
            if not connected:  # it ended before, so nothing else would remove the entry
                self.rejected.discard(connection_id)

    async def _watched[T](self, work: Coroutine[Any, Any, T], lent: _Lent) -> T:
        try:
            return await self._calls.run(work)
        except asyncio.CancelledError:
            lent.abandon()
            raise

    async def _run[T](
        self,
        credentials: Credentials,
        use: Callable[[ImapSession], T],
        pool: ImapPool,
        threads: CapacityLimiter,
        lent: _Lent,
        login: Callable[[], ImapSession],
    ) -> T:
        def work() -> T:
            lent.use(None)
            with pool.session(credentials.connection_id, login) as session:
                lent.use(session)
                try:
                    return use(session)
                finally:
                    lent.use(None)

        return await to_thread.run_sync(work, limiter=threads)


# --- Calls


@dataclass(frozen=True, slots=True)
class Services:
    settings: Settings
    provider: Provider
    limits: Limits
    mailboxes: Mailboxes
    unfinished: Unfinished
    stopping: Stopping

    async def end(self, credentials: Credentials) -> tuple[Outcome, str]:
        """End a connection whose password was rejected. Return outcome and explanation.

        The provider also closes the connection's sessions.
        """
        drop = self.provider.drop_connection
        try:
            await self.unfinished.run(run_in_threadpool(drop, credentials.connection_id))
        except (sqlite3.Error, Rejected):
            return "storage_unavailable", _NOT_ENDED
        return "signed_out", SIGN_IN_AGAIN


@dataclass(slots=True)
class Known:
    """What to answer and log if a call is cut off now.

    None as long as it is certain that nothing has happened.
    """

    answer: Answer | None = None


@dataclass(frozen=True, slots=True)
class Call:
    """What a tool can use."""

    services: Services
    credentials: Credentials = field(repr=False)
    known: Known = field(default_factory=Known, repr=False)

    @property
    def settings(self) -> Settings:
        return self.services.settings

    async def mailbox[T](self, use: Callable[[ImapSession], T], *, attachment: bool = False) -> T:
        return await self.services.mailboxes.run(self.credentials, use, attachment=attachment)


@dataclass(frozen=True, slots=True, kw_only=True)
class Tool[A: Arguments]:
    name: str
    title: str
    description: str
    permission: Permission
    arguments: type[A]
    result: type[Result]
    run: Callable[[Call, A], Awaitable[Answer]]
    annotations: ToolAnnotations
    not_done: str = ""
    """What to add if it is certain that nothing happened."""


def _describe(error: Exception, tool: Tool[Any] | None) -> tuple[Outcome, str]:
    """Return outcome and text for whatever ended a call. tool is None for an unknown name."""
    not_done = tool.not_done if tool else ""
    changes = tool is not None and tool.permission is not Permission.READ
    match error:
        case ToolError():
            return error.outcome, error.text
        case errors.MailError():
            text = error.user_message
            # Everything after which a message may have been sent is no error but a result.
            if tool and tool.permission is Permission.SEND and "not sent" not in text:
                text = f"{text} {not_done}"
            return outcome_of(error), text
        case Stopped():
            return "cancelled", f"The server is being restarted. Try again. {not_done}".strip()
        case ConnectionEnded():
            return "signed_out", f"{SIGN_IN_AGAIN} {not_done}".strip()
        case sqlite3.Error():
            return "storage_unavailable", f"{_STORAGE} {not_done}".strip()
    log_internal_error(error)
    if not changes:
        return "internal_error", _INTERNAL
    return "internal_error", (
        f"{_INTERNAL} It is not known whether the action was carried out. Check the mailbox "
        "before trying again."
    )


async def call_tool(
    services: Services,
    tools: dict[str, Tool[Any]],
    name: str,
    arguments: dict[str, Any],
    access_token: str,
    mailbox: str | None,
    granted: Permission | None,
) -> CallToolResult:
    """Run a tool and log exactly one event, whatever happens."""
    started = time.monotonic()
    tool = tools.get(name)
    connection: str | None = None
    known = Known()

    async def run() -> Answer:
        nonlocal connection
        try:
            credentials = await run_in_threadpool(services.provider.credentials, access_token)
        except InvalidToken:
            raise ConnectionEnded from None
        connection = credentials.connection_id
        if connection in services.mailboxes.rejected:
            outcome, text = await services.end(credentials)
            raise ToolError(outcome, f"{text} {tool.not_done if tool else ''}".strip())
        if tool is None:
            raise ToolError("unknown_tool", "There is no tool with this name.")
        require(tool.permission, granted, services.settings.max_permission)
        parsed = results.parse_arguments(tool.arguments, arguments)
        try:
            return await tool.run(Call(services, credentials, known), parsed)
        except errors.CredentialsRejected:
            outcome, text = await services.end(credentials)
            raise ToolError(outcome, f"{text} {tool.not_done}".strip()) from None

    async def finish() -> CallToolResult:
        count = 0
        outcome: Outcome = "cancelled"
        try:
            try:
                answer = await services.stopping.guard(run())
            except Stopped:
                if known.answer is None:
                    raise
                answer = known.answer
            result = results.success(answer)
            count, outcome = answer.count, answer.outcome
            return result
        except asyncio.CancelledError:
            if known.answer:
                count, outcome = known.answer.count, known.answer.outcome
            raise
        except Exception as error:
            outcome, text = _describe(error, tool)
            return results.failure(text)
        finally:
            log_event(
                "tool_call",
                connection=connection,
                mailbox=mailbox,
                tool=tool.name if tool else None,  # an unknown name is free text
                count=count,
                outcome=outcome,
                duration_ms=round((time.monotonic() - started) * 1000),
            )

    if tool is None or tool.permission is Permission.READ:
        return await finish()
    # A change that was begun is finished and logged, even if nobody waits for it.
    return await services.unfinished.run(finish())
