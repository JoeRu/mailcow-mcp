"""What applies to every tool call: permission, credentials, threads, errors and the log."""

import asyncio
import sqlite3
import threading
import time
from collections.abc import AsyncIterator, Awaitable, Callable, Coroutine, Iterator
from contextlib import asynccontextmanager, contextmanager
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

from anyio import CapacityLimiter, to_thread
from mcp_types import CallToolResult, ToolAnnotations
from starlette.concurrency import run_in_threadpool

from mailcow_mcp.config import Grant, Permission, Settings
from mailcow_mcp.dav.client import CalendarSession, DavSession
from mailcow_mcp.limits import ChangeQuota, Limits
from mailcow_mcp.logging import Outcome, log_event, log_internal_error
from mailcow_mcp.mail import errors
from mailcow_mcp.mail.imap import ImapPool, ImapSession, NeedsRoom
from mailcow_mcp.mail.sieve import ScriptSession
from mailcow_mcp.mail.sieve_rules import ScriptRefused
from mailcow_mcp.memory import Memory, Room, Turns, forget
from mailcow_mcp.oauth.errors import Rejected
from mailcow_mcp.oauth.provider import Credentials, InvalidToken, Provider
from mailcow_mcp.tools import results
from mailcow_mcp.tools.results import Answer, Arguments, Result

if TYPE_CHECKING:  # its module also has a tool, which needs this one
    from mailcow_mcp.tools.selections import Selections

THREADS = 32
"""For mail. Token checks and the sign-in page use others."""
COPY_THREADS = 8
"""For saving copies of sent messages, so that nothing else can hold them up."""
COPIES_PER_CONNECTION = 2
"""How many of these threads one connection can use. Its other copies wait."""
ABORT_SECONDS = 3.0
"""How long a call may take to end after it was cancelled, before it is answered."""
SIEVE_THREADS = 8
"""For filters, so that a slow ManageSieve server cannot hold up mail."""
SIEVE_REFUSED_SECONDS = 600.0
"""How long no login to ManageSieve is tried for a connection after one was refused. Each counts
towards a ban of this server's address."""
FILTER_SECONDS = 30.0
"""How long a whole call of a filter tool may take, with all waiting."""
CONTACTS_AT_ONCE = 4
"""Calls of contact and calendar tools for the whole server: SOGo has few processes."""
CONTACT_SECONDS = 30.0
"""Like FILTER_SECONDS, for contact and calendar tools."""
ANSWER_SECONDS = 1.0
"""Kept from the time of a contact call, for returning what was found."""
MAX_CALLS = 10
"""At the same time for one mailbox, so that it cannot use up threads or memory. A call lasts
until its answer is sent."""
SESSION_SECONDS = 10.0
"""How long a call may wait for a session of its connection."""

SIGN_IN_AGAIN = (
    "This connection has ended because the mail server rejected its app password or the user "
    "ended it. The user needs to sign in again: connect this server again in the AI application."
)
_NOT_ENDED = (
    "The mail server rejected the app password of this connection, but the connection could "
    "not be ended because this server's storage failed. The administrator needs to look at it."
)
_SIEVE_REFUSED = (
    "The app password of this connection does not allow managing filters (any more). The user has "
    "to allow Sieve for an app password in mailcow and then connect this server again in the AI "
    "application, with 'Manage filters'. Without a new connection, this server tries again only "
    "after 10 minutes. Nothing was changed."
)
_DAV_REFUSED = (
    "The app password of this connection does not allow reading contacts (any more). The user "
    "has to allow DAV (CardDAV/CalDAV) for an app password in mailcow and then connect this "
    "server again in the AI application, with 'Read contacts'. Without a new connection, this "
    "server tries again only after 10 minutes."
)
_CALENDAR_REFUSED = (
    "The app password of this connection does not allow reading calendars (any more). The user "
    "has to allow DAV (CardDAV/CalDAV) for an app password in mailcow and then connect this "
    "server again in the AI application, with 'Read calendars'. Without a new connection, this "
    "server tries again only after 10 minutes."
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
    (errors.Busy, "busy"),
    (errors.Uncertain, "uncertain"),
    (errors.TooMany, "too_many_this_hour"),
    (errors.ChangeLimit, "change_limit"),
    (errors.TemporaryFailure, "temporary"),
    (errors.SharedFolder, "shared_folder_refused"),
    (errors.FolderExists, "folder_exists"),
    (errors.ScriptExists, "script_exists"),
    (ScriptRefused, "filter_refused"),
    (errors.NotWritable, "not_writable"),  # before InvalidInput, its base
    (errors.InvalidInput, "invalid_input"),
    (errors.SieveNotAllowed, "sieve_not_allowed"),
    (errors.ContactsNotAllowed, "dav_not_allowed"),
    (errors.ContactsUnavailable, "contacts_unavailable"),
    (errors.CalendarNotAllowed, "calendar_not_allowed"),
    (errors.CalendarUnavailable, "calendar_unavailable"),
    (errors.ChangedMeanwhile, "changed_meanwhile"),
    (errors.ScopeNeeded, "scope_needed"),
    (errors.SeriesHasExceptions, "series_has_exceptions"),
    (errors.HasParticipants, "has_participants"),
    (errors.UnsupportedEvent, "unsupported_event"),
    (errors.ForeignCalendar, "foreign_calendar"),
    (errors.CredentialsRejected, "signed_out"),
    (errors.StaleId, "stale_id"),
    (errors.NotFound, "not_found"),
    (errors.Conflict, "conflict"),
    (errors.WriteRejected, "rejected"),
    (errors.AddressChangeForbidden, "address_change_forbidden"),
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


def _denied(name: str, allowed: bool, setting: str) -> ToolError:
    if not allowed:
        text = (
            f"This tool needs the permission '{name}', which the administrator of this server "
            f"does not allow ({setting})."
        )
    else:
        text = (
            f"This connection does not have the permission '{name}'. To allow it, the user has "
            "to disconnect this server in the AI application, connect it again and choose "
            f"'{name}' on the sign-in page."
        )
    return ToolError("permission_denied", text)


def require(tool: "Tool[Any]", granted: Grant | None, maximum: Grant) -> Grant:
    """Return what a connection may do. Raise ToolError if that does not include a tool."""
    if granted is not None and tool.allowed(granted):
        return granted.limited(maximum)
    level = tool.permission
    if granted is None or granted.permission < level:
        raise _denied(_PERMISSIONS[level], level <= maximum.permission, "MCP_MAX_PERMISSION")
    if tool.filters and not granted.filters:
        raise _denied("Manage filters", maximum.filters, "MCP_ALLOW_FILTERS")
    if tool.calendar and (maximum.calendar == "no" or granted.calendar == "no"):
        raise _denied("Read calendars", maximum.calendar != "no", "MCP_ALLOW_CALENDAR")
    if tool.calendar_write and granted.calendar != "write":
        raise _denied(
            "Create, change and delete appointments",
            maximum.calendar == "write",
            "MCP_ALLOW_CALENDAR",
        )
    if tool.contacts and not maximum.contacts:  # then allowing to write would not help
        raise _denied("Read contacts", False, "MCP_ALLOW_CONTACTS")
    if tool.contacts_write and not granted.write:
        raise _denied("Write contacts", maximum.write, "MCP_ALLOW_CONTACT_WRITE")
    if tool.contacts_write_address and not granted.write_address:
        raise _denied(
            "Change an existing e-mail address", maximum.write_address, "MCP_ALLOW_CONTACT_WRITE"
        )
    if tool.contacts_write_delete and not granted.write_delete:
        raise _denied("Delete a contact", maximum.write_delete, "MCP_ALLOW_CONTACT_WRITE")
    raise _denied("Read contacts", maximum.contacts, "MCP_ALLOW_CONTACTS")


# --- Work that goes on without its client


def _look_at(task: asyncio.Task[Any]) -> None:
    if not task.cancelled():
        task.exception()  # else asyncio reports that nobody did


class Unfinished:
    """Keeps tasks that must not end with the request that started them."""

    def __init__(self) -> None:
        self.tasks: set[asyncio.Task[Any]] = set()

    async def run[T](
        self, work: Coroutine[Any, Any, T], give_up: Callable[[], bool] = lambda: False
    ) -> T:
        """Wait for work. If the caller is cancelled, work goes on, unless give_up says no."""
        task = asyncio.create_task(work)
        self.tasks.add(task)
        task.add_done_callback(self._done)
        try:
            return await asyncio.shield(task)
        except asyncio.CancelledError:
            if give_up():
                task.cancel()
            raise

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
        self._session: ImapSession | ScriptSession | DavSession | CalendarSession | None = None
        self._abandoned = False
        self.begun = False
        """Whether a thread works on it. Before that, the call only waits."""

    def use(
        self, session: ImapSession | ScriptSession | DavSession | CalendarSession | None
    ) -> None:
        with self._lock:
            self.begun = True
            self._session = session
            if self._abandoned:
                raise _Abandoned

    def lend[S: (ImapSession, ScriptSession, DavSession, CalendarSession), T](
        self, session: S, use: Callable[[S], T]
    ) -> T:
        """Call use with a session that abandon() can cut meanwhile."""
        self.use(session)
        try:
            return use(session)
        except BaseException as error:
            forget(error)
            raise
        finally:
            self.use(None)

    def abandon(self) -> None:
        with self._lock:
            self._abandoned = True
            if self._session:
                self._session.interrupt()


@dataclass(slots=True)
class _Refusal:
    """By ManageSieve or DAV, which do not say whether the password is wrong or only lacks
    the right."""

    when: float
    confirmed: bool = False
    """Whether IMAP has accepted the password since then."""
    checks: int = 0
    """How often IMAP was asked, with any result."""


class Mailboxes:
    """Runs blocking work with an IMAP, ManageSieve or DAV session in threads of its own."""

    def __init__(
        self,
        settings: Settings,
        provider: Provider,
        pool: ImapPool,
        copies: ImapPool,
        clock: Callable[[], float],
        selections: "Selections",
    ) -> None:
        self._settings = settings
        self._provider = provider
        self._pool = pool
        self._copies = copies
        self._clock = clock
        self._threads = CapacityLimiter(THREADS)
        self._copy_threads = CapacityLimiter(COPY_THREADS)
        self._sieve_threads = CapacityLimiter(SIEVE_THREADS)
        self._dav_threads = CapacityLimiter(CONTACTS_AT_ONCE)
        self._calls = Unfinished()
        self._sessions = Turns(pool.max_sessions)
        """By connection. Calls wait here and not in the pool, where they would need a thread."""
        self._copying = Turns(COPIES_PER_CONNECTION)
        self._sieve_turns = Turns(1)
        """By mailbox. A tool looks before it changes something, and no other call of ours may
        change it in between."""
        self._dav_turns = Turns(1)
        """By mailbox, so that one cannot occupy SOGo with several searches."""
        self._password_turns = Turns(1)
        """By connection. Dovecot delays all logins of our address after refused ones."""
        self.running: dict[str, int] = {}
        """Number of calls by mailbox, also of those that nobody waits for or whose answer is
        still being sent."""
        self.copying = self._copying.queues
        """By connection, only while it has copies to save."""
        self.rejected: set[str] = set()
        """Connections whose password was rejected for a copy. Their next call ends them."""
        self.sieve_refused: dict[str, _Refusal] = {}
        """Connections whose password ManageSieve refused."""
        self.dav_refused: dict[str, _Refusal] = {}
        """Connections whose password DAV refused."""
        self._filtering: dict[str, set[_Lent]] = {}
        """Running ManageSieve and DAV sessions by connection. The pool does the same for IMAP."""
        self._filtering_lock = threading.Lock()
        self.selections = selections
        self.changes = ChangeQuota()

    def _check_connected(self, credentials: Credentials) -> None:
        if not self._provider.is_connected(credentials.connection_id):
            raise ConnectionEnded

    def _login(self, credentials: Credentials, timeout: float | None = None) -> ImapSession:
        self._check_connected(credentials)
        session = ImapSession.login(
            self._settings, credentials.mailbox, credentials.password, timeout=timeout
        )
        try:
            self._check_connected(credentials)
        except BaseException:
            session.close()
            raise
        return session

    async def run[T](
        self,
        credentials: Credentials,
        use: Callable[[ImapSession], T],
        room: Room,
        deadline: float | None = None,
    ) -> T:
        """Call use with a session. Cancelling this cuts the session, which is not reused.

        The memory in room stays reserved until the thread is done. The deadline is one of
        time.monotonic(). After it, this raises Busy if the call only waited, or else
        TemporaryFailure.
        """

        async def in_turn() -> T:
            with room.used():
                async with self._soon(self._sessions, credentials.connection_id):
                    login = lambda: self._login(credentials)  # noqa: E731
                    return await self._run(credentials, use, self._pool, self._threads, lent, login)

        lent = _Lent()
        self._count(credentials.mailbox, room)
        return await self._watched(in_turn(), lent, deadline)

    def _count(self, mailbox: str, room: Room) -> None:
        if not room.is_counted and self.running.get(mailbox, 0) >= MAX_CALLS:
            raise errors.Busy
        room.count_in(self.running, mailbox)

    @staticmethod
    @asynccontextmanager
    async def _soon(turns: Turns, key: str) -> AsyncIterator[None]:
        """Like Turns.turn(), but raise Busy if that takes too long."""
        try:
            async with asyncio.timeout(SESSION_SECONDS):
                await turns.take(key)
        except TimeoutError:
            raise errors.Busy from None
        try:
            yield
        finally:
            turns.give(key)

    async def run_sieve[T](
        self,
        credentials: Credentials,
        use: Callable[[ScriptSession], T],
        room: Room,
        known: "Known",
        deadline: float,
    ) -> T:
        """Call use with a new ManageSieve session. use calls known.begin() before a change.

        If this is cancelled, the deadline passes or the connection ends, the session is cut and
        no change is begun any more. If one was, this raises Uncertain, or else what run() does,
        or ConnectionEnded.

        ManageSieve does not say whether a password is wrong or lacks Sieve, so IMAP is asked
        after a refusal. This raises CredentialsRejected if the password is wrong, and
        SieveNotAllowed if IMAP accepts it, for some time without another login. As long as IMAP
        gives no clear answer, this raises TemporaryFailure, and the next call asks only IMAP.
        """
        connection_id = credentials.connection_id

        def work() -> T:
            lent.use(None)
            self._check_connected(credentials)
            left = deadline - time.monotonic()
            if left <= 0:
                raise errors.TemporaryFailure
            try:
                session = ScriptSession(
                    self._settings, credentials.mailbox, credentials.password, left
                )
            except errors.SieveNotAllowed:
                self.sieve_refused[connection_id] = _Refusal(self._clock())
                self._forget_if_ended(connection_id)
                raise
            with session:
                self._check_connected(credentials)
                return lent.lend(session, use)

        async def in_turn() -> T:
            with room.used():
                async with self._soon(self._sieve_turns, credentials.mailbox):
                    refusal = self.sieve_refused.get(connection_id)
                    # Not if the clock was set back, which could make this last for long.
                    if refusal and 0 <= self._clock() - refusal.when < SIEVE_REFUSED_SECONDS:
                        raise errors.SieveNotAllowed
                    return await to_thread.run_sync(work, limiter=self._sieve_threads)

        lent = _Lent()
        self._count(credentials.mailbox, room)
        with self._filtered(connection_id, lent):
            try:
                return await self._watched(in_turn(), lent, deadline, known)
            except _Abandoned:  # by end(), because in all other cases nobody waits any more
                if known.give_up():
                    raise ConnectionEnded from None
                raise errors.Uncertain from None
            except errors.SieveNotAllowed:
                pass
        refusal = self.sieve_refused.get(connection_id)  # None if the connection has ended
        if refusal and not refusal.confirmed:
            await self._look_at_password(credentials, refusal, room, deadline)
        raise errors.SieveNotAllowed(_SIEVE_REFUSED)

    async def run_dav[S: (DavSession, CalendarSession), T](
        self,
        credentials: Credentials,
        session_type: type[S],
        use: Callable[[S], T],
        room: Room,
        known: "Known",
        deadline: float,
    ) -> T:
        """Call use with a new session of session_type, for contacts or calendars, whose own
        deadline is ANSWER_SECONDS earlier.
        use calls known.begin() before a change.

        If this is cancelled, the deadline passes or the connection ends, the session is cut and
        no change is begun any more. If one was, this raises Uncertain, or else what run() does,
        or ConnectionEnded.

        Like run_sieve(), it asks IMAP after DAV has refused the password, and raises
        ContactsNotAllowed, or CalendarNotAllowed for calendars, if IMAP accepts it, for some
        time without another login.
        """
        not_allowed, explanation = (
            (errors.CalendarNotAllowed, _CALENDAR_REFUSED)
            if session_type is CalendarSession
            else (errors.ContactsNotAllowed, _DAV_REFUSED)
        )
        connection_id = credentials.connection_id
        lent = _Lent()

        def work() -> T:
            lent.use(None)
            self._check_connected(credentials)
            left = deadline - ANSWER_SECONDS - time.monotonic()
            if left <= 0:
                raise errors.TemporaryFailure
            try:
                with session_type(
                    self._settings, credentials.mailbox, credentials.password, left
                ) as session:
                    self._check_connected(credentials)
                    return lent.lend(session, use)
            except not_allowed:  # not known before the first request
                self.dav_refused[connection_id] = _Refusal(self._clock())
                self._forget_if_ended(connection_id)
                raise

        async def in_turn() -> T:
            with room.used():
                async with self._soon(self._dav_turns, credentials.mailbox):
                    refusal = self.dav_refused.get(connection_id)
                    if refusal and 0 <= self._clock() - refusal.when < SIEVE_REFUSED_SECONDS:
                        raise not_allowed
                    return await to_thread.run_sync(work, limiter=self._dav_threads)

        self._count(credentials.mailbox, room)
        with self._filtered(connection_id, lent):
            try:
                return await self._watched(in_turn(), lent, deadline, known)
            except _Abandoned:  # by end(), because in all other cases nobody waits any more
                if known.give_up():
                    raise ConnectionEnded from None
                raise errors.Uncertain from None
            except not_allowed:
                pass
        refusal = self.dav_refused.get(connection_id)  # None if the connection has ended
        if refusal and not refusal.confirmed:
            await self._look_at_password(credentials, refusal, room, deadline)
        raise not_allowed(explanation)

    @contextmanager
    def _filtered(self, connection_id: str, lent: _Lent) -> Iterator[None]:
        """Let end() find a call while it runs."""
        with self._filtering_lock:
            self._filtering.setdefault(connection_id, set()).add(lent)
        try:
            yield
        finally:
            with self._filtering_lock:
                running = self._filtering[connection_id]
                running.remove(lent)
                if not running:
                    del self._filtering[connection_id]

    async def _look_at_password(
        self, credentials: Credentials, refusal: _Refusal, room: Room, deadline: float
    ) -> None:
        """Return if IMAP accepts the password. Raise CredentialsRejected if it refuses it.

        Only one call of a connection asks. Those that wait meanwhile get the same result.
        """
        connection_id = credentials.connection_id
        checks = refusal.checks
        try:
            async with (
                asyncio.timeout(deadline - time.monotonic()),
                self._password_turns.turn(connection_id),
            ):
                if refusal.confirmed:
                    return
                if connection_id in self.rejected:
                    raise errors.CredentialsRejected
                if refusal.checks > checks:
                    raise errors.TemporaryFailure
                try:
                    # A new session: one from the pool may be older than the end of the password.
                    await self.run_apart(credentials, lambda _: None, room, deadline=deadline)
                    refusal.confirmed = True
                finally:
                    refusal.checks += 1
        except TimeoutError:
            raise errors.TemporaryFailure from None

    async def run_apart[T](
        self,
        credentials: Credentials,
        use: Callable[[ImapSession], T],
        room: Room,
        on_login: Callable[[], None] = lambda: None,
        deadline: float | None = None,
    ) -> T:
        """Like run(), but with a new session that is closed afterwards.

        Neither the limit of calls nor other calls of the connection can get in the way.
        Only a few of these run at the same time for one connection; the others wait here,
        without a thread. on_login is called in a thread when the login begins. With a deadline,
        the login may take until then: Dovecot delays its answer to a wrong password, after
        several of them for longer than a login usually may take.
        """
        connection_id = credentials.connection_id

        def login() -> ImapSession:
            on_login()
            left = None if deadline is None else deadline - time.monotonic()
            if left is not None and left <= 0:
                raise errors.TemporaryFailure
            try:
                return self._login(credentials, left)
            except errors.CredentialsRejected:
                self._remember_rejected(connection_id)
                raise

        async def in_turn() -> T:
            with room.used():
                async with self._copying.turn(connection_id):
                    return await self._run(
                        credentials, use, self._copies, self._copy_threads, lent, login
                    )

        lent = _Lent()
        return await self._watched(in_turn(), lent)

    def _remember_rejected(self, connection_id: str) -> None:
        """Let the next call end the connection. Forgotten when the connection ends."""
        self.rejected.add(connection_id)
        self._forget_if_ended(connection_id)

    def forget(self, connection_id: str) -> None:
        """Remove what is remembered about a connection that has ended."""
        self.rejected.discard(connection_id)
        self.sieve_refused.pop(connection_id, None)
        self.dav_refused.pop(connection_id, None)
        self.selections.drop(connection_id)

    def end(self, connection_id: str) -> None:
        """Forget a connection that has ended, and cut its filter and contact calls. From any
        thread."""
        self.forget(connection_id)
        with self._filtering_lock:
            running = list(self._filtering.get(connection_id, ()))
        for lent in running:
            lent.abandon()

    def _forget_if_ended(self, connection_id: str) -> None:
        connected = False
        try:
            connected = self._provider.is_connected(connection_id)
        finally:
            if not connected:  # it ended before, so nothing else would remove the entry
                self.forget(connection_id)

    async def _watched[T](
        self,
        work: Coroutine[Any, Any, T],
        lent: _Lent,
        deadline: float | None = None,
        known: "Known | None" = None,
    ) -> T:
        try:
            async with asyncio.timeout(None if deadline is None else deadline - time.monotonic()):
                try:
                    return await self._calls.run(work)
                except asyncio.CancelledError:
                    lent.abandon()
                    raise
        except TimeoutError:
            if known and not known.give_up():
                raise errors.Uncertain from None
            raise (errors.TemporaryFailure if lent.begun else errors.Busy) from None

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
                return lent.lend(session, use)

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
    memory: Memory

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
    """What to answer and log if a call is cut off now."""

    answer: Answer | None = None
    """None as long as it is certain that nothing has happened."""
    _given_up: bool = False
    _lock: threading.Lock = field(default_factory=threading.Lock, repr=False)

    def begin(self, answer: Answer) -> None:
        """Set the answer in a thread, right before a change is sent.

        Raises if the call was given up. Whichever comes first, begin() or give_up(), decides.
        """
        with self._lock:
            if self._given_up:
                raise _Abandoned
            self.answer = answer

    def give_up(self) -> bool:
        """Return whether nothing has happened. Then begin() lets nothing happen any more."""
        with self._lock:
            self._given_up = self._given_up or self.answer is None
            return self._given_up


@dataclass(frozen=True, slots=True)
class Call:
    """What a tool can use."""

    services: Services
    credentials: Credentials = field(repr=False)
    room: Room = field(repr=False)
    grant: Grant
    """What the connection may do now, limited by the administrator's maximum."""
    known: Known = field(default_factory=Known, repr=False)
    deadline: float | None = None
    """Of time.monotonic(). Only filter, contact and calendar tools have one."""

    @property
    def settings(self) -> Settings:
        return self.services.settings

    async def mailbox[T](self, use: Callable[[ImapSession], T]) -> T:
        return await self.services.mailboxes.run(self.credentials, use, self.room, self.deadline)

    async def sieve[T](self, use: Callable[[ScriptSession], T]) -> T:
        """Call use with a new ManageSieve session."""
        assert self.deadline is not None
        return await self.services.mailboxes.run_sieve(
            self.credentials, use, self.room, self.known, self.deadline
        )

    async def contacts[T](self, use: Callable[[DavSession], T]) -> T:
        """Call use with a new DAV session."""
        assert self.deadline is not None
        return await self.services.mailboxes.run_dav(
            self.credentials, DavSession, use, self.room, self.known, self.deadline
        )

    async def calendar[T](self, use: Callable[[CalendarSession], T]) -> T:
        """Call use with a new CalDAV session."""
        assert self.deadline is not None
        return await self.services.mailboxes.run_dav(
            self.credentials, CalendarSession, use, self.room, self.known, self.deadline
        )

    def begin(self, answer: Answer) -> None:
        """To be called in a thread right before a change of a filter, contact or event is sent.

        answer is for the case that its result remains unknown. Raises if the access has ended
        or the call was given up. Then nothing may be sent.
        """
        if not self.services.provider.is_connected(self.credentials.connection_id):
            raise ConnectionEnded
        self.known.begin(answer)

    async def roomy[T](self, use: Callable[[ImapSession, int], T]) -> T:
        """Like mailbox(), for what may take much memory. use also gets the number of bytes.

        It raises NeedsRoom if they are not enough, and is called again when there are more.
        Until then, no session or thread is occupied. Some see only in the content that they
        need more, or a message is replaced meanwhile, so it can happen more than once.
        """
        for _ in range(3):
            try:
                return await self.mailbox(lambda session: use(session, self.room.size))
            except NeedsRoom as error:
                needed = error.size
            await self.room.enough(needed, self.credentials.mailbox)
        raise errors.Busy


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
    filters: bool = False
    """Whether it needs the permission for filters, too."""
    contacts: bool = False
    """Whether it needs the permission for contacts, too."""
    contacts_write: bool = False
    """Whether it needs the permission to write contacts, too."""
    contacts_write_address: bool = False
    """Whether it needs the permission to change an existing e-mail address, too."""
    contacts_write_delete: bool = False
    """Whether it needs the permission to delete a contact, too."""
    calendar: bool = False
    """Whether it needs the permission to read calendars, too."""
    calendar_write: bool = False
    """Whether it needs the permission to write calendars, too."""
    selects: bool = False
    """Whether it makes selections, which the administrator can switch off."""
    changes: bool = False
    """Whether it changes something. Always so for writing contacts or calendars, and above
    READ unless the annotations say that it only reads."""

    def __post_init__(self) -> None:
        nested = self.contacts_write_address or self.contacts_write_delete
        assert self.contacts_write or not nested
        assert self.contacts or not self.contacts_write
        assert self.calendar or not self.calendar_write
        writes = self.contacts_write or self.calendar_write
        above_read = self.permission is not Permission.READ
        if (above_read and not self.annotations.read_only_hint) or writes:
            object.__setattr__(self, "changes", True)

    def allowed(self, grant: Grant) -> bool:
        filters = grant.filters or not self.filters
        contacts = grant.contacts or not self.contacts
        write = grant.write or not self.contacts_write
        write_address = grant.write_address or not self.contacts_write_address
        write_delete = grant.write_delete or not self.contacts_write_delete
        return (
            self.permission <= grant.permission
            and filters
            and contacts
            and (grant.calendar != "no" or not self.calendar)
            and (grant.calendar == "write" or not self.calendar_write)
            and write
            and write_address
            and write_delete
        )


def _describe(error: Exception, tool: Tool[Any] | None, begun: bool = True) -> tuple[Outcome, str]:
    """Return outcome and text for whatever ended a call. tool is None for an unknown name.

    begun: whether a filter tool has begun its change. Other tools do not tell.
    """
    not_done = tool.not_done if tool else ""
    changes = tool is not None and tool.changes
    match error:
        case ToolError():
            return error.outcome, error.text
        case errors.MailError():
            text = error.user_message
            # Everything after which a message may have been sent is no error but a result.
            if tool and tool.permission is Permission.SEND and "not sent" not in text:
                text = f"{text} {not_done}"
            # The same applies to changes of filters.
            if tool and tool.filters and not_done not in text:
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
        return "internal_error", f"{_INTERNAL} {not_done}".strip()
    if tool and tool.filters and not begun:
        return "internal_error", f"{_INTERNAL} {not_done}"
    return "internal_error", (
        f"{_INTERNAL} It is not known whether the action was carried out. Check the mailbox "
        "before trying again."
    )


def _recipients(answer: Answer) -> int | None:
    return answer.result.recipients if isinstance(answer.result, results.Sent) else None


async def call_tool(
    services: Services,
    tools: dict[str, Tool[Any]],
    name: str,
    arguments: dict[str, Any],
    access_token: str,
    mailbox: str | None,
    granted: Grant | None,
    room: Room,
) -> CallToolResult:
    """Run a tool and log exactly one event, whatever happens. room is the request's."""
    started = time.monotonic()
    tool = tools.get(name)
    connection: str | None = None
    known = Known()
    deadline = None
    if tool and (tool.filters or tool.contacts or tool.calendar):
        deadline = started + (FILTER_SECONDS if tool.filters else CONTACT_SECONDS)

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
        grant = require(tool, granted, services.settings.max_grant)
        parsed = results.parse_arguments(tool.arguments, arguments)
        try:
            return await tool.run(Call(services, credentials, room, grant, known, deadline), parsed)
        except errors.CredentialsRejected:
            outcome, text = await services.end(credentials)
            raise ToolError(outcome, f"{text} {tool.not_done}".strip()) from None
        except (
            errors.TemporaryFailure,
            errors.SieveNotAllowed,
            errors.ContactsNotAllowed,
            errors.CalendarNotAllowed,
        ):
            # The end of the connection cuts its sessions, which looks like a failure.
            is_connected = services.provider.is_connected
            cut = tool.filters or tool.contacts or tool.calendar
            if cut and not await run_in_threadpool(is_connected, connection):
                raise ConnectionEnded from None
            raise

    async def finish() -> CallToolResult:
        count = size = 0
        recipients: int | None = None
        outcome: Outcome = "cancelled"
        try:
            try:
                answer = await services.stopping.guard(run())
            except Stopped:
                if known.give_up() or known.answer is None:
                    raise
                answer = known.answer
            result = results.success(answer)
            count, outcome, recipients = answer.count, answer.outcome, _recipients(answer)
            size = results.size_of(result) if answer.size is None else answer.size
            return result
        except asyncio.CancelledError as error:
            forget(error)
            if known.answer:
                answer = known.answer
                count, outcome, recipients = answer.count, answer.outcome, _recipients(answer)
                size = answer.size or 0
            raise
        except Exception as error:
            outcome, text = _describe(error, tool, known.answer is not None)
            forget(error)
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
                size=size,
                **({} if recipients is None else {"recipient_count": recipients}),
            )

    if tool is None or not tool.changes:
        return await finish()

    # A change that was begun is finished and logged, even if nobody waits for it. A change of a
    # filter is not begun any more then: nobody would get the text that it replaces or deletes.
    async def finish_with_memory() -> CallToolResult:
        with room.used():
            return await finish()

    give_up = known.give_up if tool.filters else lambda: False
    return await services.unfinished.run(finish_with_memory(), give_up)
