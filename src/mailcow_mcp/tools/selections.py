"""Fixed sets of messages that a later call can act on, and the limits for doing so.

Everything is kept in memory only. A selection belongs to one connection. The hourly quota and
the rule of one call at a time belong to the mailbox, so a new connection does not reset them.
"""

import secrets
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass

from mailcow_mcp.mail import errors
from mailcow_mcp.mail.ids import MessageId

TTL = 900
"""Seconds for which a selection is kept."""
MAX_PER_HOUR = 5000
"""Messages of one mailbox that may be changed through selections within an hour."""
MAX_SELECTIONS_PER_CONNECTION = 16
"""Each may hold many ids, and making one has no other limit. The oldest makes room."""
_HOUR = 3600


@dataclass(frozen=True)
class Selection:
    """Fixed when it is made: nothing is ever added to it."""

    name: str
    folder: str
    uidvalidity: int
    mids: tuple[MessageId, ...]
    made: float
    """On the clock of the store, which is time.monotonic()."""
    unread: int


def new_name() -> str:
    return secrets.token_urlsafe(6)


@dataclass
class _Running:
    connection_id: str
    count: int


class Selections:
    """Selections by connection, and what was changed through them by mailbox.

    Call sweep() regularly: nothing else removes what nobody asks for any more.
    """

    def __init__(self, clock: Callable[[], float] = time.monotonic) -> None:
        self._clock = clock
        self._lock = threading.Lock()
        self._selections: dict[str, dict[str, Selection]] = {}
        self._changed: dict[str, list[tuple[float, int]]] = {}
        """By mailbox, when and how many."""
        self._running: dict[str, _Running] = {}
        """By mailbox."""

    def put(self, connection_id: str, selection: Selection) -> None:
        with self._lock:
            selections = self._selections.setdefault(connection_id, {})
            selections[selection.name] = selection
            # Task 4: make eviction undo-aware
            while len(selections) > MAX_SELECTIONS_PER_CONNECTION:
                del selections[min(selections.values(), key=lambda kept: kept.made).name]

    def get(self, connection_id: str, name: str) -> Selection | None:
        """Return None if the connection has no such selection, or it is too old."""
        with self._lock:
            selection = self._selections.get(connection_id, {}).get(name)
        if selection is None or self._clock() - selection.made > TTL:
            return None
        return selection

    def drop(self, connection_id: str) -> None:
        """Forget the selections of a connection. A running call still releases itself."""
        with self._lock:
            self._selections.pop(connection_id, None)

    def reserve(self, connection_id: str, mailbox: str, n: int) -> None:
        """Begin a call that changes up to n messages. Call release() when it is over.

        This raises Busy if another such call of the mailbox runs, or TooMany if n more messages
        would exceed the hourly quota. Then nothing is reserved and release() must not be called.
        """
        with self._lock:
            if mailbox in self._running:
                raise errors.Busy
            now = self._clock()
            self._forget_old(mailbox, now)
            if sum(count for _, count in self._changed.get(mailbox, ())) + n > MAX_PER_HOUR:
                raise errors.TooMany
            self._running[mailbox] = _Running(connection_id, n)

    def release(self, connection_id: str, mailbox: str, changed: int | None = None) -> None:
        """End the call. changed is the number that counts towards the quota. Without it, all
        that was reserved counts, as it must if the outcome is not known."""
        with self._lock:
            running = self._running.get(mailbox)
            if running is None or running.connection_id != connection_id:
                return
            del self._running[mailbox]
            count = running.count if changed is None else changed
            if count:
                self._changed.setdefault(mailbox, []).append((self._clock(), count))

    def sweep(self, now: float) -> None:
        """Remove what has expired. now is on the clock of the store."""
        with self._lock:
            for connection_id, selections in list(self._selections.items()):
                for name, selection in list(selections.items()):
                    if now - selection.made > TTL:
                        del selections[name]
                if not selections:
                    del self._selections[connection_id]
            for mailbox in list(self._changed):
                self._forget_old(mailbox, now)

    def _forget_old(self, mailbox: str, now: float) -> None:
        kept = [entry for entry in self._changed.get(mailbox, ()) if now - entry[0] < _HOUR]
        if kept:
            self._changed[mailbox] = kept
        else:
            self._changed.pop(mailbox, None)
