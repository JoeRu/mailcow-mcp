"""Send limit (spec 6). It is stored in the database and survives restarts.

The quota of calendar changes (calendar spec 6) is kept in memory only.

Blocking attackers is left to netfilter, CrowdSec or a web application firewall.
"""

import math
import threading
import time
from collections.abc import Callable

from mailcow_mcp.config import Settings
from mailcow_mcp.store import Store

_HOUR, _DAY = 3600, 86400
CHANGES_PER_HOUR, CHANGES_PER_DAY = 30, 100


class Limited(Exception):
    """The limit is reached. retry_after is in whole seconds."""

    def __init__(self, retry_after: int) -> None:
        super().__init__(f"limit reached, retry after {retry_after} seconds")
        self.retry_after = retry_after


class Limits:
    def __init__(self, store: Store, settings: Settings) -> None:
        self._store = store
        self._send_limit = settings.send_limit_per_hour

    def take_send(self, mailbox: str) -> None:
        """Count one message, or raise Limited. A limit of 0 means no limit."""
        if not self._send_limit:
            return
        wait = self._store.count_send(mailbox.lower(), self._send_limit, _HOUR)
        if wait is not None:
            raise Limited(max(1, math.ceil(wait)))


class ChangeQuota:
    """Calendar changes by mailbox within the last hour and day. From any thread."""

    def __init__(self, clock: Callable[[], float] = time.monotonic) -> None:
        self._clock = clock
        self._lock = threading.Lock()
        self._taken: dict[str, list[float]] = {}
        """By mailbox, when, oldest first. At most as many as a day allows."""

    def check(self, mailbox: str) -> None:
        """Raise Limited if there is no room for a change now. Counts nothing."""
        with self._lock:
            self._room(mailbox.lower())

    def take(self, mailbox: str) -> float:
        """Count one change before it is sent, or raise Limited.

        Returns what give_back() takes if nothing was sent after all.
        """
        with self._lock:
            taken = self._room(mailbox.lower())
            now = self._clock()
            taken.append(now)
            return now

    def give_back(self, mailbox: str, when: float) -> None:
        with self._lock:
            taken = self._taken.get(mailbox.lower(), [])
            if when in taken:
                taken.remove(when)

    def _room(self, mailbox: str) -> list[float]:
        now = self._clock()
        taken = [each for each in self._taken.get(mailbox, ()) if now - each < _DAY]
        self._taken[mailbox] = taken
        waits = [
            taken[-most] + seconds - now
            for most, seconds in ((CHANGES_PER_HOUR, _HOUR), (CHANGES_PER_DAY, _DAY))
            if len(taken) >= most
        ]
        if waits and max(waits) > 0:
            raise Limited(math.ceil(max(waits)))
        return taken
