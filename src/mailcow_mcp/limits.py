"""Send limit (spec 6). It is stored in the database and survives restarts.

Blocking attackers is left to netfilter, CrowdSec or a web application firewall.
"""

import math
import time
from collections.abc import Callable

from mailcow_mcp.config import Settings
from mailcow_mcp.store import Store

_HOUR = 3600


class Limited(Exception):
    """The limit is reached. retry_after is in whole seconds."""

    def __init__(self, retry_after: int) -> None:
        super().__init__(f"limit reached, retry after {retry_after} seconds")
        self.retry_after = retry_after


class Limits:
    """clock must be the clock of the store."""

    def __init__(
        self, store: Store, settings: Settings, clock: Callable[[], float] = time.time
    ) -> None:
        self._store = store
        self._send_limit = settings.send_limit_per_hour
        self._clock = clock

    def take_send(self, mailbox: str) -> None:
        """Count one message, or raise Limited. A limit of 0 means no limit."""
        if not self._send_limit:
            return
        wait = self._store.count_send(mailbox.lower(), self._send_limit, _HOUR, self._clock())
        if wait is not None:
            raise Limited(max(1, math.ceil(wait)))
