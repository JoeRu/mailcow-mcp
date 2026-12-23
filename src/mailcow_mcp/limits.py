"""Rate limits (spec 6). They are stored in the database and survive restarts."""

import ipaddress
import math
import secrets
import time
from collections.abc import Callable
from dataclasses import dataclass

from mailcow_mcp.config import Settings
from mailcow_mcp.store import Store, Window

_MINUTE = 60
_HOUR = 3600

_MAX_DCR_CLIENTS = 500


class Limited(Exception):
    """A limit is reached. retry_after is in whole seconds."""

    def __init__(self, retry_after: int) -> None:
        super().__init__(f"limit reached, retry after {retry_after} seconds")
        self.retry_after = retry_after


@dataclass(frozen=True, slots=True)
class Reservation:
    """A sign-in attempt that counts as failed until it is released."""

    id: str


def _ip_subject(ip: str) -> str:
    """Return the address, or for IPv6 its /64. Raises ValueError if ip is invalid."""
    address = ipaddress.ip_address(ip)
    if isinstance(address, ipaddress.IPv6Address):
        if address.ipv4_mapped is None:
            return str(ipaddress.IPv6Network((int(address), 64), strict=False))
        address = address.ipv4_mapped
    return str(address)


class Limits:
    """clock must be the clock of the store."""

    def __init__(
        self, store: Store, settings: Settings, clock: Callable[[], float] = time.time
    ) -> None:
        self._store = store
        self._send_limit = settings.send_limit_per_hour
        self._clock = clock

    def _count(self, *windows: Window) -> str:
        group = secrets.token_hex(16)
        wait = self._store.count_attempt(group, windows, self._clock())
        if wait is not None:
            raise Limited(max(1, math.ceil(wait)))
        return group

    def reserve_signin(self, ip: str, mailbox: str, forwarding: bool) -> Reservation:
        """Count a sign-in attempt as failed before the password is checked, or raise Limited.

        Counting first stops parallel guessing beyond the limit. Release the reservation
        unless the outcome is bad_credentials.
        """
        # With forwarding, mailcow's netfilter sees the address and should ban it first.
        # Attempts share one scope, so earlier ones count when forwarding changes.
        windows = [
            Window("signin-ip", _ip_subject(ip), 30 if forwarding else 5, 15 * _MINUTE),
            Window("signin-mailbox", mailbox.lower(), 10, _HOUR),
        ]
        if not forwarding:
            windows.append(Window("signin-total", "", 5, 10 * _MINUTE, pause=True))
        return Reservation(self._count(*windows))

    def release(self, reservation: Reservation) -> None:
        """Remove a reserved attempt again. Safe to repeat."""
        self._store.remove_attempt(reservation.id)

    def take_send(self, mailbox: str) -> None:
        """Count one sent message, or raise Limited."""
        if self._send_limit:
            self._count(Window("send", mailbox.lower(), self._send_limit, _HOUR))

    def take_registration(self, ip: str) -> None:
        """Count one client registration, or raise Limited.

        Registrations running at the same time can exceed the total by their number,
        because the client is stored only after this call.
        """
        window = Window("registration", _ip_subject(ip), 10, _HOUR)
        if self._store.count_dcr_clients() >= _MAX_DCR_CLIENTS:
            raise Limited(_HOUR)
        self._count(window)
