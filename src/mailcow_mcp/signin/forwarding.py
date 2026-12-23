"""Watches whether Dovecot accepts the client addresses that we forward (spec 3.5)."""

from mailcow_mcp.config import Settings
from mailcow_mcp.logging import log_event
from mailcow_mcp.mail.sieve import probe_forwarding


class Forwarding:
    """Call refresh() at startup and every 5 minutes."""

    def __init__(self, settings: Settings) -> None:
        self._settings = settings
        self.accepted = False
        """The result of the last check. False if it could not be done."""

    async def refresh(self) -> None:
        """Check again and log if addresses are not accepted. Never raises."""
        try:
            self.accepted = await probe_forwarding(self._settings)
            reason = "not_trusted"
        except Exception:  # whatever it is, the server must go on
            self.accepted = False
            reason = "check_failed"
        if not self.accepted:
            log_event("forwarding_inactive", reason=reason)
