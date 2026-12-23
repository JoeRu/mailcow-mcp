"""Lets submissions of one sign-in that overlap share one check.

People click twice, and browsers then drop the answer to the first click. Without this, the
second click would find the sign-in used up. Everything is kept in memory only.
"""

import asyncio
import hmac
import json
import secrets
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass, field

from mailcow_mcp.oauth.provider import PendingView
from mailcow_mcp.signin.method import FailureReason

SHARED_SECONDS = 30
MAX_ATTEMPTS = 1000

# The other failures may be gone at once, or they ended the sign-in.
_LASTING: frozenset[FailureReason] = frozenset(
    {
        "bad_credentials",
        "smtp_not_allowed",
        "main_password",
        "invalid_address",
        "invalid_password",
    }
)


@dataclass(frozen=True, slots=True)
class Outcome:
    """The result of a check: either url or failure is set."""

    url: str | None = field(default=None, repr=False)
    """Where the browser goes after a successful sign-in. Contains the code."""
    failure: FailureReason | None = None


@dataclass(slots=True)
class _Attempt:
    browser: bytes
    values: bytes
    view: PendingView
    running: asyncio.Task[Outcome] | None = None
    outcome: Outcome | None = None
    finished_at: float = 0.0


class Attempts:
    """The latest check of each sign-in. Used by one event loop."""

    def __init__(self, clock: Callable[[], float]) -> None:
        self._clock = clock
        self._key = secrets.token_bytes(32)
        self._attempts: dict[str, _Attempt] = {}

    def _digest(self, *values: str) -> bytes:
        """Return a keyed hash, from which nobody can guess a password later."""
        return hmac.digest(self._key, json.dumps(values).encode(), "sha256")

    def _get(self, pending_id: str) -> _Attempt | None:
        attempt = self._attempts.get(pending_id)
        if (
            attempt
            and attempt.running is None
            and self._clock() - attempt.finished_at > SHARED_SECONDS
        ):
            del self._attempts[pending_id]
            return None
        return attempt

    def _make_room(self) -> bool:
        """Drop old results. Return whether another check may start."""
        for pending_id in list(self._attempts):
            self._get(pending_id)
        finished = [key for key, each in self._attempts.items() if each.running is None]
        surplus = len(self._attempts) - MAX_ATTEMPTS + 1
        for pending_id in finished[: max(0, surplus)]:
            del self._attempts[pending_id]
        return len(self._attempts) < MAX_ATTEMPTS

    def view(self, pending_id: str, secret: str | None) -> PendingView | None:
        """Return a sign-in that a check is using up or has just used up.

        The provider does not know it any more. None for other browsers.
        """
        attempt = self._get(pending_id)
        if attempt is None or secret is None:
            return None
        if not hmac.compare_digest(attempt.browser, self._digest(secret)):
            return None
        used_up = attempt.outcome is None or attempt.outcome.url is not None
        return attempt.view if used_up else None

    async def run(
        self,
        pending_id: str,
        secret: str,
        view: PendingView,
        values: Sequence[str],
        check: Callable[[], Awaitable[Outcome]],
    ) -> Outcome | None:
        """Return the result of check, or of an earlier one with the same values.

        The caller must have checked that secret and view belong to the sign-in. check must
        not raise. While a check with other values runs, this waits for it; its success
        counts for everybody. Returns None if too many checks are running.
        """
        digest = self._digest(secret, *values)
        while attempt := self._get(pending_id):
            same = hmac.compare_digest(attempt.values, digest)
            if attempt.running is not None:
                # Shielded: the client of one request may go away without the others.
                outcome = await asyncio.shield(attempt.running)
                if same or outcome.url is not None:
                    return outcome
                continue
            outcome = attempt.outcome or Outcome(failure="internal_error")
            if outcome.url is not None:
                return outcome if same else Outcome(failure="signin_expired")
            if same and outcome.failure in _LASTING:
                return outcome
            break

        self._attempts.pop(pending_id, None)  # so that the new one counts as the newest
        if not self._make_room():
            return None
        attempt = _Attempt(self._digest(secret), digest, view)

        async def run() -> Outcome:
            try:
                attempt.outcome = await check()
                return attempt.outcome
            finally:
                attempt.finished_at = self._clock()
                attempt.running = None  # it refers to the password

        # The entry keeps the task alive if nobody waits any more.
        attempt.running = asyncio.create_task(run())
        self._attempts[pending_id] = attempt
        return await asyncio.shield(attempt.running)
