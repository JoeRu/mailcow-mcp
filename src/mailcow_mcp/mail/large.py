"""One large message at a time.

A message of 100 MB takes several times its size in memory while it is fetched, built and
sent. So in one process, only one request at a time may do that; others wait for a while.
"""

import asyncio
import threading
import time
from collections.abc import AsyncIterator, Iterator
from contextlib import asynccontextmanager, contextmanager
from contextvars import ContextVar

from mailcow_mcp.mail.errors import TemporaryFailure

LARGE = 10 * 1024 * 1024  # bytes
WAIT = 30.0  # seconds
_POLL = 0.05

# A plain lock, because it is taken in worker threads and in the event loop.
_lock = threading.Lock()
_held: ContextVar[bool] = ContextVar("large_message", default=False)


def _busy() -> TemporaryFailure:
    return TemporaryFailure(
        "Another large message is being processed. The message was not sent. Try again later."
    )


def _is_free_to_go(size: int | None) -> bool:
    return _held.get() or (size is not None and size <= LARGE)


@contextmanager
def exclusive_in_thread(size: int | None) -> Iterator[None]:
    """Like exclusive(), for worker threads. It blocks the thread while it waits."""
    if _is_free_to_go(size):
        yield
        return
    if not _lock.acquire(timeout=WAIT):
        raise _busy()
    token = _held.set(True)
    try:
        yield
    finally:
        _held.reset(token)
        _lock.release()


@asynccontextmanager
async def exclusive(size: int | None) -> AsyncIterator[None]:
    """Wait until no other large message is in work. None: it may become large.

    original(), build() and send() do this themselves. To keep the place from the first to
    the last of them, use it around all: inside, also in threads started with
    asyncio.to_thread() or anyio, they do not wait again.
    """
    if _is_free_to_go(size):
        yield
        return
    deadline = time.monotonic() + WAIT
    # Waiting in a thread instead could take the lock for a task that was cancelled.
    while not _lock.acquire(blocking=False):
        if time.monotonic() >= deadline:
            raise _busy()
        await asyncio.sleep(_POLL)
    token = _held.set(True)
    try:
        yield
    finally:
        _held.reset(token)
        _lock.release()
