"""One budget of memory for everything that takes much of it (spec 3.2).

A request reserves what it may need before it fetches anything, and gives it back when its
answer has been sent or its client is gone. The sizes come from measurements; what they do not
cover has to fit between TOTAL and the container's limit, together with the process itself.
"""

import asyncio
import traceback
from collections import deque
from collections.abc import AsyncIterator, Iterator
from contextlib import asynccontextmanager, contextmanager
from typing import Literal

from mailcow_mcp.mail.errors import Busy, TooLarge

MIB = 1024 * 1024
ORDINARY = 5 * MIB // 2
"""Every request has at least this: its body, a page of results and the answer."""
SMALL_SHARE = 88 * MIB
"""Kept for small amounts, so that the THREADS of tools/access.py always have an ordinary one."""
LARGEST = 216 * MIB
"""The most that one request can have: forwarding 50 MB."""
TOTAL = SMALL_SHARE + LARGEST
LARGE = 64 * MIB
"""From here on, an amount counts as large."""
HEAVY = 8 * MIB
"""From here on, a request needs one of the few places of its mailbox."""
HEAVY_PER_MAILBOX = 2
WAIT = 30.0  # seconds

ROOM = "mailcow_mcp.room"
"""Key of a request's Room in its ASGI scope."""

_BUSY = "The server is processing other large messages. Try again in a minute."


def forget(error: BaseException) -> None:
    """Free what the functions that raised an error had in memory.

    Its traceback refers to all their variables, such as a file of many megabytes, and is part
    of a reference cycle. Python would free that only some time later.
    """
    waiting: list[BaseException | None] = [error]
    known: set[int] = set()
    while waiting:
        found = waiting.pop()
        if found is None or id(found) in known:
            continue
        known.add(id(found))
        traceback.clear_frames(found.__traceback__)  # leaves out functions that still run
        waiting += [found.__cause__, found.__context__]
        if isinstance(found, BaseExceptionGroup):
            waiting += found.exceptions


class Turns:
    """Lets a few at a time go on for each key. The others wait in order, without a thread."""

    class _Queue:
        def __init__(self, places: int) -> None:
            self.places = asyncio.Semaphore(places)
            self.users = 0

    def __init__(self, places: int) -> None:
        self._places = places
        self.queues: dict[str, Turns._Queue] = {}
        """Only while somebody uses them."""

    def _done(self, key: str) -> None:
        queue = self.queues[key]
        queue.users -= 1
        if not queue.users:
            del self.queues[key]

    async def take(self, key: str) -> None:
        queue = self.queues.setdefault(key, self._Queue(self._places))
        queue.users += 1
        try:
            await queue.places.acquire()
        except BaseException:
            self._done(key)
            raise

    def give(self, key: str) -> None:
        self.queues[key].places.release()
        self._done(key)

    @asynccontextmanager
    async def turn(self, key: str) -> AsyncIterator[None]:
        await self.take(key)
        try:
            yield
        finally:
            self.give(key)


type _Kind = Literal["large", "medium", "ordinary"]


class Budget:
    """Hands out amounts of memory. Used by one event loop.

    Large, medium and ordinary amounts wait in queues of their own, each in order. The last
    two count as small. While a large one waits, small ones get no more than SMALL_SHARE, so
    it has its turn as soon as those before it are done. And large ones never get the small
    ones' share.
    """

    def __init__(self) -> None:
        self.small = 0
        self.large = 0
        self._waiting: dict[_Kind, deque[tuple[int, asyncio.Future[None]]]] = {
            "large": deque(),
            "medium": deque(),
            "ordinary": deque(),
        }

    @property
    def waiting(self) -> int:
        return sum(map(len, self._waiting.values()))

    def _fits(self, size: int, large: bool) -> bool:
        fits = self.small + self.large + size <= TOTAL
        if large:
            return fits and self.large + size <= LARGEST
        return self.small + size <= SMALL_SHARE or (fits and not self._waiting["large"])

    def count(self, size: int, large: bool) -> None:
        """Add an amount, or take it away if it is negative."""
        if large:
            self.large += size
        else:
            self.small += size
        for kind, queue in self._waiting.items():
            is_large = kind == "large"
            while queue and (queue[0][1].cancelled() or self._fits(queue[0][0], is_large)):
                amount, turn = queue.popleft()
                if turn.cancelled():
                    continue
                if is_large:
                    self.large += amount
                else:
                    self.small += amount
                turn.set_result(None)

    async def take(self, size: int, large: bool) -> None:
        """Wait for an amount. The caller must not hold another one, or two could block."""
        if size > (LARGEST if large else SMALL_SHARE):
            raise TooLarge("This is too large to be processed by this server.")
        kind: _Kind = "large" if large else "medium" if size > ORDINARY else "ordinary"
        queue = self._waiting[kind]
        if not queue and self._fits(size, large):
            self.count(size, large)
            return
        turn = asyncio.get_running_loop().create_future()
        entry = (size, turn)
        queue.append(entry)
        try:
            await turn
        except asyncio.CancelledError:
            if turn.cancelled():
                if entry in queue:
                    queue.remove(entry)
                self.count(0, large)  # the next one may be smaller
            else:  # it was given at the same moment
                self.count(-size, large)
            raise


class Room:
    """The memory of one request. It is given back once, when nobody uses it any more."""

    def __init__(self, budget: Budget, heavy: Turns, arrived: float) -> None:
        self.arrived = arrived
        """When the request came, by the clock of the event loop."""
        self._budget = budget
        self._heavy = heavy
        self._large = False
        self._mailbox: str | None = None
        self._users = 1
        self._later: int | None = None
        self._counted: tuple[dict[str, int], str] | None = None
        self.size = 0

    def _set(self, size: int) -> None:
        change, self.size = size - self.size, size
        self._budget.count(change, self._large)

    def _give_back(self) -> None:
        self._set(0)
        if self._mailbox is not None:
            mailbox, self._mailbox = self._mailbox, None
            self._heavy.give(mailbox)

    async def enough(self, size: int, mailbox: str = "") -> None:
        """Have at least size. Raises Busy if that is not possible soon, TooLarge if never.

        What the request has is given back first: nobody waits for more while holding some.
        """
        if size <= self.size:
            return
        self._give_back()
        large = size >= LARGE
        try:
            async with asyncio.timeout(WAIT):
                if size >= HEAVY:
                    await self._heavy.take(mailbox)
                    self._mailbox = mailbox
                await self._budget.take(size, large)
        except TimeoutError:
            self._give_back()
            raise Busy(_BUSY) from None
        except BaseException:
            self._give_back()
            raise
        self._large, self.size = large, size

    def now(self, size: int) -> None:
        """Correct the amount to what the request really uses from now on.

        This waits until nobody else uses the memory, such as a copy that is being saved.
        """
        self._later = size
        self._correct()

    def _correct(self) -> None:
        if self._users == 1 and self._later is not None:
            self._set(self._later)

    def count_in(self, numbers: dict[str, int], key: str) -> None:
        """Add one to a number until nobody uses the memory any more. Only once."""
        if self._counted is None:
            self._counted = numbers, key
            numbers[key] = numbers.get(key, 0) + 1

    @property
    def is_counted(self) -> bool:
        return self._counted is not None

    @contextmanager
    def used(self) -> Iterator[None]:
        """Keep the memory during this, also if the request itself ends meanwhile."""
        self._users += 1
        try:
            yield
        finally:
            self._release()

    def leave(self) -> None:
        """The request itself has ended. What still uses the memory needs all of it."""
        self._later = None
        self._release()

    def _release(self) -> None:
        self._users -= 1
        self._correct()
        if self._users:
            return
        self._give_back()
        if self._counted:
            numbers, key = self._counted
            numbers[key] -= 1
            if not numbers[key]:
                del numbers[key]


class Memory:
    """The budget and places of the process."""

    def __init__(self) -> None:
        self.budget = Budget()
        self.heavy = Turns(HEAVY_PER_MAILBOX)

    def room(self, arrived: float | None = None) -> Room:
        """Return an empty room. arrived is now unless given."""
        now = asyncio.get_running_loop().time()
        return Room(self.budget, self.heavy, now if arrived is None else arrived)
