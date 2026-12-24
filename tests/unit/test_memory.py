"""The memory budget."""

import asyncio
from collections.abc import Awaitable, Callable

import pytest

from mailcow_mcp import config, memory
from mailcow_mcp.mail import imap
from mailcow_mcp.mail.errors import Busy, TooLarge
from mailcow_mcp.memory import LARGEST, MIB, ORDINARY, SMALL_SHARE, TOTAL, Memory, Room
from mailcow_mcp.tools import access


def scenario(run: Callable[[Memory], Awaitable[None]]) -> None:
    async def with_check() -> None:
        shared = Memory()
        await run(shared)
        assert shared.budget.small == shared.budget.large == shared.budget.waiting == 0
        assert shared.heavy.queues == {}

    asyncio.run(with_check())


async def settle() -> None:
    """Let all tasks run until they wait."""
    for _ in range(10):
        await asyncio.sleep(0)


def begin(shared: Memory, size: int, mailbox: str) -> tuple[Room, asyncio.Task[None]]:
    room = shared.room()
    return room, asyncio.create_task(room.enough(size, mailbox))


def test_large_one_waits_for_a_large_one_but_small_ones_go_on() -> None:
    async def run(shared: Memory) -> None:
        first, _ = begin(shared, LARGEST, "a")
        second, waiting = begin(shared, LARGEST, "b")
        await settle()
        assert first.size == LARGEST and not waiting.done()
        rooms = [begin(shared, ORDINARY, "")[0] for _ in range(SMALL_SHARE // ORDINARY + 1)]
        await settle()
        assert [room.size for room in rooms] == [ORDINARY] * (len(rooms) - 1) + [0]
        assert 0 <= TOTAL - shared.budget.small - shared.budget.large < ORDINARY
        first.leave()
        await waiting
        assert second.size == LARGEST
        for room in (*rooms, second):
            room.leave()
            await settle()

    scenario(run)


def test_stream_of_small_ones_does_not_starve_a_large_one() -> None:
    async def run(shared: Memory) -> None:
        size = 60 * MIB
        old = [begin(shared, size, str(n))[0] for n in range(TOTAL // size)]
        await settle()
        assert all(room.size for room in old)
        large, waiting = begin(shared, LARGEST, "large")
        await settle()
        for n in range(20):  # somebody new comes for everybody who leaves
            old.append(begin(shared, size, f"new {n}")[0])
            old.pop(0).leave()
            await settle()
            if waiting.done():
                break
        assert large.size == LARGEST
        assert any(room.size for room in old)  # and the small ones were not starved either
        for room in (large, *old):
            room.leave()
            await settle()

    scenario(run)


def test_nobody_waits_while_holding_some() -> None:
    """Otherwise these two would wait for each other."""

    async def run(shared: Memory) -> None:
        rooms = [shared.room() for _ in range(2)]
        for room in rooms:
            await room.enough(LARGEST // 2, "a")
        tasks = [asyncio.create_task(room.enough(LARGEST, "a")) for room in rooms]
        await settle()
        assert [task.done() for task in tasks] == [True, False]
        rooms[0].leave()
        await tasks[1]
        rooms[1].leave()

    scenario(run)


def test_what_never_fits_is_refused_at_once() -> None:
    async def run(shared: Memory) -> None:
        holder, room = shared.room(), shared.room()
        await holder.enough(LARGEST, "a")
        with pytest.raises(TooLarge, match="too large"):
            await room.enough(LARGEST + 1, "b")
        holder.leave()
        room.leave()

    scenario(run)


@pytest.mark.parametrize("reason", ["budget", "places"])
def test_waiting_ends(reason: str, monkeypatch: pytest.MonkeyPatch) -> None:
    async def run(shared: Memory) -> None:
        size = LARGEST if reason == "budget" else memory.HEAVY
        holders = [shared.room() for _ in range(1 if reason == "budget" else 2)]
        for holder in holders:
            await holder.enough(size, "a")
        monkeypatch.setattr(memory, "WAIT", 0)
        room = shared.room()
        with pytest.raises(Busy, match="Try again"):
            await room.enough(size, "b" if reason == "budget" else "a")
        assert room.size == 0
        room.leave()
        for holder in holders:
            holder.leave()

    scenario(run)


@pytest.mark.parametrize("given", [False, True])
def test_cancelled_while_waiting(given: bool) -> None:
    """Also if the memory is given at the same moment."""

    async def run(shared: Memory) -> None:
        holder = shared.room()
        await holder.enough(LARGEST, "a")
        room, waiting = begin(shared, LARGEST, "b")
        behind, last = begin(shared, LARGEST, "c")
        await settle()
        if given:
            holder.leave()
        waiting.cancel()
        with pytest.raises(asyncio.CancelledError):
            await waiting
        room.leave()
        if not given:
            holder.leave()
        await last
        assert behind.size == LARGEST
        behind.leave()

    scenario(run)


def test_two_heavy_requests_for_each_mailbox() -> None:
    async def run(shared: Memory) -> None:
        rooms = [begin(shared, memory.HEAVY, mailbox)[0] for mailbox in ("a", "a", "a", "b")]
        await settle()
        assert [bool(room.size) for room in rooms] == [True, True, False, True]
        rooms[0].now(100)  # its answer is not read yet
        await settle()
        assert not rooms[2].size
        rooms[0].leave()
        await settle()
        assert rooms[2].size
        for room in rooms[1:]:
            room.leave()

    scenario(run)


def test_memory_is_kept_while_somebody_uses_it() -> None:
    async def run(shared: Memory) -> None:
        room = shared.room()
        await room.enough(ORDINARY)
        with room.used():
            room.leave()  # the client is gone
            assert shared.budget.small == ORDINARY
        assert shared.budget.small == 0
        room.now(ORDINARY)  # too late
        assert shared.budget.small == 0

    scenario(run)


def test_amount_is_corrected_only_when_nobody_else_uses_it() -> None:
    """Such as the copy of a sent message, which is being saved after the call has ended."""

    async def run(shared: Memory) -> None:
        room = shared.room()
        await room.enough(LARGEST, "a")
        with room.used():
            room.now(1000)
            assert shared.budget.large == LARGEST
        assert shared.budget.large == 1000  # the answer is not read yet
        room.leave()

        room = shared.room()
        await room.enough(LARGEST, "a")
        with room.used():
            room.now(1000)
            room.leave()  # the answer is read before the copy is saved
            assert shared.budget.large == LARGEST

    scenario(run)


def test_ordinary_ones_do_not_wait_behind_a_heavy_one() -> None:
    async def run(shared: Memory) -> None:
        large, _ = begin(shared, LARGEST, "a")
        first, _ = begin(shared, SMALL_SHARE // 2, "b")
        heavy, waiting = begin(shared, 60 * MIB, "c")
        rooms = [begin(shared, ORDINARY, "")[0] for _ in range(5)]
        await settle()
        assert not heavy.size and all(room.size for room in rooms)
        first.leave()
        for room in rooms[1:]:
            room.leave()
        await waiting  # it is not forgotten either
        for room in (large, heavy, rooms[0]):
            room.leave()

    scenario(run)


def test_everything_that_is_allowed_fits() -> None:
    most = config.MAX_FORWARD_MB * MIB * imap._FORWARD_ROOM + imap._MESSAGE_ROOM
    assert most <= LARGEST
    most = config.MAX_ATTACHMENT_MB * MIB * imap._TEXT_FILE_ROOM + imap._MESSAGE_ROOM
    assert most <= LARGEST
    assert imap._MAX_HTML_ROOM + imap._MESSAGE_ROOM <= SMALL_SHARE

    assert access.THREADS * ORDINARY <= SMALL_SHARE
