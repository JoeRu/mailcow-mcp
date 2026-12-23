import asyncio
import contextvars
import threading
from concurrent.futures import ThreadPoolExecutor

import pytest

from mailcow_mcp.mail import large
from mailcow_mcp.mail.errors import TemporaryFailure

BIG = large.LARGE + 1


@pytest.fixture(autouse=True)
def short_wait(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(large, "WAIT", 0.2)


def is_free() -> bool:
    """Whether another request could start with a large message."""
    result = []

    def attempt() -> None:
        try:
            with large.exclusive_in_thread(BIG):
                result.append(True)
        except TemporaryFailure:
            result.append(False)

    thread = threading.Thread(target=attempt)  # does not inherit the context
    thread.start()
    thread.join()
    return result[0]


def test_only_large_messages_wait() -> None:
    with large.exclusive_in_thread(large.LARGE):
        assert is_free()
    with large.exclusive_in_thread(BIG):
        assert not is_free()
    assert is_free()


def test_place_is_kept_for_the_whole_request() -> None:
    async def request() -> None:
        async with large.exclusive(None):
            async with large.exclusive(BIG):
                pass

            def in_thread() -> None:
                with large.exclusive_in_thread(BIG):
                    pass

            await asyncio.to_thread(in_thread)
            assert not await asyncio.to_thread(is_free)

    asyncio.run(request())
    assert is_free()


def test_place_is_given_back_after_an_error() -> None:
    async def request() -> None:
        async with large.exclusive(BIG):
            raise RuntimeError

    for _ in range(2):
        with pytest.raises(RuntimeError):
            asyncio.run(request())
        with pytest.raises(RuntimeError), large.exclusive_in_thread(BIG):
            raise RuntimeError
    assert is_free()


def test_waiting_ends(monkeypatch: pytest.MonkeyPatch) -> None:
    async def hold(ready: asyncio.Event, done: asyncio.Event) -> None:
        async with large.exclusive(BIG):
            ready.set()
            await done.wait()

    async def use() -> str:
        async with large.exclusive(BIG):
            return "used"

    async def scenario() -> None:
        ready, done = asyncio.Event(), asyncio.Event()
        holder = asyncio.create_task(hold(ready, done))
        await ready.wait()
        with pytest.raises(TemporaryFailure, match="not sent"):
            await use()
        monkeypatch.setattr(large, "WAIT", 60)
        cancelled, waiting = asyncio.create_task(use()), asyncio.create_task(use())
        await asyncio.sleep(0.05)
        cancelled.cancel()
        with pytest.raises(asyncio.CancelledError):
            await cancelled
        assert not waiting.done()
        done.set()
        assert await waiting == "used"
        await holder

    asyncio.run(scenario())
    monkeypatch.setattr(large, "WAIT", 0.2)
    assert is_free()


def test_waiting_requests_do_not_stall_the_holder(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(large, "WAIT", 60)

    def in_thread() -> None:
        with large.exclusive_in_thread(BIG):
            pass

    async def scenario() -> None:
        # The default pool with room for a single thread.
        asyncio.get_running_loop().set_default_executor(ThreadPoolExecutor(1))
        outside = contextvars.copy_context()  # does not hold the place
        async with large.exclusive(None):
            loop = asyncio.get_running_loop()
            waiting = loop.run_in_executor(None, outside.run, in_thread)
            await asyncio.wait_for(asyncio.to_thread(in_thread), 5)
            with pytest.raises(TemporaryFailure):
                await waiting

    asyncio.run(scenario())
