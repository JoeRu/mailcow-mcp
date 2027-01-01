from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from threading import Barrier

import pytest

from mailcow_mcp.config import Settings
from mailcow_mcp.limits import ChangeQuota, Limited, Limits
from mailcow_mcp.store import Store

NOW = 1_800_000_000.0
BOX = "user@example.org"


class Clock:
    def __init__(self) -> None:
        self.now = NOW

    def __call__(self) -> float:
        return self.now


def settings(send_limit: int = 20) -> Settings:
    return Settings.from_env(
        {"MAILCOW_HOSTNAME": "mail.example.org", "MCP_SEND_LIMIT_PER_HOUR": str(send_limit)}
    )


@pytest.fixture
def clock() -> Clock:
    return Clock()


@pytest.fixture
def path(tmp_path: Path) -> Path:
    return tmp_path / "test.db"


@pytest.fixture
def store(path: Path, clock: Clock) -> Iterator[Store]:
    store = Store(path, clock)
    yield store
    store.close()


@pytest.fixture
def limits(store: Store) -> Limits:
    return Limits(store, settings())


def retry_after(limits: Limits, mailbox: str = BOX) -> int:
    with pytest.raises(Limited) as error:
        limits.take_send(mailbox)
    return error.value.retry_after


def test_sends_per_mailbox(limits: Limits, clock: Clock) -> None:
    for number in range(20):
        clock.now = NOW + number
        limits.take_send(BOX)
    assert retry_after(limits) == 3581
    limits.take_send("other@example.org")
    clock.now = NOW + 3599.5
    assert retry_after(limits) == 1
    clock.now = NOW + 3600
    limits.take_send(BOX)
    assert retry_after(limits) == 1


def test_mailbox_comparison_ignores_case(limits: Limits) -> None:
    for number in range(20):
        limits.take_send([BOX, BOX.upper()][number % 2])
    assert retry_after(limits, "User@Example.org") == 3600


def test_a_refused_send_is_not_counted(limits: Limits, clock: Clock) -> None:
    for _ in range(20):
        limits.take_send(BOX)
    clock.now = NOW + 1800
    for _ in range(20):
        retry_after(limits)
    clock.now = NOW + 3600
    limits.take_send(BOX)


def test_a_lower_limit_counts_earlier_sends(store: Store, limits: Limits, clock: Clock) -> None:
    for number in range(20):
        clock.now = NOW + number
        limits.take_send(BOX)
    assert retry_after(Limits(store, settings(5))) == 3596


def test_limit_zero_never_blocks(store: Store, clock: Clock) -> None:
    limits = Limits(store, settings(0))
    for _ in range(100):
        limits.take_send(BOX)


def test_limit_survives_reopening(path: Path, clock: Clock) -> None:
    for _ in range(2):
        store = Store(path, clock)
        for _ in range(10):
            Limits(store, settings()).take_send(BOX)
        store.close()
    store = Store(path, clock)
    assert retry_after(Limits(store, settings())) == 3600
    store.close()


def test_purge_removes_only_old_sends(limits: Limits, store: Store, clock: Clock) -> None:
    limits.take_send(BOX)
    clock.now = NOW + 1
    limits.take_send("other@example.org")
    clock.now = NOW + 3600
    store.purge(0)
    assert store._db.execute("SELECT mailbox FROM sends").fetchall() == [("other@example.org",)]


def test_message_does_not_name_the_mailbox(store: Store, clock: Clock) -> None:
    limits = Limits(store, settings(1))
    limits.take_send(BOX)
    with pytest.raises(Limited) as error:
        limits.take_send(BOX)
    assert BOX not in str(error.value)


def test_the_clock_is_read_inside_the_transaction(limits: Limits, store: Store) -> None:
    seen: list[bool] = []

    def clock() -> float:
        seen.append(store._db.in_transaction)
        return NOW

    store._clock = clock
    limits.take_send(BOX)
    assert seen == [True]


@pytest.mark.parametrize("count", [1, 2], ids=["one store", "two stores"])
def test_parallel_sends_never_exceed_the_limit(path: Path, clock: Clock, count: int) -> None:
    stores = [Store(path, clock) for _ in range(count)]
    barrier = Barrier(50)

    def send(number: int) -> bool:
        limits = Limits(stores[number % count], settings())
        barrier.wait()
        try:
            limits.take_send(BOX)
        except Limited:
            return False
        return True

    with ThreadPoolExecutor(50) as pool:
        assert sum(pool.map(send, range(50))) == 20
    for store in stores:
        store.close()


def test_changes_per_hour_and_per_day() -> None:
    clock = Clock()
    quota = ChangeQuota(clock)
    for _ in range(30):
        quota.take(BOX)
    with pytest.raises(Limited) as limited:
        quota.check(BOX.upper())
    assert limited.value.retry_after == 3600
    with pytest.raises(Limited):
        quota.take(BOX)
    quota.take("other@example.org")
    clock.now += 3600
    for hour in range(1, 4):
        for _ in range(30 if hour < 3 else 10):
            quota.take(BOX)
        clock.now += 3600
    with pytest.raises(Limited) as limited:  # 100 within the day
        quota.take(BOX)
    assert limited.value.retry_after == 86400 - 4 * 3600
    clock.now = NOW + 86400
    quota.take(BOX)


def test_a_change_that_is_given_back_does_not_count() -> None:
    quota = ChangeQuota(Clock())
    for _ in range(100):
        quota.give_back(BOX, quota.take(BOX))
    quota.check(BOX)


def test_parallel_changes_do_not_pass_the_limit() -> None:
    quota, start = ChangeQuota(), Barrier(50)

    def take(_: int) -> bool:
        start.wait()
        try:
            quota.take(BOX)
        except Limited:
            return False
        return True

    with ThreadPoolExecutor(50) as pool:
        assert sum(pool.map(take, range(50))) == 30
