from collections.abc import Callable, Iterator
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from threading import Barrier

import pytest

from mailcow_mcp.config import Settings
from mailcow_mcp.limits import Limited, Limits
from mailcow_mcp.store import Store

NOW = 1_800_000_000.0
IP = "203.0.113.7"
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
def limits(store: Store, clock: Clock) -> Limits:
    return Limits(store, settings(), clock)


def blocked(call: Callable[[], object]) -> int:
    """Return retry_after of the refusal."""
    with pytest.raises(Limited) as error:
        call()
    return error.value.retry_after


def fill_ip(limits: Limits, count: int = 30, ip: str = IP) -> None:
    """Use up the limit of one address while forwarding is accepted."""
    for number in range(count):
        limits.reserve_signin(ip, f"box{number}@example.org", True)


def test_failed_signins_per_ip_with_forwarding(limits: Limits, clock: Clock) -> None:
    fill_ip(limits, 1)
    clock.now = NOW + 10
    fill_ip(limits, 29)
    assert blocked(lambda: limits.reserve_signin(IP, BOX, True)) == 890
    limits.reserve_signin("203.0.113.8", BOX, True)
    clock.now = NOW + 899.5
    assert blocked(lambda: limits.reserve_signin(IP, BOX, True)) == 1
    clock.now = NOW + 900
    limits.reserve_signin(IP, BOX, True)
    assert blocked(lambda: limits.reserve_signin(IP, BOX, True)) == 10


def test_failed_signins_per_ip_without_forwarding(limits: Limits, clock: Clock) -> None:
    for number in range(5):  # too far apart for the total limit
        clock.now = NOW + number * 160
        limits.reserve_signin(IP, f"box{number}@example.org", False)
    assert blocked(lambda: limits.reserve_signin(IP, BOX, False)) == 260
    clock.now = NOW + 899
    assert blocked(lambda: limits.reserve_signin(IP, BOX, False)) == 1
    limits.reserve_signin("203.0.113.8", BOX, False)


def test_earlier_attempts_count_when_forwarding_stops(limits: Limits, clock: Clock) -> None:
    for number in range(8):
        clock.now = NOW + number * 10
        limits.reserve_signin(IP, f"box{number}@example.org", True)
    # Eight attempts are in the window; room for one of five comes when four are left.
    assert blocked(lambda: limits.reserve_signin(IP, BOX, False)) == 860
    limits.reserve_signin("203.0.113.8", BOX, False)
    clock.now = NOW + 930
    limits.reserve_signin(IP, BOX, False)


def test_earlier_attempts_count_when_forwarding_starts(limits: Limits, clock: Clock) -> None:
    for number in range(5):
        clock.now = NOW + number * 160
        limits.reserve_signin(IP, f"box{number}@example.org", False)
    blocked(lambda: limits.reserve_signin(IP, BOX, False))
    fill_ip(limits, 25)
    assert blocked(lambda: limits.reserve_signin(IP, BOX, True)) == 260


def test_failed_signins_per_mailbox_ignore_case(limits: Limits, clock: Clock) -> None:
    for number in range(10):
        limits.reserve_signin(f"203.0.113.{number}", [BOX, BOX.upper()][number % 2], True)
    assert blocked(lambda: limits.reserve_signin(IP, "User@Example.org", True)) == 3600
    limits.reserve_signin(IP, "other@example.org", True)
    clock.now = NOW + 3599
    assert blocked(lambda: limits.reserve_signin(IP, BOX, True)) == 1
    clock.now = NOW + 3600
    limits.reserve_signin(IP, BOX, True)


def test_the_longest_wait_is_reported(limits: Limits) -> None:
    for _ in range(10):
        limits.reserve_signin(IP, BOX, True)
    fill_ip(limits, 20)
    assert blocked(lambda: limits.reserve_signin(IP, "new@example.org", True)) == 900
    assert blocked(lambda: limits.reserve_signin(IP, BOX, True)) == 3600


def attempt(limits: Limits, number: int, forwarding: bool) -> None:
    limits.reserve_signin(f"198.51.100.{number}", f"box{number}@example.org", forwarding)


def test_total_pauses_ten_minutes_from_the_fifth_failure(limits: Limits, clock: Clock) -> None:
    for number in range(5):
        clock.now = NOW + number * 100
        attempt(limits, number, False)
    assert blocked(lambda: attempt(limits, 10, False)) == 600
    attempt(limits, 11, True)  # does not apply while forwarding is accepted
    # A sliding window would allow the next one here.
    clock.now = NOW + 601
    assert blocked(lambda: attempt(limits, 12, False)) == 399
    clock.now = NOW + 999
    assert blocked(lambda: attempt(limits, 13, False)) == 1
    clock.now = NOW + 1000
    for number in range(20, 25):  # a fresh start after the pause
        attempt(limits, number, False)
    assert blocked(lambda: attempt(limits, 25, False)) == 600


def test_total_ignores_failures_spread_over_more_than_ten_minutes(
    limits: Limits, clock: Clock
) -> None:
    for number in range(20):
        clock.now = NOW + number * 150
        attempt(limits, number, False)


def test_attempts_with_forwarding_do_not_count_towards_the_total(limits: Limits) -> None:
    for number in range(20):
        attempt(limits, number, True)
    for number in range(20, 25):
        attempt(limits, number, False)
    assert blocked(lambda: attempt(limits, 25, False)) == 600


def test_released_attempts_do_not_count(limits: Limits) -> None:
    for _ in range(50):
        limits.release(limits.reserve_signin(IP, BOX, False))
    kept = [limits.reserve_signin(IP, BOX, False) for _ in range(5)]
    blocked(lambda: limits.reserve_signin(IP, BOX, False))
    limits.release(kept[4])
    limits.release(kept[4])  # twice is harmless
    limits.reserve_signin(IP, BOX, False)
    blocked(lambda: limits.reserve_signin(IP, BOX, False))


def test_a_refused_attempt_is_not_counted(limits: Limits) -> None:
    fill_ip(limits)
    for _ in range(20):
        blocked(lambda: limits.reserve_signin(IP, BOX, True))
    limits.reserve_signin("203.0.113.8", BOX, True)


def test_ipv6_addresses_in_one_64_share_a_limit(limits: Limits) -> None:
    for number in range(30):
        limits.reserve_signin(f"2001:db8:0:1:{number}::1", f"box{number}@example.org", True)
    blocked(lambda: limits.reserve_signin("2001:DB8:0:1:ffff::9", BOX, True))
    limits.reserve_signin("2001:db8:0:2::1", BOX, True)


def test_ipv4_mapped_ipv6_counts_as_ipv4(limits: Limits) -> None:
    fill_ip(limits, ip=f"::ffff:{IP}")
    blocked(lambda: limits.reserve_signin(IP, BOX, True))
    limits.reserve_signin("::ffff:203.0.113.8", BOX, True)


@pytest.mark.parametrize("ip", ["", "unknown", "203.0.113.7:80", "203.0.113", " 203.0.113.7"])
def test_invalid_ip_is_refused(limits: Limits, ip: str) -> None:
    with pytest.raises(ValueError):
        limits.reserve_signin(ip, BOX, True)
    with pytest.raises(ValueError):
        limits.take_registration(ip)


def test_sends_per_mailbox(limits: Limits, clock: Clock) -> None:
    for number in range(20):
        clock.now = NOW + number
        limits.take_send([BOX, BOX.upper()][number % 2])
    assert blocked(lambda: limits.take_send(BOX)) == 3581
    limits.take_send("other@example.org")
    limits.reserve_signin(IP, BOX, True)  # separate limits
    clock.now = NOW + 3600
    limits.take_send(BOX)
    blocked(lambda: limits.take_send(BOX))


def test_send_limit_zero_never_blocks(store: Store, clock: Clock) -> None:
    limits = Limits(store, settings(0), clock)
    for _ in range(100):
        limits.take_send(BOX)


def test_registrations_per_ip(limits: Limits, clock: Clock) -> None:
    for number in range(10):
        limits.take_registration(f"2001:db8::{number}")
    assert blocked(lambda: limits.take_registration("2001:db8::ffff")) == 3600
    limits.take_registration(IP)
    clock.now = NOW + 3600
    limits.take_registration("2001:db8::1")


def test_stored_dcr_clients_are_capped(limits: Limits, store: Store, clock: Clock) -> None:
    store.put_client("https://c.example/", "cimd", "{}", NOW + 9000)
    for number in range(499):
        store.put_client(f"client{number}", "dcr", "{}", NOW + 10)
    limits.take_registration(IP)
    store.put_client("client499", "dcr", "{}", NOW + 10)
    assert blocked(lambda: limits.take_registration(IP)) > 0
    clock.now = NOW + 10
    limits.take_registration(IP)


def test_limits_survive_reopening(path: Path, clock: Clock) -> None:
    for _ in range(2):
        store = Store(path, clock)
        fill_ip(Limits(store, settings(), clock), 15)
        store.close()
    store = Store(path, clock)
    blocked(lambda: Limits(store, settings(), clock).reserve_signin(IP, BOX, True))
    store.close()


def test_ip_addresses_are_removed_after_their_window(
    limits: Limits, store: Store, clock: Clock
) -> None:
    def rows() -> list[tuple[str, str]]:
        return store._db.execute("SELECT scope, subject FROM attempts ORDER BY scope").fetchall()

    limits.reserve_signin(IP, BOX, True)
    assert rows() == [("signin-ip", IP), ("signin-mailbox", BOX)]
    clock.now = NOW + 900
    limits.take_send("other@example.org")  # any counted attempt cleans up
    assert rows() == [("send", "other@example.org"), ("signin-mailbox", BOX)]
    clock.now = NOW + 5000
    store.purge()
    assert rows() == []


def test_messages_name_no_mailbox_or_address(store: Store, clock: Clock) -> None:
    limits = Limits(store, settings(1), clock)
    limits.take_send(BOX)
    with pytest.raises(Limited) as error:
        limits.take_send(BOX)
    assert BOX not in str(error.value)


# --- concurrency


@pytest.fixture(params=[1, 2], ids=["one store", "two stores"])
def shared(request: pytest.FixtureRequest, path: Path, clock: Clock) -> Iterator[list[Limits]]:
    stores = [Store(path, clock) for _ in range(request.param)]
    yield [Limits(store, settings(), clock) for store in stores]
    for store in stores:
        store.close()


def successes(call: Callable[[int], object], threads: int = 50) -> int:
    barrier = Barrier(threads)

    def run(number: int) -> bool:
        barrier.wait()
        try:
            call(number)
        except Limited:
            return False
        return True

    with ThreadPoolExecutor(threads) as pool:
        return sum(pool.map(run, range(threads)))


def test_parallel_sends_never_exceed_the_limit(shared: list[Limits]) -> None:
    assert successes(lambda n: shared[n % len(shared)].take_send(BOX)) == 20


def test_parallel_signins_never_exceed_the_limits(shared: list[Limits]) -> None:
    def at(number: int) -> Limits:
        return shared[number % len(shared)]

    assert successes(lambda n: at(n).reserve_signin(IP, f"a{n}@example.org", True)) == 30
    assert successes(lambda n: at(n).reserve_signin(f"192.0.2.{n}", BOX, True)) == 10
    assert successes(lambda n: attempt(at(n), n, False)) == 5


def test_parallel_registrations_never_exceed_the_limit(shared: list[Limits]) -> None:
    assert successes(lambda n: shared[n % len(shared)].take_registration(IP)) == 10
