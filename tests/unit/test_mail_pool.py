import threading
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from typing import cast

import pytest

from mailcow_mcp.mail.errors import CredentialsRejected, NotFound, TemporaryFailure
from mailcow_mcp.mail.imap import ImapPool, ImapSession


class FakeSession:
    def __init__(self) -> None:
        self.broken = False
        self.closed = False
        self.interrupted = False
        self.alive = True

    def is_alive(self) -> bool:
        return self.alive

    def interrupt(self) -> None:
        self.interrupted = True

    def close(self) -> None:
        self.closed = True


class Clock:
    now = 1000.0

    def __call__(self) -> float:
        return self.now


class Logins:
    def __init__(self) -> None:
        self.sessions: list[FakeSession] = []

    def __call__(self) -> ImapSession:
        self.sessions.append(FakeSession())
        return cast(ImapSession, self.sessions[-1])


@pytest.fixture
def clock() -> Clock:
    return Clock()


@pytest.fixture
def pool(clock: Clock) -> ImapPool:
    return ImapPool(wait=0, clock=clock)


@pytest.fixture
def login() -> Logins:
    return Logins()


def use(pool: ImapPool, login: Callable[[], ImapSession], name: str = "c1") -> FakeSession:
    with pool.session(name, login) as session:
        return cast(FakeSession, session)


def test_session_is_reused_within_one_connection(pool: ImapPool, login: Logins) -> None:
    assert use(pool, login) is use(pool, login)
    assert use(pool, login, "c2") is not use(pool, login)
    assert len(login.sessions) == 2


def test_idle_limit(pool: ImapPool, login: Logins, clock: Clock) -> None:
    first = use(pool, login)
    clock.now += 59
    assert use(pool, login) is first
    clock.now += 60
    assert use(pool, login) is not first
    assert first.closed


def test_maximum_age(pool: ImapPool, login: Logins, clock: Clock) -> None:
    first = use(pool, login)
    for _ in range(5):
        clock.now += 50
        assert use(pool, login) is first
    clock.now += 50
    assert use(pool, login) is not first
    assert first.closed


def test_session_that_gets_too_old_in_use_is_closed_afterwards(
    pool: ImapPool, login: Logins, clock: Clock
) -> None:
    with pool.session("c1", login):
        clock.now += 300
    assert login.sessions[0].closed


def test_close_expired_closes_unused_sessions(pool: ImapPool, login: Logins, clock: Clock) -> None:
    use(pool, login)
    pool.close_expired()
    assert not login.sessions[0].closed
    clock.now += 60
    pool.close_expired()
    assert login.sessions[0].closed


def test_dead_session_is_replaced(pool: ImapPool, login: Logins) -> None:
    first = use(pool, login)
    first.alive = False
    assert use(pool, login) is not first
    assert first.closed


def test_broken_session_is_not_reused(pool: ImapPool, login: Logins) -> None:
    with pytest.raises(TemporaryFailure), pool.session("c1", login) as session:
        cast(FakeSession, session).broken = True
        raise TemporaryFailure
    assert login.sessions[0].closed
    assert use(pool, login) is login.sessions[1]


def test_ordinary_errors_keep_the_session(pool: ImapPool, login: Logins) -> None:
    with pytest.raises(NotFound), pool.session("c1", login):
        raise NotFound
    assert use(pool, login) is login.sessions[0]


def test_unexpected_errors_discard_the_session(pool: ImapPool, login: Logins) -> None:
    with pytest.raises(KeyboardInterrupt), pool.session("c1", login):
        raise KeyboardInterrupt
    assert login.sessions[0].closed


def test_fourth_caller_gets_a_temporary_failure(pool: ImapPool, login: Logins) -> None:
    with pool.session("c1", login), pool.session("c1", login), pool.session("c1", login):
        with pytest.raises(TemporaryFailure), pool.session("c1", login):
            pass
        use(pool, login, "c2")
    assert len(login.sessions) == 4
    use(pool, login)
    assert len(login.sessions) == 4


def test_fourth_caller_waits_for_a_free_session(login: Logins, clock: Clock) -> None:
    pool = ImapPool(wait=30, clock=clock)
    with ThreadPoolExecutor(1) as executor:  # noqa: SIM117
        with pool.session("c1", login), pool.session("c1", login):
            with pool.session("c1", login) as third:
                waiting = executor.submit(use, pool, login)
            assert waiting.result(10) is third


def test_failed_login_frees_the_place(pool: ImapPool, login: Logins) -> None:
    def rejected() -> ImapSession:
        raise CredentialsRejected

    for _ in range(4):
        with pytest.raises(CredentialsRejected), pool.session("c1", rejected):
            pass
    use(pool, login)


def test_close_ends_all_sessions_of_one_connection(pool: ImapPool, login: Logins) -> None:
    other = use(pool, login, "c2")
    with pool.session("c1", login) as idle, pool.session("c1", login):
        pass
    with pool.session("c1", login) as busy:
        pool.close("c1")
        assert cast(FakeSession, busy).interrupted
        assert cast(FakeSession, idle).closed or cast(FakeSession, idle).interrupted
    assert all(session.closed for session in login.sessions if session is not other)
    assert not other.closed
    pool.close("unknown")


def test_close_during_login_and_while_waiting(login: Logins, clock: Clock) -> None:
    pool = ImapPool(wait=30, clock=clock)
    started, release = threading.Event(), threading.Event()

    def slow() -> ImapSession:
        started.set()
        assert release.wait(10)
        return login()

    with ThreadPoolExecutor(2) as executor:  # noqa: SIM117
        with pool.session("c1", login), pool.session("c1", login):
            logging_in = executor.submit(use, pool, slow)
            assert started.wait(10)
            waiting = executor.submit(use, pool, login)
            while not pool._connections["c1"].waiting:
                threading.Event().wait(0.001)
            pool.close("c1")
            with pytest.raises(TemporaryFailure):
                waiting.result(10)
            release.set()
            with pytest.raises(TemporaryFailure):
                logging_in.result(10)
    assert all(session.closed for session in login.sessions)


def test_close_all(pool: ImapPool, login: Logins) -> None:
    use(pool, login, "c1")
    use(pool, login, "c2")
    pool.close_all()
    assert all(session.closed for session in login.sessions)
