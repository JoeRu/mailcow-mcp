"""The store of selections: how long they live, the hourly quota and one call at a time."""

from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from mcp_site import make_settings
from test_app import run_job

from mailcow_mcp.app import Jobs, create_app
from mailcow_mcp.mail import errors
from mailcow_mcp.mail.ids import MessageId
from mailcow_mcp.tools.selections import (
    MAX_SELECTIONS_PER_CONNECTION,
    Selection,
    Selections,
    new_name,
)

MAILBOX = "user@example.org"


class Clock:
    now = 1000.0

    def __call__(self) -> float:
        return self.now


@pytest.fixture
def clock() -> Clock:
    return Clock()


@pytest.fixture
def store(clock: Clock) -> Selections:
    return Selections(clock)


@pytest.fixture
def services(tmp_path: Path) -> Iterator[Any]:
    """Of a server that does not run, so that its own jobs do not interfere."""
    services = create_app(make_settings(tmp_path)).state.services
    yield services
    services.store.close()


def selection(made: float = 1000.0, name: str = "abc") -> Selection:
    return Selection(name, "INBOX", 7, (MessageId("INBOX", 7, 1),), made, unread=1)


def test_names_are_short_and_differ() -> None:
    names = {new_name() for _ in range(100)}
    assert len(names) == 100
    assert {len(name) for name in names} == {8}


def test_a_selection_is_kept_for_its_connection_until_it_expires(
    store: Selections, clock: Clock
) -> None:
    store.put("one", selection())
    clock.now += 899
    assert store.get("one", "abc") == selection()
    assert store.get("two", "abc") is None
    assert store.get("one", "other") is None
    clock.now += 2  # made + 901
    assert store.get("one", "abc") is None


def test_a_selection_is_still_there_at_exactly_its_lifetime(
    store: Selections, clock: Clock
) -> None:
    store.put("one", selection())
    clock.now = 1900.0  # made + 900
    store.sweep(clock.now)
    assert store.get("one", "abc") is not None
    clock.now = 1901.0
    assert store.get("one", "abc") is None
    store.sweep(clock.now)
    clock.now = 1000.0
    assert store.get("one", "abc") is None


def test_only_the_newest_selections_of_a_connection_are_kept(store: Selections) -> None:
    count = MAX_SELECTIONS_PER_CONNECTION + 3
    store.put("two", selection(made=500.0, name="other"))
    # Not put in the order in which they were made.
    for number in reversed(range(count)):
        store.put("one", selection(made=1000.0 + number, name=f"n{number}"))
    store.put("one", selection(made=1000.0 + count, name="last"))
    kept = [name for name in (f"n{i}" for i in range(count)) if store.get("one", name)]
    assert kept == [f"n{i}" for i in range(4, count)]
    assert store.get("one", "last") is not None
    assert store.get("two", "other") is not None


def test_drop_removes_the_selections_of_one_connection(store: Selections) -> None:
    store.put("one", selection())
    store.put("two", selection())
    store.drop("one")
    store.drop("unknown")
    assert store.get("one", "abc") is None
    assert store.get("two", "abc") is not None


def test_sweep_removes_only_what_has_expired(store: Selections, clock: Clock) -> None:
    store.put("one", selection(name="old"))
    store.put("one", selection(made=1500.0, name="new"))
    store.put("two", selection(name="old"))
    store.sweep(1901.0)
    # The clock still shows 1000, so only sweep() can have removed them.
    assert store.get("one", "old") is None
    assert store.get("two", "old") is None
    assert store.get("one", "new") is not None


def test_at_most_5000_per_mailbox_and_hour(store: Selections, clock: Clock) -> None:
    for _ in range(5):
        store.reserve("one", MAILBOX, 1000)
        store.release("one", MAILBOX)
    with pytest.raises(errors.TooMany):
        store.reserve("two", MAILBOX, 1)  # a second connection does not help
    store.drop("one")
    with pytest.raises(errors.TooMany):
        store.reserve("one", MAILBOX, 1)  # nor does a new one
    store.reserve("one", "other@example.org", 5000)
    clock.now += 3599
    store.sweep(clock.now)
    with pytest.raises(errors.TooMany):
        store.reserve("one", MAILBOX, 1)
    clock.now += 1
    store.reserve("one", MAILBOX, 5000)


def test_a_refused_reservation_takes_nothing(store: Selections) -> None:
    with pytest.raises(errors.TooMany):
        store.reserve("one", MAILBOX, 5001)
    store.reserve("one", MAILBOX, 5000)


def test_only_what_was_changed_counts(store: Selections) -> None:
    store.reserve("one", MAILBOX, 1000)
    store.release("one", MAILBOX, changed=200)
    store.reserve("one", MAILBOX, 4800)
    store.release("one", MAILBOX, changed=0)
    with pytest.raises(errors.TooMany):
        store.reserve("one", MAILBOX, 4801)
    store.reserve("one", MAILBOX, 4800)


def test_one_call_at_a_time_per_mailbox(store: Selections) -> None:
    store.reserve("one", MAILBOX, 1)
    with pytest.raises(errors.Busy):
        store.reserve("one", MAILBOX, 1)
    with pytest.raises(errors.Busy):
        store.reserve("two", MAILBOX, 1)
    store.drop("one")  # the call goes on
    store.release("two", MAILBOX)  # not the holder
    with pytest.raises(errors.Busy):
        store.reserve("two", MAILBOX, 1)
    store.reserve("two", "other@example.org", 1)
    store.release("one", MAILBOX)
    store.release("one", MAILBOX)  # twice does no harm
    store.reserve("two", MAILBOX, 1)


def test_the_end_of_a_connection_drops_its_selections(services: Any) -> None:
    store = services.mailboxes.selections
    for end in (services.mailboxes.end, services.mailboxes.forget):
        store.put("one", selection(made=float("inf")))
        end("one")
        assert store.get("one", "abc") is None


def test_the_periodic_job_sweeps(services: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    swept: list[float] = []
    monkeypatch.setattr(services.mailboxes.selections, "sweep", swept.append)
    run_job(Jobs.close_sessions, services, 3)
    assert len(swept) == 3
