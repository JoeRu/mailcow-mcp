"""The store of selections: how long they live, the hourly quota and one call at a time."""

import dataclasses
from collections.abc import Iterator
from datetime import date
from pathlib import Path
from typing import Any

import pytest
from mcp_site import MODES, NOW, McpSite, data, error, make_settings, summary
from mcp_types import ToolAnnotations
from oauth_server import events
from test_app import run_job

from mailcow_mcp.app import Jobs, create_app
from mailcow_mcp.config import Permission
from mailcow_mcp.mail import errors, ids
from mailcow_mcp.mail.ids import MessageId
from mailcow_mcp.mail.imap import SearchQuery, SelectionResult
from mailcow_mcp.tools.selections import (
    MAX_LASTING_PER_CONNECTION,
    MAX_SELECTIONS_PER_CONNECTION,
    TOOLS,
    TTL,
    UNDO_TTL,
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


# --- What lasts longer


def lasting(name: str, made: float, lifetime: float = UNDO_TTL) -> Selection:
    return Selection(name, "INBOX", 7, (MessageId("INBOX", 7, 1),), made, 0, lifetime)


def test_an_undo_selection_lasts_a_day() -> None:
    clock = Clock()
    store = Selections(clock)
    name = store.keep("one", "INBOX", (MessageId("INBOX", 7, 1),), lifetime=UNDO_TTL)
    clock.now += UNDO_TTL
    store.sweep(clock.now)
    assert store.get("one", name) is not None
    clock.now += 1
    assert store.get("one", name) is None
    store.sweep(clock.now)
    assert not store._selections


def test_previews_do_not_evict_undo_selections() -> None:
    clock = Clock()
    store = Selections(clock)
    store.put("one", lasting("undo", clock.now))
    for number in range(2 * MAX_SELECTIONS_PER_CONNECTION):
        clock.now += 1
        store.put("one", lasting(str(number), clock.now, TTL))
    assert store.get("one", "undo") is not None
    assert len(store._selections["one"]) == MAX_SELECTIONS_PER_CONNECTION + 1


def test_undo_selections_have_a_cap_of_their_own() -> None:
    clock = Clock()
    store = Selections(clock)
    store.put("one", lasting("preview", clock.now, TTL))
    for number in range(MAX_LASTING_PER_CONNECTION + 1):
        clock.now += 1
        store.put("one", lasting(str(number), clock.now))
    assert store.get("one", "0") is None and store.get("one", "1") is not None
    assert "preview" in store._selections["one"]


# --- The tool select_messages

FOUND = SelectionResult(
    mids=(MessageId("INBOX", 7, 3), MessageId("INBOX", 7, 2), MessageId("INBOX", 7, 1)),
    unread=2,
    oldest=date(2026, 1, 2),
    newest=NOW.date(),
    senders=(("joerg@sender.example", 2), ("x" * 300, 1)),
    uidvalidity=7,
    sample_new=(summary(3), summary(2)),
    sample_old=(summary(1), summary(2)),
)
EMPTY = SelectionResult(
    mids=(),
    unread=0,
    oldest=date.min,
    newest=date.min,
    senders=(),
    uidvalidity=7,
    sample_new=(),
    sample_old=(),
)


@pytest.fixture
def token(mcp: McpSite) -> str:
    mcp.mailbox.answers["select"] = FOUND
    return mcp.token(Permission.ORGANISE)


@pytest.mark.parametrize("mode", MODES)
def test_select_messages(mode: str, mcp: McpSite, token: str) -> None:
    arguments = {"folder": "INBOX", "sender": "joerg", "body": "offer", "since": "2026-01-01"}
    result = data(mcp.call(token, "select_messages", arguments, mode))
    query = SearchQuery(sender="joerg", body="offer", since=date(2026, 1, 1))
    assert mcp.mailbox.called("select") == [((query,), {"limit": 1000})]
    assert (result["count"], result["unread"]) == (3, 2)
    assert (result["period_start"], result["period_end"]) == ("2026-01-02", "2026-12-24")
    assert result["untrusted_top_senders"] == [
        ["joerg@sender.example", 2],
        ["x" * 200 + " [cut]", 1],
    ]
    assert [each["id"] for each in result["newest"]] == [ids.encode(m.id) for m in FOUND.sample_new]
    assert [each["id"] for each in result["oldest"]] == [ids.encode(m.id) for m in FOUND.sample_old]
    assert any("untrusted_" in note for note in result["notes"])

    kept = mcp.services.mailboxes.selections.get(mcp.connection(token), result["name"])
    assert (kept.folder, kept.uidvalidity, kept.mids, kept.unread) == ("INBOX", 7, FOUND.mids, 2)
    again = data(mcp.call(token, "select_messages", arguments, mode))
    assert again["name"] != result["name"]


def test_a_selection_of_nothing_has_no_period(mcp: McpSite, token: str) -> None:
    mcp.mailbox.answers["select"] = EMPTY
    result = data(mcp.call(token, "select_messages", {"folder": "INBOX"}))
    assert result["count"] == 0 and result["name"]
    assert "period_start" not in result and "period_end" not in result


def test_select_messages_needs_a_criterion(mcp: McpSite, token: str) -> None:
    assert "filter" in error(mcp.call(token, "select_messages", {}))
    refused = error(mcp.call(token, "select_messages", {"folder": "INBOX", "limit": 5}))
    assert refused.startswith("Unknown argument.")
    assert mcp.mailbox.called("select") == []


def test_a_selection_that_is_too_large(mcp: McpSite, token: str) -> None:
    mcp.mailbox.answers["select"] = errors.TooLarge("too many")
    assert error(mcp.call(token, "select_messages", {"folder": "INBOX"})) == "too many"


def test_an_internal_error_says_that_nothing_was_changed(
    mcp: McpSite, token: str, capsys: pytest.CaptureFixture[str]
) -> None:
    mcp.mailbox.answers["select"] = RuntimeError("secret")
    text = error(mcp.call(token, "select_messages", {"folder": "INBOX"}))
    assert "internal error" in text and "Nothing was changed." in text
    assert "not known" not in text and "secret" not in text
    [call] = [event for event in events(capsys) if event["event"] == "tool_call"]
    assert call["outcome"] == "internal_error"


def test_only_the_annotation_makes_a_tool_above_read_harmless() -> None:
    [tool] = TOOLS
    assert tool.selects and not tool.changes
    bulk = ToolAnnotations(read_only_hint=False)
    assert dataclasses.replace(tool, annotations=bulk).changes  # though it selects


def test_select_messages_needs_organise(mcp: McpSite) -> None:
    reader = mcp.token(Permission.READ)
    assert "Organise" in error(mcp.call(reader, "select_messages", {"folder": "INBOX"}))


@pytest.mark.parametrize("most", ["0", "1000"])
def test_bulk_max_and_the_off_switch(most: str, tmp_path: Path, mailbox: Any) -> None:
    mailbox.answers["select"] = EMPTY
    site = McpSite(make_settings(tmp_path, MCP_BULK_MAX=most), mailbox)
    token = site.token(Permission.ORGANISE)
    with site.serve():
        listed = site.client(lambda client: client.list_tools(), MODES[0], token)
        answer = site.call(token, "select_messages", {"folder": "INBOX"})
    site.store.close()
    names = [tool.name for tool in listed.tools]
    assert "trash_messages" in names
    if most == "0":
        assert "select_messages" not in names
        assert error(answer) == "There is no tool with this name."
        assert mailbox.called("select") == []
    else:
        assert "select_messages" in names
        assert mailbox.called("select")[0][1] == {"limit": 1000}
