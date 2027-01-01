"""The tools for calendars, over HTTP with the SDK's client, and a CalDAV server behind them."""

import asyncio
import threading
import time
from collections.abc import Iterator
from dataclasses import replace
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from dav_server import MAILBOX, DavServer, etag, multistatus, response
from mcp_site import MODES, McpSite, data, error, issue_tokens, make_settings, wait_until
from oauth_server import PASSWORD, events
from test_dav_calendar import BASE, collection, found
from test_tools_contacts import new_call

from mailcow_mcp import limits
from mailcow_mcp.config import CalendarLevel, Grant, Permission
from mailcow_mcp.dav import client
from mailcow_mcp.dav.ical import parse, why_unchangeable
from mailcow_mcp.mail import errors
from mailcow_mcp.mail.ids import EventId, decode_event, encode_event
from mailcow_mcp.tools import access, calendar, results


@pytest.fixture
def dav(certificate: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[DavServer]:
    server = DavServer(certificate)
    server.password = PASSWORD
    server.base = BASE
    server.answers[BASE] = (
        207,
        multistatus(
            response(BASE, name="Calendar"),
            collection("team", "boss@example.org", "read", "write"),
            collection("holidays", "boss@example.org", "read"),
            collection("personal", MAILBOX, "read", "write"),
        ),
    )
    monkeypatch.setattr(client, "PORT", server.server_address[1])
    yield server
    server.close()


def new_site(directory: Path, certificate: Path, mailbox: Any, level: str) -> McpSite:
    env = {"MCP_ALLOW_CALENDAR": level, "MCP_TLS_CA_FILE": str(certificate)}
    # MCP_GATE takes only the name of a container, so the address is set afterwards.
    return McpSite(replace(make_settings(directory, **env), gate="127.0.0.1"), mailbox)


@pytest.fixture
def mcp(tmp_path: Path, certificate: Path, mailbox: Any, dav: DavServer) -> Iterator[McpSite]:
    site = new_site(tmp_path, certificate, mailbox, "write")
    with site.serve():
        yield site


def token(mcp: McpSite, calendar: CalendarLevel = "read", shared: bool = False) -> str:
    grant = Grant(Permission.READ, calendar=calendar, calendar_shared=shared)
    issued = asyncio.run(issue_tokens(mcp.provider, Permission.READ, grant=grant))
    access: str = issued["access_token"]
    return access


def listed(mcp: McpSite, token: str) -> set[str]:
    found = mcp.client(lambda client: client.list_tools(), MODES[0], token)
    return {each.name for each in found.tools}


def outcome(capsys: pytest.CaptureFixture[str]) -> tuple[Any, ...]:
    event = [event for event in events(capsys) if event["event"] == "tool_call"][-1]
    return event["tool"], event["count"], event["outcome"]


def writable(mcp: McpSite, token: str) -> dict[str, bool]:
    found = data(mcp.call(token, "list_calendars"))
    return {each["name"]: each["writable"] for each in found["calendars"]}


def test_list(mcp: McpSite, capsys: Any) -> None:
    access = token(mcp, "write")
    assert "list_calendars" in listed(mcp, access)
    found = data(mcp.call(access, "list_calendars"))
    own, *others = found["calendars"]
    assert own == {
        "name": "personal",
        "untrusted_title": "Title personal",
        "kind": "own",
        "writable": True,
    }
    assert [(each["name"], each["kind"], each["writable"]) for each in others] == [
        ("team", "shared", False),
        ("holidays", "shared", False),
    ]
    assert "belong to others" in others[0]["reason"]
    assert others[1]["reason"] == "You may only read this calendar."
    assert any("untrusted_" in note for note in found["notes"])
    assert outcome(capsys) == ("list_calendars", 3, "ok")


def test_writable_follows_the_rights(mcp: McpSite) -> None:
    assert writable(mcp, token(mcp)) == {"personal": False, "team": False, "holidays": False}
    shared = token(mcp, "write", shared=True)
    assert writable(mcp, shared) == {"personal": True, "team": True, "holidays": False}


def test_needs_the_right(mcp: McpSite, dav: DavServer, capsys: Any) -> None:
    access = mcp.token(Permission.READ)
    assert "list_calendars" not in listed(mcp, access)
    assert "'Read calendars'" in error(mcp.call(access, "list_calendars"))
    assert outcome(capsys) == ("list_calendars", 0, "permission_denied")
    assert dav.requests == []


def test_switched_off_for_the_server(
    tmp_path: Path, certificate: Path, mailbox: Any, dav: DavServer
) -> None:
    site = new_site(tmp_path, certificate, mailbox, "no")
    with site.serve():
        access = site.token(Permission.READ)
        assert "list_calendars" not in listed(site, access)
        assert "(MCP_ALLOW_CALENDAR)" in error(site.call(access, "list_calendars"))
    assert dav.requests == []


def test_refused_password(mcp: McpSite, dav: DavServer, capsys: Any) -> None:
    dav.password = "another one"
    access = token(mcp)
    for _ in range(2):
        assert "'Read calendars'" in error(mcp.call(access, "list_calendars"))
        assert outcome(capsys) == ("list_calendars", 0, "calendar_not_allowed")
    assert len(dav.requests) == 1 and mcp.alive(access)


def test_password_that_is_gone(mcp: McpSite, dav: DavServer, capsys: Any) -> None:
    def refuse() -> None:
        raise errors.CredentialsRejected

    dav.password = "another one"
    mcp.mailbox.on_login = refuse
    access = token(mcp)
    assert "sign in again" in error(mcp.call(access, "list_calendars"))
    assert outcome(capsys) == ("list_calendars", 0, "signed_out") and not mcp.alive(access)


def test_a_failure_is_not_an_empty_list(mcp: McpSite, dav: DavServer, capsys: Any) -> None:
    dav.answers[BASE] = (500, b"")
    assert error(mcp.call(token(mcp), "list_calendars"))
    assert outcome(capsys) == ("list_calendars", 0, "temporary")


# --- find_events

BERLIN = "DTSTART;TZID=Europe/Berlin:"
OWN = f"{BASE}personal/"


def vevent(*lines: str, title: str = "Dentist", uid: str = "1") -> str:
    return "\r\n".join(["BEGIN:VEVENT", f"UID:{uid}", f"SUMMARY:{title}", *lines, "END:VEVENT"])


def ics(*events: str) -> str:
    return "\r\n".join(["BEGIN:VCALENDAR", "VERSION:2.0", *events, "END:VCALENDAR", ""])


def one(*lines: str, title: str = "Dentist") -> str:
    return ics(vevent(*lines, title=title))


@pytest.fixture
def fill(dav: DavServer) -> Any:
    """Put events into the calendar "personal"; the others are empty."""

    def fill(*texts: str, calendar: str = "personal") -> None:
        for name in ("team", "holidays", "personal"):
            dav.answers.setdefault(f"{BASE}{name}/", (207, multistatus()))
        entries = [found(f"{i}.ics", text) for i, text in enumerate(texts)]
        answer = multistatus(*entries).replace(OWN.encode(), f"{BASE}{calendar}/".encode())
        dav.answers[f"{BASE}{calendar}/"] = (207, answer)

    fill()
    return fill


def find(mcp: McpSite, first: str = "2027-01-04", to: str = "2027-01-10", **more: Any) -> Any:
    return data(mcp.call(token(mcp), "find_events", {"from": first, "to": to, **more}))


def starts(result: Any) -> list[Any]:
    return [each.get("start") for each in result["events"]]


def test_find_one(mcp: McpSite, fill: Any, capsys: Any) -> None:
    fill(one(f"{BERLIN}20270105T100000", "DTEND;TZID=Europe/Berlin:20270105T103000"))
    result = find(mcp)
    (event,) = result["events"]
    assert decode_event(event.pop("id")) == EventId("personal", "0.ics")
    assert event == {
        "start": "2027-01-05T10:00:00+01:00",
        "end": "2027-01-05T10:30:00+01:00",
        "all_day": False,
        "time_zone": "Europe/Berlin",
        "untrusted_summary": "Dentist",
        "untrusted_calendar": "Title personal",
        "calendar_kind": "own",
        "recurring": False,
        "visibility": "public",
        "has_participants": False,
        "cancelled": False,
        "not_expanded": False,
    }
    assert (result["truncated"], result["reached_limit"], result["incomplete"]) == (False,) * 2 + (
        [],
    )
    assert outcome(capsys) == ("find_events", 1, "ok")


def test_nothing_found(mcp: McpSite, fill: Any) -> None:
    result = find(mcp)
    assert result["events"] == [] and result["incomplete"] == [] and not result["reached_limit"]


def test_series_with_a_moved_and_an_excluded_one(mcp: McpSite, fill: Any) -> None:
    zone = "RECURRENCE-ID;TZID=Europe/Berlin:"
    fill(
        ics(
            vevent(
                f"{BERLIN}20261201T100000",
                "DURATION:PT1H",
                "RRULE:FREQ=DAILY",
                "EXDATE;TZID=Europe/Berlin:20270105T100000",
            ),
            vevent(f"{zone}20270106T100000", f"{BERLIN}20270106T150000", title="Later"),
            vevent(f"{zone}20270107T100000", f"{BERLIN}20270301T100000", title="Out"),
            vevent("RECURRENCE-ID:20270201T090000Z", f"{BERLIN}20270108T080000", title="In"),
        )
    )
    result = find(mcp, "2027-01-05", "2027-01-08")
    assert [
        (e["start"][:16], e["untrusted_summary"], e["occurrence"]) for e in result["events"]
    ] == [
        ("2027-01-06T15:00", "Later", "2027-01-06T09:00:00Z"),
        ("2027-01-08T08:00", "In", "2027-02-01T09:00:00Z"),
        ("2027-01-08T10:00", "Dentist", "2027-01-08T09:00:00Z"),
        ("2027-01-09T10:00", "Dentist", "2027-01-09T09:00:00Z"),  # the 8th, west of the ocean
    ]
    assert all(e["recurring"] and not e["not_expanded"] for e in result["events"])
    assert result["events"][2]["end"] == "2027-01-08T11:00:00+01:00"


def test_what_is_already_running(mcp: McpSite, fill: Any) -> None:
    fill(
        one("DTSTART;VALUE=DATE:20270101", "DTEND;VALUE=DATE:20270105", title="Holiday"),
        one("DTSTART;VALUE=DATE:20270101", "DTEND;VALUE=DATE:20270104", title="Over"),
        one("DTSTART:20261227T080000", "DURATION:P9D", "RRULE:FREQ=MONTHLY", title="Shift"),
    )
    holiday, shift = sorted(find(mcp)["events"], key=lambda e: e["untrusted_summary"])
    assert (holiday["start"], holiday["end"], holiday["all_day"]) == (
        "2027-01-01",
        "2027-01-04",
        True,
    )
    assert (shift["start"], shift["end"]) == ("2026-12-27T08:00:00", "2027-01-05T08:00:00")
    assert shift["occurrence"] == "2026-12-27T08:00:00" and "time_zone" not in shift


def test_any_offset_of_the_user(mcp: McpSite, fill: Any, dav: DavServer) -> None:
    fill(
        *(
            one(f"DTSTART:{time}", title=time)
            for time in ("20270103T095900Z", "20270103T100000Z", "20270105T115900Z")
        ),
        one("DTSTART:20270105T120000Z", title="too late"),
    )
    assert starts(find(mcp, "2027-01-04", "2027-01-04")) == [
        "2027-01-03T10:00:00+00:00",
        "2027-01-05T11:59:00+00:00",
    ]
    assert any(b'start="20270103T000000Z" end="20270106T000000Z"' in body for body in dav.bodies)


@pytest.mark.parametrize("rule", ["", "RRULE:FREQ=DAILY"])
def test_unknown_zone(mcp: McpSite, fill: Any, rule: str) -> None:
    fill(one("DTSTART;TZID=Nowhere/City:20270105T100000", *filter(None, [rule])))
    result = find(mcp)
    (event,) = result["events"]
    assert event["untrusted_unknown_time_zone"] == "Nowhere/City"
    assert event["stored_start"] == "2027-01-05T10:00:00" and event["not_expanded"]
    assert "start" not in event and "time_zone" not in event
    assert any("does not know the zone" in note for note in result["notes"])


def test_unknown_zone_of_the_end(mcp: McpSite, fill: Any) -> None:
    fill(one(f"{BERLIN}20270102T100000", "DTEND;TZID=Nowhere:20270104T100000"))
    (event,) = find(mcp)["events"]
    assert event["untrusted_unknown_time_zone"] == "Nowhere" and "end" not in event


def test_rule_that_is_not_expanded(mcp: McpSite, fill: Any) -> None:
    fill(
        one(f"{BERLIN}20270105T100000", "RRULE:FREQ=HOURLY", title="Odd"),
        *(one(f"{BERLIN}20270106T100000") for _ in range(3)),
    )
    result = find(mcp, limit=1)
    assert result["truncated"]
    timed, odd = result["events"]
    assert timed["start"] and odd["untrusted_summary"] == "Odd"
    assert odd["not_expanded"] and odd["untrusted_rule"] == "FREQ=HOURLY" and "start" not in odd
    assert any("never call the time free" in note for note in result["notes"])


def test_times_are_shown_also_if_not_expanded(mcp: McpSite, fill: Any) -> None:
    # The start does not fit the rule, which the standard does not define.
    fill(one(f"{BERLIN}20270105T100000", "RRULE:FREQ=WEEKLY;BYDAY=WE"))
    events = find(mcp)["events"]
    assert [e["start"][:10] for e in events] == ["2027-01-05", "2027-01-06"]
    assert all(e["not_expanded"] and e["untrusted_rule"] for e in events)


def test_series_share_the_limits(mcp: McpSite, fill: Any, monkeypatch: Any) -> None:
    series = one("DTSTART:20270104T080000Z", "RRULE:FREQ=DAILY;COUNT=5", title="Series")
    fill(series, series, one("DTSTART:20270105T090000Z", title="Single"))
    assert len(find(mcp)["events"]) == 11
    # The first series takes 5 occurrences, and 6 steps to see its end.
    for name, value, expected in (("MAX_ALL_STEPS", 7, 7), ("MAX_OCCURRENCES", 7, 8)):
        with monkeypatch.context() as patch:
            patch.setattr(calendar, name, value)
            result = find(mcp)
        assert result["reached_limit"] and len([s for s in starts(result) if s]) == expected
        assert any(e["not_expanded"] for e in result["events"])
        assert "Single" in [e["untrusted_summary"] for e in result["events"]]
        assert any("Not everything was read" in note for note in result["notes"])


def test_many_events_without_times(mcp: McpSite, fill: Any) -> None:
    fill(*[one("DTSTART:20270104T080000Z", "RRULE:FREQ=HOURLY")] * 21)
    result = find(mcp)
    assert len(result["events"]) == 20 and result["truncated"] and result["reached_limit"]


def test_query(mcp: McpSite, fill: Any) -> None:
    fill(
        one("DTSTART:20270105T080000Z", "LOCATION:Große Straße", title="Arzt"),
        one("DTSTART:20270106T080000Z", title="Other"),
    )
    assert starts(find(mcp, query="STRASSE arzt")) == ["2027-01-05T08:00:00+00:00"]
    assert find(mcp, query="nobody")["events"] == []


def test_one_calendar(mcp: McpSite, fill: Any, dav: DavServer) -> None:
    fill(one("DTSTART:20270105T080000Z"), calendar="team")
    assert len(find(mcp, calendar="team")["events"]) == 1
    assert [path for method, path, _ in dav.requests if method == "REPORT"] == [f"{BASE}team/"]
    text = {"from": "2027-01-05", "to": "2027-01-05", "calendar": "nobody"}
    assert "list_calendars" in error(mcp.call(token(mcp), "find_events", text))


@pytest.mark.parametrize(
    ("first", "to"),
    [("2027-01-01", "2027-04-03"), ("2027-01-02", "2027-01-01"), ("0001-01-01", "0001-01-02")],
)
def test_refused_ranges(mcp: McpSite, dav: DavServer, first: str, to: str) -> None:
    assert error(mcp.call(token(mcp), "find_events", {"from": first, "to": to}))
    assert dav.requests == []


def test_longest_range(mcp: McpSite, fill: Any) -> None:
    assert find(mcp, "2027-01-01", "2027-04-02")["events"] == []


@pytest.mark.parametrize(
    ("text", "reason"),
    [
        ("nonsense", "unreadable_events"),
        (ics(), "unreadable_events"),
        # The second event is not read, so it is not known whether it fits.
        (ics(vevent(), vevent(title="Hidden")), "unreadable_events"),
        (one("X-A:" + "a" * client.MAX_EVENT_READ), "event_too_large"),
    ],
)
def test_events_that_cannot_be_read(mcp: McpSite, fill: Any, text: str, reason: str) -> None:
    fill(text)
    result = find(mcp, query="hidden")
    assert result["events"] == []
    assert result["incomplete"] == [{"untrusted_calendar": "Title personal", "reason": reason}]
    assert result["reached_limit"] == (reason == "event_too_large")
    assert any("Not everything was read" in note for note in result["notes"])


def test_calendars_that_fail(mcp: McpSite, fill: Any, dav: DavServer, capsys: Any) -> None:
    dav.answers[f"{BASE}team/"] = (500, b"")
    result = find(mcp)
    assert result["incomplete"] == [{"untrusted_calendar": "Title team", "reason": "failed"}]
    dav.answers[OWN] = dav.answers[f"{BASE}holidays/"] = (500, b"")
    range_ = {"from": "2027-01-05", "to": "2027-01-05"}
    assert error(mcp.call(token(mcp), "find_events", range_))
    assert outcome(capsys) == ("find_events", 0, "temporary")


def test_deadline(mcp: McpSite, fill: Any, dav: DavServer, monkeypatch: Any) -> None:
    fill(one("DTSTART:20270105T080000Z"))
    monkeypatch.setattr(access, "CONTACT_SECONDS", 2.0)
    dav.answers[f"{BASE}team/"] = lambda handler: time.sleep(1.5)
    result = find(mcp)
    assert len(result["events"]) == 1 and result["reached_limit"]
    assert [each["reason"] for each in result["incomplete"]] == ["time", "time"]


def test_the_21st_calendar(mcp: McpSite, dav: DavServer) -> None:
    names = [f"c{number}" for number in range(21)]
    dav.answers[BASE] = (207, multistatus(*(collection(n, MAILBOX, "read") for n in names)))
    for name in names:
        dav.answers[f"{BASE}{name}/"] = (207, multistatus())
    result = find(mcp)
    assert [each["reason"] for each in result["incomplete"]] == ["too_many_calendars"]
    assert result["reached_limit"]


def test_hostile_events_end_soon() -> None:
    arguments = calendar.FindEvents.model_validate_json('{"from":"2027-01-01","to":"2027-04-02"}')
    own = client.Calendar("personal", "Mine", "own", True, None)
    override = "BEGIN:VEVENT\r\nUID:1\r\nRECURRENCE-ID:{0}\r\nDTSTART:{0}\r\nEND:VEVENT"
    times = [
        (datetime(2027, 1, 1) + timedelta(minutes=n)).strftime("%Y%m%dT%H%M%SZ")
        for n in range(10_000)
    ]
    marks = "\u0301\u0316" * 100_000
    for text in (
        ics(
            vevent("DTSTART:20270101T000000Z", "RRULE:FREQ=DAILY"),
            *(override.format(each) for each in times),
        ),
        one("DTSTART:20270101T000000Z", "RDATE:" + ",".join(times * 4)),
        one("DTSTART:20270101T000000Z", "DURATION:P99999W", "RRULE:FREQ=DAILY"),
        one("DTSTART:00010101T000000Z", "RRULE:FREQ=DAILY;COUNT=999999999"),
        one("DTSTART:20270101T000000Z", f"LOCATION:{marks}", title=marks),
    ):
        search = calendar._Search(arguments)
        began = time.process_time()
        assert search.rows(own, "a.ics", parse(text.encode()))
        assert time.process_time() - began < 3


def test_no_text_in_the_log(mcp: McpSite, fill: Any, capsys: Any) -> None:
    fill(one("DTSTART:20270105T080000Z", title="Secret"), "Secret nonsense")
    find(mcp, query="secret", calendar="personal")
    logged = str(events(capsys)).lower()
    assert "secret" not in logged and "personal" not in logged


WEEKLY = one(f"{BERLIN}20260107T100000", "DURATION:PT1H", "RRULE:FREQ=WEEKLY", title="Weekly")


def titles(result: Any) -> list[str]:
    return [each["untrusted_summary"] for each in result["events"]]


def test_a_hostile_series_leaves_steps_for_others(mcp: McpSite, fill: Any) -> None:
    hostile = "RRULE:FREQ=DAILY;COUNT=999999999"
    fill(one("DTSTART:19000101T080000Z", hostile, title="Hostile"), WEEKLY)
    result = find(mcp)
    assert titles(result) == ["Weekly", "Hostile"] and result["reached_limit"]
    assert [e["not_expanded"] for e in result["events"]] == [False, True]


@pytest.mark.parametrize("rule", ["FREQ=DAILY", "FREQ=DAILY;COUNT=5000"])
def test_long_events_of_one_series_do_not_fill_the_result(
    mcp: McpSite, fill: Any, rule: str
) -> None:
    fill(
        one("DTSTART:20200101T000000Z", "DTEND:20400101T000000Z", f"RRULE:{rule}", title="Long"),
        WEEKLY,
        one("DTSTART:20270107T080000Z", title="Single"),
    )
    result = find(mcp, limit=50)
    assert not result["truncated"] and not result["reached_limit"]
    assert {"Weekly", "Single"} <= set(titles(result))
    long = [e["start"] for e in result["events"] if e["untrusted_summary"] == "Long"]
    assert long[:2] == ["2027-01-03T00:00:00+00:00", "2027-01-04T00:00:00+00:00"]
    assert len(long) == 9
    assert any("overlap" in note for note in result["notes"])


def test_long_events_far_apart(mcp: McpSite, fill: Any) -> None:
    fill(one("DTSTART:20200601T000000Z", "DURATION:P3650D", "RRULE:FREQ=YEARLY"))
    assert starts(find(mcp)) == ["2026-06-01T00:00:00+00:00"]


def test_the_one_that_ends_last_is_kept(mcp: McpSite, fill: Any) -> None:
    fill(
        ics(
            vevent("DTSTART:20270101T080000Z", "DURATION:PT72H", "RRULE:FREQ=DAILY;COUNT=3"),
            vevent(
                "RECURRENCE-ID:20270101T080000Z",
                "DTSTART:20270101T080000Z",
                "DTEND:20270201T080000Z",
                title="Longest",
            ),
            vevent(
                "RECURRENCE-ID:20270102T080000Z",
                "DTSTART:20270102T080000Z",
                "DTEND:20270301T080000Z",
                "STATUS:CANCELLED",
                title="Cancelled",
            ),
        )
    )
    result = find(mcp)
    assert titles(result) == ["Longest", "Cancelled"]
    assert [e["cancelled"] for e in result["events"]] == [False, True]


def test_one_series_takes_only_its_share(mcp: McpSite, fill: Any) -> None:
    times = [f"20270105T{n // 60:02}{n % 60:02}00Z" for n in range(500)]
    fill(one("DTSTART:20270105T000000Z", "RDATE:" + ",".join(times), title="Many"), WEEKLY)
    search = calendar._Search(
        calendar.FindEvents.model_validate_json('{"from":"2027-01-04","to":"2027-01-10"}')
    )
    own = client.Calendar("personal", "Mine", "own", True, None)
    many = one("DTSTART:20270105T000000Z", "RDATE:" + ",".join(times))
    rows = search.rows(own, "a.ics", parse(many.encode()))
    assert len(rows) == 400 and search.limited and search.occurrences == 1600
    assert all(row.item.not_expanded for row in rows)
    assert find(mcp)["reached_limit"]


def test_cancelled(mcp: McpSite, fill: Any) -> None:
    text = one("DTSTART:20270105T080000Z", "STATUS:Cancelled")
    fill(text)
    (event,) = find(mcp)["events"]
    assert event["cancelled"]
    master = parse(text.encode()).master
    assert master and "STATUS:Cancelled" in master.extra_lines


@pytest.mark.parametrize("field", ["SUMMARY", "LOCATION"])
def test_text_that_is_not_searched_to_its_end(mcp: McpSite, fill: Any, field: str) -> None:
    line = f"{field}:needle {'x' * 500} hidden"
    fill(ics(f"BEGIN:VEVENT\r\nUID:1\r\nDTSTART:20270105T080000Z\r\n{line}\r\nEND:VEVENT"))
    result = find(mcp, query="hidden")
    assert result["events"] == [] and result["reached_limit"]
    assert [each["reason"] for each in result["incomplete"]] == ["text_too_long"]
    assert any("text_too_long" in note for note in result["notes"])
    result = find(mcp, query="needle")
    assert len(result["events"]) == 1 and result["incomplete"] == []


@pytest.mark.parametrize(
    ("start", "duration", "end"),
    [
        ("20270327T120000", "P1D", "2027-03-28T12:00:00+02:00"),
        ("20270327T120000", "PT24H", "2027-03-28T13:00:00+02:00"),
        ("20270327T120000", "P1DT2H", "2027-03-28T14:00:00+02:00"),
        ("20271030T120000", "P1D", "2027-10-31T12:00:00+01:00"),
        ("20271030T120000", "P1W", "2027-11-06T12:00:00+01:00"),
        ("20271030T120000", "PT24H", "2027-10-31T11:00:00+01:00"),
    ],
)
@pytest.mark.parametrize("rule", [[], ["RRULE:FREQ=MONTHLY"]])
def test_days_over_a_change_of_the_clock(
    mcp: McpSite, fill: Any, start: str, duration: str, end: str, rule: list[str]
) -> None:
    fill(one(f"{BERLIN}{start}", f"DURATION:{duration}", *rule))
    day = f"{start[:4]}-{start[4:6]}-{start[6:8]}"
    assert [each["end"] for each in find(mcp, day, day)["events"]] == [end]


def test_covered_events_that_began_long_ago_are_mentioned(mcp: McpSite, fill: Any) -> None:
    fill(one("DTSTART:20260115T080000Z", "DURATION:P90D", "RRULE:FREQ=MONTHLY"))
    result = find(mcp)
    assert starts(result) == ["2026-12-15T08:00:00+00:00"]
    assert any("overlap" in note for note in result["notes"])
    # Those of October and November are over.
    fill(one("DTSTART:20260115T080000Z", "DURATION:P40D", "RRULE:FREQ=MONTHLY"))
    result = find(mcp)
    assert len(result["events"]) == 1
    assert not any("overlap" in note for note in result["notes"])


# --- get_event


def get(
    mcp: McpSite,
    dav: DavServer,
    text: str,
    occurrence: str | None = None,
    calendar: str = "personal",
    access: str | None = None,
) -> Any:
    dav.answers[f"{BASE}{calendar}/0.ics"] = (200, text.encode())
    arguments = {"id": encode_event(EventId(calendar, "0.ics"))}
    if occurrence:
        arguments["occurrence"] = occurrence
    return mcp.call(access or token(mcp, "write"), "get_event", arguments)


def test_get_all_fields(mcp: McpSite, dav: DavServer, capsys: Any) -> None:
    text = one(
        f"{BERLIN}20270105T100000",
        "DTEND;TZID=Europe/Berlin:20270105T103000",
        "LOCATION:Main street",
        "DESCRIPTION:Bring the card",
        "CLASS:PRIVATE",
        "URL:https://example.org/a",
        "ATTACH:https://example.org/b",
    )
    event = data(get(mcp, dav, text))["event"]
    assert decode_event(event["id"]) == EventId("personal", "0.ics")
    assert event["start"] == "2027-01-05T10:00:00+01:00"
    assert event["end"] == "2027-01-05T10:30:00+01:00"
    assert event["untrusted_location"] == "Main street"
    assert event["untrusted_description"] == "Bring the card"
    assert event["untrusted_links"] == ["https://example.org/a", "https://example.org/b"]
    assert (event["visibility"], event["cancelled"]) == ("private", False)
    assert event["version"] == etag(text)
    assert event["changeable"] is True and "why_not" not in event
    assert outcome(capsys) == ("get_event", 1, "ok")


def test_get_participants(mcp: McpSite, dav: DavServer, capsys: Any) -> None:
    text = one(
        "DTSTART:20270105T100000Z",
        'ORGANIZER;CN="The boss":mailto:boss@example.org',
        "ATTENDEE;PARTSTAT=ACCEPTED:mailto:me@example.org",
    )
    event = data(get(mcp, dav, text))["event"]
    assert (event["changeable"], event["why_not"]) == (False, "has_participants")
    assert event["untrusted_participants"] == [
        {
            "role": "organizer",
            "untrusted_email": "boss@example.org",
            "untrusted_name": "The boss",
        },
        {"role": "attendee", "untrusted_email": "me@example.org", "untrusted_status": "ACCEPTED"},
    ]
    assert "boss" not in capsys.readouterr().out


@pytest.mark.parametrize(
    "text, why",
    [
        (one("DTSTART:20270105T100000Z", "X-A:\x01"), "unsupported_event"),
        (one("DTSTART:20270105T100000Z", "no name"), "unsupported_event"),
    ],
)
def test_get_unsupported(mcp: McpSite, dav: DavServer, text: str, why: str) -> None:
    event = data(get(mcp, dav, text))["event"]
    assert (event["changeable"], event["why_not"]) == (False, why)


def test_why_not_of_what_is_no_calendar() -> None:
    assert why_unchangeable(b"nonsense") == "unsupported_event"


def test_get_what_cannot_be_read(mcp: McpSite, dav: DavServer) -> None:
    assert "cannot be read" in error(get(mcp, dav, "nonsense"))


def test_get_in_a_calendar_that_is_not_writable(mcp: McpSite, dav: DavServer) -> None:
    text = one("DTSTART:20270105T100000Z")
    event = data(get(mcp, dav, text, calendar="holidays"))["event"]
    assert (event["changeable"], event["why_not"]) == (False, "You may only read this calendar.")
    event = data(get(mcp, dav, text, access=token(mcp)))["event"]
    assert event["changeable"] is False and "only read calendars" in event["why_not"]


def test_get_series(mcp: McpSite, dav: DavServer) -> None:
    master = vevent(
        f"{BERLIN}20270105T100000",
        "DURATION:PT1H",
        "RRULE:FREQ=WEEKLY;COUNT=4",
        "EXDATE;TZID=Europe/Berlin:20270112T100000",
    )
    moved = vevent(
        "RECURRENCE-ID;TZID=Europe/Berlin:20270119T100000",
        f"{BERLIN}20270120T100000",
        title="Moved",
    )
    text = ics(master, moved)
    series = data(get(mcp, dav, text))["event"]
    assert series["untrusted_rule"] == "FREQ=WEEKLY;COUNT=4"
    assert series["exceptions"]["excluded"] == ["2027-01-12T09:00:00Z"]
    (changed,) = series["exceptions"]["changed"]
    assert (changed["occurrence"], changed["untrusted_summary"]) == (
        "2027-01-19T09:00:00Z",
        "Moved",
    )
    third = data(get(mcp, dav, text, "2027-01-26T09:00:00Z"))["event"]
    assert (third["start"], third["end"]) == (
        "2027-01-26T10:00:00+01:00",
        "2027-01-26T11:00:00+01:00",
    )
    assert (
        data(get(mcp, dav, text, "2027-01-19T09:00:00Z"))["event"]["untrusted_summary"] == "Moved"
    )
    for wrong in ("2027-01-12T09:00:00Z", "2027-01-27T09:00:00Z", "tomorrow"):
        assert "no such occurrence" in error(get(mcp, dav, text, wrong))


def test_get_cuts_and_says_so(mcp: McpSite, dav: DavServer) -> None:
    people = [f"ATTENDEE:mailto:{i}@example.org" for i in range(101)]
    text = one("DTSTART:20270105T100000Z", f"DESCRIPTION:{'a' * 10001}", *people)
    found = data(get(mcp, dav, text))
    assert len(found["event"]["untrusted_participants"]) == 100
    assert found["event"]["shortened"] == ["description", "participants"]
    assert any("shortened" in note for note in found["notes"])


def test_get_participants_with_the_right_to_invite() -> None:
    grant = Grant(Permission.SEND, calendar="write", calendar_invite=True)
    own = client.Calendar("personal", "Mine", "own", True, None)
    text = one("DTSTART:20270105T100000Z", "ATTENDEE:mailto:a@example.org")
    event = calendar._details(own, grant, client.RawEvent("0.ics", "1", text.encode()), None)
    assert (event.changeable, event.why_not) == (False, "has_participants")


def test_get_at_the_last_day_there_is(mcp: McpSite, dav: DavServer) -> None:
    text = one("DTSTART;TZID=Asia/Tokyo:99991231T230000", "DTEND:99991231T235900Z")
    event = data(get(mcp, dav, text))["event"]
    assert event["start"] == "9999-12-31T23:00:00+09:00" and "end" not in event


def test_get_occurrence_of_a_series_without_a_rule(mcp: McpSite, dav: DavServer) -> None:
    moved = vevent("RECURRENCE-ID:20270112T100000Z", "DTSTART:20270113T100000Z")
    text = ics(vevent("DTSTART:20270105T100000Z"), moved)
    event = data(get(mcp, dav, text, "2027-01-05T10:00:00Z"))["event"]
    assert event["start"] == "2027-01-05T10:00:00+00:00"


def test_find_with_an_end_after_the_last_day(mcp: McpSite, fill: Any) -> None:
    fill(one("DTSTART;TZID=Asia/Tokyo:20270105T100000", "DTEND:99991231T235900Z"))
    result = find(mcp)
    (event,) = result["events"]
    assert event["start"] == "2027-01-05T10:00:00+09:00" and "end" not in event
    assert result["incomplete"] == []


# --- find_free_time


def free(mcp: McpSite, day: str = "2027-01-05", to: str = "", **more: Any) -> Any:
    arguments = {"from": day, "to": to or day, "minutes": 30, "time_zone": "Europe/Berlin"}
    arguments |= {"hours_from": 8, "hours_to": 18, **more}
    return data(mcp.call(token(mcp), "find_free_time", arguments))


def gaps(result: Any) -> list[str]:
    """Each as day and hours, without the offset."""
    return [f"{gap['start'][8:16]}-{gap['end'][11:16]}" for gap in result["gaps"]]


def busy(start: str, end: str, *lines: str) -> str:
    return one(f"DTSTART;TZID=Europe/Berlin:{start}", f"DTEND;TZID=Europe/Berlin:{end}", *lines)


def test_free_time(mcp: McpSite, fill: Any, dav: DavServer, capsys: Any) -> None:
    fill(
        busy("20270105T100000", "20270105T110000"),
        busy("20270105T103000", "20270105T120000"),
        busy("20270105T122000", "20270105T130000"),  # 20 minutes are too short
        one("DTSTART:20270105T150000Z", "DURATION:PT5H"),
    )
    result = free(mcp)
    assert result["gaps"] == [
        {"start": "2027-01-05T08:00:00+01:00", "end": "2027-01-05T10:00:00+01:00"},
        {"start": "2027-01-05T13:00:00+01:00", "end": "2027-01-05T16:00:00+01:00"},
    ]
    assert result["certain"] and not result["truncated"] and result["incomplete"] == []
    assert outcome(capsys) == ("find_free_time", 2, "ok")
    # Only the own calendars are read.
    assert {path for method, path, _ in dav.requests if method == "REPORT"} == {OWN}


def test_free_time_of_whole_days_is_not_cut_at_midnight(mcp: McpSite, fill: Any) -> None:
    fill(one("DTSTART;VALUE=DATE:20270106"))
    result = free(mcp, "2027-01-04", "2027-01-07", hours_from=0, hours_to=24, minutes=1440)
    assert [(g["start"][:16], g["end"][:16]) for g in result["gaps"]] == [
        ("2027-01-04T00:00", "2027-01-06T00:00"),
        ("2027-01-07T00:00", "2027-01-08T00:00"),
    ]


def test_free_time_without_what_does_not_block(mcp: McpSite, fill: Any) -> None:
    zone = "RECURRENCE-ID;TZID=Europe/Berlin:"
    fill(
        busy("20270105T080000", "20270105T180000", "STATUS:CANCELLED"),
        busy("20270105T080000", "20270105T180000", "TRANSP:TRANSPARENT"),
        one(f"{BERLIN}20270105T080000", "RRULE:FREQ=HOURLY", "TRANSP:TRANSPARENT"),
        ics(
            vevent(f"{BERLIN}20270104T090000", "DURATION:PT1H", "RRULE:FREQ=DAILY"),
            vevent(
                f"{zone}20270105T090000",
                f"{BERLIN}20270105T090000",
                "DURATION:PT1H",
                "TRANSP:TRANSPARENT",
            ),
        ),
        ics(
            vevent(
                f"{BERLIN}20270104T120000",
                "DURATION:PT1H",
                "RRULE:FREQ=DAILY",
                "TRANSP:TRANSPARENT",
            ),
            vevent(f"{zone}20270106T120000", f"{BERLIN}20270106T120000", "DURATION:PT1H"),
        ),
    )
    result = free(mcp, "2027-01-05", "2027-01-06")
    assert gaps(result) == ["05T08:00-18:00", "06T08:00-09:00", "06T10:00-12:00", "06T13:00-18:00"]
    assert result["certain"]


@pytest.mark.parametrize(
    "lines",
    [("TRANSP:TRANSPARENT", "TRANSP:OPAQUE"), ("STATUS:CANCELLED", "STATUS:CONFIRMED")],
)
def test_contradictions_block(mcp: McpSite, fill: Any, lines: tuple[str, str]) -> None:
    fill(busy("20270105T080000", "20270105T170000", *lines))
    assert gaps(free(mcp)) == ["05T17:00-18:00"]


def test_free_time_takes_local_times_in_the_zone(mcp: McpSite, fill: Any) -> None:
    fill(
        one("DTSTART:20270105T090000", "DURATION:PT1H"),
        one("DTSTART;VALUE=DATE:20270106", "RRULE:FREQ=WEEKLY"),
    )
    for zone in ("Asia/Tokyo", "America/Los_Angeles"):
        result = free(mcp, "2027-01-05", "2027-01-07", time_zone=zone)
        assert gaps(result) == ["05T08:00-09:00", "05T10:00-18:00", "07T08:00-18:00"]


@pytest.mark.parametrize(
    ("event", "day", "expected"),
    [
        # The clock goes forward on 2027-03-28 and back on 2027-10-31.
        (["DTSTART;VALUE=DATE:20270328"], "2027-03-28", ["29T00:00-06:00"]),
        (["DTSTART;VALUE=DATE:20271031"], "2027-10-31", ["01T00:00-06:00"]),
        (
            [f"{BERLIN}20271030T200000", "DTEND;TZID=Europe/Berlin:20271031T050000"],
            "2027-10-31",
            ["31T05:00-06:00", "01T00:00-06:00"],
        ),
        (
            ["DTSTART:20270327T200000", "DTEND:20270328T050000"],
            "2027-03-28",
            ["28T05:00-06:00", "29T00:00-06:00"],
        ),
        # The first night has 9 hours; whether this one has 9 or 10 is read differently.
        (
            [
                f"{BERLIN}20271002T200000",
                "DTEND;TZID=Europe/Berlin:20271003T050000",
                "RRULE:FREQ=WEEKLY",
            ],
            "2027-10-31",
            ["31T05:00-06:00", "01T00:00-06:00"],
        ),
    ],
)
def test_free_time_and_summer_time(
    mcp: McpSite, fill: Any, event: list[str], day: str, expected: list[str]
) -> None:
    fill(one(*event))
    following = (datetime.fromisoformat(day) + timedelta(days=1)).date().isoformat()
    result = free(mcp, day, following, hours_from=0, hours_to=6)
    assert gaps(result) == expected and result["certain"]


def test_find_events_shows_the_end_after_a_change_of_the_clock(mcp: McpSite, fill: Any) -> None:
    fill(busy("20271030T200000", "20271031T080000"))
    (event,) = find(mcp, "2027-10-30", "2027-10-31")["events"]
    assert event["end"] == "2027-10-31T08:00:00+01:00"


def test_long_events_block_until_the_last_ends(mcp: McpSite, fill: Any) -> None:
    fill(one("DTSTART:20270101T080000Z", "DURATION:PT100H", "RRULE:FREQ=DAILY;COUNT=2"))
    # Until 2027-01-06 at 13:00 in Berlin.
    result = free(mcp, "2027-01-05", "2027-01-06")
    assert gaps(result) == ["06T13:00-18:00"] and result["certain"]


def test_more_events_than_find_events_lists(mcp: McpSite, fill: Any) -> None:
    every = [
        busy(f"20270105T{n // 6:02}{n % 6}000", f"20270105T{n // 6:02}{n % 6}900")
        for n in range(120)
    ]
    fill(*every)
    assert gaps(free(mcp, hours_to=24, minutes=10)) == ["05T19:59-00:00"]


@pytest.mark.parametrize(
    "text",
    [
        "nonsense",
        ics(),
        ics(vevent(f"{BERLIN}20270105T080000", "STATUS:CANCELLED"), vevent(title="Hidden")),
        one("X-A:" + "a" * client.MAX_EVENT_READ),
        one(f"{BERLIN}20270101T100000", "RRULE:FREQ=HOURLY"),
        one("DTSTART;TZID=Nowhere:20270105T100000"),
        one(f"{BERLIN}20270105T100000", "DTEND;TZID=Nowhere:20270105T110000"),
        one(f"{BERLIN}20270105T100000", "DTEND:nonsense"),
        one("DTSTART:19000101T080000Z", "RRULE:FREQ=DAILY;COUNT=999999999"),
        # They began the day before, and their end is wrong.
        busy("20270104T220000", "20270104T060000"),
        one(f"{BERLIN}20270104T220000", "DURATION:-PT9H"),
        one("DTSTART;VALUE=DATE:20270104", "DTEND;VALUE=DATE:20270103"),
        one("DTSTART;VALUE=DATE:20270104", "DURATION:PT36H"),
        one("DTSTART;VALUE=DATE:20270101", "DURATION:P4DT12H"),
        busy("20260104T220000", "20260104T060000", "RRULE:FREQ=DAILY"),
    ],
)
def test_gaps_that_are_not_certain(mcp: McpSite, fill: Any, text: str) -> None:
    fill(text)
    result = free(mcp, hours_from=0, hours_to=24)
    assert not result["certain"]
    assert result["incomplete"] or result["unclear_events"] == 1
    assert any("not certain" in note for note in result["notes"])


def test_an_old_event_with_a_wrong_end_is_over(mcp: McpSite, fill: Any) -> None:
    fill(
        busy("20270101T220000", "20270101T060000"),
        one("DTSTART;VALUE=DATE:20270101", "DTEND;VALUE=DATE:20261231"),
    )
    result = free(mcp)
    assert gaps(result) == ["05T08:00-18:00"] and result["certain"]


@pytest.mark.parametrize(
    ("start", "end"),
    [
        (f"{BERLIN}20271002T200000", "DTEND;TZID=Europe/Paris:20271003T050000"),
        (f"{BERLIN}20271002T200000", "DTEND:20271003T030000Z"),
        ("DTSTART:20271002T180000Z", "DTEND;TZID=Europe/Paris:20271003T050000"),
    ],
)
def test_series_with_two_zones(mcp: McpSite, fill: Any, start: str, end: str) -> None:
    fill(one(start, end, "RRULE:FREQ=WEEKLY"))
    result = free(mcp, "2027-10-31", hours_from=0, hours_to=6)
    assert gaps(result) == ["31T05:00-06:00"]


def test_free_time_reaches_the_limit_of_occurrences(
    mcp: McpSite, fill: Any, monkeypatch: Any
) -> None:
    fill(one("DTSTART:20270104T080000Z", "DURATION:PT1H", "RRULE:FREQ=DAILY"))
    monkeypatch.setattr(calendar, "MAX_OCCURRENCES", 2)
    assert not free(mcp, "2027-01-04", "2027-01-08")["certain"]


def test_free_time_if_calendars_fail(mcp: McpSite, fill: Any, dav: DavServer, capsys: Any) -> None:
    two = [collection("personal", MAILBOX, "read"), collection("work", MAILBOX, "read")]
    dav.answers[BASE] = (207, multistatus(*two))
    dav.answers[f"{BASE}work/"] = (500, b"")
    result = free(mcp)
    assert not result["certain"]
    assert result["incomplete"] == [{"untrusted_calendar": "Title work", "reason": "failed"}]
    dav.answers[OWN] = (500, b"")
    range_ = {"from": "2027-01-05", "to": "2027-01-05", "minutes": 30, "time_zone": "UTC"}
    assert error(mcp.call(token(mcp), "find_free_time", range_))
    assert outcome(capsys) == ("find_free_time", 0, "temporary")
    # Without any own calendar, nothing is known.
    dav.answers[BASE] = (207, multistatus(collection("team", "boss@example.org", "read")))
    assert "own calendar" in error(mcp.call(token(mcp), "find_free_time", range_))
    # A calendar whose owner is not known can be an own one.
    nobody = collection("lost", "", "read")
    dav.answers[BASE] = (207, multistatus(two[0], nobody))
    dav.answers[OWN] = (207, multistatus())
    assert not free(mcp)["certain"]


def test_free_time_of_the_21st_calendar(mcp: McpSite, dav: DavServer) -> None:
    names = [f"c{number}" for number in range(21)]
    dav.answers[BASE] = (207, multistatus(*(collection(n, MAILBOX, "read") for n in names)))
    for name in names:
        dav.answers[f"{BASE}{name}/"] = (207, multistatus())
    result = free(mcp)
    assert [e["reason"] for e in result["incomplete"]] == ["too_many_calendars"]
    assert not result["certain"]


def test_at_most_20_gaps(mcp: McpSite, fill: Any) -> None:
    result = free(mcp, "2027-01-01", "2027-01-20")
    assert len(result["gaps"]) == 20 and not result["truncated"]
    result = free(mcp, "2027-01-01", "2027-01-31")
    assert len(result["gaps"]) == 20 and result["truncated"] and result["certain"]
    assert any("more gaps" in note for note in result["notes"])


@pytest.mark.parametrize(
    "wrong",
    [
        {"to": "2027-02-05"},
        {"to": "2027-01-04"},
        {"time_zone": "Nowhere/City"},
        {"time_zone": "localtime"},
        {"hours_from": 18, "hours_to": 18},
    ],
)
def test_refused_free_time(mcp: McpSite, dav: DavServer, wrong: dict[str, Any]) -> None:
    arguments = {"from": "2027-01-05", "to": "2027-01-05", "minutes": 30, "time_zone": "UTC"}
    assert error(mcp.call(token(mcp), "find_free_time", {**arguments, **wrong}))
    del arguments["time_zone"]
    assert error(mcp.call(token(mcp), "find_free_time", arguments))
    assert dav.requests == []


# --- create_event

TIMED = {
    "title": "Dentist",
    "start": "2027-01-05T10:00",
    "end": "2027-01-05T10:30",
    "time_zone": "Europe/Berlin",
}
WHOLE = {"title": "Holiday", "start": "2027-01-05", "all_day": True}


def create(mcp: McpSite, access: str | None = None, **more: Any) -> Any:
    arguments = {key: value for key, value in (TIMED | more).items() if value is not None}
    return mcp.call(access or token(mcp, "write"), "create_event", arguments)


def whole(mcp: McpSite, **more: Any) -> Any:
    return mcp.call(token(mcp, "write"), "create_event", WHOLE | more)


@pytest.fixture
def stored(dav: DavServer) -> dict[str, str]:
    """What is in the calendar "personal"; "team" can be written, too."""
    for name, owner in (("personal", MAILBOX), ("team", "boss@example.org")):
        dav.books[name] = (owner, {})
    return dav.books["personal"][1]


def sent(dav: DavServer) -> list[str]:
    return [path for method, path, _ in dav.requests if method not in ("PROPFIND", "GET")]


def test_create(mcp: McpSite, dav: DavServer, stored: dict[str, str], capsys: Any) -> None:
    more = {"location": "Main street", "description": "Bring; the, card\nand me"}
    result = data(create(mcp, reminder_minutes=15, **more))
    event = result["event"]
    ((name, text),) = stored.items()
    assert result["status"] == "created" and result["id"] == event["id"]
    assert decode_event(event["id"]) == EventId("personal", name)
    assert (event["start"], event["end"]) == (
        "2027-01-05T10:00:00+01:00",
        "2027-01-05T10:30:00+01:00",
    )
    assert event["untrusted_summary"] == "Dentist" and event["untrusted_location"] == "Main street"
    assert event["untrusted_description"] == more["description"]
    assert (event["visibility"], event["reminder_minutes"]) == ("private", 15)
    assert event["changeable"] and event["version"] == etag(text)
    assert "CLASS:PRIVATE" in text and "ATTENDEE" not in text and "ORGANIZER" not in text
    assert any("private" in note for note in result["notes"])
    put = next(headers for method, _, headers in dav.requests if method == "PUT")
    assert put["If-None-Match"] == "*"
    assert len(name) == 36 and name.removesuffix(".ics") in text
    output = capsys.readouterr().out
    assert "Dentist" not in output and "Main street" not in output and "Bring" not in output
    assert '"outcome": "ok"' in output or '"outcome":"ok"' in output


def test_create_whole_days(mcp: McpSite, stored: dict[str, str]) -> None:
    event = data(whole(mcp, end="2027-01-07"))["event"]
    assert (event["start"], event["end"], event["all_day"]) == ("2027-01-05", "2027-01-07", True)
    assert "DTEND;VALUE=DATE:20270108" in next(iter(stored.values()))
    assert data(whole(mcp))["event"]["end"] == "2027-01-05"


def test_create_at_a_time_that_occurs_twice(mcp: McpSite, stored: dict[str, str]) -> None:
    event = data(create(mcp, start="2027-10-31T02:30", end="2027-10-31T03:30"))["event"]
    assert event["start"] == "2027-10-31T02:30:00+02:00"


@pytest.mark.parametrize(
    "wrong",
    [
        {"time_zone": None},
        {"time_zone": "Nowhere/City"},
        {"time_zone": "localtime"},
        {"end": None},
        {"end": "2027-01-05T10:00"},
        {"start": "2027-01-05T10:00+01:00"},
        {"start": "2027-01-05"},
        {"start": "2027-02-30T10:00"},
        {"start": "2027-03-28T02:30", "end": "2027-03-28T04:00"},  # summer time skips it
        {"start": "2027-03-28T01:00", "end": "2027-03-28T02:30"},
        {"start": "1027-01-05T10:00"},
        {"all_day": True},
        {"all_day": True, "start": "2027-01-05", "end": "2027-01-04", "time_zone": None},
        {"all_day": True, "start": "2027-01-05", "end": "2027-01-06"},
        {"title": " "},
        {"title": "x" * 501},
        {"title": "a\x01b"},
        {"location": "x" * 501},
        {"description": "x" * 10_001},
        {"reminder_minutes": -1},
        {"attendees": ["a@example.org"]},
        {"organizer": "a@example.org"},
        {"uid": "1"},
        {"name": "1.ics"},
        {"ical": "BEGIN:VCALENDAR"},
        {"repeat": {"frequency": "daily", "rule": "FREQ=DAILY"}},
        {"repeat": {"frequency": "hourly"}},
        {"repeat": {"frequency": "daily", "interval": 0}},
        {"repeat": {"frequency": "daily", "times": 731}},
        {"repeat": {"frequency": "daily", "times": 0}},
        {"repeat": {"frequency": "daily", "until": "2037-01-06"}},
        {"repeat": {"frequency": "daily", "until": "2027-01-04"}},
        {"repeat": {"frequency": "daily", "until": "2027-02-04", "times": 3}},
        {"repeat": {"frequency": "daily", "weekdays": ["MO"]}},
        {"repeat": {"frequency": "weekly", "weekdays": ["WE"]}},  # the start is a Tuesday
        {"repeat": {"frequency": "weekly", "weekdays": ["TU"], "week_of_month": 1}},
        {"repeat": {"frequency": "monthly", "weekdays": ["TU"]}},
        {"repeat": {"frequency": "monthly", "week_of_month": 1}},
        {"repeat": {"frequency": "yearly", "interval": 100, "times": 730}},  # after the last year
        {"repeat": {"frequency": "monthly", "times": 730}},  # more steps than we calculate
    ],
)
def test_create_refuses(
    mcp: McpSite, dav: DavServer, stored: dict[str, str], capsys: Any, wrong: dict[str, Any]
) -> None:
    assert error(create(mcp, **wrong))
    assert outcome(capsys) == ("create_event", 0, "invalid_input")
    assert dav.requests == [] and not stored


@pytest.mark.parametrize(
    "repeat, rule",
    [
        ({"frequency": "daily"}, "FREQ=DAILY"),
        ({"frequency": "daily", "times": 730}, "FREQ=DAILY;COUNT=730"),
        (
            {"frequency": "daily", "until": "2037-01-05"},
            "FREQ=DAILY;UNTIL=20370105T225959Z",
        ),
        (
            {"frequency": "weekly", "interval": 2, "weekdays": ["TU", "TH"]},
            "FREQ=WEEKLY;INTERVAL=2;BYDAY=TU,TH",
        ),
        (
            {"frequency": "monthly", "weekdays": ["TU"], "week_of_month": 1, "times": 5},
            "FREQ=MONTHLY;BYDAY=1TU;COUNT=5",
        ),
        ({"frequency": "yearly"}, "FREQ=YEARLY"),
    ],
)
def test_create_series(
    mcp: McpSite, stored: dict[str, str], repeat: dict[str, Any], rule: str
) -> None:
    event = data(create(mcp, repeat=repeat))["event"]
    assert event["recurring"] and not event["not_expanded"]
    assert event["untrusted_rule"] == rule


def test_create_series_of_whole_days(mcp: McpSite, stored: dict[str, str]) -> None:
    event = data(whole(mcp, repeat={"frequency": "weekly", "until": "2027-02-02"}))["event"]
    assert event["untrusted_rule"] == "FREQ=WEEKLY;UNTIL=20270202" and not event["not_expanded"]


def test_create_in_calendars_of_others(
    mcp: McpSite, dav: DavServer, stored: dict[str, str], capsys: Any
) -> None:
    team = dav.books["team"][1]
    assert "user's own calendars" in error(create(mcp, calendar="team"))
    assert outcome(capsys) == ("create_event", 0, "foreign_calendar")
    shared = token(mcp, "write", shared=True)
    assert "only read this calendar" in error(create(mcp, shared, calendar="holidays"))
    assert outcome(capsys) == ("create_event", 0, "not_writable")
    assert "no such calendar" in error(create(mcp, shared, calendar="other"))
    assert outcome(capsys) == ("create_event", 0, "not_found")
    assert sent(dav) == []
    assert data(create(mcp, shared, calendar="team"))["event"]["calendar_kind"] == "shared"
    assert len(team) == 1 and not stored


def test_create_allows_only_what_is_needed(
    mcp: McpSite, dav: DavServer, stored: dict[str, str], monkeypatch: Any
) -> None:
    seen = []
    put = client.CalendarSession.put

    def spy(*args: Any, **more: Any) -> str:
        seen.append(more)
        return put(*args, **more)

    monkeypatch.setattr(client.CalendarSession, "put", spy)
    shared = token(mcp, "write", shared=True)
    data(create(mcp, shared))
    data(create(mcp, shared, calendar="team"))
    assert seen == [
        {"if_match": None, "allow_shared": False},
        {"if_match": None, "allow_shared": True},
    ]


def test_create_needs_the_right(mcp: McpSite, dav: DavServer, capsys: Any) -> None:
    access = token(mcp)
    assert "create_event" not in listed(mcp, access)
    assert "'Create, change and delete appointments'" in error(create(mcp, access))
    assert outcome(capsys) == ("create_event", 0, "permission_denied") and dav.requests == []
    assert "create_event" in listed(mcp, token(mcp, "write"))
    tool = next(each for each in calendar.TOOLS if each.name == "create_event")
    assert tool.changes and tool.annotations.read_only_hint is False
    assert tool.annotations.destructive_hint is False


def on_request(dav: DavServer, monkeypatch: Any, act: Any) -> None:
    """Let act(method, status) choose the status of each answer about an event."""
    write, answer = dav.write, dav.answer

    def writes(method: str, path: str, headers: Any, body: bytes) -> int:
        status = write(method, path, headers, body)
        return act(method, status)

    def answers(method: str, path: str, depth: str) -> tuple[int, bytes]:
        status, body = answer(method, path, depth)
        return (act(method, status), body) if path.endswith(".ics") else (status, body)

    monkeypatch.setattr(dav, "write", writes)
    monkeypatch.setattr(dav, "answer", answers)


def test_create_with_a_connection_that_breaks(
    mcp: McpSite, dav: DavServer, stored: dict[str, str], monkeypatch: Any, capsys: Any
) -> None:
    def act(method: str, status: int) -> int:
        if method == "PUT":
            raise ConnectionError
        return status

    on_request(dav, monkeypatch, act)
    result = data(create(mcp))
    assert result["status"] == "uncertain" and "event" not in result
    assert decode_event(result["id"]) == EventId("personal", next(iter(stored)))
    (note,) = result["notes"]
    assert "get_event" in note and "twice" in note
    assert outcome(capsys) == ("create_event", 0, "uncertain") and len(sent(dav)) == 1


def test_create_without_reading_it_again(
    mcp: McpSite, dav: DavServer, stored: dict[str, str], monkeypatch: Any, capsys: Any
) -> None:
    on_request(dav, monkeypatch, lambda method, status: 500 if status == 200 else status)
    result = data(create(mcp))
    assert result["status"] == "created" and "event" not in result
    assert decode_event(result["id"]) == EventId("personal", next(iter(stored)))
    assert any("was created" in note for note in result["notes"])
    assert outcome(capsys) == ("create_event", 1, "ok")


def test_create_with_a_connection_that_ends_afterwards(
    mcp: McpSite, dav: DavServer, stored: dict[str, str], monkeypatch: Any
) -> None:
    access = token(mcp, "write")
    connection = mcp.connection(access)

    def act(_: str, status: int) -> int:
        if status == 200:  # it is read again
            mcp.provider.drop_connection(connection)
        return status

    on_request(dav, monkeypatch, act)

    async def run() -> results.Answer:  # a room is made only in an event loop
        grant = Grant(Permission.READ, calendar="write")
        call = replace(new_call(mcp, access), grant=grant)
        return await calendar.create_event(call, calendar.CreateEvent(**TIMED))

    answer = asyncio.run(run())
    assert len(stored) == 1 and (answer.count, answer.outcome) == (1, "ok")
    assert isinstance(answer.result, results.CreatedEvent)
    assert answer.result.status == "created" and answer.result.event is None


# --- change_event

ZONE = ";TZID=Europe/Berlin:"
TIMES = (f"DTSTART{ZONE}20270105T100000", f"DTEND{ZONE}20270105T103000")
SERIES = (*TIMES, "RRULE:FREQ=DAILY;COUNT=5")
SECOND = "2027-01-06T09:00:00Z"
THIS = {"scope": "this", "occurrence": SECOND}
MOVED = {"start": "2027-01-05T15:00", "time_zone": "Europe/Berlin"}
OVERRIDE = vevent(
    f"RECURRENCE-ID{ZONE}20270106T100000", f"DTSTART{ZONE}20270106T120000", title="Later"
)
MAIL_ALARM = ("BEGIN:VALARM", "ACTION:EMAIL", "TRIGGER:-PT5M", "SUMMARY:x", "END:VALARM")


def change(mcp: McpSite, stored: dict[str, str], text: str = "", **more: Any) -> Any:
    calendar = more.pop("calendar", "personal")
    access = more.pop("access", None) or token(mcp, "write")
    if text:
        stored["0.ics"] = text
    event_id = encode_event(EventId(calendar, "0.ics"))
    arguments = {"id": event_id, "version": etag(stored.get("0.ics", "")), **more}
    return mcp.call(access, "change_event", arguments)


def test_change_keeps_unknown_lines(
    mcp: McpSite, dav: DavServer, stored: dict[str, str], capsys: Any
) -> None:
    text = one(*TIMES, "X-ODD;A=b:c", "LOCATION:Main street", "CLASS:PUBLIC", *MAIL_ALARM)
    result = data(change(mcp, stored, text, title="Surgeon"))
    assert stored["0.ics"] == text.replace("Dentist", "Surgeon")
    assert (result["status"], result["differs"]) == ("changed", False)
    assert result["event"]["untrusted_summary"] == "Surgeon"
    assert result["event"]["version"] == etag(stored["0.ics"])
    before = result["previous"]
    assert (before["untrusted_summary"], before["start"], before["untrusted_location"]) == (
        "Dentist",
        "2027-01-05T10:00:00+01:00",
        "Main street",
    )
    assert any("not private" in note for note in result["notes"])
    put = next(headers for method, _, headers in dav.requests if method == "PUT")
    assert put["If-Match"] == etag(text)
    output = capsys.readouterr().out
    assert "Surgeon" not in output and "Dentist" not in output and '"outcome":"ok"' in output


def test_change_and_clear_fields(mcp: McpSite, stored: dict[str, str]) -> None:
    text = one(*TIMES, "LOCATION:Main street", "DESCRIPTION:Card")
    event = data(change(mcp, stored, text, location="", description="", reminder_minutes=5))
    assert event["event"]["reminder_minutes"] == 5
    assert "LOCATION" not in stored["0.ics"] and "Card" not in stored["0.ics"]
    result = data(change(mcp, stored, remove=["reminder"]))
    assert "VALARM" not in stored["0.ics"] and result["previous"]["reminder_minutes"] == 5
    result = data(change(mcp, stored, title="Dentist"))
    assert result["status"] == "unchanged"


@pytest.mark.parametrize(
    "lines, more, start, end",
    [
        (TIMES, MOVED, "2027-01-05T15:00:00+01:00", "2027-01-05T15:30:00+01:00"),
        (
            (TIMES[0], "DURATION:PT2H"),
            MOVED,
            "2027-01-05T15:00:00+01:00",
            "2027-01-05T17:00:00+01:00",
        ),
        (
            TIMES,
            {"end": "2027-01-05T10:30", "time_zone": "Europe/London"},
            "2027-01-05T10:00:00+01:00",
            "2027-01-05T11:30:00+01:00",
        ),
        (
            ("DTSTART:20270105T090000Z", "DTEND:20270105T100000Z"),
            {"end": "2027-01-05T12:00", "time_zone": "Europe/Berlin"},
            "2027-01-05T09:00:00+00:00",
            "2027-01-05T11:00:00+00:00",
        ),
        (
            ("DTSTART;VALUE=DATE:20270105", "DTEND;VALUE=DATE:20270107"),
            {"start": "2027-02-01"},
            "2027-02-01",
            "2027-02-02",
        ),
        (
            TIMES,
            {"all_day": True, "start": "2027-01-05", "end": "2027-01-06"},
            "2027-01-05",
            "2027-01-06",
        ),
    ],
)
def test_change_times(
    mcp: McpSite, stored: dict[str, str], lines: Any, more: Any, start: str, end: str
) -> None:
    result = data(change(mcp, stored, one(*lines), **more))
    assert (result["event"]["start"], result["event"]["end"]) == (start, end)
    assert not result["differs"]


@pytest.mark.parametrize(
    "wrong",
    [
        {},
        {"title": " "},
        {"start": "2027-01-05T15:00"},
        {"time_zone": "Europe/Berlin"},
        {"all_day": True},
        {"all_day": True, "start": "2027-01-05"},
        {**MOVED, "time_zone": "Nowhere"},
        {**MOVED, "start": "2027-03-28T02:30"},
        {"end": "2027-01-05T10:00", "time_zone": "Europe/Berlin"},
        {"remove": ["reminder"], "reminder_minutes": 1},
        {"title": "x", "occurrence": SECOND},
        {"attendees": ["a@example.org"]},
    ],
)
def test_change_refuses(
    mcp: McpSite, dav: DavServer, stored: dict[str, str], wrong: Any, capsys: Any
) -> None:
    assert error(change(mcp, stored, one(*TIMES), **wrong))
    assert outcome(capsys) == ("change_event", 0, "invalid_input") and sent(dav) == []


@pytest.mark.parametrize(
    "text, more, expected",
    [
        (one(*TIMES), {"version": '"old"'}, "changed_meanwhile"),
        (one(*TIMES, "ATTENDEE:mailto:a@example.org"), {}, "has_participants"),
        (one(*TIMES, "ORGANIZER:mailto:a@example.org"), {}, "has_participants"),
        (one(*TIMES, "no name"), {}, "unsupported_event"),
        (one(*TIMES), {"title": "a\x01b"}, "unsupported_event"),
        (one(*SERIES), {}, "scope_needed"),
        (one(*SERIES), {"scope": "this"}, "invalid_input"),
        (one(*SERIES), {"scope": "all", "occurrence": SECOND}, "invalid_input"),
        (one(*SERIES), {**THIS, "occurrence": "2027-01-06T10:00:00Z"}, "not_found"),
        (one(*SERIES, f"EXDATE{ZONE}20270106T100000"), THIS, "not_found"),
        (one(*SERIES), {**THIS, "repeat": {"frequency": "daily"}}, "invalid_input"),
        (one(*SERIES, *MAIL_ALARM), THIS, "unsupported_event"),
        (
            one(*SERIES, f"EXDATE{ZONE}20270106T100000"),
            {**MOVED, "scope": "all"},
            "series_has_exceptions",
        ),
        (
            one(*SERIES, f"RDATE{ZONE}20270206T100000"),
            {**MOVED, "scope": "all"},
            "series_has_exceptions",
        ),
        (ics(vevent(*SERIES), OVERRIDE), {**MOVED, "scope": "all"}, "series_has_exceptions"),
        (
            ics(vevent(*SERIES), OVERRIDE),
            {"scope": "all", "remove": ["repeat"]},
            "series_has_exceptions",
        ),
        # The rule would lose its last time, or does not fit the weekday.
        (
            one(*TIMES, "RRULE:FREQ=DAILY;UNTIL=20270108T090000Z"),
            {**MOVED, "scope": "all"},
            "invalid_input",
        ),
        (
            one(*TIMES, "RRULE:FREQ=WEEKLY;BYDAY=TU"),
            {**MOVED, "start": "2027-01-06T10:00", "scope": "all"},
            "invalid_input",
        ),
    ],
)
def test_change_writes_nothing(
    mcp: McpSite,
    dav: DavServer,
    stored: dict[str, str],
    capsys: Any,
    text: str,
    more: Any,
    expected: str,
) -> None:
    assert error(change(mcp, stored, text, **{"title": "New", **more}))
    assert outcome(capsys) == ("change_event", 0, expected)
    assert sent(dav) == [] and stored["0.ics"] == text


def test_change_one_time_of_a_series(mcp: McpSite, stored: dict[str, str]) -> None:
    text = one(*SERIES, "X-ODD:1", f"EXDATE{ZONE}20270108T100000")
    result = data(change(mcp, stored, text, title="Surgeon", **THIS))
    parsed = parse(stored["0.ics"].encode())
    (override,) = parsed.overrides
    assert parsed.master == parse(text.encode()).master
    assert f"RECURRENCE-ID{ZONE}20270106T100000" in stored["0.ics"]
    assert "X-ODD:1" in override.extra_lines and not (override.rrule or override.exdates)
    assert result["event"]["start"] == "2027-01-06T10:00:00+01:00"
    assert result["event"]["end"] == "2027-01-06T10:30:00+01:00"
    assert result["previous"]["untrusted_summary"] == "Dentist"
    assert result["previous"]["start"] == "2027-01-06T10:00:00+01:00" and not result["differs"]
    # The same one again: its override is changed, no second one is made.
    moved = {"start": "2027-01-07T08:00", "time_zone": "Europe/Berlin"}
    result = data(change(mcp, stored, **moved, **THIS))
    (override,) = parse(stored["0.ics"].encode()).overrides
    assert override.summary == "Surgeon" and result["event"]["start"][:16] == "2027-01-07T08:00"
    assert result["event"]["end"][:16] == "2027-01-07T08:30"


def test_change_an_override_that_is_stored_in_utc(mcp: McpSite, stored: dict[str, str]) -> None:
    override = vevent("RECURRENCE-ID:20270106T090000Z", "DTSTART:20270106T110000Z")
    data(change(mcp, stored, ics(vevent(*SERIES), override), title="New", **THIS))
    (event,) = parse(stored["0.ics"].encode()).overrides
    assert event.summary == "New"


def test_change_refuses_two_overrides_of_one_time(
    mcp: McpSite, dav: DavServer, stored: dict[str, str], capsys: Any
) -> None:
    twice = vevent("RECURRENCE-ID:20270106T090000Z", "DTSTART:20270106T110000Z")
    assert error(change(mcp, stored, ics(vevent(*SERIES), OVERRIDE, twice), title="New", **THIS))
    assert outcome(capsys) == ("change_event", 0, "unsupported_event") and sent(dav) == []


def test_change_one_time_after_a_change_of_the_clock(mcp: McpSite, stored: dict[str, str]) -> None:
    text = one(*TIMES, "RRULE:FREQ=DAILY")
    this = {"scope": "this", "occurrence": "2027-04-01T08:00:00Z"}
    event = data(change(mcp, stored, text, title="New", **this))["event"]
    assert f"RECURRENCE-ID{ZONE}20270401T100000" in stored["0.ics"]
    assert (event["start"], event["end"]) == (
        "2027-04-01T10:00:00+02:00",
        "2027-04-01T10:30:00+02:00",
    )


def test_change_one_of_whole_days(mcp: McpSite, stored: dict[str, str]) -> None:
    text = one("DTSTART;VALUE=DATE:20270105", "RRULE:FREQ=WEEKLY")
    data(change(mcp, stored, text, title="New", scope="this", occurrence="2027-01-12"))
    assert "RECURRENCE-ID;VALUE=DATE:20270112" in stored["0.ics"]


def test_change_all_of_a_series(mcp: McpSite, stored: dict[str, str]) -> None:
    result = data(change(mcp, stored, one(*SERIES), scope="all", **MOVED))
    assert result["event"]["start"] == "2027-01-05T15:00:00+01:00"
    assert result["event"]["untrusted_rule"] == "FREQ=DAILY;COUNT=5"
    repeat = {"frequency": "weekly", "until": "2027-02-02"}
    result = data(change(mcp, stored, scope="all", repeat=repeat))
    assert result["event"]["untrusted_rule"] == "FREQ=WEEKLY;UNTIL=20270202T225959Z"
    assert not data(change(mcp, stored, scope="all", remove=["repeat"]))["event"]["recurring"]
    # Texts can be changed also with exceptions, which keep their own.
    result = data(change(mcp, stored, ics(vevent(*SERIES), OVERRIDE), scope="all", title="New"))
    assert "SUMMARY:Later" in stored["0.ics"]
    assert any("their own values" in note for note in result["notes"])


EVERY_WEEK = (*TIMES, "RRULE:FREQ=WEEKLY")


@pytest.mark.parametrize(
    "lines, more",
    [
        (EVERY_WEEK, {"start": "2027-02-02T15:00"}),
        (EVERY_WEEK, {"start": "2027-01-12T10:00"}),
        (EVERY_WEEK, {"start": "2027-01-12T08:00"}),  # the second day, although before its hour
        (EVERY_WEEK, {"start": "2027-01-12T00:30", "time_zone": "Europe/Helsinki"}),
        (EVERY_WEEK, {"start": "2027-02-02T15:00", "end": "2027-02-02T16:00"}),
        (
            EVERY_WEEK,
            {"start": "2027-02-02", "end": "2027-02-02", "all_day": True, "time_zone": None},
        ),
        ((*TIMES, "RRULE:FREQ=WEEKLY;COUNT=10"), {"start": "2027-02-02T15:00"}),
        ((*TIMES, "RRULE:FREQ=WEEKLY;UNTIL=20270302T225959Z"), {"start": "2027-02-02T15:00"}),
        ((*TIMES, "RRULE:FREQ=DAILY"), {"start": "2027-01-06T10:00"}),
        (EVERY_WEEK, {"start": "2027-02-02T15:00", "repeat": {"frequency": "weekly"}}),
        (SERIES, {"start": "2027-01-07T15:00", "repeat": {"frequency": "daily", "times": 3}}),
        # Its times cannot be calculated here.
        (
            (*TIMES, "RRULE:FREQ=DAILY;BYHOUR=10"),
            {"start": "2027-01-07T15:00", "repeat": {"frequency": "daily"}},
        ),
    ],
)
def test_change_does_not_lose_the_first_times(
    mcp: McpSite, dav: DavServer, stored: dict[str, str], lines: Any, more: Any, capsys: Any
) -> None:
    more = {"time_zone": "Europe/Berlin", **more}
    more = {name: value for name, value in more.items() if value is not None}
    message = error(change(mcp, stored, one(*lines), scope="all", **more))
    assert "begins on 2027-01-05" in message and "with the new hour" in message
    assert outcome(capsys) == ("change_event", 0, "invalid_input") and sent(dav) == []


@pytest.mark.parametrize(
    "lines, more",
    [
        (EVERY_WEEK, {"start": "2027-01-05T23:00"}),
        (EVERY_WEEK, {"start": "2027-01-06T10:00"}),
        (EVERY_WEEK, {"start": "2026-12-01T10:00"}),
        ((*TIMES, "RRULE:FREQ=WEEKLY;COUNT=10"), {"start": "2027-01-07T10:00"}),
        ((*TIMES, "RRULE:FREQ=DAILY"), {"start": "2027-01-05T23:00"}),
        # Two hours later is the next day.
        ((f"DTSTART{ZONE}20270105T230000", "RRULE:FREQ=DAILY"), {"start": "2027-01-06T01:00"}),
        (EVERY_WEEK, {"start": "2027-01-06T10:00", "repeat": {"frequency": "daily"}}),
        ((*TIMES, "RRULE:FREQ=WEEKLY;COUNT=1"), {"start": "2027-02-02T10:00"}),
        # Only one time is wanted, so nothing is lost without a word.
        (EVERY_WEEK, {"start": "2027-02-02T10:00", "remove": ["repeat"]}),
    ],
)
def test_change_moves_a_whole_series(
    mcp: McpSite, stored: dict[str, str], lines: Any, more: Any
) -> None:
    result = data(change(mcp, stored, one(*lines), scope="all", time_zone="Europe/Berlin", **more))
    assert result["event"]["start"][:16] == more["start"]


@pytest.mark.parametrize(
    "start", ["DTSTART:99990105T090000Z", "DTSTART:99991231T235959Z", "DTSTART;VALUE=DATE:99991231"]
)
@pytest.mark.parametrize("more", [{}, {"until": "9999-12-31"}, {"times": 2}])
def test_change_repeat_at_the_last_year(
    mcp: McpSite, dav: DavServer, stored: dict[str, str], start: str, more: Any, capsys: Any
) -> None:
    repeat = {"frequency": "yearly", **more}
    result = change(mcp, stored, one(start), repeat=repeat)
    if more.get("until") and start != "DTSTART:99991231T235959Z":
        return  # it may be possible, but must not fail in another way
    assert error(result)
    assert outcome(capsys) == ("change_event", 0, "invalid_input") and sent(dav) == []


def test_change_says_that_fixed_alarms_stay(mcp: McpSite, stored: dict[str, str]) -> None:
    alarm = (
        "BEGIN:VALARM",
        "ACTION:DISPLAY",
        "TRIGGER;VALUE=DATE-TIME:20270105T080000Z",
        "DESCRIPTION:x",
        "END:VALARM",
    )

    def noted(result: Any) -> bool:
        return any("alarms at a fixed time" in note for note in data(result)["notes"])

    assert noted(change(mcp, stored, one(*TIMES, *alarm), **MOVED))
    assert "TRIGGER;VALUE=DATE-TIME:20270105T080000Z" in stored["0.ics"]
    assert not noted(change(mcp, stored, title="New"))
    assert not noted(change(mcp, stored, one(*TIMES), **MOVED))


def test_change_does_not_say_who_reads_a_hidden_class(
    mcp: McpSite, dav: DavServer, stored: dict[str, str]
) -> None:
    team = dav.books["team"][1]
    shared = token(mcp, "write", shared=True)
    text = one(*TIMES, title="(Private event)")
    notes = data(change(mcp, team, text, location="x", calendar="team", access=shared))["notes"]
    assert not any("not private" in note for note in notes)
    assert any("class may be hidden" in note for note in notes)


@pytest.mark.parametrize(
    "start, end",
    [
        ("DTSTART:20270105T090000Z", "20270202T235959Z"),
        ("DTSTART:20270105T090000", "20270202T235959"),
    ],
)
def test_change_until_has_the_form_of_the_start(
    mcp: McpSite, stored: dict[str, str], start: str, end: str
) -> None:
    repeat = {"frequency": "weekly", "until": "2027-02-02"}
    event = data(change(mcp, stored, one(start), repeat=repeat))["event"]
    assert event["untrusted_rule"] == f"FREQ=WEEKLY;UNTIL={end}" and not event["not_expanded"]


def test_change_in_calendars_of_others(
    mcp: McpSite, dav: DavServer, stored: dict[str, str], capsys: Any
) -> None:
    team = dav.books["team"][1]
    assert error(change(mcp, team, one(*TIMES), title="New", calendar="team"))
    assert outcome(capsys) == ("change_event", 0, "foreign_calendar") and sent(dav) == []
    shared = token(mcp, "write", shared=True)
    data(change(mcp, team, title="New", calendar="team", access=shared))
    assert "SUMMARY:New" in team["0.ics"]


@pytest.mark.parametrize("gone", [True, False])
def test_change_of_what_changes_meanwhile(
    mcp: McpSite, dav: DavServer, stored: dict[str, str], monkeypatch: Any, gone: bool, capsys: Any
) -> None:
    def act(_: str, status: int) -> int:  # after the first time it was read
        stored.pop("0.ics", None)
        if not gone:
            stored["0.ics"] = one(*TIMES, title="Other")
        return status

    on_request(dav, monkeypatch, act)
    assert error(change(mcp, stored, one(*TIMES), title="New"))
    assert outcome(capsys)[2] == ("not_found" if gone else "changed_meanwhile")
    assert sent(dav) == [] and ("0.ics" in stored) != gone


def test_change_with_a_connection_that_breaks(
    mcp: McpSite, dav: DavServer, stored: dict[str, str], monkeypatch: Any, capsys: Any
) -> None:
    def act(method: str, status: int) -> int:
        if method == "PUT":
            raise ConnectionError
        return status

    on_request(dav, monkeypatch, act)
    result = data(change(mcp, stored, one(*TIMES), title="New"))
    assert result["status"] == "uncertain" and "event" not in result
    assert result["previous"]["untrusted_summary"] == "Dentist"
    assert outcome(capsys) == ("change_event", 0, "uncertain") and len(sent(dav)) == 1


@pytest.mark.parametrize("lost", ["X-ODD:1\r\n", "SUMMARY:New\r\n"])
def test_change_that_the_server_does_not_keep(
    mcp: McpSite, dav: DavServer, stored: dict[str, str], monkeypatch: Any, lost: str
) -> None:
    def act(method: str, status: int) -> int:
        if method == "PUT":
            stored["0.ics"] = stored["0.ics"].replace(lost, "")
        return status

    on_request(dav, monkeypatch, act)
    result = data(change(mcp, stored, one(*TIMES, "X-ODD:1"), title="New"))
    assert result["differs"] and any("differs" in note for note in result["notes"])


def test_change_needs_the_right(mcp: McpSite, dav: DavServer, stored: Any, capsys: Any) -> None:
    access = token(mcp)
    assert "change_event" not in listed(mcp, access)
    assert error(change(mcp, stored, one(*TIMES), title="New", access=access))
    assert outcome(capsys) == ("change_event", 0, "permission_denied") and dav.requests == []
    tool = next(each for each in calendar.TOOLS if each.name == "change_event")
    assert tool.changes and tool.annotations.destructive_hint is True


WINDOWS = ";TZID=W. Europe Standard Time:"


@pytest.mark.parametrize(
    "lines, expected",
    [
        (
            (f"DTSTART{WINDOWS}20270105T100000", f"DTEND{WINDOWS}20270105T123000"),
            {
                "stored_start": "2027-01-05T10:00:00",
                "untrusted_stored_start_zone": "W. Europe Standard Time",
                "stored_end": "2027-01-05T12:30:00",
                "untrusted_stored_end_zone": "W. Europe Standard Time",
            },
        ),
        (
            (TIMES[0], f"DTEND{WINDOWS}20270105T123000"),
            {
                "start": "2027-01-05T10:00:00+01:00",
                "stored_end": "2027-01-05T12:30:00",
                "untrusted_stored_end_zone": "W. Europe Standard Time",
            },
        ),
        (
            (f"DTSTART{WINDOWS}20270105T100000", "DURATION:PT2H30M"),
            {
                "stored_start": "2027-01-05T10:00:00",
                "stored_end": "2027-01-05T12:30:00",
                "untrusted_stored_end_zone": "W. Europe Standard Time",
            },
        ),
    ],
)
def test_previous_keeps_times_of_an_unknown_zone(
    mcp: McpSite, stored: dict[str, str], lines: Any, expected: dict[str, str]
) -> None:
    times = {**MOVED, "end": "2027-01-05T16:00"}
    result = data(change(mcp, stored, one(*lines), **times))
    previous = result["previous"]
    assert expected.items() <= previous.items() and "end" not in previous
    assert result["event"]["end"] == "2027-01-05T16:00:00+01:00"
    assert "stored_end" not in result["event"]


def test_new_override_with_both_times_needs_no_old_end(
    mcp: McpSite, stored: dict[str, str]
) -> None:
    text = one(TIMES[0], f"DTEND{WINDOWS}20270105T123000", "RRULE:FREQ=DAILY")
    times = {"start": "2027-01-06T15:00", "end": "2027-01-06T16:00", "time_zone": "Europe/Berlin"}
    result = data(change(mcp, stored, text, **times, **THIS))
    assert result["event"]["end"] == "2027-01-06T16:00:00+01:00"
    assert result["previous"]["stored_end"] == "2027-01-05T12:30:00"
    (override,) = parse(stored["0.ics"].encode()).overrides
    assert override.recurrence_id and override.recurrence_id.when == datetime(2027, 1, 6, 10)


def test_moved_start_keeps_the_zone_of_the_end(mcp: McpSite, stored: dict[str, str]) -> None:
    text = one(TIMES[0], "DTEND;TZID=America/New_York:20270105T063000")
    event = data(change(mcp, stored, text, **MOVED))["event"]
    assert "DTEND;TZID=America/New_York:20270105T113000" in stored["0.ics"]
    assert event["end"] == "2027-01-05T17:30:00+01:00"


# --- delete_event


def delete(mcp: McpSite, stored: dict[str, str], text: str = "", **more: Any) -> Any:
    calendar = more.pop("calendar", "personal")
    access = more.pop("access", None) or token(mcp, "write")
    if text:
        stored["0.ics"] = text
    event_id = encode_event(EventId(calendar, "0.ics"))
    arguments = {"id": event_id, "version": etag(stored.get("0.ics", "")), **more}
    return mcp.call(access, "delete_event", arguments)


def methods(dav: DavServer) -> list[str]:
    return [method for method, _, _ in dav.requests if method in ("PUT", "DELETE")]


def test_delete(mcp: McpSite, dav: DavServer, stored: dict[str, str], capsys: Any) -> None:
    text = one(*TIMES, "LOCATION:Main street", "X-ODD:1", "DTSTAMP:20270101T000000Z", *MAIL_ALARM)
    result = data(delete(mcp, stored, text))
    assert stored == {} and methods(dav) == ["DELETE"]
    assert result["status"] == "deleted"
    previous = result["previous"]
    assert (previous["untrusted_summary"], previous["untrusted_location"]) == (
        "Dentist",
        "Main street",
    )
    assert previous["start"] == "2027-01-05T10:00:00+01:00" and previous["other_alarms"] == 1
    assert result["lost"] == ["other_alarms", "properties", "visibility"]
    assert result["untrusted_lost_properties"] == ["X-ODD"]
    output = capsys.readouterr().out
    assert "Dentist" not in output and "X-ODD" not in output and '"outcome":"ok"' in output


def test_delete_a_whole_series(mcp: McpSite, dav: DavServer, stored: dict[str, str]) -> None:
    result = data(delete(mcp, stored, ics(vevent(*SERIES), OVERRIDE), scope="all"))
    assert stored == {} and methods(dav) == ["DELETE"]
    assert result["lost"] == ["changed_occurrences", "visibility"]
    (changed,) = result["previous"]["exceptions"]["changed"]
    assert changed["untrusted_summary"] == "Later"


@pytest.mark.parametrize(
    "lines, occurrence, exdate",
    [
        (SERIES, SECOND, f"EXDATE{ZONE}20270106T100000"),
        (
            ("DTSTART:20270105T090000Z", "RRULE:FREQ=DAILY"),
            SECOND,
            "EXDATE:20270106T090000Z",
        ),
        (
            ("DTSTART:20270105T090000", "RRULE:FREQ=DAILY"),
            "2027-01-06T09:00:00",
            "EXDATE:20270106T090000",
        ),
        (
            ("DTSTART;VALUE=DATE:20270105", "RRULE:FREQ=DAILY"),
            "2027-01-06",
            "EXDATE;VALUE=DATE:20270106",
        ),
    ],
)
def test_delete_one_time(
    mcp: McpSite, dav: DavServer, stored: dict[str, str], lines: Any, occurrence: str, exdate: str
) -> None:
    text = one(*lines, "X-ODD:1")
    result = data(delete(mcp, stored, text, scope="this", occurrence=occurrence))
    assert methods(dav) == ["PUT"] and stored["0.ics"].replace(f"{exdate}\r\n", "") == text
    assert exdate in stored["0.ics"] and not result["differs"]
    assert result["previous"]["occurrence"] == occurrence
    assert error(delete(mcp, stored, scope="this", occurrence=occurrence))


@pytest.mark.parametrize(
    "name", [f"RECURRENCE-ID{ZONE}20270106T100000", "RECURRENCE-ID:20270106T090000Z"]
)
def test_delete_an_override(mcp: McpSite, stored: dict[str, str], name: str) -> None:
    override = vevent(name, f"DTSTART{ZONE}20270106T120000", "X-OWN:1", title="Later")
    other = vevent(
        f"RECURRENCE-ID{ZONE}20270107T100000", f"DTSTART{ZONE}20270107T120000", title="Stays"
    )
    result = data(delete(mcp, stored, ics(vevent(*SERIES), override, other), **THIS))
    parsed = parse(stored["0.ics"].encode())
    assert [each.summary for each in parsed.overrides] == ["Stays"]
    assert f"EXDATE{ZONE}20270106T100000" in stored["0.ics"]
    assert result["previous"]["untrusted_summary"] == "Later"
    assert result["previous"]["start"] == "2027-01-06T12:00:00+01:00"
    assert result["untrusted_lost_properties"] == ["X-OWN"]


def test_delete_an_added_time(mcp: McpSite, stored: dict[str, str]) -> None:
    text = one(*TIMES, "RDATE:20270106T090000Z,20270109T090000Z")
    data(delete(mcp, stored, text, **THIS))
    master = parse(stored["0.ics"].encode()).master
    assert master and len(master.rdates) == len(master.exdates) == 1
    assert "RDATE:20270109T090000Z" in stored["0.ics"]


ALONE = {"scope": "this", "occurrence": "2027-01-05T09:00:00Z"}
ENDED = one(*TIMES, "RRULE:FREQ=DAILY;COUNT=2", f"EXDATE{ZONE}20270106T100000")


def test_delete_the_last_time_only_with_all(
    mcp: McpSite, dav: DavServer, stored: dict[str, str]
) -> None:
    for text, this in ((ENDED, ALONE), (ics(OVERRIDE), THIS)):
        assert "'all'" in error(delete(mcp, stored, text, **this))
        assert stored["0.ics"] == text and methods(dav) == []
        data(delete(mcp, stored, scope="all"))
        assert stored == {}
        dav.requests.clear()


@pytest.mark.parametrize(
    "text, more, expected",
    [
        (one(*TIMES), {"version": '"old"'}, "changed_meanwhile"),
        (one(*TIMES, "ATTENDEE:mailto:a@example.org"), {}, "has_participants"),
        (one(*TIMES, "no name"), {}, "unsupported_event"),
        (one(*SERIES), {}, "scope_needed"),
        (one(*SERIES), {"scope": "this"}, "invalid_input"),
        (one(*SERIES), {**THIS, "occurrence": "2027-01-06T10:00:00Z"}, "not_found"),
        (one(*TIMES), THIS, "invalid_input"),
        (one(*TIMES), {"scope": "this"}, "invalid_input"),
        # A second override may be of the same time.
        *(
            (
                ics(
                    *series,
                    OVERRIDE,
                    vevent(f"RECURRENCE-ID{second}", f"DTSTART{ZONE}20270106T130000"),
                ),
                THIS,
                "unsupported_event",
            )
            for series in ((vevent(*SERIES),), ())
            for second in (
                ";VALUE=DATE:20270106",
                ":20270106T100000",
                ";TZID=Odd:20270106T100000",
            )
        ),
        # Whether anything is left is not known.
        (ics(vevent(*TIMES, "RRULE:FREQ=HOURLY"), OVERRIDE), THIS, "unsupported_event"),
        # Is the added day the same occurrence?
        (
            ics(vevent(*SERIES, "RDATE;VALUE=DATE:20270106"), OVERRIDE),
            THIS,
            "unsupported_event",
        ),
    ],
)
def test_delete_does_nothing(
    mcp: McpSite,
    dav: DavServer,
    stored: dict[str, str],
    capsys: Any,
    text: str,
    more: Any,
    expected: str,
) -> None:
    assert error(delete(mcp, stored, text, **more))
    assert outcome(capsys) == ("delete_event", 0, expected)
    assert methods(dav) == [] and stored["0.ics"] == text


def test_delete_in_calendars_of_others(
    mcp: McpSite, dav: DavServer, stored: dict[str, str], capsys: Any
) -> None:
    team = dav.books["team"][1]
    assert error(delete(mcp, team, one(*TIMES), calendar="team"))
    assert outcome(capsys) == ("delete_event", 0, "foreign_calendar") and methods(dav) == []
    data(delete(mcp, team, calendar="team", access=token(mcp, "write", shared=True)))
    assert team == {}


def test_delete_of_what_changes_meanwhile(
    mcp: McpSite, dav: DavServer, stored: dict[str, str], monkeypatch: Any, capsys: Any
) -> None:
    def act(_: str, status: int) -> int:  # after the first time it was read
        stored["0.ics"] = one(*TIMES, "ATTENDEE:mailto:a@example.org")
        return status

    on_request(dav, monkeypatch, act)
    assert error(delete(mcp, stored, one(*TIMES)))
    assert outcome(capsys)[2] == "changed_meanwhile" and methods(dav) == []


@pytest.mark.parametrize("text, more", [(one(*TIMES), {}), (one(*SERIES), THIS)])
def test_delete_with_a_connection_that_breaks(
    mcp: McpSite,
    dav: DavServer,
    stored: dict[str, str],
    monkeypatch: Any,
    capsys: Any,
    text: str,
    more: Any,
) -> None:
    def act(method: str, status: int) -> int:
        if method in ("PUT", "DELETE"):
            raise ConnectionError
        return status

    on_request(dav, monkeypatch, act)
    result = data(delete(mcp, stored, text, **more))
    assert result["status"] == "uncertain"
    assert result["previous"]["untrusted_summary"] == "Dentist"
    assert outcome(capsys) == ("delete_event", 0, "uncertain") and len(methods(dav)) == 1


def test_delete_needs_the_right(mcp: McpSite, dav: DavServer, stored: Any, capsys: Any) -> None:
    access = token(mcp)
    assert "delete_event" not in listed(mcp, access)
    assert error(delete(mcp, stored, one(*TIMES), access=access))
    assert outcome(capsys) == ("delete_event", 0, "permission_denied") and dav.requests == []
    tool = next(each for each in calendar.TOOLS if each.name == "delete_event")
    assert tool.changes and tool.annotations.destructive_hint is True


PRIVATE = (*TIMES, "CLASS:PRIVATE")


@pytest.mark.parametrize(
    "lines, more, lost",
    [
        (PRIVATE, {}, []),
        ((*TIMES, "CLASS:CONFIDENTIAL"), {}, ["visibility"]),
        ((*PRIVATE, "DESCRIPTION:" + "a" * 10_001), {}, ["shortened"]),
        ((*PRIVATE, "RDATE:20270106T090000Z"), {"scope": "all"}, ["added_times"]),
        # Of the series, only what is true for the one time counts.
        ((*PRIVATE, "RRULE:FREQ=YEARLY;COUNT=800", "RDATE:20270106T090000Z"), THIS, []),
        ((*PRIVATE, "RRULE:FREQ=DAILY", "DESCRIPTION:" + "a" * 10_001), THIS, ["shortened"]),
        ((*TIMES, "RRULE:FREQ=DAILY"), THIS, ["visibility"]),
    ],
)
def test_delete_names_what_is_lost(
    mcp: McpSite, stored: dict[str, str], lines: Any, more: Any, lost: list[str]
) -> None:
    result = data(delete(mcp, stored, one(*lines), **more))
    assert result["lost"] == lost
    assert any("lost" in note for note in result["notes"]) == bool(lost)


@pytest.mark.parametrize(
    "rule, lost",
    [
        ("FREQ=DAILY;INTERVAL=2;COUNT=5", False),
        ("FREQ=WEEKLY;WKST=SU;BYDAY=TH,TU;UNTIL=20270301T080000Z", False),
        ("FREQ=MONTHLY;BYDAY=1TU", False),
        ("FREQ=MONTHLY;BYMONTHDAY=5", False),
        ("FREQ=YEARLY;BYMONTH=1;BYMONTHDAY=5", False),
        ("FREQ=MONTHLY;BYDAY=MO,TU;BYSETPOS=-1", True),
        ("FREQ=MONTHLY;BYMONTHDAY=5,20", True),
        ("FREQ=MONTHLY;BYDAY=1TU;BYMONTHDAY=5", True),
        ("FREQ=YEARLY;BYMONTHDAY=5", True),
        ("FREQ=YEARLY;BYMONTH=2;BYMONTHDAY=5", True),
        ("FREQ=DAILY;BYDAY=TU,WE", True),
        ("FREQ=WEEKLY;INTERVAL=2;WKST=SU;BYDAY=TU,SU", True),
        ("FREQ=WEEKLY;BYDAY=WE", True),
        ("FREQ=DAILY;COUNT=800", True),
        ("FREQ=DAILY;UNTIL=20400101T000000Z", True),
        ("FREQ=HOURLY", True),
    ],
)
def test_delete_says_if_the_rule_is_lost(
    mcp: McpSite, stored: dict[str, str], rule: str, lost: bool
) -> None:
    result = data(delete(mcp, stored, one(*PRIVATE, f"RRULE:{rule}"), scope="all"))
    assert result["lost"] == (["rule"] if lost else [])


def test_delete_a_series_at_the_last_year(mcp: McpSite, stored: dict[str, str]) -> None:
    text = one("DTSTART:99950105T090000Z", "RRULE:FREQ=DAILY", "CLASS:PRIVATE")
    assert data(delete(mcp, stored, text, scope="all"))["lost"] == ["rule"]


SKIPPED = one(
    f"{BERLIN}20270326T023000",
    f"{BERLIN.replace('DTSTART', 'DTEND')}20270326T030000",
    "RRULE:FREQ=DAILY;COUNT=5",
)


def test_a_skipped_time_is_excluded_as_the_rule_says(mcp: McpSite, stored: dict[str, str]) -> None:
    # Measured in SOGo 5.12.14: an EXDATE an hour later leaves the time where it is.
    data(delete(mcp, stored, SKIPPED, scope="this", occurrence="2027-03-28T01:30:00Z"))
    assert "EXDATE;TZID=Europe/Berlin:20270328T023000" in stored["0.ics"]


def test_a_skipped_time_is_not_changed_alone(
    mcp: McpSite, dav: DavServer, stored: dict[str, str]
) -> None:
    this = {"scope": "this", "occurrence": "2027-03-28T01:30:00Z"}
    assert "summer time" in error(change(mcp, stored, SKIPPED, title="Moved", **this))
    assert methods(dav) == []


def test_a_time_skipped_over_midnight_is_excluded_as_the_rule_says(
    mcp: McpSite, stored: dict[str, str]
) -> None:
    zone = "TZID=America/Nuuk"  # 27 March 2027 ends at 23:00 there
    text = one(
        f"DTSTART;{zone}:20270326T233000",
        f"DTEND;{zone}:20270326T234500",
        "RRULE:FREQ=DAILY;COUNT=5",
    )
    this = {"scope": "this", "occurrence": "2027-03-28T01:30:00Z"}
    assert "summer time" in error(change(mcp, stored, text, title="Moved", **this))
    data(delete(mcp, stored, text, **this))
    assert f"EXDATE;{zone}:20270327T233000" in stored["0.ics"]


def with_added(added: str) -> str:
    """A weekly series at 02:30, with a time added on the day that skips 02:30."""
    return one(
        f"{BERLIN}20270326T023000",
        f"{BERLIN.replace('DTSTART', 'DTEND')}20270326T030000",
        "RRULE:FREQ=WEEKLY;COUNT=5",
        f"RDATE{added}",
    )


@pytest.mark.parametrize("added", [f"{ZONE}20270328T033000", ":20270328T013000Z"])
def test_an_added_time_keeps_its_own_spelling(
    mcp: McpSite, stored: dict[str, str], added: str
) -> None:
    this = {"scope": "this", "occurrence": "2027-03-28T01:30:00Z"}
    data(change(mcp, stored, with_added(added), title="Moved", **this))
    assert f"RECURRENCE-ID{added}" in stored["0.ics"]
    data(delete(mcp, stored, with_added(added), **this))
    assert f"EXDATE{added}" in stored["0.ics"]


def test_an_added_time_that_is_skipped_is_not_changed_alone(
    mcp: McpSite, stored: dict[str, str]
) -> None:
    this = {"scope": "this", "occurrence": "2027-03-28T01:30:00Z"}
    text = with_added(f"{ZONE}20270328T023000")
    assert "summer time" in error(change(mcp, stored, text, title="Moved", **this))
    data(delete(mcp, stored, text, **this))
    assert f"EXDATE{ZONE}20270328T023000" in stored["0.ics"]


# --- Limits


def test_change_limit(
    mcp: McpSite, dav: DavServer, stored: dict[str, str], capsys: Any, monkeypatch: Any
) -> None:
    monkeypatch.setattr(limits, "CHANGES_PER_HOUR", 3)
    data(create(mcp))
    stored.clear()
    data(change(mcp, stored, one(*TIMES), title="Surgeon"))
    data(delete(mcp, stored))
    capsys.readouterr()
    dav.requests.clear()
    for name, call in (
        ("create_event", lambda: create(mcp)),
        ("change_event", lambda: change(mcp, stored, one(*TIMES), title="Surgeon")),
        ("delete_event", lambda: delete(mcp, stored, one(*TIMES))),
    ):
        text = error(call())
        assert "3 changes per hour" in text and "Nothing was done" in text
        assert outcome(capsys) == (name, 0, "change_limit")
    assert dav.requests == []
    data(mcp.call(token(mcp), "list_calendars", {}))  # reading goes on


def test_only_what_was_sent_counts(
    mcp: McpSite, dav: DavServer, stored: dict[str, str], capsys: Any, monkeypatch: Any
) -> None:
    monkeypatch.setattr(limits, "CHANGES_PER_HOUR", 1)
    stored["0.ics"] = one(*TIMES)
    assert error(change(mcp, stored, title="Surgeon", version='"old"'))
    assert outcome(capsys)[2] == "changed_meanwhile"
    assert error(create(mcp, calendar="holidays"))
    assert data(change(mcp, stored, title="Dentist"))["status"] == "unchanged"
    assert methods(dav) == []

    dav.answers[f"{BASE}personal/0.ics"] = (500, b"")  # the look before the change fails
    assert error(change(mcp, stored, title="Surgeon"))
    del dav.answers[f"{BASE}personal/0.ics"]
    data(create(mcp))
    assert "changes per hour" in error(create(mcp))


def test_an_uncertain_change_counts(
    mcp: McpSite, dav: DavServer, stored: dict[str, str], capsys: Any, monkeypatch: Any
) -> None:
    monkeypatch.setattr(limits, "CHANGES_PER_HOUR", 1)
    monkeypatch.setattr(calendar, "new_uid", lambda: "n")
    path = f"{BASE}personal/n.ics"

    def fail_put(handler: Any) -> None:
        status = 500 if handler.command == "PUT" else 404
        handler.send_response(status)
        handler.send_header("Content-Length", "0")
        handler.end_headers()

    dav.answers[path] = fail_put
    assert data(create(mcp))["status"] == "uncertain"
    assert "changes per hour" in error(create(mcp))


def test_a_change_that_the_server_forbids_counts(
    mcp: McpSite, dav: DavServer, stored: dict[str, str], capsys: Any, monkeypatch: Any
) -> None:
    monkeypatch.setattr(limits, "CHANGES_PER_HOUR", 1)
    monkeypatch.setattr(calendar, "new_uid", lambda: "n")

    def forbid_put(handler: Any) -> None:
        handler.send_response(403 if handler.command == "PUT" else 404)
        handler.send_header("Content-Length", "0")
        handler.end_headers()

    dav.answers[f"{BASE}personal/n.ics"] = forbid_put
    assert "did not allow this change" in error(create(mcp))
    assert outcome(capsys) == ("create_event", 0, "rejected")
    assert "changes per hour" in error(create(mcp))
    assert outcome(capsys) == ("create_event", 0, "change_limit")


@pytest.mark.parametrize(
    ("seconds", "text"), [(1, "1 minute."), (60, "1 minute."), (61, "2 minutes.")]
)
def test_the_limit_says_how_long_to_wait(seconds: int, text: str) -> None:
    with pytest.raises(errors.ChangeLimit) as raised, calendar._within_quota():
        raise limits.Limited(seconds)
    assert str(raised.value).endswith(f"in about {text}")


def test_calendars_and_contacts_share_the_requests(
    tmp_path: Path,
    certificate: Path,
    mailbox: Any,
    dav: DavServer,
    capsys: Any,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    gate = threading.Event()
    started: list[str] = []

    class Held:
        def __init__(self, _: object, mailbox: str, *__: object) -> None:
            self.mailbox = mailbox

        def __enter__(self) -> "Held":
            return self

        def __exit__(self, *_: object) -> None:
            pass

        def interrupt(self) -> None:
            pass

        def books(self) -> list[Any]:
            started.append(self.mailbox)
            gate.wait(30)
            return []

    monkeypatch.setattr(access, "DavSession", Held)
    env = {
        "MCP_ALLOW_CALENDAR": "read",
        "MCP_ALLOW_CONTACTS": "true",
        "MCP_TLS_CA_FILE": str(certificate),
    }
    settings = replace(make_settings(tmp_path, **env), gate="127.0.0.1")
    site = McpSite(settings, mailbox)

    def calendar_token(box: str) -> str:
        grant = Grant(Permission.READ, calendar="read")
        issued = asyncio.run(issue_tokens(site.provider, Permission.READ, mailbox=box, grant=grant))
        return str(issued["access_token"])

    boxes = [f"u{number}@example.org" for number in range(access.CONTACTS_AT_ONCE + 1)]
    with site.serve():
        contacts = [site.token(Permission.READ, mailbox=box, contacts=True) for box in boxes[:-1]]
        same, other = calendar_token(boxes[0]), calendar_token(boxes[-1])

        def search(token: str) -> threading.Thread:
            arguments = {"query": "weber"}
            thread = threading.Thread(target=site.call, args=(token, "find_contacts", arguments))
            thread.start()
            return thread

        threads = [search(contacts[0])]
        try:
            wait_until(lambda: len(started) == 1)
            monkeypatch.setattr(access, "CONTACT_SECONDS", 1.5)
            monkeypatch.setattr(access, "SESSION_SECONDS", 0.3)
            assert "Too many requests" in error(site.call(same, "list_calendars", {}))
            assert dav.requests == []  # one for each mailbox
            monkeypatch.setattr(access, "CONTACT_SECONDS", 30.0)
            threads += [search(token) for token in contacts[1:]]
            wait_until(lambda: len(started) == access.CONTACTS_AT_ONCE == 4)
            monkeypatch.setattr(access, "CONTACT_SECONDS", 0.5)
            assert "Too many requests" in error(site.call(other, "list_calendars", {}))
            assert dav.requests == [] and outcome(capsys)[2] == "busy"  # four for the server
        finally:
            gate.set()
            for thread in threads:
                thread.join(30)
