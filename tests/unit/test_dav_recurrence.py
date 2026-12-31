import random
import time
from dataclasses import replace
from datetime import UTC, date, datetime, timedelta
from zoneinfo import ZoneInfo

import pytest
from dateutil.rrule import rrulestr

from mailcow_mcp.dav.ical import Event, ICalendar, Moment, parse
from mailcow_mcp.dav.recurrence import Expansion, occurrences

BERLIN = ZoneInfo("Europe/Berlin")
START = datetime(2026, 1, 5, 10)  # a Monday


def event(rule: str = "", start: datetime | date = START, zone: str = "Europe/Berlin") -> Event:
    return Event("one", dtstart=Moment(start, zone), rrule=rule)


def expand(
    item: Event | ICalendar,
    begin: datetime = datetime(2026, 1, 1, tzinfo=BERLIN),
    end: datetime = datetime(2028, 1, 1, tzinfo=BERLIN),
    max_steps: int = 20_000,
    max_occurrences: int = 2_000,
) -> Expansion:
    return occurrences(item, begin, end, max_steps=max_steps, max_occurrences=max_occurrences)


def oracle(rule: str, start: datetime, begin: datetime, end: datetime) -> list[datetime]:
    """Calculate in local time, as the rule means it; UNTIL is in UTC."""
    head, found, until = rule.partition("UNTIL=")
    if found:
        value, separator, rest = until.partition(";")
        last = datetime.strptime(value, "%Y%m%dT%H%M%SZ").replace(tzinfo=UTC).astimezone(BERLIN)
        rule = f"{head}UNTIL={last:%Y%m%dT%H%M%S}{separator}{rest}"
    local = rrulestr(rule, dtstart=start).between(
        begin.replace(tzinfo=None), end.replace(tzinfo=None), inc=True
    )
    return [time.replace(tzinfo=BERLIN) for time in local if time < end.replace(tzinfo=None)]


RULES = [
    ("FREQ=DAILY", START),
    ("FREQ=DAILY;INTERVAL=3", START),
    ("FREQ=DAILY;COUNT=10", START),
    ("FREQ=DAILY;UNTIL=20260401T080000Z", START),
    ("FREQ=DAILY;UNTIL=20260401T075959Z", START),
    ("FREQ=DAILY;BYDAY=MO,TU,WE,TH,FR", START),
    ("FREQ=DAILY;BYMONTH=1,7;INTERVAL=2", START),
    ("FREQ=DAILY;BYMONTHDAY=5,-1", START),
    ("FREQ=WEEKLY", START),
    ("FREQ=WEEKLY;BYDAY=MO,WE", START),
    ("FREQ=WEEKLY;BYDAY=MO,SU;INTERVAL=2", START),
    ("FREQ=WEEKLY;BYDAY=MO,SU;INTERVAL=2;WKST=SU", START),
    ("FREQ=WEEKLY;INTERVAL=2;BYDAY=TU,SU;WKST=MO;COUNT=4", datetime(1997, 8, 5, 9)),
    ("FREQ=WEEKLY;BYDAY=MO,WE,FR;BYSETPOS=1,-1", START),
    ("FREQ=WEEKLY;BYMONTH=1,3;COUNT=9", START),
    ("FREQ=WEEKLY;INTERVAL=5", datetime(1999, 5, 7, 8)),
    ("FREQ=MONTHLY", START),
    ("FREQ=MONTHLY", datetime(2025, 1, 31, 10)),
    ("FREQ=MONTHLY;BYDAY=1MO", START),
    ("FREQ=MONTHLY;BYDAY=-1FR", datetime(2026, 1, 30, 10)),
    ("FREQ=MONTHLY;BYDAY=5SA", datetime(2026, 1, 31, 10)),
    ("FREQ=MONTHLY;BYDAY=MO,TU,WE,TH,FR;BYSETPOS=-1", datetime(2026, 1, 30, 10)),
    ("FREQ=MONTHLY;BYDAY=FR;BYMONTHDAY=13", datetime(2026, 2, 13, 10)),
    ("FREQ=MONTHLY;BYMONTHDAY=-1;INTERVAL=3", datetime(2026, 1, 31, 10)),
    ("FREQ=MONTHLY;BYMONTHDAY=5,20;COUNT=30", datetime(2025, 6, 5, 10)),
    ("FREQ=MONTHLY;BYMONTH=1,6", START),
    ("FREQ=YEARLY", START),
    ("FREQ=YEARLY", datetime(2024, 2, 29, 10)),
    ("FREQ=YEARLY;BYMONTH=1,5", START),
    ("FREQ=YEARLY;BYMONTH=3;BYDAY=-1SU", datetime(1990, 3, 25, 4)),
    ("FREQ=YEARLY;BYDAY=2MO", datetime(2026, 1, 12, 10)),
    ("FREQ=YEARLY;BYDAY=-1MO,53TH", datetime(2026, 12, 28, 10)),
    ("FREQ=YEARLY;BYDAY=MO;BYSETPOS=1,20,-2", START),
    ("FREQ=YEARLY;BYMONTHDAY=5", START),
    ("FREQ=YEARLY;INTERVAL=2;BYMONTH=11;BYDAY=TH;BYSETPOS=4", datetime(2022, 11, 24, 10)),
]


@pytest.mark.parametrize(("rule", "start"), RULES)
def test_agrees_with_dateutil(rule: str, start: datetime) -> None:
    for begin in (datetime(start.year, 1, 1, tzinfo=BERLIN), datetime(2026, 1, 1, tzinfo=BERLIN)):
        end = begin.replace(year=begin.year + 2)
        expected = oracle(rule, start, begin, end)
        assert expand(event(rule, start), begin, end) == (expected, False)


def test_random_rules_agree_with_dateutil() -> None:
    rng = random.Random(3)
    compared = 0
    for _ in range(120):
        freq = rng.choice(["DAILY", "WEEKLY", "MONTHLY", "YEARLY"])
        parts = [f"FREQ={freq}", f"INTERVAL={rng.randint(1, 4)}"]
        if rng.random() < 0.6:
            numbers = ["", "", "1", "-1", "2"] if freq in ("MONTHLY", "YEARLY") else [""]
            days = rng.sample(["MO", "TU", "WE", "TH", "FR", "SA", "SU"], 3)
            parts.append("BYDAY=" + ",".join(rng.choice(numbers) + day for day in days))
        if rng.random() < 0.4:
            parts.append(f"BYMONTH={rng.randint(1, 6)},{rng.randint(7, 12)}")
        if rng.random() < 0.3 and freq != "WEEKLY":
            parts.append(f"BYMONTHDAY={rng.randint(1, 31)},-{rng.randint(1, 31)}")
        if rng.random() < 0.3 and len(parts) > 2 and freq != "WEEKLY":
            parts.append(f"BYSETPOS={rng.randint(1, 3)},-1")
        if rng.random() < 0.4:
            parts.append(f"COUNT={rng.randint(1, 60)}")
        parts.append("WKST=" + rng.choice(["MO", "SU"]))
        rule = ";".join(parts)
        near = datetime(2020, 1, 1, 9) + timedelta(days=rng.randrange(1500))
        # With an end, because dateutil itself does not stop with a day that never comes.
        endless = ";".join(part for part in parts if not part.startswith("COUNT"))
        endless += ";UNTIL=20300101T000000"
        first = next(iter(rrulestr(endless, dtstart=near)), None)
        if first is None:
            continue
        begin = datetime(2026, 1, 1, tzinfo=BERLIN)
        end = datetime(2027, 6, 1, tzinfo=BERLIN)
        count = next((int(part[6:]) for part in parts if part.startswith("COUNT")), None)
        every = [t.replace(tzinfo=BERLIN) for t in list(rrulestr(endless, dtstart=first))[:count]]
        expected = [t for t in every if begin <= t < end]
        assert expand(event(rule, first), begin, end) == (expected, False), (rule, first)
        compared += 1
    assert compared > 80


def test_local_time_stays_across_summer_time() -> None:
    times = expand(event("FREQ=WEEKLY;BYDAY=MO,WE")).times
    assert {time.hour for time in times} == {10}
    assert {time.utcoffset() for time in times} == {timedelta(hours=1), timedelta(hours=2)}


def test_a_time_that_does_not_exist_is_moved_not_lost() -> None:
    start = datetime(2026, 3, 28, 2, 30)
    moved = [(28, 2), (29, 3), (30, 2)]
    for rule, uncertain in (
        # Not everybody counts the moved time, so the series may end later.
        ("FREQ=DAILY;COUNT=3", True),
        ("FREQ=DAILY;UNTIL=20260330T003000Z", False),
    ):
        times, not_expanded = expand(event(rule, start))
        assert [(time.day, time.hour) for time in times] == moved
        assert not_expanded is uncertain
    assert not expand(event("FREQ=DAILY;COUNT=1", start)).not_expanded
    # It also counts before the window.
    later = datetime(2026, 3, 30, tzinfo=BERLIN)
    assert expand(event("FREQ=DAILY;COUNT=3", start), later).not_expanded
    # A time that comes twice exists.
    assert not expand(event("FREQ=DAILY;COUNT=3", datetime(2026, 10, 24, 2, 30))).not_expanded
    # A day is a day, also where its midnight is skipped.
    beirut = datetime(2026, 1, 1, tzinfo=ZoneInfo("Asia/Beirut"))
    days = event("FREQ=DAILY;COUNT=3", date(2026, 3, 28), "")
    assert not expand(days, beirut).not_expanded


def test_an_ambiguous_object_is_reported() -> None:
    def read(*events: str) -> ICalendar:
        body = "".join(f"BEGIN:VEVENT\r\nUID:one\r\n{lines}END:VEVENT\r\n" for lines in events)
        text = f"BEGIN:VCALENDAR\r\nVERSION:2.0\r\n{body}END:VCALENDAR\r\n"
        return parse(text.encode())

    begin, end = datetime(2026, 1, 1, tzinfo=UTC), datetime(2026, 3, 1, tzinfo=UTC)
    fifth = "DTSTART:20260105T100000Z\r\n"
    sixth = "DTSTART:20260106T100000Z\r\n"
    found = [datetime(2026, 1, 5, 10, tzinfo=UTC)]
    assert expand(read(fifth), begin, end) == (found, False)
    assert expand(read(fifth, sixth), begin, end) == (found, True)
    twice = read("DTSTART:20250105T100000Z\r\n" + sixth)
    assert expand(twice, begin, end) == ([], True)
    assert twice.master is not None
    assert expand(twice.master, begin, end) == ([], True)
    alone = replace(read(fifth), master=None, strange=True)
    assert expand(alone, begin, end) == ([], True)


def test_single_event_and_window_borders() -> None:
    begin = START.replace(tzinfo=BERLIN)
    hour = timedelta(hours=1)
    assert expand(event(), begin, begin + hour) == ([begin], False)
    assert expand(event(), begin - hour, begin) == ([], False)
    assert expand(event(), begin + hour, begin) == ([], False)


def test_whole_days_and_floating_times_are_in_the_zone_of_the_window() -> None:
    days = expand(event("FREQ=YEARLY;UNTIL=20270105", START.date(), "")).times
    assert days == [datetime(2026, 1, 5, tzinfo=BERLIN), datetime(2027, 1, 5, tzinfo=BERLIN)]
    floating = expand(event("FREQ=DAILY;UNTIL=20260106T100000", START, "")).times
    assert floating == [datetime(2026, 1, day, 10, tzinfo=BERLIN) for day in (5, 6)]


def test_exdate_rdate_and_replaced_occurrences() -> None:
    def at(day: int) -> Moment:
        return Moment(datetime(2026, 1, day, 10), "Europe/Berlin")

    series = replace(
        event("FREQ=DAILY;COUNT=5"),
        exdates=(Moment(datetime(2026, 1, 6, 9, tzinfo=UTC)), at(20)),
        rdates=(at(5), at(15), at(20)),
    )
    assert [time.day for time in expand(series).times] == [5, 7, 8, 9, 15]
    override = replace(event(start=datetime(2026, 1, 30, 10)), recurrence_id=at(8))
    calendar = ICalendar(series, (override,))
    assert [time.day for time in expand(calendar).times] == [5, 7, 9, 15]
    assert expand(ICalendar(None, (override,))) == ([], False)
    for bad in (replace(override, recurrence_id=None), replace(override, times_unread=True)):
        assert expand(ICalendar(series, (bad,))) == ([], True)


@pytest.mark.parametrize(
    "rule",
    [
        "FREQ=DAILY;INTERVAL=0",
        "FREQ=DAILY;INTERVAL=-1",
        "FREQ=DAILY;COUNT=0",
        "FREQ=DAILY;COUNT=2;UNTIL=20260401T080000Z",
        "FREQ=DAILY;COUNT=2;COUNT=3",
        "FREQ=DAILY;COUNT=99999999999999999999",
        "FREQ=DAILY;UNTIL=20260401",
        "FREQ=DAILY;UNTIL=20260401T080000",
        "FREQ=DAILY;UNTIL=20261341T080000Z",
        "FREQ=HOURLY",
        "FREQ=SECONDLY",
        "FREQ=DAILY;BYHOUR=1",
        "FREQ=YEARLY;BYWEEKNO=2",
        "FREQ=YEARLY;BYYEARDAY=5",
        "FREQ=DAILY;X-NEW=1",
        "FREQ=DAILY;",
        "INTERVAL=2",
        "FREQ=WEEKLY;BYDAY=1MO",
        "FREQ=DAILY;BYDAY=1MO",
        "FREQ=WEEKLY;BYMONTHDAY=5",
        "FREQ=MONTHLY;BYDAY=0MO",
        "FREQ=MONTHLY;BYDAY=54MO",
        "FREQ=MONTHLY;BYDAY=XX",
        "FREQ=MONTHLY;BYDAY=",
        "FREQ=MONTHLY;BYMONTHDAY=32",
        "FREQ=MONTHLY;BYMONTH=13",
        "FREQ=MONTHLY;BYSETPOS=1",
        "FREQ=WEEKLY;WKST=1MO",
        "nonsense",
    ],
)
def test_what_cannot_be_read_is_reported(rule: str) -> None:
    assert expand(event(rule)) == ([], True)


def test_days_and_times_are_not_mixed() -> None:
    day, floating = Moment(START.date()), Moment(START)
    for bad in (day, floating, Moment(START, "Nowhere/Town")):
        assert expand(replace(event("FREQ=DAILY"), exdates=(bad,))) == ([], True)
        assert expand(replace(event(), rdates=(bad,))) == ([], True)
    whole = event("FREQ=DAILY", START.date(), "")
    assert expand(replace(whole, exdates=(floating,))) == ([], True)


@pytest.mark.parametrize(
    "zone",
    [
        "Nowhere/Town",
        "Europe",
        "../../etc/passwd",
        "/etc/passwd",
        "x" * 9999,
        "a\0",
        "\ud800",
        "localtime",
        "W. Europe Standard Time",
        "europe/berlin",
    ],
)
def test_unknown_zone_is_reported(zone: str) -> None:
    assert expand(event("FREQ=DAILY", zone=zone)) == ([], True)
    assert expand(event(zone=zone)) == ([], True)


def test_unread_times_are_not_expanded() -> None:
    assert expand(replace(event("FREQ=DAILY"), times_unread=True)) == ([], True)
    assert expand(Event("one")) == ([], True)


def test_start_outside_its_own_rule_is_shown_and_reported() -> None:
    times, not_expanded = expand(event("FREQ=WEEKLY;BYDAY=TU;UNTIL=20260114T000000Z"))
    assert ([time.day for time in times], not_expanded) == ([5, 6, 13], True)
    times, not_expanded = expand(event("FREQ=DAILY;UNTIL=20200101T000000Z"))
    assert ([time.day for time in times], not_expanded) == ([5], True)


@pytest.mark.parametrize(
    "rule",
    [
        "FREQ=DAILY;INTERVAL=0",
        "FREQ=YEARLY;BYMONTH=2;BYMONTHDAY=31",
        "FREQ=MONTHLY;BYMONTH=2;BYMONTHDAY=31",
        "FREQ=DAILY;BYMONTH=2;BYMONTHDAY=31;COUNT=5",
        "FREQ=MONTHLY;BYDAY=9MO;COUNT=5",
        "FREQ=YEARLY;BYDAY=MO;BYSETPOS=300;COUNT=2",
        "FREQ=MONTHLY;BYDAY=" + ",".join(["1MO"] * 200_000),
        ";" * 1_000_000,
    ],
)
def test_hostile_rules_end_quickly(rule: str) -> None:
    begin = time.monotonic()
    end = datetime(9999, 12, 30, tzinfo=UTC)
    assert expand(event(rule), end=end).not_expanded
    assert time.monotonic() - begin < 2


def test_limits_are_reported() -> None:
    times, not_expanded = expand(event("FREQ=DAILY"), max_steps=50)
    assert not_expanded and 0 < len(times) <= 50
    times, not_expanded = expand(event("FREQ=DAILY"), max_occurrences=7)
    assert not_expanded and [time.day for time in times] == [5, 6, 7, 8, 9, 10, 11]
    assert expand(event("FREQ=DAILY;COUNT=7"), max_occurrences=7)[1] is False
    old = event("FREQ=DAILY;COUNT=999999", datetime(1900, 1, 1, 10))
    assert expand(old) == ([], True)


def test_an_old_series_is_skipped_not_walked() -> None:
    begin = datetime(2026, 1, 1, tzinfo=BERLIN)
    for freq in ("DAILY", "WEEKLY", "MONTHLY", "YEARLY"):
        item = event(f"FREQ={freq}", datetime(1000, 1, 1, 10))
        times, not_expanded = expand(item, begin, begin + timedelta(days=366), max_steps=900)
        assert times and not not_expanded


def test_many_dates_are_linear_and_bounded() -> None:
    dates = tuple(Moment(START + timedelta(minutes=n), "Europe/Berlin") for n in range(100_000))
    begin = time.monotonic()
    assert expand(replace(event("FREQ=DAILY"), exdates=dates)) == ([], True)
    assert expand(replace(event("FREQ=DAILY"), exdates=dates[:19_000])).not_expanded is False
    assert len(expand(replace(event(), rdates=dates[:19_000])).times) == 2_000
    assert time.monotonic() - begin < 2


def test_the_ends_of_the_calendar_do_not_fail() -> None:
    begin, end = datetime.min.replace(tzinfo=UTC), datetime.max.replace(tzinfo=UTC)
    for start in (datetime.min, datetime(9999, 12, 31, 23, 59)):
        for freq in ("DAILY", "WEEKLY;WKST=SU", "MONTHLY", "YEARLY"):
            for zone in ("Europe/Berlin", "America/New_York", ""):
                expand(event(f"FREQ={freq}", start, zone), begin, end)
