import random
import time
from dataclasses import replace
from datetime import UTC, date, datetime, timedelta

import pytest

from mailcow_mcp.dav import ical
from mailcow_mcp.dav.ical import (
    BadCalendar,
    BadWrite,
    Event,
    ICalendar,
    Moment,
    has_participants,
    parse,
    unsupported,
    why_unchangeable,
    write,
)

ZONE = [
    "BEGIN:VTIMEZONE",
    "TZID:Europe/Berlin",
    "X-LIC-LOCATION:Europe/Berlin",
    "BEGIN:STANDARD",
    "DTSTART:19701025T030000",
    "TZOFFSETFROM:+0200",
    "TZOFFSETTO:+0100",
    "END:STANDARD",
    "END:VTIMEZONE",
]
MASTER = [
    "BEGIN:VEVENT",
    "UID:one",
    "DTSTAMP:20260101T000000Z",
    "SUMMARY;LANGUAGE=de:Zahnarzt\\, Dr. M",
    " üller",
    'X-FOO;X-A="b:c":keep\\,  this',
    "DTSTART;TZID=Europe/Berlin:20260105T100000",
    "DTEND;TZID=Europe/Berlin:20260105T110000",
    "RRULE:FREQ=WEEKLY;COUNT=10",
    "EXDATE;TZID=Europe/Berlin:20260112T100000",
    "GEO:52.5;13.4",
    "BEGIN:VALARM",
    "ACTION:DISPLAY",
    "DESCRIPTION:phone",
    "TRIGGER:-PT5M",
    "END:VALARM",
    "END:VEVENT",
]
OVERRIDE = [
    "BEGIN:VEVENT",
    "UID:one",
    "RECURRENCE-ID;TZID=Europe/Berlin:20260119T100000",
    "SUMMARY:moved",
    "DTSTART;TZID=Europe/Berlin:20260119T120000",
    "DTEND;TZID=Europe/Berlin:20260119T130000",
    "X-BAR:1",
    "END:VEVENT",
]


def _data(*parts: list[str], end: str = "\r\n") -> bytes:
    lines = ["BEGIN:VCALENDAR", "VERSION:2.0", "PRODID:-//x//y//EN"]
    lines += [line for part in parts for line in part]
    return "".join(line + end for line in [*lines, "END:VCALENDAR"]).encode()


def _event(*lines: str) -> bytes:
    return _data(["BEGIN:VEVENT", "UID:one", "DTSTART:20260105T100000Z", *lines, "END:VEVENT"])


def _master(calendar: ICalendar) -> Event:
    assert calendar.master is not None
    return calendar.master


def _berlin(day: int, hour: int) -> Moment:
    return Moment(datetime(2026, 1, day, hour), "Europe/Berlin")


SERIES = _data(ZONE, MASTER, OVERRIDE)


def test_reads_the_fields():
    calendar = parse(SERIES)
    event = _master(calendar)
    assert not unsupported(calendar) and not has_participants(calendar)
    assert event.uid == "one"
    assert event.summary == "Zahnarzt, Dr. Müller"
    assert (event.dtstart, event.dtend) == (_berlin(5, 10), _berlin(5, 11))
    assert event.tzid == "Europe/Berlin" and not event.all_day
    assert event.rrule == "FREQ=WEEKLY;COUNT=10"
    assert event.exdates == (_berlin(12, 10),)
    assert event.visibility == "public"  # what others see without a CLASS
    assert event.reminder is None and event.other_alarms == 1
    assert event.extra_lines[:3] == (
        "DTSTAMP:20260101T000000Z",
        'X-FOO;X-A="b:c":keep\\,  this',
        "GEO:52.5;13.4",
    )
    (override,) = calendar.overrides
    assert override.recurrence_id == _berlin(19, 10)
    assert override.summary == "moved"


@pytest.mark.parametrize("end", ["\r\n", "\n"])
def test_unchanged_round_trip_keeps_every_byte(end):
    data = _data(ZONE, MASTER, OVERRIDE, end=end)
    assert write(parse(data), None) == data
    assert write(parse(data), parse(data)) == data


def test_only_the_changed_lines_change():
    base = parse(SERIES)
    new = replace(base, master=replace(_master(base), summary="New; title"))
    before = b"SUMMARY;LANGUAGE=de:Zahnarzt\\, Dr. M\r\n \xc3\xbcller\r\n"
    assert write(new, base) == SERIES.replace(before, b"SUMMARY:New\\; title\r\n")


def test_every_field_can_be_changed_and_removed():
    base = parse(SERIES)
    changed = replace(
        _master(base),
        summary="",
        location="Room 1, left",
        description="line\nBEGIN:VALARM\nATTENDEE:mailto:x@example.org \\n " + "ü" * 200,
        dtstart=_berlin(6, 9),
        dtend=None,
        duration=timedelta(days=1, minutes=90),
        rrule="FREQ=DAILY;UNTIL=20270101T000000Z",
        exdates=(_berlin(12, 10), _berlin(13, 10), Moment(datetime(2026, 1, 14, 9, tzinfo=UTC))),
        rdates=(Moment(date(2026, 3, 1)),),
        visibility="confidential",
        reminder=30,
        sequence=4,
    )
    data = write(replace(base, master=changed), base)
    again = parse(data)
    assert _master(again) == changed
    assert again.overrides == base.overrides
    assert not has_participants(again)
    assert b"\r\nEXDATE;TZID=Europe/Berlin:20260112T100000\r\n" in data  # an old line stays
    back = write(replace(again, master=_master(base)), again)
    assert _master(parse(back)) == _master(base)


def test_override_can_be_changed_without_touching_the_master():
    base = parse(SERIES)
    new = replace(base, overrides=(replace(base.overrides[0], summary="again"),))
    assert write(new, base) == SERIES.replace(b"SUMMARY:moved", b"SUMMARY:again")


def test_new_override_takes_the_unknown_parts_of_the_series():
    base = parse(SERIES)
    one = replace(
        _master(base), recurrence_id=_berlin(26, 10), rrule="", exdates=(), summary="only this"
    )
    data = write(replace(base, overrides=(*base.overrides, one)), base)
    assert parse(data).overrides == (*base.overrides, one)
    assert data.startswith(SERIES[: -len(b"END:VCALENDAR\r\n")])
    assert data.count(b"X-FOO") == 2 and data.count(b"BEGIN:VALARM") == 2


def test_nothing_is_lost_silently():
    base = parse(SERIES)
    master = _master(base)
    for new in (
        replace(base, overrides=()),
        replace(base, master=None),
        replace(base, master=replace(master, extra_lines=())),
        replace(base, master=replace(master, uid="two")),
        replace(base, overrides=(*base.overrides, base.overrides[0])),
        replace(base, extra_lines=()),
        replace(base, overrides=(*base.overrides, Event("one", recurrence_id=_berlin(26, 10)))),
    ):
        with pytest.raises(BadWrite):
            write(new, base)


def test_new_event():
    event = Event(
        uid="new", summary="Dentist", dtstart=_berlin(5, 10), dtend=_berlin(5, 11), reminder=15
    )
    data = write(ICalendar(event), None)
    again = parse(data)
    assert not unsupported(again) and not has_participants(again)
    assert replace(_master(again), extra_lines=()) == event
    assert event.visibility == "private" and b"CLASS:PRIVATE\r\n" in data
    assert b"BEGIN:VTIMEZONE\r\nTZID:Europe/Berlin\r\n" in data
    assert b"ACTION:DISPLAY\r\n" in data and b"EMAIL" not in data


def test_moving_to_another_zone_adds_its_definition_once():
    base = parse(SERIES)
    start = Moment(datetime(2026, 1, 5, 10), "America/New_York")
    data = write(replace(base, master=replace(_master(base), dtstart=start)), base)
    assert data.count(b"TZID:America/New_York\r\n") == 1
    assert data.count(b"BEGIN:VTIMEZONE") == 2
    bad = replace(_master(base), dtstart=Moment(datetime(2026, 1, 5), "No/Where"))
    with pytest.raises(BadWrite):
        write(replace(base, master=bad), base)


def test_participants_are_never_added_but_kept():
    with pytest.raises(BadWrite):
        write(
            ICalendar(
                Event("a", dtstart=_berlin(5, 10), extra_lines=("ATTENDEE:mailto:a@example.org",))
            ),
            None,
        )
    data = _event("ATTENDEE;CN=A:mailto:a@example.org", "ORGANIZER:mailto:b@example.org")
    base = parse(data)
    out = write(replace(base, master=replace(_master(base), summary="x")), base)
    assert out == data.replace(b"END:VEVENT", b"SUMMARY:x\r\nEND:VEVENT")
    # a new exception of a series would write the participants a second time
    once = replace(_master(base), recurrence_id=Moment(datetime(2026, 1, 5, 10, tzinfo=UTC)))
    with pytest.raises(BadWrite):
        write(replace(base, overrides=(once,)), base)


@pytest.mark.parametrize(
    "change",
    [
        {"rrule": "FREQ=DAILY\r\nATTENDEE:mailto:x@example.org"},
        {"rrule": "FREQ=DAILY\n"},
        {"dtstart": Moment(datetime(2026, 1, 1), 'A"\r\nATTENDEE:mailto:x@example.org')},
        {"summary": "a\x00b"},
        {"summary": "a\x0bb"},
        {"summary": "\ud800"},
        {"dtstart": None},
        {"duration": timedelta(hours=1)},  # DTEND is there
        {"reminder": -1},
        {"sequence": -1},
    ],
)
def test_bad_values_are_refused(change):
    base = parse(SERIES)
    with pytest.raises(BadWrite):
        write(replace(base, master=replace(_master(base), **change)), base)


def test_a_new_uid_cannot_bring_lines():
    with pytest.raises(BadWrite):
        write(ICalendar(Event("a\r\nATTENDEE:x", dtstart=_berlin(1, 1))), None)


def test_line_breaks_of_a_new_text_are_normalised():
    data = write(ICalendar(Event("a", description="x\r\ny\rz", dtstart=_berlin(1, 1))), None)
    assert _master(parse(data)).description == "x\ny\nz"


def test_all_day_event_includes_its_last_day():
    def last(*lines: str) -> date | None:
        event = _master(parse(_data(["BEGIN:VEVENT", "UID:a", *lines, "END:VEVENT"])))
        assert event.all_day
        return event.last_day

    start = "DTSTART;VALUE=DATE:20260105"
    assert last(start, "DTEND;VALUE=DATE:20260108") == date(2026, 1, 7)
    assert last(start, "DTEND;VALUE=DATE:20260105") == date(2026, 1, 5)
    assert last(start) == date(2026, 1, 5)
    assert last(start, "DURATION:P2D") == date(2026, 1, 6)
    assert last("DTSTART:99991231", "DURATION:P9W") == date.max
    assert last("DTSTART:00010101", "DTEND:00010101") == date.min
    assert _master(parse(SERIES)).last_day is None


# --- reminders

MAIL_ALARM = [
    "BEGIN:VALARM",
    "ACTION:EMAIL",
    "TRIGGER:-PT10M",
    "SUMMARY:s",
    "X-MAILCOW-MCP-REMINDER:1",
    "END:VALARM",
]


def test_only_the_reminder_of_the_tools_is_changed():
    data = _event(*MAIL_ALARM, *MASTER[11:16])
    base = parse(data)
    assert _master(base).reminder is None and _master(base).other_alarms == 2
    set_ = write(replace(base, master=replace(_master(base), reminder=15)), base)
    assert set_.startswith(data[: data.index(b"END:VEVENT")])
    assert _master(parse(set_)).reminder == 15 and _master(parse(set_)).other_alarms == 2
    one = parse(set_)
    other = write(replace(one, master=replace(_master(one), reminder=0)), one)
    assert other == set_.replace(b"TRIGGER:-PT15M", b"TRIGGER:PT0S")
    assert write(replace(one, master=replace(_master(one), reminder=None)), one) == data


# --- participants and unusual forms

ODD_PARTICIPANTS = [
    "attendee:mailto:a@example.org",
    'Organizer;CN="x:y":mailto:a@example.org',
    "ATT\r\n ENDEE:mailto:a@example.org",
    "ATT\r\n\tENDEE;X=1:mailto:a@example.org",
    "item1.ATTENDEE:mailto:a@example.org",
    "a.b.ORGANIZER:mailto:a@example.org",
    "ATTENDEE :mailto:a@example.org",
    "ATTENDEE",
    'ATTENDEE;CN="open:mailto:a@example.org',
    "ATT\x00ENDEE:mailto:a@example.org",
    "SUMMARY:x\rATTENDEE:mailto:a@example.org",
    "SUMMARY:x\nATTENDEE:mailto:a@example.org",
    "SUMMARY:x\x0bATTENDEE:mailto:a@example.org",
    "SUMMARY:x\x85ATTENDEE:mailto:a@example.org",
    "SUMMARY:x\u2028ATTENDEE:mailto:a@example.org",
    "SUMMARY:x\r\n\r\n ATTENDEE:mailto:a@example.org",
    "\u00a0ATTENDEE:mailto:a@example.org",
    "BEGIN:VALARM\r\nACTION:EMAIL\r\nATTENDEE:mailto:a@example.org\r\nEND:VALARM",
    "BEGIN:X-A\r\nBEGIN:X-B\r\nATTENDEE:a\r\nEND:X-B\r\nEND:X-A",
    "END:VEVENT\r\nATTENDEE:a\r\nBEGIN:VEVENT",
]


@pytest.mark.parametrize("line", ODD_PARTICIPANTS)
def test_participants_are_found_in_any_spelling(line):
    assert has_participants(parse(_event(line)))


def test_participants_are_found_in_every_component():
    line = "ATTENDEE:mailto:a@example.org"
    assert has_participants(parse(_data(MASTER, [*OVERRIDE[:-1], line, "END:VEVENT"])))
    assert has_participants(parse(_data(MASTER, ["BEGIN:VTODO", line, "END:VTODO"])))
    assert has_participants(parse(_data([line], MASTER)))
    assert has_participants(parse(_data(MASTER) + line.encode()))
    assert has_participants(parse(_data(MASTER, MASTER[:-1] + [line, "END:VEVENT"])))


def test_text_about_participants_is_not_one():
    calendar = parse(_event("DESCRIPTION:the\r\n  ORGANIZER: Bob\\nATTENDEE:x", "X-ATTENDEE:1"))
    assert not has_participants(calendar) and not unsupported(calendar)


@pytest.mark.parametrize(
    "line",
    [
        "SUMMARY:a\x00b",
        "SUMMARY:a\x1bb",
        "SUMMARY:a\x7fb",
        "SUMMARY:a\rb",
        "SUMMARY:a\x85b",
        "SUMMARY:a\u2029b",
        ":no name",
        "no colon",
        "a.SUMMARY:x",
        "X_Y:1",
        "SUMMARY :x",
        'SUMMARY;X="open:x',
        "X-A:1\r\n\r\nX-B:1",
        "SUMMARY:a\r\nSUMMARY:b",
        "RRULE:FREQ=DAILY\r\nRRULE:FREQ=WEEKLY",
        "EXRULE:FREQ=DAILY",
        "DTSTART:20260106T100000Z",
        "DTEND:20260230T100000Z",
        "DTEND;VALUE=DATE:20260106",
        "DTEND;VALUE=DATE:20260106T100000Z",
        "DTEND:20260106T100000Z\r\nDURATION:PT1H",
        "DURATION:P",
        "RDATE;VALUE=PERIOD:20260106T100000Z/PT1H",
        "EXDATE:tomorrow",
        "RECURRENCE-ID;RANGE=THISANDFUTURE:20260106T100000Z",
        "SEQUENCE:-1",
        "SEQUENCE:" + "9" * 5000,
        "DESCRIPTION;ENCODING=QUOTED-PRINTABLE:a=0AATTENDEE:x",
        "DESCRIPTION;ENCODING=BASE64:QQ==",
        "BEGIN:VEVENT\r\nEND:VEVENT",
        "BEGIN:VALARM",
        "END:VALARM",
        "BEGIN;X=1:VALARM\r\nEND:VALARM",
        "END:VEVENT\r\nBEGIN:VTODO\r\nEND:VTODO\r\nBEGIN:VEVENT",
        "END:VEVENT\r\nEND:VCALENDAR\r\nBEGIN:VCALENDAR\r\nBEGIN:VEVENT",
    ],
)
def test_unusual_forms_are_unsupported(line):
    calendar = parse(_event(line))
    assert unsupported(calendar)
    with pytest.raises(BadWrite):
        write(calendar, None)


@pytest.mark.parametrize("line", ["BEGIN:VEVENT", "END:VEVENT", "BEGIN:VCALENDAR", "END:VCALENDAR"])
@pytest.mark.parametrize("change", ["{}\x00", "{}\x85", "{}\r", "{} ", "\r\n{}", "{};"])
def test_odd_lines_around_components_are_unsupported(line, change):
    odd = _event().replace(line.encode(), change.format(line).encode())
    assert why_unchangeable(odd) == "unsupported_event"


def test_other_unsupported_forms():
    assert unsupported(_master(parse(_event("SUMMARY:\x01"))))
    assert unsupported(parse(_data(MASTER, MASTER)))  # two series in one object
    assert unsupported(parse(_data(MASTER, OVERRIDE, OVERRIDE)))
    assert unsupported(parse(_data()))
    assert unsupported(parse(SERIES.replace(b"UID:one\r\nREC", b"UID:two\r\nREC")))
    assert unsupported(parse(SERIES.replace(b"VERSION:2.0", b"VERSION:1.0")))
    assert unsupported(parse(SERIES.replace(b"Zahn", b"\xff")))
    assert unsupported(parse(SERIES[:-20]))
    assert not unsupported(parse(SERIES + b"\r\n"))
    assert not unsupported(parse(_event("ATTACH;ENCODING=BASE64;VALUE=BINARY:QQ==")))


def test_unreadable_times_are_reported():
    assert _master(parse(_event("EXDATE:tomorrow"))).times_unread
    assert _master(parse(_event("EXRULE:FREQ=DAILY"))).times_unread
    assert not _master(parse(_event("SUMMARY:\x01"))).times_unread


def test_what_is_no_calendar_is_refused():
    for data in (b"", b"\r\n", b"BEGIN:VCARD\r\nEND:VCARD\r\n", b"<html>", b"\xff\xfe"):
        with pytest.raises(BadCalendar):
            parse(data)
    with pytest.raises(BadCalendar):
        parse(_event(*["BEGIN:X"] * 50_000))


@pytest.mark.parametrize(
    "line",
    [
        "SUMMARY:x\r\n" + " a\r\n" * 250_000,
        "X:\r\n" * 200_000,
        "X" + ";" * 1_000_000,
        "X" + ";a=b" * 250_000 + ":1",
        "X" + ';"' * 500_000,
        "EXDATE:" + "20260101," * 110_000,
        "EXDATE:20260101T000000Z\r\n" * 40_000,
        "a." * 500_000,
        "SUMMARY:" + "\\" * 1_000_000,
        "\r" * 1_000_000,
        "\r\n" * 500_000,
        "BEGIN:VALARM\r\nEND:VALARM\r\n" * 38_000,
        "SUMMARY:" + "\u2028" * 330_000,
        "DURATION:P" + "1" * 1_000_000,
    ],
)
def test_a_hostile_megabyte_is_read_in_time(line):
    data = _event(line)
    start = time.process_time()
    calendar = parse(data)
    has_participants(calendar)
    unsupported(calendar)
    assert time.process_time() - start < 10


def test_changing_many_exceptions_takes_linear_time():
    days = "".join(
        f"\r\nEXDATE:20260101T{i % 86400 // 3600:02}{i // 60 % 60:02}{i % 60:02}Z"
        for i in range(30_000)
    )
    base = parse(_event(days[2:]))
    new = replace(_master(base), exdates=_master(base).exdates[1:])
    start = time.process_time()
    write(replace(base, master=new), base)
    assert time.process_time() - start < 10


def test_random_unknown_lines_survive():
    rng = random.Random(20261231)
    alphabet = "abc ;:,\\\"='üé漢🎉.\t"
    for _ in range(300):
        lines = [line for line in MASTER if not line.startswith((" ", "SUMMARY"))]
        extra = []
        for number in range(rng.randrange(1, 8)):
            value = "".join(rng.choices(alphabet, k=rng.randrange(60)))
            head = rng.choice(["", ";P=1", ';P="a;b:c"', ";P=a,b;Q=ü"])
            line = f"X-R{number}{head}:{value}"
            if rng.random() < 0.4:
                at = rng.randrange(1, len(line))
                line = line[:at] + "\r\n " + line[at:]
            if rng.random() < 0.3:
                line = f"BEGIN:X-C\r\n{line}\r\nEND:X-C"
            extra.append(line)
            starts = [i for i in range(1, len(lines))]
            lines.insert(rng.choice(starts), line)
        data = _data(ZONE, lines, OVERRIDE)
        base = parse(data)
        assert not unsupported(base), data
        assert write(base, None) == data
        out = write(replace(base, master=replace(_master(base), summary="new")), base)
        assert out.replace(b"SUMMARY:new\r\n", b"", 1) == data
        assert all(line.encode() in out for line in extra)


def test_new_names_are_not_read_with_vobject(monkeypatch):
    monkeypatch.setattr(ical.vobject, "readOne", None)
    monkeypatch.setattr(ical.vobject, "readComponents", None)
    base = parse(SERIES)
    write(replace(base, master=replace(_master(base), summary="x")), base)


# --- review round 1


def test_last_day_ignores_an_end_of_another_kind():
    lines = ("DTSTART;VALUE=DATE:20260105", "DTEND:20260108T100000Z")
    calendar = parse(_data(["BEGIN:VEVENT", "UID:a", *lines, "END:VEVENT"]))
    assert _master(calendar).last_day == date(2026, 1, 5)
    assert unsupported(calendar)


def _add_override(*lines: str) -> bytes:
    base = parse(_event("RRULE:FREQ=DAILY", *lines))
    when = Moment(datetime(2026, 1, 7, 10, tzinfo=UTC))
    one = replace(_master(base), recurrence_id=when, dtstart=when, rrule="", summary="once")
    return write(replace(base, overrides=(one,)), base)


@pytest.mark.parametrize(
    "action",
    [
        ["ACTION:EMAIL"],
        ["ACTION:email"],
        ["ACTION:PROCEDURE"],
        ["ACTION:X-OTHER"],
        ["X-NONE:1"],
        ["ACTION:DISPLAY", "ACTION:EMAIL"],
        ["ACTION:DISPLAY", "BEGIN:VALARM", "ACTION:EMAIL", "END:VALARM"],
    ],
)
def test_an_alarm_that_may_send_mail_is_not_written_a_second_time(action):
    with pytest.raises(BadWrite):
        _add_override("BEGIN:VALARM", *action, "TRIGGER:-PT5M", "END:VALARM")


@pytest.mark.parametrize("action", ["DISPLAY", "audio"])
def test_other_alarms_are_copied_into_a_new_override(action):
    out = _add_override("BEGIN:VALARM", f"ACTION:{action}", "TRIGGER:-PT5M", "END:VALARM")
    assert out.count(f"ACTION:{action}\r\n".encode()) == 2


def test_attachments_and_links_are_copied_verbatim_into_a_new_override():
    attach = "ATTACH;FMTTYPE=text/plain:https://example.org/a,b;c\r\n  d"
    url = "URL;X-A=1:https://example.org/x,y"
    out = _add_override(attach, url)
    assert out.count(f"{attach}\r\n{url}\r\n".encode()) == 2
    assert out.count(b"ATTACH") == out.count(b"URL") == 2


@pytest.mark.parametrize(
    "line",
    [
        "ATTENDEE :mailto:a@example.org",
        "A.ATTENDEE:mailto:a@example.org",
        "DESCRIPTION:x\x0bATTENDEE:mailto:a@example.org",
        "ATTENDEE-X:mailto:a@example.org",
    ],
)
def test_participants_are_found_in_the_alarm_of_the_tools(line):
    alarm = ["BEGIN:VALARM", "ACTION:DISPLAY", "TRIGGER:-PT5M", "X-MAILCOW-MCP-REMINDER:1"]
    event = _master(parse(_event(*alarm, "END:VALARM")))
    assert event.reminder == 5
    calendar = parse(_event(*alarm, line, "END:VALARM"))
    assert has_participants(calendar) and has_participants(_master(calendar))
    assert _master(calendar).reminder is None and _master(calendar).other_alarms == 1


def test_only_a_named_exception_is_dropped() -> None:
    def event(*lines: str) -> str:
        return "\r\n".join(("BEGIN:VEVENT", "UID:1", *lines, "END:VEVENT", ""))

    series = event("DTSTART:20270105T090000Z", "RRULE:FREQ=DAILY")
    first, second = (
        event(f"RECURRENCE-ID:2027010{day}T090000Z", f"DTSTART:2027010{day}T100000Z")
        for day in (6, 7)
    )
    head, tail = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\n", "END:VCALENDAR\r\n"
    old = ical.parse((head + series + first + second + tail).encode())
    one, two = (each.recurrence_id for each in old.overrides)
    assert one and two
    without = replace(old, overrides=old.overrides[1:])
    assert ical.write(without, old, drop={one}) == (head + series + second + tail).encode()
    for wanted, drop in ((without, set()), (without, {two}), (without, {one, two}), (old, {one})):
        with pytest.raises(ical.BadWrite):
            ical.write(wanted, old, drop=drop)
