"""Tools for calendars (docs/superpowers/specs/2026-12-26-calendar-design.md).

What others can write, such as the title of a calendar, is in a field whose name begins with
"untrusted_". A failure is never shown as "no calendars".
"""

import heapq
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import UTC, date, datetime, timedelta
from typing import Annotated, Any
from unicodedata import normalize

from mcp_types import ToolAnnotations
from pydantic import Field

from mailcow_mcp.config import Grant, Permission
from mailcow_mcp.dav import ical
from mailcow_mcp.dav.client import MAX_CALENDARS, Calendar, CalendarSession, Incomplete, RawEvent
from mailcow_mcp.dav.ical import Event, ICalendar, Moment
from mailcow_mcp.dav.recurrence import Used, is_zoned, local_time, occurrences
from mailcow_mcp.mail import ids
from mailcow_mcp.mail.errors import InvalidInput, NotFound, TemporaryFailure
from mailcow_mcp.tools import results
from mailcow_mcp.tools.access import Call, Tool
from mailcow_mcp.tools.results import Answer, Arguments

_MAX_TITLE = 500
_MAX_ZONE = 100
MAX_STEPS, MAX_OCCURRENCES = 20_000, 2_000  # for all series of a call
_MAX_DAYS = 92
_MAX_WITHOUT_TIME = 20  # events in a result whose times are not known
_DAY = timedelta(days=1)
_EARLIEST = datetime(1, 1, 3, tzinfo=UTC)
_NO_WRITE = "This connection may only read calendars."
_NOT_SHARED = "This connection may not write into calendars that belong to others."


class NoArguments(Arguments):
    pass


def _item(calendar: Calendar, grant: Grant) -> results.CalendarItem:
    """Writable is what the server and the rights of the connection both allow."""
    reason = calendar.reason
    if reason is None and grant.calendar != "write":
        reason = _NO_WRITE
    if reason is None and calendar.kind != "own" and not grant.calendar_shared:
        reason = _NOT_SHARED
    return results.CalendarItem(
        name=calendar.name,
        untrusted_title=results.cut(calendar.title, _MAX_TITLE),
        kind=calendar.kind,
        writable=reason is None,
        reason=reason,
    )


async def list_calendars(call: Call, arguments: NoArguments) -> Answer:
    found = await call.calendar(lambda session: session.calendars())
    items = [_item(each, call.grant) for each in found]
    result = results.Calendars(calendars=items, notes=[results.UNTRUSTED])
    return Answer(result=result, count=len(items))


# --- Finding events

_TIMES = (
    "The time zone of the user is not known here, so events of the evening before or the morning "
    "after can be listed. Compare the offset of each start with the zone of the user."
)
_MORE = "There are more events than listed. Ask for fewer days, or for something more precise."
_NOT_EXPANDED = (
    "not_expanded: not all times of these events could be calculated. Those without start may "
    "take place in this range. Tell the user, and never call the time free."
)
_UNKNOWN_ZONE = (
    "untrusted_unknown_time_zone: this server does not know the zone, so the time is not certain. "
    "Tell the user."
)
_INCOMPLETE = (
    "Not everything was read, see incomplete and reached_limit. So there may be more "
    "appointments. Tell the user, and never call the time free."
)


class FindEvents(Arguments):
    from_: Annotated[date, Field(alias="from", description="First day, YYYY-MM-DD.")]
    to: Annotated[
        date,
        Field(description=f"Last day, inclusive, YYYY-MM-DD. At most {_MAX_DAYS} days in all."),
    ]
    query: Annotated[
        str | None,
        Field(
            min_length=1,
            max_length=100,
            description=(
                "Words separated by spaces. Each must appear in the title or the place, in any "
                "order, ignoring case. The description is not searched."
            ),
        ),
    ] = None
    calendar: Annotated[
        str | None,
        Field(
            min_length=1,
            max_length=5500,
            description="Name of a calendar from list_calendars. Leave it out for all calendars.",
        ),
    ] = None
    limit: Annotated[
        int,
        Field(
            ge=1,
            le=50,
            description=(
                "Number of events at most. Those whose times are not known are listed in addition."
            ),
        ),
    ] = 25


def _folded(text: str) -> str:
    # Cut first: normalize() is slow with many combining characters in a row.
    return normalize("NFKC", normalize("NFKC", text[:_MAX_TITLE]).casefold())


@dataclass(frozen=True, slots=True)
class _Length:
    most: timedelta | None  # None: not known at all
    exact: bool


def _length(event: Event) -> _Length:
    start = event.dtstart
    assert start is not None
    if event.times_unread:
        return _Length(None, False)
    if (last := event.last_day) is not None:
        return _Length(last - date(start.when.year, start.when.month, start.when.day) + _DAY, True)
    if event.dtend is None:
        length = event.duration or timedelta(0)
        return _Length(max(length, timedelta(0)), length >= timedelta(0))
    begin, end = local_time(start, UTC), local_time(event.dtend, UTC)
    if begin and end and is_zoned(start) == is_zoned(event.dtend):
        return _Length(max(end - begin, timedelta(0)), end >= begin)
    # A zone is unknown: as long as it can be with any offset.
    first, final = start.when, event.dtend.when
    assert isinstance(first, datetime) and isinstance(final, datetime)
    apart = final.replace(tzinfo=None) - first.replace(tzinfo=None)
    return _Length(max(apart, timedelta(0)) + 2 * _DAY, False)


def _stored(time: datetime, moment: Moment) -> str:
    """Write a time in the form of `moment`: a day, a local time, or one with its offset."""
    if not isinstance(moment.when, datetime):
        return time.date().isoformat()
    return (time if is_zoned(moment) else time.replace(tzinfo=None)).isoformat()


def _occurrence(time: datetime, moment: Moment) -> str:
    """Name one of a series, the same whether it was calculated or has been changed."""
    if is_zoned(moment):
        return time.astimezone(UTC).replace(tzinfo=None).isoformat() + "Z"
    return _stored(time, moment)


def _unknown_zone(events: Iterator[Event]) -> str | None:
    for event in events:
        moments = (event.dtstart, event.dtend, event.recurrence_id, *event.exdates, *event.rdates)
        for moment in moments:
            if moment and is_zoned(moment) and local_time(moment, UTC) is None and moment.tzid:
                return results.cut(moment.tzid, _MAX_ZONE)
    return None


_Row = tuple[datetime | None, results.EventItem]


class _Search:
    """One call of find_events. The limits of steps and occurrences are for all its series."""

    def __init__(self, arguments: FindEvents) -> None:
        self.words = _folded(arguments.query or "").split()
        self.begin = datetime(*arguments.from_.timetuple()[:3], tzinfo=UTC)
        self.stop = datetime(*arguments.to.timetuple()[:3], tzinfo=UTC) + _DAY
        self.steps, self.occurrences = MAX_STEPS, MAX_OCCURRENCES
        self.limited = False

    def _window(self, moment: Moment) -> tuple[datetime, datetime]:
        """Return the range in UTC. A day or a time without a zone is taken as UTC, too."""
        if is_zoned(moment):  # the days of the user can begin at any offset
            return self.begin - timedelta(hours=14), self.stop + timedelta(hours=12)
        return self.begin, self.stop

    def _fits(self, event: Event) -> bool:
        text = f"{_folded(event.summary)}\n{_folded(event.location)}"
        return all(word in text for word in self.words)

    def rows(self, calendar: Calendar, name: str, parsed: ICalendar) -> list[_Row]:
        """Return what takes place in the range, or may do so. Raises InvalidInput."""
        event_id = ids.encode_event(ids.EventId(calendar.name, name))
        master = parsed.master
        events = [*([master] if master else []), *parsed.overrides]
        people = ical.has_participants(parsed)
        unclear = ical.unsupported(parsed)
        title = results.cut(calendar.title, _MAX_TITLE)

        def item(event: Event, time: datetime | None, expanded: bool, **more: Any) -> _Row:
            start = event.dtstart
            if time is None and start:
                more["stored_start"] = start.when.isoformat()
            elif time and start and is_zoned(start):
                more["time_zone"] = start.tzid or "UTC"
            if not expanded and (rule := event.rrule or (master.rrule if master else "")):
                more["untrusted_rule"] = results.cut(rule, _MAX_TITLE)
            return time, results.EventItem(
                id=event_id,
                all_day=event.all_day,
                untrusted_summary=results.cut(event.summary, _MAX_TITLE),
                untrusted_calendar=title,
                calendar_kind=calendar.kind,
                recurring=bool(parsed.overrides or event.rrule or event.rdates),
                visibility=event.visibility,
                has_participants=people,
                not_expanded=not expanded,
                **more,
            )

        def timed(event: Event, times: list[datetime], expanded: bool, **more: Any) -> list[_Row]:
            """Leave out the times that are over before the range."""
            start = event.dtstart
            assert start is not None
            begin, stop = self._window(start)
            length = _length(event)
            if not length.exact:
                more["untrusted_unknown_time_zone"] = _unknown_zone(iter([event]))
            found = []
            for time in times:
                if time >= stop:
                    continue
                try:
                    end = None if length.most is None else time.astimezone(UTC) + length.most
                except OverflowError:
                    end = None
                if time < begin and end and end <= begin:
                    continue
                fields = {"start": _stored(time, start), **more}
                if end and length.exact:
                    shown = end - _DAY if event.all_day else end.astimezone(time.tzinfo)
                    fields["end"] = _stored(shown, start)
                if "occurrence" not in more and (event.rrule or event.rdates or parsed.overrides):
                    fields["occurrence"] = _occurrence(time, start)
                found.append(item(event, time, expanded, **fields))
            return found

        def single(event: Event) -> list[_Row]:
            more: dict[str, Any] = {}
            if event.recurrence_id:
                which = local_time(event.recurrence_id, UTC)
                more["occurrence"] = which and _occurrence(which, event.recurrence_id)
            start = event.dtstart
            time = local_time(start, UTC) if start else None
            if start and time:
                return timed(event, [time], not (unclear or event.times_unread), **more)
            if start and isinstance(start.when, datetime):
                # Whatever the zone is, it is less than a day away from UTC.
                stored = start.when.replace(tzinfo=UTC)
                begin, stop = self._window(start)
                most = _length(event).most
                if stored - _DAY >= stop or (most is not None and stored < begin - _DAY - most):
                    return []
            zone = _unknown_zone(iter([event]))
            return [item(event, None, False, untrusted_unknown_time_zone=zone, **more)]

        rows: list[_Row] = []
        for override in parsed.overrides:
            if self._fits(override):
                rows += single(override)
        if master and self._fits(master):
            if master.rrule or master.rdates or master.exdates or parsed.overrides:
                times, not_expanded = self._expand(parsed, master)
                found = timed(master, times, not not_expanded) if times else []
                if not_expanded and not found:
                    zone = _unknown_zone(iter(events))
                    found = [item(master, None, False, untrusted_unknown_time_zone=zone)]
                rows += found
            else:
                rows += single(master)
        return rows

    def _expand(self, parsed: ICalendar, master: Event) -> tuple[list[datetime], bool]:
        if master.dtstart is None or master.times_unread:
            return [], True
        begin, stop = self._window(master.dtstart)
        length = _length(master).most or timedelta(0)
        begin = begin - length if length < begin - _EARLIEST else _EARLIEST
        used = Used()
        found = occurrences(
            parsed,
            begin,
            stop,
            max_steps=self.steps,
            max_occurrences=self.occurrences,
            used=used,
        )
        self.steps = max(self.steps - used.steps, 0)
        self.occurrences -= len(found.times)
        self.limited = self.limited or used.limited
        return found


def _find(session: CalendarSession, arguments: FindEvents) -> results.Events:
    search = _Search(arguments)
    calendars = session.calendars()
    if arguments.calendar is not None:
        calendars = [each for each in calendars if each.name == arguments.calendar]
        if not calendars:
            raise NotFound("There is no such calendar. Use a name from list_calendars.")
    incomplete: list[results.IncompleteCalendar] = []
    unknown: list[results.EventItem] = []  # without a time
    more_unknown = read = False

    def failed(calendar: Calendar, reason: Any) -> None:
        title = results.cut(calendar.title, _MAX_TITLE)
        incomplete.append(results.IncompleteCalendar(untrusted_calendar=title, reason=reason))

    def rows_of(calendar: Calendar, raw: RawEvent) -> list[_Row] | None:
        """Return None if something in it could not be read."""
        if raw.data is None:
            return None
        try:
            parsed = ical.parse(raw.data)
            rows = search.rows(calendar, raw.name, parsed)
        except (ical.BadCalendar, InvalidInput, OverflowError):
            return None
        # What is unusual can hide another event, which is only seen if nothing else is shown.
        empty = parsed.master is None and not parsed.overrides
        return None if not rows and (empty or ical.unsupported(parsed)) else rows

    def timed() -> Iterator[tuple[datetime, int, results.EventItem]]:
        nonlocal more_unknown, read
        number = 0  # so that two items are never compared
        for calendar in calendars[:MAX_CALENDARS]:
            problems = dict[str, None]()  # each once, in order
            try:
                for raw in session.query(calendar.name, search.begin - _DAY, search.stop + _DAY):
                    read = True
                    if raw.too_large:
                        problems["event_too_large"] = None
                        continue
                    rows = rows_of(calendar, raw)
                    if rows is None:
                        problems["unreadable_events"] = None
                    for time, item in rows or ():
                        if time is not None:
                            number += 1
                            yield time, number, item
                        elif len(unknown) < _MAX_WITHOUT_TIME:
                            unknown.append(item)
                        else:
                            more_unknown = True
            except Incomplete as error:
                problems[error.reason] = None
            else:
                read = True
            for problem in problems:
                failed(calendar, problem)

    best = heapq.nsmallest(arguments.limit + 1, timed())  # keeps only so many
    if not read:
        raise TemporaryFailure
    for calendar in calendars[MAX_CALENDARS : 2 * MAX_CALENDARS]:
        failed(calendar, "too_many_calendars")
    events = [item for *_, item in best[: arguments.limit]] + unknown
    truncated = len(best) > arguments.limit or more_unknown
    reached = (
        search.limited
        or more_unknown
        or any(each.reason not in ("failed", "unreadable_events") for each in incomplete)
    )
    notes = [results.UNTRUSTED, _TIMES]
    if truncated:
        notes.append(_MORE)
    if any(event.not_expanded for event in events):
        notes.append(_NOT_EXPANDED)
    if any(event.untrusted_unknown_time_zone for event in events):
        notes.append(_UNKNOWN_ZONE)
    if incomplete or reached:
        notes.append(_INCOMPLETE)
    return results.Events(
        events=events,
        truncated=truncated,
        reached_limit=reached,
        incomplete=incomplete,
        notes=notes,
    )


async def find_events(call: Call, arguments: FindEvents) -> Answer:
    days = (arguments.to - arguments.from_).days + 1
    if not 1 <= days <= _MAX_DAYS:
        raise InvalidInput(f"'to' must not be before 'from', and at most {_MAX_DAYS} days in all.")
    if arguments.from_.year < 1900 or arguments.to.year > 2200:
        raise InvalidInput("The years must be from 1900 to 2200.")
    result = await call.calendar(lambda session: _find(session, arguments))
    return Answer(result=result, count=len(result.events))


TOOLS: list[Tool[Any]] = [
    Tool(
        name="list_calendars",
        title="List calendars",
        description=(
            "List the user's calendars in SOGo, the webmail: the own ones and those shared with "
            "the user, and whether this connection may write into each."
        ),
        permission=Permission.READ,
        calendar=True,
        arguments=NoArguments,
        result=results.Calendars,
        run=list_calendars,
        annotations=ToolAnnotations(read_only_hint=True, open_world_hint=False),
    ),
    Tool(
        name="find_events",
        title="Find events",
        description=(
            "Find appointments in the user's calendars in SOGo, sorted by start, with every time "
            "of a series. The result says if something could not be read: then never tell the "
            "user that there is nothing, or that the time is free."
        ),
        permission=Permission.READ,
        calendar=True,
        arguments=FindEvents,
        result=results.Events,
        run=find_events,
        annotations=ToolAnnotations(read_only_hint=True, open_world_hint=False),
    ),
]
