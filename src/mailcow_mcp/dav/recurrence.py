"""Calculates when a series takes place.

The rule can come from a stranger's invitation. So every loop counts its steps, and what is not
understood completely is reported, never guessed or left out. python-dateutil is not used: with
some rules it never ends.
"""

import re
from calendar import monthrange
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import UTC, date, datetime, tzinfo
from functools import cache
from typing import NamedTuple
from zoneinfo import ZoneInfo, available_timezones

from .ical import Event, ICalendar, Moment, unsupported

_DAYS = ("MO", "TU", "WE", "TH", "FR", "SA", "SU")
_BY_DAY = re.compile(r"([+-]?\d{1,2})?(MO|TU|WE|TH|FR|SA|SU)", re.ASCII)
_NUMBER = re.compile(r"[+-]?\d{1,3}", re.ASCII)
_POSITIVE = re.compile(r"\d{1,9}", re.ASCII)
_UNTIL = re.compile(r"\d{8}(T\d{6}(Z?))?", re.ASCII)
_PARTS = frozenset(
    ["FREQ", "INTERVAL", "COUNT", "UNTIL", "BYDAY", "BYMONTHDAY", "BYMONTH", "BYSETPOS", "WKST"]
)
_LAST = date.max.toordinal()


class Expansion(NamedTuple):
    times: list[datetime]  # starts, ascending; of a whole day its midnight
    not_expanded: bool  # there may be more: show the rule, and never call the time free


@dataclass(slots=True)
class Used:
    """What a call of occurrences() needed, so that several can share one limit."""

    steps: int = 0
    limited: bool = False  # a limit was reached, so times may be missing


class _Unsupported(Exception):
    """The rule or a time cannot be read reliably."""


@dataclass(frozen=True, slots=True)
class _Rule:
    freq: str
    interval: int
    count: int | None
    until: datetime | None  # in UTC
    week_start: int
    days: frozenset[tuple[int, int]]  # which one (0: each) and the weekday
    month_days: frozenset[int]
    months: frozenset[int]
    positions: frozenset[int]


def occurrences(
    event: Event | ICalendar,
    window_start: datetime,
    window_end: datetime,
    *,
    max_steps: int,
    max_occurrences: int,
    used: Used | None = None,
) -> Expansion:
    """Return the starts from `window_start` until before `window_end`.

    An occurrence that began earlier and still lasts is not included: begin the window earlier by
    the length of the event. In an ICalendar, occurrences that an override replaces are left out;
    the overrides are events of their own. Whole days and times without a zone are taken in the
    zone of `window_start`.
    """
    if window_start.tzinfo is None or window_end.tzinfo is None:
        raise ValueError("the window needs a time zone")
    overrides = event.overrides if isinstance(event, ICalendar) else ()
    master = event.master if isinstance(event, ICalendar) else event
    unclear = unsupported(event)  # for example a second event or start, which is not read
    if master is None:
        return Expansion([], unclear)
    try:
        times, not_expanded = _expand(
            master,
            overrides,
            window_start,
            window_end,
            max_steps,
            max_occurrences,
            used or Used(),
        )
        return Expansion(times, not_expanded or unclear)
    except (_Unsupported, OverflowError):  # OverflowError: at the first or last day there is
        return Expansion([], True)


def _expand(
    event: Event,
    overrides: tuple[Event, ...],
    window_start: datetime,
    window_end: datetime,
    max_steps: int,
    max_occurrences: int,
    used: Used,
) -> Expansion:
    start = event.dtstart
    if start is None or event.times_unread:
        raise _Unsupported
    steps = len(event.exdates) + len(event.rdates) + len(overrides)
    if steps > max_steps:
        used.limited = True
        raise _Unsupported
    used.steps = steps
    local = window_start.tzinfo
    assert local is not None

    def instant(moment: Moment | None) -> datetime:
        if moment is None or _kind(moment) != _kind(start):
            raise _Unsupported
        return _instant(moment, local)

    removed = {instant(moment) for moment in event.exdates}
    for override in overrides:
        if override.times_unread:  # perhaps it also replaces all that follow
            raise _Unsupported
        removed.add(instant(override.recurrence_id))
    first = instant(start)
    begin, end = window_start.astimezone(UTC), window_end.astimezone(UTC)
    found = {first, *map(instant, event.rdates)}
    found = {time for time in found if begin <= time < end and time not in removed}
    complete = True
    if event.rrule:
        rule = _rule(event.rrule, start, local)
        inside, limited = _series(
            rule, start, local, removed, begin, end, max_steps - steps, max_occurrences, used
        )
        found |= inside
        complete = not limited
    ordered = sorted(found)
    used.limited = used.limited or len(ordered) > max_occurrences
    zone = _zone(start, local)
    return Expansion(
        [time.astimezone(zone) for time in ordered[:max_occurrences]],
        not complete or len(ordered) > max_occurrences,
    )


def _series(
    rule: _Rule,
    start: Moment,
    local: tzinfo,
    removed: set[datetime],
    begin: datetime,
    end: datetime,
    max_steps: int,
    max_occurrences: int,
    used: Used,
) -> tuple[set[datetime], bool]:
    """Return the occurrences of the rule in the window, and whether some may be missing."""
    first = _instant(start, local)
    if rule.until and first > rule.until:
        return set(), True
    last = min(end, rule.until) if rule.until else end
    # Two days more, because the window can be in another zone.
    low, high = begin.toordinal() - 2, last.toordinal() + 2
    found: set[datetime] = set()
    odd = False
    steps = counted = 0
    for number, (cost, days) in enumerate(_periods(rule, start.when, low, high)):
        steps += cost
        used.steps += cost
        if steps > max_steps:
            used.limited = True
            return found, True
        times = [_instant(_on(start, day), local) for day in days]
        if number == 0:
            # The standard does not define a series that begins outside its own rule.
            odd = first not in times
        for time in times:
            if time >= end or (rule.until and time > rule.until) or counted == rule.count:
                return found, odd
            counted += 1
            if rule.count and _is_moved(time, start, local):
                odd = True  # the standard does not count it, so the series would end later
            if time >= begin and time not in removed:
                found.add(time)
                if len(found) > max_occurrences:
                    return found, True
    return found, odd


def _periods(rule: _Rule, when: date, low: int, high: int) -> Iterator[tuple[int, list[int]]]:
    """Yield the days of each day, week, month or year of the rule, and how many were looked at.

    Always begins with the period of the start. Without COUNT, those before `low` are skipped.
    Days are ordinals, because a week can begin before the first day there is.
    """
    first = when.toordinal()
    number = 0
    while True:
        spans: list[tuple[int, int]]
        step = number * rule.interval
        if rule.freq in ("DAILY", "WEEKLY"):
            length = 1 if rule.freq == "DAILY" else 7
            base = first if length == 1 else first - (when.weekday() - rule.week_start) % 7
            begin = base + step * length
            if begin > min(high, _LAST):
                return
            spans = [(begin, begin + length - 1)]
            skipped = (low - base) // (length * rule.interval)
        else:
            monthly = rule.freq == "MONTHLY"
            years, month = divmod(when.month - 1 + step, 12) if monthly else (step, 0)
            year = when.year + years
            if year > date.max.year or date(year, month + 1, 1).toordinal() > high:
                return
            months = [month + 1] if monthly else range(1, 13)
            spans = [_month(year, m) for m in months if not rule.months or m in rule.months]
            early = date.fromordinal(max(low, 1))
            distance = early.year - when.year
            if monthly:
                distance = distance * 12 + early.month - when.month
            skipped = distance // rule.interval
        cost = max(1, sum(b - a + 1 for a, b in spans))
        yield cost, [day for day in _matching(rule, spans) if day >= first]
        number += 1
        if rule.count is None:
            number = max(number, skipped)


def _month(year: int, month: int) -> tuple[int, int]:
    begin = date(year, month, 1).toordinal()
    return begin, begin + monthrange(year, month)[1] - 1


def _matching(rule: _Rule, spans: list[tuple[int, int]]) -> list[int]:
    """Return the days of one period that the rule means, ascending."""
    result: list[int] = []
    for begin, end in spans:
        for ordinal in range(max(begin, 1), min(end, _LAST) + 1):
            day = date.fromordinal(ordinal)
            if rule.months and day.month not in rule.months:
                continue
            if rule.month_days:
                length = monthrange(day.year, day.month)[1]
                if not {day.day, day.day - length - 1} & rule.month_days:
                    continue
            if rule.days:
                a, b = begin, end
                if rule.freq == "YEARLY" and not rule.months:  # "2MO" counts in the whole year
                    a, b = date(day.year, 1, 1).toordinal(), date(day.year, 12, 31).toordinal()
                which = {0, (ordinal - a) // 7 + 1, -((b - ordinal) // 7) - 1}
                if not any((n, day.weekday()) in rule.days for n in which):
                    continue
            result.append(ordinal)
    if rule.positions:
        size = len(result)
        result = [day for i, day in enumerate(result) if {i + 1, i - size} & rule.positions]
    return result


# --- reading the rule


def _rule(text: str, start: Moment, local: tzinfo) -> _Rule:
    parts: dict[str, str] = {}
    for part in text.upper().split(";"):
        name, _, value = part.partition("=")
        if name not in _PARTS or name in parts or not value:
            raise _Unsupported
        parts[name] = value
    freq = parts.get("FREQ")
    if freq not in ("DAILY", "WEEKLY", "MONTHLY", "YEARLY"):
        raise _Unsupported
    if "COUNT" in parts and "UNTIL" in parts:
        raise _Unsupported
    days = frozenset(map(_by_day, parts["BYDAY"].split(","))) if "BYDAY" in parts else frozenset()
    month_days = _numbers(parts, "BYMONTHDAY", 31)
    months = _numbers(parts, "BYMONTH", 12)
    positions = _numbers(parts, "BYSETPOS", 366)
    week_start = parts.get("WKST", "MO")
    if (
        week_start not in _DAYS
        or min(months, default=1) < 1
        or (freq == "WEEKLY" and month_days)
        or (freq in ("DAILY", "WEEKLY") and any(which for which, _ in days))
        or (positions and not (days or month_days or months))
    ):
        raise _Unsupported
    # What the rule does not say comes from the start.
    if not days and not month_days:
        if freq == "WEEKLY":
            days = frozenset({(0, start.when.weekday())})
        elif freq != "DAILY":
            month_days = frozenset({start.when.day})
            if freq == "YEARLY" and not months:
                months = frozenset({start.when.month})
    return _Rule(
        freq=freq,
        interval=_positive(parts.get("INTERVAL", "1")),
        count=_positive(parts["COUNT"]) if "COUNT" in parts else None,
        until=_until(parts["UNTIL"], start, local) if "UNTIL" in parts else None,
        week_start=_DAYS.index(week_start),
        days=days,
        month_days=month_days,
        months=months,
        positions=positions,
    )


def _positive(value: str) -> int:
    if not _POSITIVE.fullmatch(value) or int(value) == 0:
        raise _Unsupported
    return int(value)


def _numbers(parts: dict[str, str], name: str, largest: int) -> frozenset[int]:
    if name not in parts:
        return frozenset()
    result = set()
    for value in parts[name].split(","):
        if not _NUMBER.fullmatch(value) or not 1 <= abs(int(value)) <= largest:
            raise _Unsupported
        result.add(int(value))
    return frozenset(result)


def _by_day(value: str) -> tuple[int, int]:
    found = _BY_DAY.fullmatch(value)
    if found is None:
        raise _Unsupported
    which = int(found[1]) if found[1] else 0
    if found[1] and not 1 <= abs(which) <= 53:
        raise _Unsupported
    return which, _DAYS.index(found[2])


def _until(value: str, start: Moment, local: tzinfo) -> datetime:
    """Return the end in UTC. It must have the form that belongs to the start."""
    found = _UNTIL.fullmatch(value)
    kind = _kind(start)
    if found is None or kind != ("zone" if found[2] else "floating" if found[1] else "day"):
        raise _Unsupported
    try:
        when = datetime.strptime(value[:15], "%Y%m%dT%H%M%S" if found[1] else "%Y%m%d")
    except ValueError:
        raise _Unsupported from None
    return when.replace(tzinfo=UTC if found[2] else local).astimezone(UTC)


# --- times


def _kind(moment: Moment) -> str:
    if not isinstance(moment.when, datetime):
        return "day"
    return "zone" if moment.when.tzinfo or moment.tzid else "floating"


@cache
def _zones() -> frozenset[str]:
    # "localtime" is the zone of this server, not of the event.
    return frozenset(available_timezones() - {"localtime", "Factory"})


def zone_named(name: str) -> ZoneInfo | None:
    return ZoneInfo(name) if name in _zones() else None


def _zone(moment: Moment, local: tzinfo) -> tzinfo:
    if _kind(moment) != "zone":
        return local
    if isinstance(moment.when, datetime) and moment.when.tzinfo:
        return moment.when.tzinfo
    if moment.tzid not in _zones():
        raise _Unsupported
    return ZoneInfo(moment.tzid)


def _instant(moment: Moment, local: tzinfo) -> datetime:
    """Return the time in UTC. A time that summer time skips is moved, not lost."""
    when = moment.when
    if not isinstance(when, datetime):
        when = datetime(when.year, when.month, when.day)
    return when.replace(tzinfo=_zone(moment, local)).astimezone(UTC)


def local_time(moment: Moment, local: tzinfo) -> datetime | None:
    """Return the time in its own zone, or None if the zone is unknown."""
    try:
        return _instant(moment, local).astimezone(_zone(moment, local))
    except (_Unsupported, OverflowError):
        return None


def is_zoned(moment: Moment) -> bool:
    """Whether it is an instant, and not a whole day or a time without a zone."""
    return _kind(moment) == "zone"


def _is_moved(time: datetime, start: Moment, local: tzinfo) -> bool:
    """Whether summer time skips the local time that `time` was made from."""
    if not isinstance(start.when, datetime):
        return False
    return time.astimezone(_zone(start, local)).time() != start.when.time()


def _on(start: Moment, ordinal: int) -> Moment:
    day = date.fromordinal(ordinal)
    if not isinstance(start.when, datetime):
        return Moment(day)
    return Moment(datetime.combine(day, start.when.timetz()), start.tzid)
