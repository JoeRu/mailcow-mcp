"""Reads and changes one iCalendar object: an event, or a series with its exceptions.

Every line keeps its bytes. A change replaces only the lines of the changed fields, as in
vcard_write.py. vobject only makes new lines; it never reads anything from the server.

The text can come from a stranger. Everything here takes linear time, and what looks unusual is
marked as unsupported: SOGo could read it differently, and send mail to participants we missed.
"""

import re
from collections import Counter
from collections.abc import Iterator, Set
from dataclasses import dataclass, field, replace
from datetime import UTC, date, datetime, timedelta
from typing import Literal
from zoneinfo import ZoneInfo

import vobject

Visibility = Literal["public", "private", "confidential"]
MAX_DEPTH = 8  # components in each other; an alarm in an event is at 3

_BREAK = re.compile(rb"\r\n|\n|\r")
_NAME = re.compile(r"[A-Za-z0-9-]+(?=[;:])")
_KEY = re.compile(r"[A-Z0-9-]+")
_LOOSE_NAME = re.compile(r'[^:;="]*+')
# All repetitions are possessive: a hostile line must not make the matcher go back.
_HEAD = re.compile(r'((?:;(?:[^;:"]++|"[^"]*+")*+)*+):')
_PARAMETER = re.compile(r';((?:[^;"]++|"[^"]*+")*+)')
_ESCAPE = re.compile(r"\\(.)", re.DOTALL)
# Other programs may break a line at some of these.
_CONTROL = re.compile("[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\u2028\u2029]")
_BARE_CR = re.compile(rb"\r(?!\n)")
_TIME = re.compile(r"(\d{4})(\d\d)(\d\d)(?:T(\d\d)(\d\d)(\d\d)(Z?))?", re.ASCII)
_DURATION = re.compile(
    r"([+-]?)P(?=[\dT])(?:(\d{1,5})W)?(?:(\d{1,5})D)?"
    r"(?:T(?=\d)(?:(\d{1,7})H)?(?:(\d{1,7})M)?(?:(\d{1,7})S)?)?",
    re.ASCII,
)
_NUMBER = re.compile(r"\d{1,9}", re.ASCII)
_RULE = re.compile(r"[A-Za-z0-9=;,+-]+")

_PEOPLE = ("ATTENDEE", "ORGANIZER")
_ONCE = frozenset(
    {
        "UID",
        "RECURRENCE-ID",
        "SUMMARY",
        "LOCATION",
        "DESCRIPTION",
        "DTSTART",
        "DTEND",
        "DURATION",
        "RRULE",
        "CLASS",
        "SEQUENCE",
    }
)
_MODELLED = _ONCE | {"EXDATE", "RDATE"}
# Marks the alarm that the tools made. All other alarms stay as they are.
_MARK = "X-MAILCOW-MCP-REMINDER"


class BadCalendar(Exception):
    """This is no calendar, or it cannot be read at all."""


class BadWrite(Exception):
    """The calendar cannot be changed reliably, or a new value cannot be written."""


@dataclass(frozen=True, slots=True)
class Moment:
    """A day, a local time (in the zone `tzid`, or without one), or a time in UTC."""

    when: date | datetime  # only a time in UTC has a tzinfo
    tzid: str = ""  # as stored; it may be a name that nobody knows


@dataclass(frozen=True, slots=True)
class Event:
    """One VEVENT. The texts come from the calendar and are not to be trusted."""

    uid: str
    summary: str = ""
    location: str = ""
    description: str = ""
    dtstart: Moment | None = None  # None only if it cannot be read
    dtend: Moment | None = None  # exclusive, also for whole days
    duration: timedelta | None = None  # instead of dtend
    rrule: str = ""
    exdates: tuple[Moment, ...] = ()
    rdates: tuple[Moment, ...] = ()
    recurrence_id: Moment | None = None  # which occurrence of the series this replaces
    visibility: Visibility = "private"
    reminder: int | None = None  # minutes before the start; only the alarm the tools made
    sequence: int = 0
    # Unfolded, in order, with nested components, but without the alarm of `reminder`.
    extra_lines: tuple[str, ...] = ()
    other_alarms: int = 0  # they are in extra_lines
    times_unread: bool = False  # a time or a rule is not in the fields above: do not expand
    strange: bool = False  # see unsupported()
    # Only read, never written, so they do not count when events are compared.
    cancelled: bool = field(default=False, compare=False)  # its line is in extra_lines
    # Cancelled or transparent, and no other line contradicts: it takes no time of the user.
    free: bool = field(default=False, compare=False)
    # The part of `duration` in days and weeks: whole days in local time, not 24 hours each.
    duration_days: int = field(default=0, compare=False)

    @property
    def all_day(self) -> bool:
        return self.dtstart is not None and not isinstance(self.dtstart.when, datetime)

    @property
    def tzid(self) -> str:
        return self.dtstart.tzid if self.dtstart else ""

    @property
    def last_day(self) -> date | None:
        """The last day of an all-day event, inclusive. None for other events."""
        if self.dtstart is None or not self.all_day:
            return None
        first = self.dtstart.when
        if self.dtend is not None and not isinstance(self.dtend.when, datetime):
            end = self.dtend.when
            return end - timedelta(days=1) if end > first else first
        days = self.duration.days if self.duration else 1
        try:
            return first + timedelta(days=max(days, 1) - 1)
        except OverflowError:
            return date.max


@dataclass(frozen=True, slots=True)
class ICalendar:
    master: Event | None  # None if only single occurrences of a series are here
    overrides: tuple[Event, ...] = ()
    extra_lines: tuple[str, ...] = ()  # everything outside the events
    data: bytes = field(default=b"", repr=False)  # what was read; empty for a new one
    strange: bool = False


# --- lines and components


@dataclass(frozen=True, slots=True)
class _Line:
    raw: bytes  # with its folding and its line end
    text: str  # unfolded
    name: str  # upper case; empty if it has no proper name
    parameters: dict[str, str]
    value: str
    odd: bool


@dataclass(slots=True)
class _Component:
    name: str
    begin: _Line
    items: "list[_Line | _Component]" = field(default_factory=list)
    end: _Line | None = None


def _line(raw: bytes, content: bytes, odd: bool) -> _Line:
    text = content.decode(errors="replace")
    try:
        raw.decode()
    except UnicodeDecodeError:  # also a character that is broken by folding
        odd = True
    odd = odd or _CONTROL.search(text) is not None or _BARE_CR.search(raw) is not None
    found = _NAME.match(text)
    head = _HEAD.match(text, found.end()) if found else None
    if found is None or head is None:
        return _Line(raw, text, "", {}, "", True)
    name = found[0].upper()
    parameters: dict[str, str] = {}
    for parameter in _PARAMETER.finditer(head[1]):
        key, equals, value = parameter[1].partition("=")
        key = key.upper()
        # Another program may ignore a space here, and then see an encoding.
        odd = odd or not equals or key in parameters or not _KEY.fullmatch(key)
        parameters[key] = value.strip('"')
    # An encoding could hide lines. Base64 is only for attachments, which are not read.
    if "CHARSET" in parameters or (
        "ENCODING" in parameters
        and (name != "ATTACH" or parameters["ENCODING"].upper() not in ("BASE64", "8BIT"))
    ):
        odd = True
    return _Line(raw, text, name, parameters, text[head.end() :], odd)


def _lines(data: bytes) -> Iterator[_Line]:
    """Yield each property. A blank line is odd, except at the end."""
    begin = start = 0
    parts: list[bytes] = []
    blank = False
    while start < len(data):
        found = _BREAK.search(data, start)
        stop, following = found.span() if found else (len(data), len(data))
        if stop == start:
            blank = True
        elif parts and not blank and data[start] in b" \t":
            parts.append(data[start + 1 : stop])
        else:
            if parts or blank:
                yield _line(data[begin:start], b"".join(parts), blank)
            begin, parts, blank = start, [data[start:stop]], False
        start = following
    if parts:
        yield _line(data[begin:], b"".join(parts), False)


def _tree(data: bytes) -> tuple[list[_Line | _Component], bool]:
    """Return what is at the top, and whether components are not closed properly."""
    top: list[_Line | _Component] = []
    stack: list[_Component] = []
    odd = False
    for line in _lines(data):
        items = stack[-1].items if stack else top
        kind = line.value.strip().upper()
        # Those of an event are not in its fields, so they are only checked here.
        odd = odd or (line.odd and line.name in ("BEGIN", "END"))
        if line.name == "BEGIN":
            if len(stack) >= MAX_DEPTH:
                raise BadCalendar
            odd = odd or bool(line.parameters) or kind != line.value.upper()
            component = _Component(kind, line)
            items.append(component)
            stack.append(component)
        elif line.name == "END" and stack and stack[-1].name == kind:
            odd = odd or bool(line.parameters) or kind != line.value.upper()
            stack.pop().end = line
        else:
            odd = odd or line.name == "END"
            items.append(line)
    return top, odd or bool(stack)


def _flat(item: _Line | _Component) -> Iterator[_Line]:
    if isinstance(item, _Line):
        yield item
        return
    yield item.begin
    for inner in item.items:
        yield from _flat(inner)
    if item.end:
        yield item.end


def _raw(items: list[_Line | _Component]) -> bytes:
    return b"".join(line.raw for item in items for line in _flat(item))


# --- values


def _text(value: str) -> str:
    text = _ESCAPE.sub(lambda found: "\n" if found[1] in "nN" else found[1], value)
    return _CONTROL.sub("", text).replace("\r", "")


def _moment(value: str, line: _Line) -> Moment | None:
    found = _TIME.fullmatch(value)
    kind = line.parameters.get("VALUE", "").upper()
    if found is None or kind not in ("", "DATE" if found[4] is None else "DATE-TIME"):
        return None
    try:
        day = date(int(found[1]), int(found[2]), int(found[3]))
        if found[4] is None:
            return Moment(day)
        when = datetime(day.year, day.month, day.day, int(found[4]), int(found[5]), int(found[6]))
    except ValueError:
        return None
    if found[7]:
        return Moment(when.replace(tzinfo=UTC))
    return Moment(when, line.parameters.get("TZID", ""))


def _moments(line: _Line) -> list[Moment | None]:
    return [_moment(value, line) for value in line.value.split(",")]


def _duration(value: str) -> timedelta | None:
    found = _DURATION.fullmatch(value.upper())
    if found is None:
        return None
    weeks, days, hours, minutes, seconds = (int(number or 0) for number in found.groups()[1:])
    duration = timedelta(days, seconds, minutes=minutes, hours=hours, weeks=weeks)
    return -duration if found[1] == "-" else duration


def _whole_days(value: str) -> int:
    found = _DURATION.fullmatch(value.upper())
    if found is None:
        return 0
    days = int(found[2] or 0) * 7 + int(found[3] or 0)
    return -days if found[1] == "-" else days


def _reminder(item: _Line | _Component) -> int | None:
    """Return the minutes if this is the alarm that the tools made."""
    if not isinstance(item, _Component) or item.name != "VALARM":
        return None
    if any(line.odd or _is_person(line.text) for line in _flat(item)):
        return None  # it must stay in extra_lines, where participants are looked for
    lines = {line.name: line for line in item.items if isinstance(line, _Line)}
    if len(lines) != len(item.items) or not {_MARK, "ACTION", "TRIGGER"} <= lines.keys():
        return None
    trigger = lines["TRIGGER"]
    before = _duration(trigger.value)
    if (
        lines["ACTION"].value.upper() != "DISPLAY"
        or trigger.parameters
        or before is None
        or before > timedelta(0)
        or before % timedelta(minutes=1)
        or any(name in lines for name in (*_PEOPLE, "ATTACH", "REPEAT"))
    ):
        return None
    return -before // timedelta(minutes=1)


# --- reading


def _event(component: _Component) -> Event:
    once: dict[str, _Line] = {}
    dates: dict[str, list[Moment]] = {"EXDATE": [], "RDATE": []}
    extra: list[str] = []
    reminder: int | None = None
    alarms = 0
    strange = unread = False
    states: dict[str, set[str]] = {"STATUS": set(), "TRANSP": set()}
    for item in component.items:
        strange = strange or any(line.odd for line in _flat(item))
        if isinstance(item, _Line) and item.name in _MODELLED and _hides_person(item):
            extra.append(item.text)
        if isinstance(item, _Component):
            strange = strange or item.name == "VEVENT"
            if reminder is None and (reminder := _reminder(item)) is not None:
                continue
            alarms += item.name == "VALARM"
        elif item.name in dates:
            for day in _moments(item):
                if day is None:
                    unread = True
                else:
                    dates[item.name].append(day)
            continue
        elif item.name in _ONCE and item.name not in once:
            once[item.name] = item
            continue
        else:
            strange = strange or item.name in _ONCE
            unread = unread or item.name in ("EXRULE", "RRULE")
            if item.name in states:
                states[item.name].add(item.value.strip().upper())
        extra += [line.text for line in _flat(item)]

    cancelled = "CANCELLED" in states["STATUS"]

    def value(name: str) -> str:
        return once[name].value if name in once else ""

    def moment(name: str) -> Moment | None:
        return _moment(once[name].value, once[name]) if name in once else None

    start, end, occurrence = moment("DTSTART"), moment("DTEND"), moment("RECURRENCE-ID")
    duration = _duration(value("DURATION"))
    unread = (
        unread
        or start is None
        or (end is None and "DTEND" in once)
        or (duration is None and "DURATION" in once)
        or ("DTEND" in once and "DURATION" in once)
        or (end is not None and isinstance(end.when, datetime) != isinstance(start.when, datetime))
        or ("RRULE" in once and not _RULE.fullmatch(value("RRULE")))
        or (
            "RECURRENCE-ID" in once
            and (occurrence is None or "RANGE" in once["RECURRENCE-ID"].parameters)
        )
    )
    sequence = value("SEQUENCE")
    numbered = _NUMBER.fullmatch(sequence) is not None
    # As in SOGo, everybody who may see public events also sees those with an unknown class.
    visibility: Visibility = "public"
    if (known := value("CLASS").strip().upper()) == "PRIVATE":
        visibility = "private"
    elif known == "CONFIDENTIAL":
        visibility = "confidential"
    uid = _text(value("UID"))
    return Event(
        uid=uid,
        summary=_text(value("SUMMARY")),
        location=_text(value("LOCATION")),
        description=_text(value("DESCRIPTION")),
        dtstart=start,
        dtend=end,
        duration=duration,
        rrule=_text(value("RRULE")),
        exdates=tuple(dates["EXDATE"]),
        rdates=tuple(dates["RDATE"]),
        recurrence_id=occurrence,
        visibility=visibility,
        reminder=reminder,
        sequence=int(sequence) if numbered else 0,
        extra_lines=tuple(extra),
        other_alarms=alarms,
        times_unread=unread,
        strange=strange or unread or not uid or ("SEQUENCE" in once and not numbered),
        cancelled=cancelled,
        free=states["STATUS"] == {"CANCELLED"} or states["TRANSP"] == {"TRANSPARENT"},
        duration_days=_whole_days(value("DURATION")),
    )


def _is_override(component: _Component) -> bool:
    return any(isinstance(i, _Line) and i.name == "RECURRENCE-ID" for i in component.items)


def parse(data: bytes) -> ICalendar:
    """Read a calendar as tolerantly as possible. Raises BadCalendar if it is none."""
    top, strange = _tree(data)
    if not top or not isinstance(top[0], _Component) or top[0].name != "VCALENDAR":
        raise BadCalendar
    strange = strange or len(top) != 1
    master: Event | None = None
    overrides: list[Event] = []
    extra: list[_Line] = [line for item in top[1:] for line in _flat(item)]
    versions = 0
    for item in top[0].items:
        if isinstance(item, _Component) and item.name == "VEVENT":
            if _is_override(item):
                overrides.append(_event(item))
                continue
            if master is None:
                master = _event(item)
                continue
            strange = True  # two events in one object
        elif isinstance(item, _Component):
            strange = strange or item.name in ("VTODO", "VJOURNAL", "VFREEBUSY", "VCALENDAR")
        elif item.name == "VERSION":
            versions += 1
            strange = strange or item.value.strip() != "2.0"
        extra += _flat(item)
    events = [*([master] if master else []), *overrides]
    strange = (
        strange
        or versions != 1
        or any(line.odd for line in extra)
        or len({event.uid for event in events}) != 1
        or len({event.recurrence_id for event in overrides}) != len(overrides)
    )
    return ICalendar(master, tuple(overrides), tuple(line.text for line in extra), data, strange)


def _is_person(text: str) -> bool:
    """Whether a line names a participant or an organizer, in any spelling."""
    for piece in _CONTROL.split(text):  # another program may see a new line there
        found = _LOOSE_NAME.match(piece)
        assert found is not None  # it also matches nothing
        name = found[0].strip().upper().rpartition(".")[2].strip()
        if name.startswith(_PEOPLE):
            return True
    found = _LOOSE_NAME.match(_CONTROL.sub("", text))
    assert found is not None
    return "".join(found[0].split()).upper().rpartition(".")[2].startswith(_PEOPLE)


def _hides_person(line: _Line) -> bool:
    """Whether a control character in a value could begin a line with a participant."""
    return line.odd and _is_person(line.text)


def _events(calendar: ICalendar) -> list[Event]:
    return [*([calendar.master] if calendar.master else []), *calendar.overrides]


def has_participants(item: ICalendar | Event) -> bool:
    """Whether there is an ATTENDEE or ORGANIZER anywhere, also in an alarm or a task."""
    if any(map(_is_person, item.extra_lines)):
        return True
    return isinstance(item, ICalendar) and any(map(has_participants, _events(item)))


def unsupported(item: ICalendar | Event) -> bool:
    """Whether another program could read this differently. It must not be changed then."""
    if isinstance(item, Event):
        return item.strange
    return item.strange or any(event.strange for event in _events(item))


Unchangeable = Literal["has_participants", "unsupported_event"]


def why_unchangeable(item: ICalendar | bytes) -> Unchangeable | None:
    """Why this calendar object must not be changed, or None. The only place for this rule."""
    if isinstance(item, bytes):
        try:
            item = parse(item)
        except BadCalendar:
            return "unsupported_event"
    if unsupported(item):
        return "unsupported_event"
    if has_participants(item):  # also with the right to invite: the organizer is not checked
        return "has_participants"
    return None


@dataclass(frozen=True, slots=True)
class Participant:
    role: Literal["organizer", "attendee"]
    email: str
    name: str
    status: str


def _property(text: str) -> _Line:
    return _line(text.encode(), text.encode(), False)


def participants(event: Event) -> list[Participant]:
    """The participants as far as they can be read. has_participants() is the check."""
    found = []
    for line in map(_property, event.extra_lines):
        if line.name in _PEOPLE:
            address = line.value[7:] if line.value.lower().startswith("mailto:") else line.value
            role: Literal["organizer", "attendee"] = (
                "organizer" if line.name == "ORGANIZER" else "attendee"
            )
            name, status = line.parameters.get("CN", ""), line.parameters.get("PARTSTAT", "")
            found.append(Participant(role, address, name, status))
    return found


def other_properties(event: Event) -> list[str]:
    """Names of the properties and components that are in no field, except alarms."""
    names = dict[str, None]()
    depth = 0
    for line in map(_property, event.extra_lines):
        if line.name == "END":
            depth -= 1
            continue
        name = line.value.strip().upper() if line.name == "BEGIN" else line.name
        if depth == 0 and name not in ("VALARM", "DTSTAMP", "CREATED", "LAST-MODIFIED"):
            names[name] = None
        depth += line.name == "BEGIN"
    return list(names)


def links(event: Event) -> list[str]:
    """Addresses in the event. They are never opened."""
    return [
        line.value
        for line in map(_property, event.extra_lines)
        if line.name in ("URL", "CONFERENCE", "ATTACH") and "ENCODING" not in line.parameters
    ]


# --- writing


def write(calendar: ICalendar, base: ICalendar | None, *, drop: Set[Moment] = frozenset()) -> bytes:
    """Return the text of `calendar`, changing only the lines of fields that differ from `base`.

    Without `base`, a calendar that was read is compared with what was read, and any other is new.
    An exception that `base` does not have gets the other lines of the series. Everything that
    would lose an unknown line or an exception, or add a participant, raises BadWrite. Only the
    exceptions in `drop`, named by their recurrence_id, are removed, and they must be missing.
    """
    source = (base or calendar).data
    if base is not None and not source:
        raise BadWrite
    try:
        return _write(calendar, source, drop)
    except BadWrite:
        raise
    except Exception as error:  # vobject raises several unrelated types
        raise BadWrite from error


def _write(calendar: ICalendar, source: bytes, drop: Set[Moment]) -> bytes:
    calendar = replace(
        calendar,
        master=_normal(calendar.master) if calendar.master else None,
        overrides=tuple(map(_normal, calendar.overrides)),
    )
    if source:
        old = parse(source)
        if unsupported(old) or calendar.extra_lines != old.extra_lines:
            raise BadWrite
    else:
        source = b"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//mailcow-mcp//EN\r\nEND:VCALENDAR\r\n"
        old = parse(source)
        if calendar.master is None or calendar.extra_lines:
            raise BadWrite
    root = _tree(source)[0][0]
    assert isinstance(root, _Component)
    components = [i for i in root.items if isinstance(i, _Component) and i.name == "VEVENT"]
    stored = {_event(component).recurrence_id: component for component in components}
    before = {event.recurrence_id: event for event in _events(old)}
    after = {event.recurrence_id: event for event in _events(calendar)}
    if len(after) != len(_events(calendar)) or before.keys() - after.keys() != drop:
        raise BadWrite
    if calendar.master and calendar.master.recurrence_id:
        raise BadWrite
    dropped = [stored[key] for key in drop]
    root.items = [item for item in root.items if not any(item is each for each in dropped)]
    template = _raw([stored[None]]) if None in stored else b""
    for key, event in after.items():
        if key in stored:
            _edit(stored[key], before[key], event)
        elif not before:
            root.items.append(_new(event))
        elif old.master and key and not has_participants(old.master) and not event.rrule:
            component = _component(template)
            if _may_send(component):
                raise BadWrite
            _put(component, "RECURRENCE-ID", [_time_line("RECURRENCE-ID", key)])
            _edit(component, replace(old.master, recurrence_id=key), event)
            root.items.append(component)
        else:
            raise BadWrite
    _add_zones(root, old, calendar)
    data = _raw([root])
    _check(data, old, calendar)
    return data


def _normal(event: Event) -> Event:
    def text(value: str) -> str:
        return value.replace("\r\n", "\n").replace("\r", "\n")

    return replace(
        event,
        summary=text(event.summary),
        location=text(event.location),
        description=text(event.description),
    )


def _check(data: bytes, old: ICalendar, wanted: ICalendar) -> None:
    """Read the result again. This also finds a value that brought lines of its own."""
    result = parse(data)
    fresh = not _events(old)

    def fields(event: Event) -> tuple[Event, Counter[Moment], Counter[Moment]]:
        lines = () if fresh else event.extra_lines  # a new event gets a DTSTAMP
        rest = replace(event, exdates=(), rdates=(), extra_lines=lines)
        return rest, Counter(event.exdates), Counter(event.rdates)

    if (
        unsupported(result)
        or has_participants(result) != has_participants(old)
        or {event.recurrence_id: fields(event) for event in _events(result)}
        != {event.recurrence_id: fields(event) for event in _events(wanted)}
    ):
        raise BadWrite


def _mail_alarms(component: _Component) -> Iterator[_Component]:
    """Yield the alarms in it, at any depth, that do not clearly only show or play something."""
    if component.name == "VALARM":
        actions = [line.value.strip().upper() for line in _flat(component) if line.name == "ACTION"]
        if actions not in (["DISPLAY"], ["AUDIO"]):
            yield component
    for item in component.items:
        if isinstance(item, _Component):
            yield from _mail_alarms(item)


def _may_send(component: _Component) -> bool:
    return any(True for _ in _mail_alarms(component))


def adds_mail_alarm(new: bytes, old: bytes) -> bool:
    """Whether `new` has an alarm that may send mail and is not in `old`, byte for byte."""

    def alarms(data: bytes) -> Counter[bytes]:
        top = [item for item in _tree(data)[0] if isinstance(item, _Component)]
        return Counter(_raw([alarm]) for item in top for alarm in _mail_alarms(item))

    return not alarms(new) <= alarms(old)


def _component(raw: bytes) -> _Component:
    component = _tree(raw)[0][0]
    assert isinstance(component, _Component)
    return component


def _new(event: Event) -> _Component:
    if event.extra_lines:
        raise BadWrite
    stamp = _time_line("DTSTAMP", Moment(datetime.now(UTC).replace(microsecond=0)))
    component = _component(
        b"BEGIN:VEVENT\r\n" + _text_line("UID", event.uid) + stamp + b"END:VEVENT\r\n"
    )
    if event.recurrence_id:
        _put(component, "RECURRENCE-ID", [_time_line("RECURRENCE-ID", event.recurrence_id)])
    _put(component, "CLASS", [_plain_line("CLASS", event.visibility.upper())])
    blank = Event(event.uid, recurrence_id=event.recurrence_id, visibility=event.visibility)
    _edit(component, blank, event)
    return component


def _edit(component: _Component, old: Event, new: Event) -> None:
    if new.extra_lines != old.extra_lines or new.uid != old.uid:
        raise BadWrite
    for name, text, before in (
        ("SUMMARY", new.summary, old.summary),
        ("LOCATION", new.location, old.location),
        ("DESCRIPTION", new.description, old.description),
    ):
        if text != before:
            _put(component, name, [_text_line(name, text)] if text else [])
    for name, moment, was in (
        ("DTSTART", new.dtstart, old.dtstart),
        ("DTEND", new.dtend, old.dtend),
    ):
        if moment != was:
            _put(component, name, [_time_line(name, moment)] if moment else [])
    if new.duration != old.duration:
        lines = [] if new.duration is None else [_plain_line("DURATION", _span(new.duration))]
        _put(component, "DURATION", lines)
    if new.rrule != old.rrule:
        if new.rrule and not _RULE.fullmatch(new.rrule):
            raise BadWrite
        _put(component, "RRULE", [_plain_line("RRULE", new.rrule)] if new.rrule else [])
    for name, moments, were in (
        ("EXDATE", new.exdates, old.exdates),
        ("RDATE", new.rdates, old.rdates),
    ):
        if moments != were:
            _put(component, name, _date_lines(component, name, moments))
    if new.visibility != old.visibility:
        _put(component, "CLASS", [_plain_line("CLASS", new.visibility.upper())])
    if new.sequence != old.sequence:
        _put(component, "SEQUENCE", [_plain_line("SEQUENCE", str(new.sequence))])
    if new.reminder != old.reminder:
        _set_reminder(component, new.reminder)


def _set_reminder(component: _Component, minutes: int | None) -> None:
    found = next((i for i, item in enumerate(component.items) if _reminder(item) is not None), None)
    if minutes is None:
        if found is not None:
            del component.items[found]
        return
    trigger = _plain_line("TRIGGER", _span(timedelta(minutes=-minutes)))
    if found is not None:
        alarm = component.items[found]
        assert isinstance(alarm, _Component)
        _put(alarm, "TRIGGER", [trigger])
        return
    lines = [
        b"BEGIN:VALARM\r\n",
        _plain_line("ACTION", "DISPLAY"),
        _text_line("DESCRIPTION", "Reminder"),
        trigger,
        _plain_line(_MARK, "1"),
        b"END:VALARM\r\n",
    ]
    component.items.append(_component(b"".join(lines)))


def _put(component: _Component, name: str, lines: list[bytes]) -> None:
    """Put the lines where the first property of this name was, else after the last property."""
    items = component.items
    kept: list[_Line | _Component] = []
    at: int | None = None
    for item in items:
        if isinstance(item, _Line) and item.name == name:
            at = len(kept) if at is None else at
        else:
            kept.append(item)
    if at is None:
        at = next((i for i, item in enumerate(kept) if isinstance(item, _Component)), len(kept))
    kept[at:at] = [line for raw in lines for line in _lines(raw)]
    component.items = kept


def _date_lines(component: _Component, name: str, moments: tuple[Moment, ...]) -> list[bytes]:
    """Keep each old line whose dates all stay, and make a line for each other date."""
    missing = Counter(moments)
    lines: list[bytes] = []
    for item in component.items:
        if isinstance(item, _Line) and item.name == name:
            dates = Counter(moment for moment in _moments(item) if moment)
            if all(missing[moment] >= count for moment, count in dates.items()):
                missing.subtract(dates)  # "-=" would go through all dates for each line
                lines.append(item.raw)
    return lines + [_time_line(name, moment) for moment in missing.elements()]


def _plain_line(name: str, value: str, parameters: dict[str, str] | None = None) -> bytes:
    pairs = [[key, text] for key, text in (parameters or {}).items()]
    line: str = vobject.base.ContentLine(name, pairs, value).serialize()
    return line.encode()


def _text_line(name: str, value: str) -> bytes:
    if _CONTROL.search(value):
        raise BadWrite
    item = vobject.iCalendar().add("vevent").add(name.lower())
    item.value = value
    line: str = item.serialize()
    return line.encode()


def _time_line(name: str, moment: Moment) -> bytes:
    when = moment.when
    if not isinstance(when, datetime):
        return _plain_line(name, when.isoformat().replace("-", ""), {"VALUE": "DATE"})
    value = when.replace(tzinfo=None, microsecond=0).isoformat().replace("-", "").replace(":", "")
    if when.tzinfo is not None:
        value += "Z"  # another zone than UTC is found when the result is read
    return _plain_line(name, value, {"TZID": moment.tzid} if moment.tzid else None)


def _span(duration: timedelta) -> str:
    sign, duration = ("-", -duration) if duration < timedelta(0) else ("", duration)
    days = f"{duration.days}D" if duration.days else ""
    hours, rest = divmod(duration.seconds, 3600)
    parts = ((hours, "H"), (rest // 60, "M"), (rest % 60, "S"))
    clock = "".join(f"{number}{unit}" for number, unit in parts if number)
    return f"{sign}P{days}{'T' + clock if clock else ''}" if days or clock else "PT0S"


def _zones(calendar: ICalendar) -> set[str]:
    return {
        moment.tzid
        for event in _events(calendar)
        for moment in (
            event.dtstart,
            event.dtend,
            event.recurrence_id,
            *event.exdates,
            *event.rdates,
        )
        if moment and moment.tzid
    }


def _add_zones(root: _Component, old: ICalendar, new: ICalendar) -> None:
    """Define each zone that is used for the first time. An unknown one raises an error."""
    defined = {
        line.value
        for item in root.items
        if isinstance(item, _Component) and item.name == "VTIMEZONE"
        for line in item.items
        if isinstance(line, _Line) and line.name == "TZID"
    }
    at = next(i for i, item in enumerate(root.items) if isinstance(item, _Component))
    for tzid in sorted(_zones(new) - _zones(old) - defined):
        zone: str = vobject.icalendar.TimezoneComponent(ZoneInfo(tzid)).serialize()
        root.items.insert(at, _component(zone.encode()))
