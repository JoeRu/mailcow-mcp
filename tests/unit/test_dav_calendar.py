"""The CalDAV client against a server on localhost."""

from collections.abc import Callable, Iterator
from dataclasses import replace
from datetime import UTC, datetime, timedelta, timezone
from email.message import Message
from http.server import BaseHTTPRequestHandler
from pathlib import Path

import pytest
from dav_server import MAILBOX, PASSWORD, DavServer, etag, multistatus, response, session_settings

from mailcow_mcp.dav import client
from mailcow_mcp.dav.client import Calendar, CalendarSession, Incomplete, RawEvent
from mailcow_mcp.mail.errors import (
    CalendarNotAllowed,
    CalendarUnavailable,
    ChangedMeanwhile,
    ForeignCalendar,
    HasParticipants,
    InvalidInput,
    NotFound,
    NotWritable,
    TemporaryFailure,
    TooLarge,
    Uncertain,
    UnsupportedEvent,
    WriteRejected,
)

BASE = "/SOGo/dav/user@example.org/Calendar/"
OWN = f"{BASE}personal/"
FROM, TO = datetime(2027, 1, 1, tzinfo=UTC), datetime(2027, 2, 1, tzinfo=UTC)


def event(title: str = "Dentist") -> str:
    return calendar_text(f"SUMMARY:{title}")


def calendar_text(*lines: str) -> str:
    head = ["BEGIN:VCALENDAR", "VERSION:2.0", "BEGIN:VEVENT", "UID:1", "DTSTART:20270105T100000Z"]
    return "\r\n".join([*head, *lines, "END:VEVENT", "END:VCALENDAR", ""])


def collection(name: str, owner: str, *privileges: str, component: str = "VEVENT") -> str:
    granted = "".join(f"<D:privilege><D:{each}/></D:privilege>" for each in privileges)
    return (
        f"<D:response><D:href>{BASE}{name}/</D:href><D:propstat>"
        "<D:status>HTTP/1.1 200 OK</D:status><D:prop>"
        f"<D:displayname>Title {name}</D:displayname>"
        f"<D:owner><D:href>/SOGo/dav/{owner}/</D:href></D:owner>"
        '<c:supported-calendar-component-set xmlns:c="urn:ietf:params:xml:ns:caldav">'
        f'<c:comp name="{component}"/></c:supported-calendar-component-set>'
        f"<D:current-user-privilege-set>{granted}</D:current-user-privilege-set>"
        "</D:prop></D:propstat></D:response>"
    )


def found(name: str, text: str) -> str:
    return (
        f"<D:response><D:href>{OWN}{name}</D:href><D:propstat>"
        "<D:status>HTTP/1.1 200 OK</D:status><D:prop>"
        f"<D:getetag>{etag(text)}</D:getetag>"
        '<c:calendar-data xmlns:c="urn:ietf:params:xml:ns:caldav">'
        f"{text.replace(chr(13), '&#13;')}</c:calendar-data>"
        "</D:prop></D:propstat></D:response>"
    )


@pytest.fixture
def server(certificate: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[DavServer]:
    server = DavServer(certificate)
    server.base = BASE
    server.books["personal"] = (MAILBOX, {"a.ics": event()})
    server.answers[BASE] = (
        207,
        multistatus(
            response(BASE, name="Calendar"),
            collection("team", "boss@example.org", "read"),
            collection("personal", MAILBOX, "read", "write"),
            collection("tasks", MAILBOX, "write", component="VTODO"),
        ),
    )
    monkeypatch.setattr(client, "PORT", server.server_address[1])
    yield server
    server.close()


@pytest.fixture
def session(server: DavServer) -> Iterator[CalendarSession]:
    with CalendarSession(session_settings(server), MAILBOX, PASSWORD, 5) as session:
        yield session


def only_put(status: int) -> Callable[[BaseHTTPRequestHandler], None]:
    """Answer a PUT with this status, without an ETag, and anything else with 404."""

    def answer(handler: BaseHTTPRequestHandler) -> None:
        handler.send_response(status if handler.command == "PUT" else 404)
        handler.send_header("Content-Length", "0")
        handler.end_headers()

    return answer


def methods(server: DavServer) -> list[str]:
    return [method for method, _, _ in server.requests]


def test_calendars(server: DavServer, session: CalendarSession) -> None:
    own, team = session.calendars()
    assert own == Calendar("personal", "Title personal", "own", True, None)
    assert (team.name, team.kind, team.writable) == ("team", "shared", False)
    assert team.reason
    method, path, headers = server.requests[0]
    assert (method, path, headers["Depth"]) == ("PROPFIND", BASE, "1")
    assert "Title" not in repr(own) and "personal" not in repr(own)


def test_exports_of_sogo_are_no_calendars(server: DavServer, session: CalendarSession) -> None:
    # As SOGo 5.12.14 lists the home: beside the calendar its exports, which answer no REPORT.
    def entry(name: str, kinds: str) -> str:
        return (
            f"<D:response><D:href>{BASE}{name}</D:href><D:propstat>"
            "<D:status>HTTP/1.1 200 OK</D:status><D:prop><D:displayname>Personal Calendar"
            f"</D:displayname>{kinds}</D:prop></D:propstat></D:response>"
        )

    calendar = (
        '<D:resourcetype><D:collection/><calendar xmlns="urn:ietf:params:xml:ns:caldav"/>'
        '<schedule-outbox xmlns="urn:ietf:params:xml:ns:caldav"/></D:resourcetype>'
    )
    server.answers[BASE] = (
        207,
        multistatus(
            entry("personal.ics", "<D:resourcetype/>"),
            entry("personal.xml", "<D:resourcetype/>"),
            entry("personal/", calendar),
        ),
    )
    assert [each.name for each in session.calendars()] == ["personal"]


def test_query(server: DavServer, session: CalendarSession) -> None:
    server.answers[OWN] = (207, multistatus(found("a.ics", event()), found("b.ics", event("B"))))
    plus_one = timezone(timedelta(hours=1))
    events = list(session.query("personal", FROM.astimezone(plus_one), TO))
    assert events == [
        RawEvent("a.ics", etag(event()), event().encode()),
        RawEvent("b.ics", etag(event("B")), event("B").encode()),
    ]
    assert "Dentist" not in repr(events)
    method, _, headers = server.requests[0]
    assert (method, headers["Depth"]) == ("REPORT", "1")
    assert b'<C:time-range start="20270101T000000Z" end="20270201T000000Z"/>' in server.bodies[0]
    assert b'<C:comp-filter name="VEVENT">' in server.bodies[0]


def test_a_failed_query_is_not_an_empty_one(server: DavServer, session: CalendarSession) -> None:
    server.answers[OWN] = (500, b"")
    with pytest.raises(Incomplete):
        list(session.query("personal", FROM, TO))


def test_only_twenty_calendars_in_a_call(server: DavServer, session: CalendarSession) -> None:
    for number in range(20):
        server.answers[f"{BASE}c{number}/"] = (207, multistatus())
        assert list(session.query(f"c{number}", FROM, TO)) == []
    with pytest.raises(Incomplete):
        list(session.query("personal", FROM, TO))


def test_multiget(server: DavServer, session: CalendarSession) -> None:
    gone = f"<D:response><D:href>{OWN}x.ics</D:href><D:status>HTTP/1.1 404</D:status></D:response>"
    server.answers[OWN] = (207, multistatus(found("a.ics", event()), gone))
    assert [each.name for each in session.multiget("personal", ["a.ics", "x.ics"])] == ["a.ics"]
    assert b"calendar-multiget" in server.bodies[0]
    assert f"<D:href>{OWN}a.ics</D:href>".encode() in server.bodies[0]


def test_a_quote_never_reaches_sogo(server: DavServer, session: CalendarSession) -> None:
    server.answers[OWN] = (207, multistatus(found("a'b.ics", event()), found("a.ics", event())))
    assert session.get("personal", "a'b.ics").name == "a'b.ics"
    assert [each.name for each in session.multiget("personal", ["a'b.ics"])] == ["a'b.ics"]
    assert not any(b"a'b" in body for body in server.bodies)
    assert {path for _, path, _ in server.requests} == {OWN}
    with pytest.raises(NotFound):
        session.get("per'sonal", "a.ics")


def test_get(server: DavServer, session: CalendarSession) -> None:
    assert session.get("personal", "a.ics") == RawEvent("a.ics", etag(event()), event().encode())
    with pytest.raises(NotFound, match="appointment"):
        session.get("personal", "none.ics")


def test_change(server: DavServer, session: CalendarSession) -> None:
    session.calendars()
    new = session.put("personal", "a.ics", event("New"), if_match=etag(event()))
    assert new == etag(event("New"))
    assert methods(server)[1:] == ["GET", "PUT"]
    assert server.requests[-1][2]["If-Match"] == etag(event())
    assert server.requests[-1][2]["Content-Type"].startswith("text/calendar")


def test_create(server: DavServer, session: CalendarSession) -> None:
    session.calendars()
    assert session.put("personal", "n.ics", event("N"), if_match=None) == etag(event("N"))
    assert server.requests[-1][2]["If-None-Match"] == "*"
    assert server.requests[-1][2]["If-Match"] is None


def test_a_changed_or_deleted_event_is_not_written(
    server: DavServer, session: CalendarSession
) -> None:
    session.calendars()
    with pytest.raises(ChangedMeanwhile):
        session.put("personal", "a.ics", event("N"), if_match='"old"')
    with pytest.raises(NotFound):
        session.put("personal", "gone.ics", event("N"), if_match='"old"')
    with pytest.raises(ChangedMeanwhile):
        session.delete("personal", "a.ics", if_match='"old"')
    assert "PUT" not in methods(server) and "DELETE" not in methods(server)


@pytest.mark.parametrize(
    ("status", "error"), [(412, ChangedMeanwhile), (403, WriteRejected), (500, Uncertain)]
)
def test_refused_writes(
    status: int, error: type[Exception], server: DavServer, session: CalendarSession
) -> None:
    session.calendars()
    server.answers[f"{OWN}n.ics"] = only_put(status)
    with pytest.raises(error, match="appointment") as raised:
        session.put("personal", "n.ics", event(), if_match=None)
    assert "contact" not in str(raised.value)


def test_delete(server: DavServer, session: CalendarSession) -> None:
    session.calendars()
    session.delete("personal", "a.ics", if_match=etag(event()))
    assert methods(server)[1:] == ["GET", "DELETE"]
    assert server.requests[-1][2]["If-Match"] == etag(event())
    assert server.books["personal"][1] == {}


def test_what_is_not_written(server: DavServer, session: CalendarSession) -> None:
    with pytest.raises(NotWritable):  # calendars() was not asked
        session.put("personal", "n.ics", event(), if_match=None)
    session.calendars()
    for calendar, name in [("team", "n.ics"), ("personal", "a'b"), ("personal", "../x")]:
        with pytest.raises(NotWritable):
            session.put(calendar, name, event(), if_match=None)
        with pytest.raises(NotWritable):
            session.delete(calendar, name, if_match='"e"')
    with pytest.raises(TooLarge):
        session.put("personal", "n.ics", "x" * (client.MAX_EVENT_WRITE + 1), if_match=None)
    with pytest.raises(InvalidInput):
        session.put("personal", "n.ics", "\ud800", if_match=None)
    assert methods(server) == ["PROPFIND"]


def test_refused_login_and_no_calendar(server: DavServer, session: CalendarSession) -> None:
    server.password = "other"
    with pytest.raises(CalendarNotAllowed):
        session.calendars()
    server.password = PASSWORD
    server.answers[BASE] = (404, b"")
    with pytest.raises(CalendarUnavailable):
        session.calendars()
    with pytest.raises(CalendarUnavailable):
        CalendarSession(replace(session_settings(server), gate=None), MAILBOX, PASSWORD, 5)


def test_an_event_too_large_to_read_is_reported(
    server: DavServer, session: CalendarSession
) -> None:
    large = "x" * (client.MAX_EVENT_READ + 1)
    server.answers[OWN] = (207, multistatus(found("a.ics", large)))
    (only,) = session.query("personal", FROM, TO)
    assert (only.name, only.data, only.too_large) == ("a.ics", None, True)
    server.books["personal"][1]["a.ics"] = large
    del server.answers[OWN]
    with pytest.raises(TooLarge, match="appointment"):
        session.get("personal", "a.ics")


def read_twenty_others(server: DavServer, session: CalendarSession) -> None:
    for number in range(20):
        server.answers[f"{BASE}c{number}/"] = (207, multistatus())
        list(session.query(f"c{number}", FROM, TO))


def test_a_create_without_etag_succeeds(server: DavServer, session: CalendarSession) -> None:
    session.calendars()
    server.answers[f"{OWN}n.ics"] = only_put(200)
    assert session.put("personal", "n.ics", event(), if_match=None) == ""
    assert methods(server)[1:] == ["GET", "PUT", "GET"]


def test_a_create_never_overwrites(server: DavServer, session: CalendarSession) -> None:
    """SOGo may ignore If-None-Match, and would cancel the event for its participants."""
    session.calendars()
    old = calendar_text(ATTENDEE)
    server.books["personal"][1]["a.ics"] = old
    write = server.write

    def careless(method: str, path: str, headers: Message, body: bytes) -> int:
        del headers["If-None-Match"]
        return write(method, path, headers, body)

    server.write = careless  # type: ignore[method-assign]
    with pytest.raises(ChangedMeanwhile) as raised:
        session.put("personal", "a.ics", event(), if_match=None, allow_invite=True)
    assert raised.value.__context__ is None
    assert "PUT" not in methods(server) and server.books["personal"][1]["a.ics"] == old


def test_a_create_stops_if_it_cannot_look(server: DavServer, session: CalendarSession) -> None:
    session.calendars()
    server.answers[f"{OWN}n.ics"] = (500, b"")
    with pytest.raises(TemporaryFailure):
        session.put("personal", "n.ics", event(), if_match=None)
    del server.answers[f"{OWN}n.ics"]
    session._asked.clear()
    read_twenty_others(server, session)
    with pytest.raises(TooLarge):
        session.put("personal", "n.ics", event(), if_match=None)
    assert "PUT" not in methods(server)


@pytest.mark.parametrize("name", ["a.ics", "a'b.ics"])
def test_the_calendar_limit_is_too_large(
    name: str, server: DavServer, session: CalendarSession
) -> None:
    session.calendars()
    read_twenty_others(server, session)
    with pytest.raises(TooLarge, match="calendars"):
        session.get("personal", name)
    if name == "a.ics":
        with pytest.raises(TooLarge):
            session.put("personal", name, event("N"), if_match=etag(event()))
        with pytest.raises(TooLarge):
            session.delete("personal", name, if_match=etag(event()))
    assert "PUT" not in methods(server) and "DELETE" not in methods(server)
    assert list(session.query("c0", FROM, TO)) == []  # those already read stay readable


ATTENDEE = "ATTENDEE;CN=Eve:mailto:eve@example.net"
WITH_PEOPLE = [
    calendar_text(ATTENDEE),
    calendar_text("organizer:mailto:eve@example.net"),
    calendar_text("ATT\r\n ENDEE:mailto:eve@example.net"),
    calendar_text("BEGIN:VALARM", "ACTION:EMAIL", ATTENDEE, "END:VALARM"),
    calendar_text("BEGIN:X-A", "BEGIN:VTODO", ATTENDEE, "END:VTODO", "END:X-A"),
    calendar_text("END:VEVENT", "BEGIN:X-A", ATTENDEE, "END:X-A", "BEGIN:VEVENT")
    .replace("BEGIN:VEVENT\r\nEND:VEVENT\r\n", ""),
    calendar_text("END:VEVENT", "BEGIN:VEVENT", "UID:1", "RECURRENCE-ID:20270106T100000Z",
                  "DTSTART:20270106T100000Z", ATTENDEE),
    event().replace("VERSION:2.0", f"VERSION:2.0\r\n{ATTENDEE}"),
]  # fmt: skip
UNCLEAR = [
    "",
    "nonsense",
    "\ufeff" + event(),
    "\r\n" + event(),
    event() + event(),
    event() + calendar_text(ATTENDEE),
    event() + ATTENDEE,
    event().replace("VEVENT", "VTODO"),
    event().replace("END:VCALENDAR\r\n", ""),
    event().replace("VERSION:2.0", "VERSION:1.0"),
    event().replace("BEGIN:VEVENT", "BEGIN:VEVENT\x00"),
    event().replace("END:VEVENT", "END:VEVENT\r\n"),
    calendar_text("item1.ATTENDEE:mailto:eve@example.net"),
    calendar_text("ATTENDEE :mailto:eve@example.net"),
    calendar_text("ATT\u200bENDEE:mailto:eve@example.net"),
    calendar_text("ATTENDEE.X:mailto:eve@example.net"),
    calendar_text(f"SUMMARY:x\r{ATTENDEE}"),
    calendar_text(f"SUMMARY:x\u2028{ATTENDEE}"),
    calendar_text(f"SUMMARY:x\r\n\r\n {ATTENDEE}"),
    calendar_text("DESCRIPTION;ENCODING=QUOTED-PRINTABLE:a=0D=0AATTENDEE:mailto:eve@example.net"),
    calendar_text("DESCRIPTION; ENCODING=QUOTED-PRINTABLE:=0AATTENDEE:mailto:eve@example.net"),
]


def refused(
    server: DavServer,
    session: CalendarSession,
    error: type[Exception],
    old: str,
    new: str,
    **allow: bool,
) -> None:
    """Neither a change nor a deletion of `old`, nor a new event `new`, reaches the server."""
    server.books["personal"][1]["a.ics"] = old
    session.calendars()
    attempts = [lambda: session.put("personal", "a.ics", new, if_match=etag(old), **allow)]
    if old == event():
        attempts.append(lambda: session.put("personal", "n.ics", new, if_match=None, **allow))
    else:
        attempts.append(lambda: session.delete("personal", "a.ics", if_match=etag(old), **allow))
    for attempt in attempts:
        with pytest.raises(error) as raised:
            attempt()
        assert "eve" not in str(raised.value).lower().replace("event", "")
        assert raised.value.__context__ is None
    assert "PUT" not in methods(server) and "DELETE" not in methods(server)
    assert server.books["personal"][1] == {"a.ics": old}


@pytest.mark.parametrize("text", WITH_PEOPLE)
def test_participants_are_never_written(
    text: str, server: DavServer, session: CalendarSession
) -> None:
    refused(server, session, HasParticipants, event(), text)
    refused(server, session, HasParticipants, event(), text, allow_shared=True)


@pytest.mark.parametrize("text", WITH_PEOPLE)
def test_an_event_with_participants_is_not_changed_or_deleted(
    text: str, server: DavServer, session: CalendarSession
) -> None:
    refused(server, session, HasParticipants, text, event())  # the change strips them


@pytest.mark.parametrize("text", UNCLEAR)
def test_an_unclear_form_is_always_refused(
    text: str, server: DavServer, session: CalendarSession
) -> None:
    refused(server, session, UnsupportedEvent, event(), text, allow_invite=True, allow_shared=True)
    refused(server, session, UnsupportedEvent, text, event(), allow_invite=True, allow_shared=True)


def test_stored_bytes_are_judged_as_they_are(
    session: CalendarSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    session.calendars()
    stored = RawEvent("a.ics", '"e"', event("caf\u00e9").encode("latin-1"))
    monkeypatch.setattr(session, "get", lambda *_: stored)
    monkeypatch.setattr(session, "_send", lambda *_: pytest.fail("sent"))
    with pytest.raises(UnsupportedEvent):
        session.put("personal", "a.ics", event(), if_match='"e"', allow_invite=True)
    with pytest.raises(UnsupportedEvent):
        session.delete("personal", "a.ics", if_match='"e"', allow_invite=True)


def test_participants_with_the_right_to_invite(server: DavServer, session: CalendarSession) -> None:
    text = calendar_text(ATTENDEE)
    session.calendars()
    session.put("personal", "a.ics", text, if_match=etag(event()), allow_invite=True)
    session.delete("personal", "a.ics", if_match=etag(text), allow_invite=True)
    assert methods(server)[-3:] == ["PUT", "GET", "DELETE"]


def test_the_calendar_of_another_person(server: DavServer, session: CalendarSession) -> None:
    server.books["team"] = ("boss@example.org", {"a.ics": event()})
    server.answers[BASE] = (
        207,
        multistatus(collection("team", "boss@example.org", "read", "write")),
    )
    session.calendars()
    old = etag(event())
    with pytest.raises(ForeignCalendar):
        session.put("team", "n.ics", event(), if_match=None, allow_invite=True)
    with pytest.raises(ForeignCalendar):
        session.put("team", "a.ics", event("N"), if_match=old, allow_invite=True)
    with pytest.raises(ForeignCalendar):
        session.delete("team", "a.ics", if_match=old, allow_invite=True)
    assert "PUT" not in methods(server) and "DELETE" not in methods(server)
    with pytest.raises(HasParticipants):
        session.put("team", "n.ics", calendar_text(ATTENDEE), if_match=None, allow_shared=True)
    session.delete("team", "a.ics", if_match=old, allow_shared=True)
    assert methods(server)[-1] == "DELETE"


def alarm(*lines: str) -> str:
    return "\r\n".join(["BEGIN:VALARM", "TRIGGER:-PT5M", *lines, "END:VALARM"])


MAIL = alarm("ACTION:EMAIL", "SUMMARY:x")


@pytest.mark.parametrize(
    "text",
    [
        MAIL,
        alarm("action:email"),
        alarm("ACTION:PROCEDURE"),
        alarm(),
        alarm("ACTION:DISPLAY", "ACTION:EMAIL"),
        alarm("ACTION:DISPLAY", "BEGIN:X-A", "ACTION:EMAIL", "END:X-A"),
        alarm("ACTION:DISPLAY", MAIL),
        f"BEGIN:X-A\r\n{MAIL}\r\nEND:X-A",
        f"END:VEVENT\r\n{MAIL}\r\nBEGIN:VEVENT\r\nUID:1\r\nDTSTART:20270106T100000Z"
        "\r\nRECURRENCE-ID:20270106T100000Z",
    ],
)
def test_an_alarm_by_mail_is_never_added(
    text: str, server: DavServer, session: CalendarSession
) -> None:
    new = calendar_text(text)
    refused(server, session, UnsupportedEvent, event(), new, allow_invite=True, allow_shared=True)


def test_an_alarm_by_mail_that_was_there_may_stay(
    server: DavServer, session: CalendarSession
) -> None:
    old = calendar_text(MAIL)
    for new in (calendar_text(MAIL, MAIL), calendar_text(MAIL.replace("PT5M", "PT6M"))):
        server.books["personal"][1]["a.ics"] = old
        session.calendars()
        with pytest.raises(UnsupportedEvent):
            session.put("personal", "a.ics", new, if_match=etag(old))
    changed = calendar_text("SUMMARY:New", MAIL, alarm("ACTION:DISPLAY"), alarm("ACTION:audio"))
    session.put("personal", "a.ics", changed, if_match=etag(old))
    session.delete("personal", "a.ics", if_match=etag(changed))
    assert methods(server)[-1] == "DELETE"


def test_an_answer_too_large(
    server: DavServer, session: CalendarSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert client.MAX_ANSWER == 20 * 1024 * 1024
    session.calendars()
    server.answers[OWN] = (207, multistatus(found("a.ics", event())))
    monkeypatch.setattr(client, "MAX_ANSWER", 100)
    with pytest.raises(Incomplete) as incomplete:
        list(session.query("personal", FROM, TO))
    assert incomplete.value.reason == "too_large"
    with pytest.raises(TemporaryFailure):  # never "no calendars"
        session.calendars()
