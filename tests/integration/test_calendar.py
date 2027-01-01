"""The tools for calendars with the real SOGo, after stack.sh sogo on.

SOGo mails the participants of an event by itself. So the first test shows that such a mail
arrives; without it, "no mail" in the others would mean nothing. For the same reason, Watch ends
each of them with an invitation that must arrive, and that must be in Postfix's log.

Watch counts every message that Postfix takes, to any address. So nothing else may send mail in the
test mailcow meanwhile, such as a second run of run.sh.

Lines with "[measured]" are what SOGo does, for the design. They do not fail a test.

Runs in mailcow's network like test_contacts.py, so nginx itself stands for the gate.
"""

import asyncio
import difflib
import re
import secrets
import time
from collections.abc import Iterator
from contextlib import suppress
from dataclasses import dataclass, replace
from datetime import UTC, date, datetime, timedelta
from email import message_from_bytes
from email.header import decode_header, make_header
from types import SimpleNamespace
from typing import Any
from urllib.parse import quote, unquote
from xml.etree import ElementTree
from zoneinfo import ZoneInfo

import books
import kinds
import pytest
from helpers import ALICE, BOB, postfix_mails

from mailcow_mcp.config import Grant, Permission, Settings
from mailcow_mcp.dav.client import CalendarSession
from mailcow_mcp.limits import ChangeQuota
from mailcow_mcp.mail import errors, ids
from mailcow_mcp.mail.imap import ImapSession
from mailcow_mcp.tools.access import Known
from mailcow_mcp.tools.calendar import (
    ChangeEvent,
    CreateEvent,
    DeleteEvent,
    FindEvents,
    FreeTime,
    GetEvent,
    NoArguments,
    change_event,
    create_event,
    delete_event,
    find_events,
    find_free_time,
    get_event,
    list_calendars,
)
from mailcow_mcp.tools.results import Answer

pytestmark = [
    pytest.mark.mailcow,
    pytest.mark.sogo,
    pytest.mark.usefixtures("postfix_after_reload"),
]

WRITE = Grant(Permission.READ, calendar="write")
ZONE = "Europe/Berlin"
BERLIN = ZoneInfo(ZONE)
_XML = {"Content-Type": "application/xml; charset=utf-8"}
_ICS = {"Content-Type": "text/calendar; charset=utf-8"}
_LIST = (
    '<?xml version="1.0" encoding="utf-8"?><D:propfind xmlns:D="DAV:"><D:prop><D:getetag/>'
    "</D:prop></D:propfind>"
)
_RIGHTS = (
    '<?xml version="1.0" encoding="utf-8"?><D:propfind xmlns:D="DAV:"><D:prop><D:owner/>'
    "<D:current-user-privilege-set/></D:prop></D:propfind>"
)


def measured(what: str, value: object) -> None:
    with kinds.visible():
        print(f"\n[measured] {what}: {value}", flush=True)


# --- SOGo without the add-on


@dataclass(frozen=True)
class User:
    settings: Settings
    mailbox: str
    password: str

    def request(
        self,
        method: str,
        *steps: str,
        body: str | None = None,
        headers: dict[str, str] | None = None,
        owner: str | None = None,
    ) -> tuple[int, bytes]:
        """One raw request below the calendars of the owner, by default the own ones. Without a
        name of an event, the path ends with a slash."""
        parts = [quote(each, safe="-._~@") for each in (owner or self.mailbox, "Calendar", *steps)]
        target = "/SOGo/dav/" + "/".join(parts) + ("" if len(steps) > 1 else "/")
        return books.request(
            self.settings, self.mailbox, self.password, method, target, body, headers
        )

    def put(self, name: str, text: str, **conditions: str) -> int:
        headers = _ICS | {key.replace("_", "-"): value for key, value in conditions.items()}
        return self.request("PUT", "personal", name, body=text, headers=headers)[0]

    def get(self, name: str) -> tuple[int, str]:
        status, body = self.request("GET", "personal", name)
        return status, body.decode(errors="replace")

    def entries(self) -> dict[str, str]:
        """The names in the personal calendar with their ETags."""
        headers = _XML | {"Depth": "1"}
        status, body = self.request("PROPFIND", "personal", body=_LIST, headers=headers)
        assert status == 207, f"PROPFIND answered {status}"
        found = {}
        for each in ElementTree.fromstring(body).iter("{DAV:}response"):
            name = unquote(each.findtext("{DAV:}href", "")).rstrip("/").rpartition("/")[2]
            if name.endswith(".ics"):
                found[name] = each.findtext(".//{DAV:}getetag", "")
        return found

    def use(self, tool: Any, arguments: Any, grant: Grant = WRITE) -> dict[str, Any]:
        """Call a tool of the add-on."""
        call: Any = Direct(self, grant)
        return dict(asyncio.run(tool(call, arguments)).result.model_dump(mode="json"))


class Direct:
    """What the tools need of a call."""

    def __init__(self, user: User, grant: Grant) -> None:
        self._user, self.grant, self.known = user, grant, Known()
        self.credentials = SimpleNamespace(mailbox=user.mailbox)
        mailboxes = SimpleNamespace(changes=ChangeQuota())
        self.services = SimpleNamespace(mailboxes=mailboxes)

    def begin(self, answer: Answer) -> None:
        self.known.begin(answer)

    async def calendar(self, use: Any) -> Any:
        user = self._user
        with CalendarSession(user.settings, user.mailbox, user.password, 30) as session:
            return use(session)


def utc(moment: datetime) -> str:
    return moment.astimezone(UTC).strftime("%Y%m%dT%H%M%SZ")


def ics(uid: str, *events: list[str]) -> str:
    """A calendar object. Each event is the lines of one VEVENT, apart from UID and DTSTAMP."""
    lines = ["BEGIN:VCALENDAR", "VERSION:2.0", "PRODID:-//mcptest//EN"]
    for event in events:
        stamp = f"DTSTAMP:{utc(datetime.now(UTC))}"
        lines += ["BEGIN:VEVENT", f"UID:{uid}", stamp, *event, "END:VEVENT"]
    return "\r\n".join([*lines, "END:VCALENDAR", ""])


def plain(title: str, start: datetime, *more: str) -> list[str]:
    end = start + timedelta(hours=1)
    return [f"SUMMARY:{title}", f"DTSTART:{utc(start)}", f"DTEND:{utc(end)}", *more]


ORGANIZER = f"ORGANIZER;CN=Alice:mailto:{ALICE}"
ATTENDEE = f"ATTENDEE;CN=Bob;ROLE=REQ-PARTICIPANT;PARTSTAT=NEEDS-ACTION;RSVP=TRUE:mailto:{BOB}"


def unfolded(text: str) -> list[str]:
    return re.sub(r"\r?\n[ \t]", "", text).splitlines()


def lines_of(text: str, *names: str) -> list[str]:
    return [line for line in unfolded(text) if re.split("[:;]", line)[0] in names]


# --- Mail


def _each_folder(session: ImapSession) -> Iterator[Any]:
    for folder in session.folders():
        if folder.selectable:
            session._imap.start(60)
            session._client.select_folder(folder.name)
            yield folder.name


class Mail:
    """All mails of one mailbox."""

    def __init__(self, settings: Settings, mailbox: str, password: str) -> None:
        self._session = ImapSession.login(settings, mailbox, password)

    def close(self) -> None:
        self._session.close()

    def uids(self) -> set[tuple[str, int]]:
        client = self._session._client
        return {(f, uid) for f in _each_folder(self._session) for uid in client.search(["ALL"])}

    def subjects(self, without: set[tuple[str, int]]) -> list[str]:
        """The subjects of all mails that are not in without."""
        found, client = [], self._session._client
        for folder in _each_folder(self._session):
            new = [uid for uid in client.search(["ALL"]) if (folder, uid) not in without]
            if not new:
                continue
            for answer in client.fetch(new, ["BODY.PEEK[HEADER.FIELDS (SUBJECT)]"]).values():
                [raw] = [v for k, v in answer.items() if k.startswith(b"BODY[")]
                subject = message_from_bytes(raw)["Subject"] or "(no subject)"
                found.append(re.sub(r"\s+", " ", str(make_header(decode_header(subject)))))
        return found

    def purge(self, token: str) -> None:
        client = self._session._client
        for _ in _each_folder(self._session):
            if found := client.search(["SUBJECT", token]):
                client.add_flags(found, [rb"\Deleted"], silent=True)
                client.uid_expunge(found)


@dataclass
class World:
    """Alice, Bob, and a token for the titles of one test. What has the token is removed."""

    alice: User
    bob: User
    alice_mail: Mail
    bob_mail: Mail
    token: str
    day: date
    """In the future, because SOGo sends no mail for what is over. Without a change to or from
    summer time in the days after it."""

    def at(self, hour: int, days: int = 0) -> datetime:
        day = self.day + timedelta(days=days)
        return datetime(day.year, day.month, day.day, hour, tzinfo=BERLIN)

    def local(self, hour: int, days: int = 0) -> str:
        return self.at(hour, days).strftime("%Y-%m-%dT%H:%M")

    def invite(self, title: str, *people: str) -> str:
        """Store an event with participants as another client does. Return its name."""
        uid = f"{self.token}-{secrets.token_hex(4)}"
        status = self.alice.put(f"{uid}.ics", ics(uid, plain(title, self.at(15), *people)))
        assert status in (200, 201, 204), f"PUT answered {status}"
        return f"{uid}.ics"

    def wait_for_mail(self, title: str, before: set[tuple[str, int]], count: int = 1) -> list[str]:
        """Wait until Bob has new mails with this title."""
        for _ in range(60):
            found = [each for each in self.bob_mail.subjects(before) if title in each]
            if len(found) >= count:
                return found
            time.sleep(0.5)
        pytest.fail(f"SOGo's mail did not arrive: {len(found)} of {count}")

    def watch(self) -> "Watch":
        return Watch(self)

    def create(self, **fields: Any) -> dict[str, Any]:
        """Create an event of an hour at 10:00 with the tool."""
        given = {"title": self.token, "start": self.local(10), "end": self.local(11)}
        arguments = CreateEvent.model_validate(given | {"time_zone": ZONE} | fields)
        created = self.alice.use(create_event, arguments)
        assert created["status"] == "created" and created["event"], created
        return created

    def find(self, first: date | None = None, last: date | None = None) -> list[dict[str, Any]]:
        first = first or self.day
        last = last or first + timedelta(days=7)
        arguments = FindEvents.model_validate({"from": first, "to": last, "query": self.token})
        found = self.alice.use(find_events, arguments)
        assert not found["incomplete"] and not found["reached_limit"], found
        return list(found["events"])

    def read(self, event_id: str, occurrence: str | None = None) -> dict[str, Any]:
        found = self.alice.use(get_event, GetEvent(id=event_id, occurrence=occurrence))
        return dict(found["event"])


class Watch:
    """Whether Postfix took any message, or anything reached Bob, or a mail Alice, since it was
    made."""

    def __init__(self, world: World) -> None:
        self._world = world
        self._entries = world.bob.entries()
        self._alice, self._bob = world.alice_mail.uids(), world.bob_mail.uids()
        self._log, self._mails = self._quiet()
        # A mail of the test before can get into the log only now: its time tells.
        self._start = int(time.time())

    def _quiet(self) -> tuple[set[tuple[str, str]], set[str]]:
        """Wait until Postfix takes no more messages, such as those of the test before."""
        settings = self._world.alice.settings
        lines, before = postfix_mails(settings)
        for _ in range(20):
            time.sleep(2)
            lines, now = postfix_mails(settings)
            if now.keys() <= before.keys():
                return lines, set(now)
            before = now
        pytest.fail("Postfix takes messages all the time: does something else send mail?")

    def _new_mails(self) -> set[str]:
        lines, mails = postfix_mails(self._world.alice.settings)
        assert lines & self._log, "Postfix's log has no line from before, so some can be missing"
        return {each for each, at in mails.items() if at >= self._start} - self._mails

    def _unexpected(self, subject: str, sentinel: str) -> bool:
        # Cancellations from the cleanup of the test before can still arrive.
        late = re.search(r"mcptest-[0-9a-f]{12}-invited", subject)
        return sentinel not in subject and not (late and self._world.token not in subject)

    def assert_nothing(self) -> None:
        """An invitation that is sent now must arrive, and be the only thing that does."""
        world = self._world
        assert world.bob.entries() == self._entries, "Bob's calendar was changed"
        time.sleep(2)  # the log comes through Redis
        new = self._new_mails()
        assert not new, f"Postfix took {len(new)} new messages: {sorted(new)}"
        sentinel = f"{world.token}-invited-last"
        world.invite(sentinel, ORGANIZER, ATTENDEE)
        world.wait_for_mail(sentinel, self._bob)
        # The log keeps the order, so with the invitation in it, everything before it is, too.
        for _ in range(15):
            time.sleep(2)
            if new := self._new_mails():
                break
        assert new, "SOGo's mail is not in Postfix's log, so the check means nothing"
        assert len(new) == 1, f"Postfix took more than the invitation: {sorted(new)}"
        for mail, before in ((world.bob_mail, self._bob), (world.alice_mail, self._alice)):
            found = [s for s in mail.subjects(before) if self._unexpected(s, sentinel)]
            assert not found, f"SOGo sent mail: {found}"


def _remove_events(user: User, token: str, before: dict[str, str]) -> None:
    for name in user.entries().keys() - before.keys():
        if token in user.get(name)[1]:
            user.request("DELETE", "personal", name)


@pytest.fixture
def world(settings: Settings, credentials: dict[str, str]) -> Iterator[World]:
    dav = replace(settings, gate="nginx")
    alice = User(dav, ALICE, credentials["ALICE_DAV"])
    bob = User(dav, BOB, credentials["BOB_DAV"])
    alice_mail = Mail(settings, ALICE, credentials["ALICE_NARROW"])
    bob_mail = Mail(settings, BOB, credentials["BOB_NARROW"])
    token = f"mcptest-{secrets.token_hex(6)}"
    # Early in June of next year or the year after: no change of the clocks is near.
    day = date(date.today().year + 1 + secrets.randbelow(2), 6, 1 + secrets.randbelow(20))
    before = alice.entries(), bob.entries()
    yield World(alice, bob, alice_mail, bob_mail, token, day)
    failed = []
    # Alice's first: deleting Bob's copy of an invitation would answer her.
    for step in (
        books.restore,
        lambda: _remove_events(alice, token, before[0]),
        lambda: _remove_events(bob, token, before[1]),
        lambda: time.sleep(2),  # the cancellations
        lambda: alice_mail.purge(token),
        lambda: bob_mail.purge(token),
        alice_mail.close,
        bob_mail.close,
    ):
        try:
            step()
        except Exception as error:
            failed.append(type(error).__name__)
    assert not failed, f"steps of the cleanup failed: {failed}"


# --- 1. The danger is real


def test_sogo_mails_participants_by_itself(world: World) -> None:
    title = f"{world.token}-invited"
    mails, entries = world.bob_mail.uids(), world.bob.entries()
    name = world.invite(title, ORGANIZER, ATTENDEE)
    subjects = world.wait_for_mail(title, mails)
    measured("mail to bob after a raw PUT with him as attendee", subjects)
    new = world.bob.entries().keys() - entries.keys()
    measured("new entries in bob's calendar after it", len(new))
    assert new, "SOGo wrote nothing into bob's calendar, so the checks of it mean nothing"

    status, _ = world.alice.request("DELETE", "personal", name)
    assert status in (200, 204)
    subjects = world.wait_for_mail(title, mails, 2)
    measured("mails to bob after the raw DELETE, too", subjects)


# --- 2. The tools without the right to invite


def test_one_event_sends_no_mail(world: World) -> None:
    watch = world.watch()
    created = world.create(location="Room 1", description="Text", reminder_minutes=15)
    event = world.read(created["id"])
    assert event["untrusted_summary"] == world.token and event["untrusted_location"] == "Room 1"
    assert event["changeable"] and not event["has_participants"], event["why_not"]
    assert datetime.fromisoformat(event["start"]) == world.at(10)
    assert event["visibility"] == "private"

    change = ChangeEvent(
        id=created["id"],
        version=event["version"],
        title=f"{world.token} moved",
        start=world.local(12),
        end=world.local(13),
        time_zone=ZONE,
    )
    changed = world.alice.use(change_event, change)
    assert changed["status"] == "changed"
    measured("SOGo stores a changed event otherwise than written", changed["differs"])
    [found] = world.find()
    assert found["untrusted_summary"] == f"{world.token} moved"
    assert datetime.fromisoformat(found["start"]) == world.at(12)

    version = world.read(created["id"])["version"]
    deleted = world.alice.use(delete_event, DeleteEvent(id=created["id"], version=version))
    assert deleted["status"] == "deleted"
    assert world.find() == []
    with pytest.raises(errors.NotFound):
        world.read(created["id"])
    watch.assert_nothing()


def test_a_series_sends_no_mail(world: World) -> None:
    watch = world.watch()
    created = world.create(repeat={"frequency": "daily", "times": 4})
    identifier = created["id"]
    found = world.find()
    starts = [datetime.fromisoformat(each["start"]) for each in found]
    assert starts == [world.at(10, days) for days in range(4)]
    second, third = found[1]["occurrence"], found[2]["occurrence"]

    # The whole series first: its times cannot be changed once single ones differ.
    change = ChangeEvent(
        id=identifier,
        version=world.read(identifier)["version"],
        scope="all",
        start=world.local(11),
        end=world.local(12),
        time_zone=ZONE,
    )
    assert world.alice.use(change_event, change)["status"] == "changed"
    found = world.find()
    starts = [datetime.fromisoformat(each["start"]) for each in found]
    assert starts == [world.at(11, days) for days in range(4)]
    second, third = found[1]["occurrence"], found[2]["occurrence"]

    change = ChangeEvent(
        id=identifier,
        version=world.read(identifier, second)["version"],
        scope="this",
        occurrence=second,
        title=f"{world.token} single",
        start=world.local(14, 1),
        end=world.local(15, 1),
        time_zone=ZONE,
    )
    changed = world.alice.use(change_event, change)
    assert changed["status"] == "changed"
    measured("SOGo stores one changed time otherwise than written", changed["differs"])
    starts = [datetime.fromisoformat(each["start"]) for each in world.find()]
    assert starts == [world.at(11), world.at(14, 1), world.at(11, 2), world.at(11, 3)]

    version = world.read(identifier, third)["version"]
    delete = DeleteEvent(id=identifier, version=version, scope="this", occurrence=third)
    deleted = world.alice.use(delete_event, delete)
    assert deleted["status"] == "deleted"
    measured("SOGo stores a series without one time otherwise than written", deleted["differs"])
    starts = [datetime.fromisoformat(each["start"]) for each in world.find()]
    assert starts == [world.at(11), world.at(14, 1), world.at(11, 3)]

    version = world.read(identifier)["version"]
    delete = DeleteEvent(id=identifier, version=version, scope="all")
    assert world.alice.use(delete_event, delete)["status"] == "deleted"
    assert world.find() == []
    watch.assert_nothing()


def test_the_reading_tools(world: World) -> None:
    calendars = world.alice.use(list_calendars, NoArguments())["calendars"]
    assert not {each["name"] for each in calendars} & {"personal.ics", "personal.xml"}
    [personal] = [each for each in calendars if each["name"] == "personal"]
    assert personal["kind"] == "own" and personal["writable"]

    arguments = FreeTime.model_validate(
        {"from": world.day, "to": world.day, "minutes": 30, "time_zone": ZONE}
    )

    def around() -> list[dict[str, Any]]:
        """The gaps that overlap the hour of the event."""
        free = world.alice.use(find_free_time, arguments)
        assert not free["incomplete"], free
        return [
            gap
            for gap in free["gaps"]
            if datetime.fromisoformat(gap["start"]) < world.at(11)
            and datetime.fromisoformat(gap["end"]) > world.at(10)
        ]

    assert around(), "the day is not free before the test"
    created = world.create()
    [found] = world.find()
    assert found["id"] == created["id"] and not found["recurring"]
    assert found["calendar_kind"] == "own"
    assert around() == []


# --- 3. Events with participants


@pytest.mark.parametrize(
    "people",
    [(ORGANIZER, ATTENDEE), (ATTENDEE,), (ORGANIZER,)],
    ids=["both", "only-attendee", "only-organizer"],
)
def test_an_event_with_participants_is_refused(people: tuple[str, ...], world: World) -> None:
    title = f"{world.token}-invited-target"
    mails = world.bob_mail.uids()
    name = world.invite(title, *people)
    if len(people) == 2:
        world.wait_for_mail(title, mails)
    time.sleep(2)  # what storing it sends does not count
    before = world.alice.get(name)
    measured(f"stored of {len(people)} people", lines_of(before[1], "ORGANIZER", "ATTENDEE"))

    watch = world.watch()
    identifier = ids.encode_event(ids.EventId("personal", name))
    event = world.read(identifier)
    assert event["has_participants"] and not event["changeable"]
    version = event["version"]
    with pytest.raises(errors.HasParticipants):
        change = ChangeEvent(id=identifier, version=version, title="Never written")
        world.alice.use(change_event, change)
    with pytest.raises(errors.HasParticipants):
        world.alice.use(delete_event, DeleteEvent(id=identifier, version=version))
    assert world.alice.get(name) == before
    watch.assert_nothing()


# --- 4. Measurements


def name_of(created: dict[str, Any]) -> str:
    return ids.decode_event(created["id"]).event


def test_measure_the_mark_of_a_reminder(world: World) -> None:
    created = world.create(reminder_minutes=15)
    _, text = world.alice.get(name_of(created))
    alarm = re.findall(r"BEGIN:VALARM.*?END:VALARM", "\n".join(unfolded(text)), re.DOTALL)
    measured("X-MAILCOW-MCP-REMINDER is kept", "X-MAILCOW-MCP-REMINDER" in "".join(alarm))
    measured("the alarm as SOGo stores it", alarm)
    event = created["event"]
    measured("reminder_minutes, other_alarms", (event["reminder_minutes"], event["other_alarms"]))


def test_measure_a_series_with_a_time_zone(world: World, monkeypatch: pytest.MonkeyPatch) -> None:
    sent: list[str] = []
    real = CalendarSession.put

    def put(self: CalendarSession, calendar: str, name: str, text: str, **more: Any) -> str:
        sent.append(text)
        return real(self, calendar, name, text, **more)

    monkeypatch.setattr(CalendarSession, "put", put)
    created = world.create(repeat={"frequency": "weekly", "times": 30})
    _, text = world.alice.get(name_of(created))
    measured("a series as SOGo stores it", "\n" + "\n".join(text.splitlines()))
    difference = difflib.unified_diff(
        unfolded(sent[0]), unfolded(text), "sent", "stored", lineterm="", n=0
    )
    measured("the difference to what was sent", "\n".join(difference) or "none")
    measured("times found in 8 weeks", len(world.find(last=world.day + timedelta(days=55))))


def test_measure_a_name_or_uid_that_is_taken(world: World) -> None:
    uid = f"{world.token}-taken"
    name = f"{uid}.ics"
    first = world.alice.put(name, ics(uid, plain(f"{world.token} first", world.at(10))))
    second = ics(uid, plain(f"{world.token} second", world.at(12)))
    status = world.alice.put(name, second, If_None_Match="*")
    _, text = world.alice.get(name)
    measured("PUT of a new event", first)
    measured("PUT with If-None-Match: * over it", (status, lines_of(text, "SUMMARY")))
    status = world.alice.put(f"{uid}-2.ics", second)
    exists = world.alice.get(f"{uid}-2.ics")[0]
    measured("PUT of the same UID under another name, then GET", (status, exists))


@pytest.mark.parametrize("end", ["COUNT", "UNTIL"])
def test_measure_a_time_moved_past_the_end_of_its_series(end: str, world: World) -> None:
    uid, start = f"{world.token}-moved", world.at(10)
    rule = "COUNT=3" if end == "COUNT" else f"UNTIL={utc(world.at(10, 2))}"
    series = plain(world.token, start, f"RRULE:FREQ=DAILY;{rule}")
    moved = plain(f"{world.token} moved", world.at(10, 40), f"RECURRENCE-ID:{utc(world.at(10, 1))}")
    status = world.alice.put(f"{uid}.ics", ics(uid, series, moved))
    assert status in (200, 201, 204), f"PUT answered {status}"
    near = [each["start"] for each in world.find()]
    late = world.day + timedelta(days=39)
    far = [each["start"] for each in world.find(late, late + timedelta(days=2))]
    measured(f"{end}: times in the week of the series", near)
    measured(f"{end}: the time moved 40 days on is found", far or "NO")


def sogo_shows(world: World, name: str, first: date, last: date) -> object:
    """The local times at which SOGo's own web interface shows an event."""
    span = f"sd={first:%Y%m%d}&ed={last:%Y%m%d}"
    alice = world.alice
    try:
        found = books.webmail(
            ALICE, alice.password, f"Calendar/eventsblocks?view=multicolumndayview&{span}"
        )
    except Exception as error:
        return f"could not be read: {error}"
    fields: list[str] = []
    rows: list[Any] = []

    def walk(node: Any) -> None:
        if isinstance(node, dict):
            fields[:] = node.get("eventsFields") or fields
            rows.extend(node.get("events") or [])
            for value in node.values():
                walk(value)
        elif isinstance(node, list):
            for value in node:
                walk(value)

    walk(found)
    if "c_startdate" not in fields:
        return f"unknown answer: {str(found)[:300]}"
    at = fields.index("c_startdate")
    times = sorted({int(row[at]) for row in rows if isinstance(row, list) and name in row})
    return [datetime.fromtimestamp(each, BERLIN).strftime("%m-%d %H:%M") for each in times]


def test_measure_a_time_that_summer_time_skips(world: World) -> None:
    march = date(world.day.year, 3, 31)
    gap = march - timedelta(days=(march.weekday() + 1) % 7)  # the last Sunday
    first, last = gap - timedelta(days=2), gap + timedelta(days=2)
    # create_event refuses a series with such a time, so another client moves it there.
    created = world.create(
        start=f"{first}T04:30", end=f"{first}T05:00", repeat={"frequency": "daily", "times": 5}
    )
    name = name_of(created)
    _, text = world.alice.get(name)
    text = text.replace("T043000", "T023000").replace("T050000", "T030000")
    measured("skipped time: PUT of the series", world.alice.put(name, text))
    measured("skipped time: start and rule", lines_of(text, "DTSTART", "DTEND", "RRULE"))
    found = world.find(first, last)
    measured("skipped time: the add-on finds", [each["start"] for each in found])
    measured("skipped time: SOGo shows", sogo_shows(world, name, first, last))
    [skipped] = [each for each in found if each["start"].startswith(gap.isoformat())]
    occurrence = skipped["occurrence"]
    version = world.read(created["id"], occurrence)["version"]
    arguments = DeleteEvent(id=created["id"], version=version, scope="this", occurrence=occurrence)
    deleted = world.alice.use(delete_event, arguments)
    _, after = world.alice.get(name)
    written = lines_of(after, "EXDATE"), deleted["differs"]
    measured("skipped time: EXDATE as stored, differs", written)
    shown = sogo_shows(world, name, first, last)
    measured("skipped time: SOGo shows then", shown)
    assert isinstance(shown, list) and len(shown) == 4, shown
    assert not [each for each in shown if each.startswith(f"{gap:%m-%d}")], shown
    left = [each["start"] for each in world.find(first, last)]
    measured("skipped time: the add-on finds then", left)
    assert len(left) == 4, left

    # Both spellings, without delete_event: as in the rule, and an hour later
    for clock in ("023000", "033000"):
        lines = unfolded(text)
        rule = next(i for i, line in enumerate(lines) if "COUNT=" in line)
        lines.insert(rule + 1, f"EXDATE;TZID={ZONE}:{gap:%Y%m%d}T{clock}")
        status = world.alice.put(name, "\r\n".join([*lines, ""]))
        shown = sogo_shows(world, name, first, last)
        measured(f"skipped time: PUT with EXDATE {clock}, then SOGo shows", (status, shown))


# --- Who may read what

_ACL = '<?xml version="1.0" encoding="utf-8"?><{0} xmlns="urn:inverse:params:xml:ns:inverse-dav"'


def _summary(answer: tuple[int, bytes]) -> tuple[int, list[str]]:
    status, body = answer
    return status, lines_of(body.decode(errors="replace"), "SUMMARY") if status == 200 else []


def _privileges(user: User, *steps: str, owner: str | None = None) -> object:
    headers = _XML | {"Depth": "0"}
    status, body = user.request("PROPFIND", *steps, body=_RIGHTS, headers=headers, owner=owner)
    if status != 207:
        return status
    found = ElementTree.fromstring(body).iter("{DAV:}privilege")
    return sorted({child.tag.rpartition("}")[2] for each in found for child in each})


@pytest.mark.parametrize(
    "roles",
    [
        (),
        ("PublicViewer", "PrivateDAndTViewer"),
        ("PublicViewer", "PrivateViewer", "ConfidentialViewer"),
        ("ObjectCreator",),
        ("PublicModifier",),
    ],
    ids=["default", "read", "read-all", "create", "modify"],
)
def test_measure_what_bob_may_do_with_the_calendar_of_alice(
    roles: tuple[str, ...], world: World
) -> None:
    what = "+".join(roles) or "nothing shared"
    alice, bob = world.alice, world.bob
    for kind in ("PUBLIC", "PRIVATE"):
        uid = f"{world.token}-{kind.lower()}"
        event = plain(f"{world.token} {kind}", world.at(10), f"CLASS:{kind}")
        assert alice.put(f"{uid}.ics", ics(uid, event)) in (200, 201, 204)

    if roles:
        acl = _ACL.format("acl-query")
        drop = f'{acl}><delete-user user="{BOB}"/></acl-query>'
        books.later(lambda: alice.request("POST", "personal", body=drop, headers=_XML))
        given = "".join(f"<{role}/>" for role in roles)
        body = f'{acl}><set-roles user="{BOB}">{given}</set-roles></acl-query>'
        status, _ = alice.request("POST", "personal", body=body, headers=_XML)
        measured(f"{what}: setting the roles answers", status)

    measured(f"{what}: bob's privileges", _privileges(bob, "personal", owner=ALICE))
    for kind in ("public", "private"):
        answer = bob.request("GET", "personal", f"{world.token}-{kind}.ics", owner=ALICE)
        measured(f"{what}: bob reads the {kind} event", _summary(answer))
    if not roles:
        return

    leave = f"{_ACL.format('unsubscribe')}/>"
    books.later(lambda: bob.request("POST", "personal", body=leave, headers=_XML, owner=ALICE))
    status, _ = bob.request(
        "POST", "personal", body=f"{_ACL.format('subscribe')}/>", headers=_XML, owner=ALICE
    )
    measured(f"{what}: subscribing answers", status)
    grant = replace(WRITE, calendar_shared=True)
    for each in bob.use(list_calendars, NoArguments(), grant)["calendars"]:
        if each["kind"] == "own":
            continue
        shown = {key: each[key] for key in ("name", "writable", "reason")}
        measured(f"{what}: list_calendars", shown)
        measured(f"{what}: privileges there", _privileges(bob, each["name"]))
        for kind in ("public", "private"):
            identifier = ids.encode_event(ids.EventId(each["name"], f"{world.token}-{kind}.ics"))
            seen: object = "not readable"
            with suppress(errors.MailError):
                event_ = bob.use(get_event, GetEvent(id=identifier), grant)["event"]
                seen = event_["untrusted_summary"], event_["visibility"], event_["changeable"]
            measured(f"{what}: get_event of the {kind} event", seen)


def test_a_skipped_time_is_not_changed_alone(world: World) -> None:
    march = date(world.day.year, 3, 31)
    gap = march - timedelta(days=(march.weekday() + 1) % 7)  # the last Sunday
    first, last = gap - timedelta(days=2), gap + timedelta(days=2)
    created = world.create(
        start=f"{first}T04:30", end=f"{first}T05:00", repeat={"frequency": "daily", "times": 5}
    )
    name = name_of(created)
    _, text = world.alice.get(name)
    text = text.replace("T043000", "T023000").replace("T050000", "T030000")
    assert world.alice.put(name, text) in (201, 204)
    before = world.alice.get(name)
    [skipped] = [e for e in world.find(first, last) if e["start"].startswith(gap.isoformat())]
    occurrence = skipped["occurrence"]
    change = ChangeEvent(
        id=created["id"],
        version=world.read(created["id"], occurrence)["version"],
        scope="this",
        occurrence=occurrence,
        title=f"{world.token} changed",
    )
    # SOGo does not replace such a time by a changed one, so the add-on refuses.
    with pytest.raises(errors.UnsupportedEvent):
        world.alice.use(change_event, change)
    assert world.alice.get(name) == before
    shown = sogo_shows(world, name, first, last)
    assert isinstance(shown, list) and len(shown) == 5, shown
