"""Calendars with the add-on as installed, through the real gate and with the real SOGo.

tests/mailcow/stack.sh sogo on
MCPTEST_FORWARDING=1 uv run pytest -m deploy -s --tb=short tests/integration/test_calendar_deploy.py

Runs on the host, as root, like test_contacts_deploy.py, whose helpers it uses. All mailboxes are
its own, and nobody is invited: what SOGo mails is the subject of test_calendar.py.

The gate passes on a connection without reading it. So it can only open or close the way to nginx.
Which methods and paths are used, and what "read" forbids, is up to the add-on. The tests look at
nginx's log for what really came out of the gate.
"""

import json
import re
import secrets
import time
from collections.abc import Iterator
from datetime import date, datetime, timedelta
from typing import Any
from zoneinfo import ZoneInfo

import books
import pytest
import test_contacts_deploy as contacts
import test_deploy as deploy
from e2e import Account, Accounts
from kinds import ADDON, ADDRESS, GATE, IMAGE, WITH_GATE, Installed, inspect, wait_until
from test_calendar import _ACL, _XML, User
from test_contacts_deploy import (
    LOGS,
    PRIVATE,
    WORDS,
    browser_tokens,
    client_metadata_works,
    dav_settings,
    deployed,
    mailcow_conf,
    mcp_call,
    outcomes,
    own_card,
    postfix_is_ready,
    recreate,
    released_image,
    show,
    tool,
    tool_names,
    with_contacts,
)
from test_deploy import Browser, NginxLog, folders
from test_gate_deploy import OWN_PORTS, SCAN, python, reached

from mailcow_mcp.mail import ids

pytestmark = [
    pytest.mark.deploy,
    pytest.mark.skipif(not WITH_GATE, reason="this kind has no gate"),
]

files = deploy.files
installed = deploy.installed
accounts = contacts.accounts

READING = {"list_calendars", "find_events", "get_event", "find_free_time"}
WRITING = {"create_event", "change_event", "delete_event"}
ZONE = "Europe/Berlin"
# Early in June: no change of the clocks is near.
DAY = date(date.today().year + 1, 6, 1 + secrets.randbelow(20))


def at(hour: int, days: int = 0) -> datetime:
    day = DAY + timedelta(days=days)
    return datetime(day.year, day.month, day.day, hour, tzinfo=ZoneInfo(ZONE))


def times(hour: int, days: int = 0) -> dict[str, str]:
    """An hour, as create_event and change_event want it."""
    start, end = (at(each, days).strftime("%Y-%m-%dT%H:%M") for each in (hour, hour + 1))
    return {"start": start, "end": end, "time_zone": ZONE}


def new_title() -> str:
    title = f"mcptest{secrets.token_hex(6)}"
    WORDS.add(title)
    return title


def create(tokens: dict[str, Any], title: str, **more: Any) -> str:
    """Create an event at 10:00. Return its ID."""
    made = tool(tokens, "create_event", title=title, **times(10), **more)
    WORDS.add(made["id"])
    assert made["status"] == "created" and made["event"]["changeable"], made
    assert made["event"]["visibility"] == "private" and not made["event"]["has_participants"]
    return str(made["id"])


def find(tokens: dict[str, Any], title: str, **more: Any) -> list[dict[str, Any]]:
    days = {"from": DAY.isoformat(), "to": (DAY + timedelta(days=6)).isoformat()}
    found = tool(tokens, "find_events", query=title, **days, **more)
    assert not found["incomplete"] and not found["reached_limit"], found
    return list(found["events"])


def starts(events: list[dict[str, Any]]) -> list[datetime]:
    return [datetime.fromisoformat(each["start"]) for each in events]


def gaps(tokens: dict[str, Any], days: int) -> list[tuple[datetime, datetime]]:
    """The free time from 8 to 18 o'clock of one day."""
    day = (DAY + timedelta(days=days)).isoformat()
    given = {"from": day, "to": day, "minutes": 30, "time_zone": ZONE}
    free = tool(tokens, "find_free_time", **given)
    assert free["certain"], free
    return [
        (datetime.fromisoformat(each["start"]), datetime.fromisoformat(each["end"]))
        for each in free["gaps"]
    ]


def version(tokens: dict[str, Any], event_id: str) -> str:
    return str(tool(tokens, "get_event", id=event_id)["event"]["version"])


def refusal(tokens: dict[str, Any], account: Account, name: str, **arguments: Any) -> str:
    """Call a tool that must fail. Return the outcome in the add-on's log."""
    result = mcp_call(tokens, "tools/call", {"name": name, "arguments": arguments})["result"]
    assert result.get("isError"), result
    return outcomes(account.mailbox, name)[-1]


def new_log() -> NginxLog:
    """nginx's log from now on. What was asked before may still be on its way there."""
    time.sleep(1)
    return NginxLog()


def asked(log: NginxLog) -> list[tuple[str, str]]:
    """The method and path of every request that came out of the gate."""
    time.sleep(1)
    lines = log.of(ADDRESS)
    found = [re.search(r'"([A-Z]+) (\S+) HTTP/[0-9.]+"', line) for line in lines]
    assert all(found), lines
    return [(each[1], each[2]) for each in found if each]


def only_calendars(requests: list[tuple[str, str]], account: Account) -> set[str]:
    """Check that all are below the calendars of the mailbox, and that each change is of one
    event. Return the methods."""
    home = re.escape(f"/SOGo/dav/{account.mailbox}/Calendar/")
    step = r"(?!\.\.?/)[^/?#]+"
    for method, path in requests:
        form = rf"{home}{step}/{step}\.ics" if method in ("PUT", "DELETE") else rf"{home}.*"
        assert re.fullmatch(form, path) and "/.." not in path, (method, path)
        assert not re.search("%2[ef]", path, re.IGNORECASE), path
    return {method for method, _ in requests}


@pytest.fixture(scope="class")
def on(installed: Installed, accounts: Accounts) -> Iterator[Installed]:
    """The add-on with calendars allowed, and without contacts."""
    with deployed(installed, MCP_ALLOW_CALENDAR="write"):
        postfix_is_ready(accounts("ready"))
        yield installed


@pytest.mark.usefixtures("on")
class TestCalendar:
    def test_every_tool(self, accounts: Accounts) -> None:
        account = with_contacts(accounts("calendar"))
        _, tokens, page = browser_tokens(account, "calendar", "calendar_write")
        for box in ("calendar", "calendar_write", "calendar_shared"):
            assert f'value="{box}"' in page
        assert 'value="calendar_invite"' not in page and 'value="contacts"' not in page
        assert tool_names(tokens) >= READING | WRITING
        log = new_log()

        [personal] = tool(tokens, "list_calendars")["calendars"]
        assert (personal["name"], personal["kind"]) == ("personal", "own")
        assert personal["writable"], personal

        title, place = new_title(), new_title()
        repeat = {"frequency": "daily", "times": 3}
        event_id = create(tokens, title, location=place, repeat=repeat)
        found = find(tokens, title)
        assert starts(found) == [at(10), at(10, 1), at(10, 2)]
        assert {each["id"] for each in found} == {event_id}
        _, second, third = (each["occurrence"] for each in found)
        assert gaps(tokens, 1) == [(at(8, 1), at(10, 1)), (at(11, 1), at(18, 1))]

        one = {"id": event_id, "scope": "this"}
        event = tool(tokens, "get_event", id=event_id, occurrence=second)["event"]
        assert starts([event]) == [at(10, 1)] and event["untrusted_location"] == place
        changed_title = new_title()
        change = {"occurrence": second, "version": event["version"], "title": changed_title}
        changed = tool(tokens, "change_event", **one, **change, **times(14, 1))
        assert changed["status"] == "changed", changed
        show("one time of a series changed, through the gate", differs=changed["differs"])
        assert starts(find(tokens, title)) == [at(10), at(10, 2)]
        assert starts(find(tokens, changed_title)) == [at(14, 1)]
        assert gaps(tokens, 1) == [(at(8, 1), at(14, 1)), (at(15, 1), at(18, 1))]

        last = {"occurrence": third, "version": version(tokens, event_id)}
        assert tool(tokens, "delete_event", **one, **last)["status"] == "deleted"
        assert starts(find(tokens, title)) == [at(10)]
        assert starts(find(tokens, changed_title)) == [at(14, 1)]

        whole = {"id": event_id, "scope": "all", "version": version(tokens, event_id)}
        assert tool(tokens, "delete_event", **whole)["status"] == "deleted"
        assert find(tokens, title) == find(tokens, changed_title) == []
        assert refusal(tokens, account, "get_event", id=event_id) == "not_found"

        for name in WRITING:
            assert set(outcomes(account.mailbox, name)) == {"ok"}
        methods = only_calendars(asked(log), account)
        assert methods == {"PROPFIND", "REPORT", "GET", "PUT", "DELETE"}

    def test_nothing_outside_the_calendars(self, accounts: Accounts) -> None:
        """Names that lead elsewhere in SOGo. The add-on refuses them, as the gate cannot."""
        account = with_contacts(accounts("calpaths"))
        rights = ("calendar", "calendar_write", "calendar_shared")
        _, tokens, _ = browser_tokens(account, *rights)
        log = new_log()
        assert tool(tokens, "list_calendars")["calendars"]  # so there is something in the log

        def forged(calendar: str, name: str) -> str:
            """An ID with a right checksum. encode_event() would refuse some of these names."""
            return ids.to_text(ids._EVENT + f"{calendar}\0{name}".encode())

        for calendar, name in (
            ("../Contacts/personal", "x.ics"),
            ("..", "Contacts"),
            ("personal", "../../Contacts/personal/x.vcf"),
            ("Contacts", "x.ics"),  # a possible name, but no calendar of the user
        ):
            wanted = {"id": forged(calendar, name)}
            allowed = {"invalid_input", "not_found"}
            assert refusal(tokens, account, "get_event", **wanted) in allowed
            wanted["version"] = '"x"'
            assert refusal(tokens, account, "delete_event", **wanted) in allowed
            assert refusal(tokens, account, "change_event", title="x", **wanted) in allowed
        for calendar in ("../Contacts/personal", "Contacts", "personal/../../Contacts/personal"):
            elsewhere = {"title": "x", "calendar": calendar, **times(10)}
            assert refusal(tokens, account, "create_event", **elsewhere) == "not_found"
        # An unusual name of an event is looked for in the calendar, never put into a path
        assert only_calendars(asked(log), account) == {"PROPFIND", "REPORT"}

    def test_calendar_of_somebody_else(self, accounts: Accounts) -> None:
        """Shared and subscribed to in SOGo. Without the critical right, nothing is written."""
        owner, guest = (with_contacts(accounts(name)) for name in ("calowner", "calguest"))
        WORDS.add(owner.mailbox)  # the owner never signs in
        own = User(dav_settings(), owner.mailbox, owner.password)
        other = User(dav_settings(), guest.mailbox, guest.password)
        assert own.entries() == {}  # SOGo makes the calendar when it is first asked for
        acl = _ACL.format("acl-query")
        roles = "<ObjectCreator/><ObjectEraser/><PublicModifier/><PrivateModifier/>"
        share = f'{acl}><set-roles user="{guest.mailbox}">{roles}</set-roles></acl-query>'
        unshare = f'{acl}><delete-user user="{guest.mailbox}"/></acl-query>'
        subscribe, leave = (f"{_ACL.format(each)}/>" for each in ("subscribe", "unsubscribe"))

        def post(user: User, body: str) -> int:
            """To the owner's calendar."""
            path = {"headers": _XML, "owner": owner.mailbox}
            return user.request("POST", "personal", body=body, **path)[0]

        try:
            books.later(lambda: post(own, unshare))
            assert post(own, share) < 300
            books.later(lambda: post(other, leave))
            assert post(other, subscribe) < 300

            _, without, _ = browser_tokens(guest, "calendar", "calendar_write")
            rights = ("calendar", "calendar_write", "calendar_shared")
            _, tokens, _ = browser_tokens(guest, *rights)

            def shared(of: dict[str, Any]) -> dict[str, Any]:
                calendars = tool(of, "list_calendars")["calendars"]
                [found] = [each for each in calendars if each["kind"] == "shared"]
                return dict(found)

            name = shared(tokens)["name"]
            WORDS.add(name)
            assert shared(tokens)["writable"] and not shared(without)["writable"]
            title = new_title()
            new = {"title": title, "calendar": name, **times(10)}
            assert refusal(without, guest, "create_event", **new) == "foreign_calendar"
            assert own.entries() == {}

            log = new_log()
            event_id = create(tokens, title, calendar=name)
            [stored] = own.entries()
            status, text = own.get(stored)
            assert status == 200 and title in text
            assert "ATTENDEE" not in text and "ORGANIZER" not in text
            [found] = find(tokens, title, calendar=name)
            assert (found["id"], found["calendar_kind"]) == (event_id, "shared")

            wanted = {"id": event_id, "version": version(tokens, event_id)}
            changed_title = new_title()
            change = wanted | {"title": changed_title}
            assert refusal(without, guest, "change_event", **change) == "foreign_calendar"
            assert refusal(without, guest, "delete_event", **wanted) == "foreign_calendar"
            assert tool(tokens, "change_event", **change)["status"] == "changed"
            assert changed_title in own.get(stored)[1]
            wanted["version"] = version(tokens, event_id)
            assert tool(tokens, "delete_event", **wanted)["status"] == "deleted"
            assert own.entries() == {}
            # Under the guest's own path, also for the calendar of the owner
            assert {"PUT", "DELETE"} <= only_calendars(asked(log), guest)
        finally:
            books.restore()

    def test_setting_lowered(self, accounts: Accounts, installed: Installed) -> None:
        """The same connection with "write", then "read", then "no". The last in this class, as
        it creates the containers anew."""
        account = with_contacts(accounts("callevels"))
        _, tokens, _ = browser_tokens(account, "calendar", "calendar_write")
        title = new_title()
        event_id = create(tokens, title)
        change = {"id": event_id, "version": version(tokens, event_id)}
        writes = {
            "create_event": {"title": title, **times(12)},
            "change_event": change | {"title": "x"},
            "delete_event": change,
        }

        def check_gate(level: str, ports: list[int]) -> None:
            """What the gate itself does: port 443, only to nginx, and nothing else more."""
            assert f"MCP_ALLOW_CALENDAR={level}" in inspect(GATE)["Config"]["Env"]
            opened = python("exec", "-i", ADDON, code=SCAN, given="mailcow-mcp-gate")
            show(f"open ports of the gate with calendars {level}", ports=opened)
            assert opened == ports
            assert reached("exec", "-i", ADDON) == set()  # neither SOGo nor nginx directly

        def check_refused(names: set[str]) -> None:
            """Nothing of it even leaves the gate."""
            log = new_log()
            for name in sorted(names):
                given = writes.get(name, {})
                assert refusal(tokens, account, name, **given) == "permission_denied"
            assert asked(log) == []

        check_gate("write", sorted([*OWN_PORTS, 443]))
        try:
            with mailcow_conf(MCP_ALLOW_CALENDAR="read"):
                recreate(installed)
                names = tool_names(tokens)
                assert names >= READING and not names & WRITING
                check_refused(WRITING)
                [found] = find(tokens, title)
                assert found["id"] == event_id and starts([found]) == [at(10)]
                assert version(tokens, event_id) == change["version"]
                # A forged tick gives no more than reading
                _, new, page = browser_tokens(account, "calendar", "calendar_write")
                assert 'value="calendar"' in page and 'value="calendar_write"' not in page
                scopes = new["scope"].split()
                assert "calendar:read" in scopes and "calendar:write" not in scopes
                check_gate("read", sorted([*OWN_PORTS, 443]))

            with mailcow_conf(MCP_ALLOW_CALENDAR="no"):
                recreate(installed)
                names = tool_names(tokens)
                assert "list_folders" in names and not names & (READING | WRITING)
                assert "INBOX" in folders(tokens)  # the same sign-in
                check_refused({"list_calendars", *WRITING})
                forged = Browser()
                forged.open()
                assert 'value="calendar"' not in forged.send("GET", forged.page).text
                reply = forged.submit(
                    account.password, mailbox=account.mailbox, permission=["calendar"]
                )
                assert reply.status == 400
                check_gate("no", OWN_PORTS)
        finally:
            recreate(installed)  # mailcow.conf is as before


def test_gate_0_5_0_with_the_new_addon(installed: Installed, accounts: Accounts) -> None:
    """That gate opens the way to nginx for contacts only, and does not know the setting for
    calendars. So these work if contacts are on, too. Otherwise they answer "temporary", until
    the gate is new as well. Mail always works."""
    old = released_image("0.5.0")
    account = with_contacts(accounts("calgate"))
    recipient = accounts("calgate-to")

    def versions(gate: str) -> None:
        assert inspect(GATE)["Config"]["Image"] == gate
        assert inspect(ADDON)["Config"]["Image"] == IMAGE

    def ports() -> list[int]:
        return list(python("exec", "-i", ADDON, code=SCAN, given="mailcow-mcp-gate"))

    def mail_works(tokens: dict[str, Any]) -> None:
        assert "INBOX" in folders(tokens)
        subject = f"e2e-{secrets.token_hex(6)}"
        tool(tokens, "send_message", to=[recipient.mailbox], subject=subject, text="old gate")
        wait_until(lambda: recipient.count(subject) == 1, 60)

    def sign_in_fails(*boxes: str) -> str:
        """Return the reason in the add-on's log."""
        page = Browser()
        page.open()
        reply = page.submit(account.password, mailbox=account.mailbox, permission=list(boxes))
        assert 'http-equiv="refresh"' not in reply.text
        [failed] = [
            each for each in deploy.events("signin_failed") if each.get("ip") == page.address
        ]
        return str(failed["reason"])

    query = own_card(account)
    title = new_title()
    installed.gate_image = old
    try:
        with deployed(installed, MCP_ALLOW_CONTACTS="true", MCP_ALLOW_CALENDAR="write"):
            versions(old)
            assert ports() == sorted([*OWN_PORTS, 443])
            postfix_is_ready(account)
            rights = ("organise", "send", "contacts", "calendar", "calendar_write")
            _, tokens, _ = browser_tokens(account, *rights)
            mail_works(tokens)
            [hit] = tool(tokens, "find_contacts", query=query)["contacts"]
            WORDS.add(hit["id"])
            assert tool(tokens, "list_calendars")["calendars"]
            event_id = create(tokens, title)
            assert [each["id"] for each in find(tokens, title)] == [event_id]
            client_metadata_works()
            show("gate 0.5.0, new add-on, contacts on", mail="works", calendars="work")

            with mailcow_conf(MCP_ALLOW_CONTACTS="false"):
                recreate(installed)
                versions(old)
                assert ports() == OWN_PORTS
                names = tool_names(tokens)
                assert names >= READING | WRITING and "find_contacts" not in names
                days = {"from": DAY.isoformat(), "to": DAY.isoformat()}
                assert refusal(tokens, account, "list_calendars") == "temporary"
                assert refusal(tokens, account, "find_events", **days) == "temporary"
                new = {"title": title, **times(12)}
                assert refusal(tokens, account, "create_event", **new) == "temporary"
                assert sign_in_fails("calendar") == "temporary"
                mail_works(tokens)
                _, without, _ = browser_tokens(account, "organise", "send")
                assert "INBOX" in folders(without)
                show("gate 0.5.0, new add-on, contacts off", mail="works", calendars="temporary")

                installed.gate_image = None
                recreate(installed)
                versions(IMAGE)
                # The same connection. What was refused has changed nothing.
                [event] = find(tokens, title)
                assert event["id"] == event_id and starts([event]) == [at(10)]
                wanted = {"id": event_id, "version": version(tokens, event_id)}
                assert tool(tokens, "delete_event", **wanted)["status"] == "deleted"
    finally:
        installed.gate_image = None


def test_logs_have_nothing_private() -> None:
    """Of all containers of the add-on and the gate above."""
    text = "\n".join(LOGS)
    folded = text.casefold()
    calls = [json.loads(line) for line in LOGS if '"event":"tool_call"' in line]
    assert {each["tool"] for each in calls} >= READING | WRITING  # so there is something to find
    found = sorted(word for word in WORDS if word.casefold() in folded)
    show("searched the logs", lines=len(LOGS), words=len(WORDS), private=len(PRIVATE.found))
    assert not found, f"{len(found)} words are in the logs"
    leaks = PRIVATE.leaks(text)
    assert not leaks, (len(leaks), sorted({kind for kind, _ in leaks}), leaks[0][1])
