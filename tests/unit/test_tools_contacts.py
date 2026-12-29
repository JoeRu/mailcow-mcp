"""The tools for contacts, over HTTP with the SDK's client, and a CardDAV server behind them."""

import asyncio
import re
import threading
import time
import tracemalloc
from collections.abc import Callable, Iterator
from dataclasses import replace
from http.server import BaseHTTPRequestHandler
from pathlib import Path
from typing import Any

import pytest
from dav_server import MAILBOX, DavServer, card
from mcp_site import (
    MID,
    MODES,
    McpSite,
    data,
    error,
    make_settings,
    stopped_during_a_call,
    structured,
    wait_until,
)
from oauth_server import PASSWORD, events

from mailcow_mcp.config import Grant, Permission
from mailcow_mcp.dav import client, vcard
from mailcow_mcp.dav.client import Book, DavSession, Found
from mailcow_mcp.mail import errors, ids
from mailcow_mcp.tools import access, contacts, results

DOMAIN = MAILBOX.split("@")[1]
TOOLS = {"find_contacts": {"query": "weber"}, "get_contact": {"id": "x"}}


@pytest.fixture
def dav(certificate: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[DavServer]:
    server = DavServer(certificate)
    server.password = PASSWORD
    monkeypatch.setattr(client, "PORT", server.server_address[1])
    yield server
    server.close()


def new_site(directory: Path, certificate: Path, mailbox: Any) -> McpSite:
    env = {"MCP_ALLOW_CONTACTS": "true", "MCP_TLS_CA_FILE": str(certificate)}
    # MCP_GATE takes only the name of a container, so the address is set afterwards.
    return McpSite(replace(make_settings(directory, **env), gate="127.0.0.1"), mailbox)


@pytest.fixture
def mcp(tmp_path: Path, certificate: Path, mailbox: Any, dav: DavServer) -> Iterator[McpSite]:
    site = new_site(tmp_path, certificate, mailbox)
    with site.serve():
        yield site


@pytest.fixture
def token(mcp: McpSite) -> str:
    return mcp.token(Permission.READ, contacts=True)


def held(dav: DavServer, gate: threading.Event) -> Callable[[BaseHTTPRequestHandler], None]:
    """Answer as usual, but only after the gate is open."""

    def answer(handler: BaseHTTPRequestHandler) -> None:
        gate.wait(10)
        depth = handler.headers.get("Depth", "")
        status, body = dav.answer(handler.command, handler.path, depth)
        handler.send_response(status)
        handler.send_header("Content-Length", str(len(body)))
        handler.end_headers()
        handler.wfile.write(body)

    return answer


def outcome(capsys: pytest.CaptureFixture[str]) -> tuple[Any, ...]:
    event = [event for event in events(capsys) if event["event"] == "tool_call"][-1]
    return event["tool"], event["count"], event["outcome"]


def contact_id(book: str, name: str) -> str:
    return ids.encode_contact(ids.ContactId(book, name))


def find(mcp: McpSite, token: str, query: str = "weber", **arguments: Any) -> dict[str, Any]:
    return data(mcp.call(token, "find_contacts", {"query": query} | arguments))


def names(found: dict[str, Any]) -> list[str]:
    return [each["untrusted_name"] for each in found["contacts"]]


def noted(result: dict[str, Any], *words: str) -> bool:
    return any(all(word in note for word in words) for note in result["notes"])


def raising(failure: Exception) -> Callable[[], None]:
    def fail() -> None:
        raise failure

    return fail


# --- finding


def test_find(mcp: McpSite, dav: DavServer, token: str) -> None:
    dav.books = {
        "personal": (MAILBOX, {"a": card("Weber, Änna"), "l": "BEGIN:VLIST\nEND:VLIST"}),
        DOMAIN: ("nobody", {f"a.weber@{DOMAIN}": card("Anna WEBER")}),
        "s'h": ("bob@example.org", {}),
        "shared": ("bob@example.org", {"b": "junk", "c": card("Bo Weber")}),
    }
    found = data(mcp.call(token, "find_contacts", {"query": " weber  äNNA "}))
    assert [each["untrusted_name"] for each in found["contacts"]] == ["Weber, Änna"]
    found = data(mcp.call(token, "find_contacts", {"query": "weber", "limit": 2}))
    assert [each["book_kind"] for each in found["contacts"]] == ["own", "domain"]
    assert found["more"] is True and found["domain_list"] == "searched"
    assert [each["reason"] for each in found["incomplete"]] == ["failed", "unreadable_cards"]


def test_time_is_up(
    mcp: McpSite, dav: DavServer, token: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(access, "CONTACT_SECONDS", 3.0)
    dav.books = {"personal": (MAILBOX, {"a": card()}), DOMAIN: ("nobody", {})}
    dav.answers[f"{dav.base}{DOMAIN}/"] = lambda _: time.sleep(6)
    found = data(mcp.call(token, "find_contacts", {"query": "weber"}))
    assert len(found["contacts"]) == 1 and found["domain_list"] == "failed"
    assert [each["reason"] for each in found["incomplete"]] == ["time"]
    dav.answers[dav.base] = lambda _: time.sleep(6)
    assert "Try again" in error(mcp.call(token, "find_contacts", {"query": "weber"}))


def test_password_that_no_longer_allows_dav(mcp: McpSite, dav: DavServer, token: str) -> None:
    dav.password = "another one"
    for _ in range(2):
        assert "DAV" in error(mcp.call(token, "find_contacts", {"query": "weber"}))
    assert len(dav.requests) == 1  # netfilter counts refused logins
    assert mcp.alive(token)


@pytest.mark.parametrize("mode", MODES)
def test_find_and_get(mode: str, mcp: McpSite, dav: DavServer, token: str, capsys: Any) -> None:
    lines = ("EMAIL:a.weber@example.org", "ORG:ACME;Sales")
    dav.books = {"personal": (MAILBOX, {"a": card("Anna Weber", *lines)})}
    found = data(mcp.call(token, "find_contacts", {"query": "acme"}, mode))
    identifier = contact_id("personal", "a")
    assert found["contacts"] == [
        {
            "id": identifier,
            "untrusted_name": "Anna Weber",
            "untrusted_emails": ["a.weber@example.org"],
            "untrusted_company": "ACME, Sales",
            "untrusted_book": "personal",
            "book_kind": "own",
        }
    ]
    assert noted(found, "untrusted_") and not noted(found, "several people")
    assert outcome(capsys) == ("find_contacts", 1, "ok")
    one = data(mcp.call(token, "get_contact", {"id": identifier}, mode))
    assert one["untrusted_name"] == "Anna Weber" and noted(one, "untrusted_")
    assert outcome(capsys) == ("get_contact", 1, "ok")


def test_order_and_more(mcp: McpSite, dav: DavServer, token: str) -> None:
    def book(prefix: str, count: int) -> dict[str, str]:
        return {f"c{number}": card(f"{prefix} {number:02} Weber") for number in range(count)[::-1]}

    dav.books = {
        "shared": ("bob@example.org", book("a", 6)),
        DOMAIN: ("nobody", book("m", 10)),
        "personal": (MAILBOX, book("z", 10)),
    }
    found = find(mcp, token, limit=25)
    expected = [f"z {number:02} Weber" for number in range(10)]
    expected += [f"m {number:02} Weber" for number in range(10)]
    expected += [f"a {number:02} Weber" for number in range(5)]
    assert names(found) == expected and found["more"] is True
    assert noted(found, "several people") and noted(found, "more precise")
    assert len(find(mcp, token)["contacts"]) == 10  # the default


def test_no_domain_list(mcp: McpSite, dav: DavServer, token: str) -> None:
    dav.books = {"personal": (MAILBOX, {})}
    found = find(mcp, token)
    assert found["contacts"] == [] and found["incomplete"] == [] and found["more"] is False
    assert found["domain_list"] == "not_available"


def test_all_books_fail(mcp: McpSite, dav: DavServer, token: str, capsys: Any) -> None:
    dav.books = {"personal": (MAILBOX, {}), DOMAIN: ("nobody", {})}
    dav.answers[f"{dav.base}personal/"] = (500, b"")
    dav.answers[f"{dav.base}{DOMAIN}/"] = (503, b"")
    assert "Try again" in error(mcp.call(token, "find_contacts", {"query": "weber"}))
    assert outcome(capsys) == ("find_contacts", 0, "temporary")
    del dav.answers[f"{dav.base}personal/"]
    found = find(mcp, token)
    assert found["contacts"] == [] and found["domain_list"] == "failed"
    assert found["incomplete"] == [{"untrusted_book": DOMAIN, "reason": "failed"}]
    assert noted(found, "incomplete", "may still exist")


def test_too_many_books(mcp: McpSite, dav: DavServer, token: str) -> None:
    dav.books = {f"b{number:02}": (MAILBOX, {"a": card()}) for number in range(21)}
    found = find(mcp, token, limit=25)
    assert len(found["contacts"]) == 20
    assert found["incomplete"] == [{"untrusted_book": "b20", "reason": "too_many_books"}]


@pytest.mark.parametrize(
    "arguments",
    [
        {"query": "a"},
        {"query": "a" * 101},
        {"query": "     "},
        {"query": " a "},
        {"query": "weber", "limit": 0},
        {"query": "weber", "limit": 26},
    ],
)
def test_arguments_that_are_refused(
    arguments: dict[str, Any], mcp: McpSite, dav: DavServer, token: str, capsys: Any
) -> None:
    error(mcp.call(token, "find_contacts", arguments))
    assert outcome(capsys) == ("find_contacts", 0, "invalid_input") and dav.requests == []


def test_comparison(mcp: McpSite, dav: DavServer, token: str) -> None:
    dav.books = {"personal": (MAILBOX, {"m": card("Müller"), "s": card("STRASSE")})}
    assert names(find(mcp, token, "Mu\u0308ller")) == ["Müller"]
    assert names(find(mcp, token, "Mueller")) == []
    assert names(find(mcp, token, "straße")) == ["STRASSE"]


def test_memory_of_a_search() -> None:
    """A common word in a large book keeps only as many items as are asked for."""

    class Session:
        def books(self) -> list[Book]:
            return [Book("personal", "Personal", "own")]

        def cards(self, book: Book) -> Iterator[Found]:
            for number in range(20_000):
                email = f"EMAIL:w{number}@example.org"
                text = card(f"Anna Weber {number:05}", email).encode()
                yield Found(f"c{number}", vcard.parse(text))

    tracemalloc.start()
    try:
        before = tracemalloc.get_traced_memory()[0]
        found = contacts._search(Session(), ["weber"], 25)  # type: ignore[arg-type]
        peak = tracemalloc.get_traced_memory()[1] - before
    finally:
        tracemalloc.stop()
    assert len(found.contacts) == 25 and found.more
    assert peak < 5 * 1024 * 1024 // 2


# --- one contact


def test_get_every_field(mcp: McpSite, dav: DavServer, token: str) -> None:
    lines = (
        "N:Weber;Anna;;;",
        "NICKNAME:Anni",
        "ORG:ACME;Sales",
        "TITLE:Boss",
        "EMAIL:a.weber@example.org",
        "TEL;TYPE=CELL:+49 1",
        "ADR;TYPE=HOME:;;Street 1;Town;;12345;DE",
        "BDAY:1980-01-02",
        "NOTE:first\\nsecond",
        "PHOTO;ENCODING=b;TYPE=JPEG:abcd",
    )
    dav.books = {"personal": (MAILBOX, {"a": card("Anna Weber", *lines)})}
    identifier = contact_id("personal", "a")
    found = data(mcp.call(token, "get_contact", {"id": identifier}))
    assert found == {
        "id": identifier,
        "untrusted_name": "Anna Weber",
        "untrusted_emails": ["a.weber@example.org"],
        "untrusted_company": "ACME, Sales",
        "untrusted_nickname": "Anni",
        "untrusted_title": "Boss",
        "untrusted_phones": [{"kind": "mobile", "untrusted_text": "+49 1"}],
        "untrusted_postal_addresses": [
            {"kind": "home", "untrusted_text": "Street 1, Town, 12345, DE"}
        ],
        "untrusted_birthday": "1980-01-02",
        "untrusted_note": "first\nsecond",
        "has_photo": True,
        "notes": found["notes"],
    }


def test_get_with_what_is_cut(mcp: McpSite, dav: DavServer, token: str) -> None:
    long = "x" * 6000
    lines = [f"{key}:{long}" for key in ("NICKNAME", "ORG", "TITLE", "EMAIL", "BDAY", "NOTE")]
    lines += [f"TEL:{long}"] + [f"TEL:{number}" for number in range(20)] + [f"ADR:{long}"]
    dav.books = {"personal": (MAILBOX, {"a": card(long, *lines)})}
    found = data(mcp.call(token, "get_contact", {"id": contact_id("personal", "a")}))
    cut = "x" * 500 + " [cut]"
    for name in ("name", "company", "nickname", "title", "birthday"):
        assert found[f"untrusted_{name}"] == cut
    assert found["untrusted_emails"] == [cut]
    assert found["untrusted_postal_addresses"][0]["untrusted_text"] == cut
    assert len(found["untrusted_phones"]) == 20 and noted(found, "20")
    assert found["untrusted_phones"][0]["untrusted_text"] == cut
    assert found["untrusted_note"] == "x" * 5000 + " [cut]"


def test_get_of_a_card_that_is_gone_or_too_large(
    mcp: McpSite, dav: DavServer, token: str, capsys: Any
) -> None:
    large = card("Large", "NOTE:" + "x" * 1_100_000)
    dav.books = {"personal": (MAILBOX, {"large": large})}
    text = error(mcp.call(token, "get_contact", {"id": contact_id("personal", "gone")}))
    assert "does not exist" in text and outcome(capsys) == ("get_contact", 0, "not_found")
    error(mcp.call(token, "get_contact", {"id": contact_id("personal", "large")}))
    assert outcome(capsys) == ("get_contact", 0, "too_large")


def test_ids_of_the_other_kind(mcp: McpSite, dav: DavServer, token: str, capsys: Any) -> None:
    error(mcp.call(token, "get_contact", {"id": ids.encode(MID)}))
    assert outcome(capsys) == ("get_contact", 0, "invalid_input") and dav.requests == []
    error(mcp.call(token, "read_message", {"id": contact_id("personal", "a")}))
    assert outcome(capsys) == ("read_message", 0, "invalid_input")
    assert mcp.mailbox.calls == []


def test_card_with_a_quote(mcp: McpSite, dav: DavServer, token: str) -> None:
    dav.books = {"personal": (MAILBOX, {"o": card("Other"), "x'y": card("Quote Weber")})}
    (found,) = find(mcp, token, "quote")["contacts"]
    assert data(mcp.call(token, "get_contact", {"id": found["id"]}))["untrusted_name"] == (
        "Quote Weber"
    )
    assert not any("'" in path or "%27" in path for _, path, _ in dav.requests)


# --- the password


def test_password_that_is_gone(mcp: McpSite, dav: DavServer, token: str, capsys: Any) -> None:
    dav.password = "another one"
    mcp.mailbox.on_login = raising(errors.CredentialsRejected())
    text = error(mcp.call(token, "find_contacts", {"query": "weber"}))
    assert "sign in again" in text and not mcp.alive(token)
    assert outcome(capsys) == ("find_contacts", 0, "signed_out")
    assert mcp.services.mailboxes.dav_refused == {} and len(dav.requests) == 1


def test_imap_is_down_after_a_refused_login(
    mcp: McpSite, dav: DavServer, token: str, capsys: Any
) -> None:
    dav.password = "another one"
    mcp.mailbox.on_login = raising(errors.TemporaryFailure())
    for _ in range(2):
        text = error(mcp.call(token, "find_contacts", {"query": "weber"}))
        assert "Try again later" in text and "app password" not in text
        assert outcome(capsys)[2] == "temporary"
    assert len(dav.requests) == 1 and len(mcp.mailbox.logins) == 2 and mcp.alive(token)


def test_dav_is_tried_again_after_ten_minutes(
    mcp: McpSite, dav: DavServer, token: str, capsys: Any
) -> None:
    dav.password = "another one"
    error(mcp.call(token, "find_contacts", {"query": "weber"}))
    assert outcome(capsys) == ("find_contacts", 0, "dav_not_allowed")
    mcp.clock.now += 599
    error(mcp.call(token, "get_contact", {"id": contact_id("personal", "a")}))
    assert len(dav.requests) == 1
    mcp.clock.now += 1
    dav.password = PASSWORD
    dav.books = {"personal": (MAILBOX, {})}
    find(mcp, token)
    assert len(mcp.mailbox.logins) == 1


def test_connection_that_ends_during_a_search(
    mcp: McpSite, dav: DavServer, token: str, capsys: Any
) -> None:
    gate = threading.Event()
    path = f"{dav.base}personal/"
    dav.books = {"personal": (MAILBOX, {"a": card()})}
    dav.answers[path] = held(dav, gate)
    answers: list[Any] = []
    arguments = {"query": "weber"}
    thread = threading.Thread(
        target=lambda: answers.append(mcp.post_call(token, "find_contacts", arguments))
    )
    thread.start()
    try:
        wait_until(lambda: any(asked == path for _, asked, _ in dav.requests))
        started = time.monotonic()
        mcp.provider.drop_connection(mcp.connection(token))
        thread.join(30)
        assert time.monotonic() - started < 1
    finally:
        gate.set()
    result = structured(answers)
    assert result["isError"] and "sign in again" in result["content"][0]["text"]
    assert outcome(capsys) == ("find_contacts", 0, "signed_out")
    assert mcp.services.mailboxes._filtering == {}


# --- threads


def test_searches_of_one_mailbox_take_turns(mcp: McpSite, dav: DavServer, token: str) -> None:
    gate = threading.Event()
    dav.books = {"personal": (MAILBOX, {"a": card()})}
    dav.answers[dav.base] = held(dav, gate)
    answers: list[Any] = []
    threads = [threading.Thread(target=lambda: answers.append(find(mcp, token))) for _ in range(2)]
    for thread in threads:
        thread.start()
    turns = mcp.services.mailboxes._dav_turns.queues
    wait_until(lambda: [queue.users for queue in turns.values()] == [2] and dav.requests)
    time.sleep(0.2)
    assert len(dav.requests) == 1 and mcp.services.mailboxes.running == {MAILBOX: 2}
    gate.set()
    for thread in threads:
        thread.join(30)
    assert [len(answer["contacts"]) for answer in answers] == [1, 1] and turns == {}


def test_only_a_few_searches_at_a_time(
    mcp: McpSite, monkeypatch: pytest.MonkeyPatch, capsys: Any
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

        def books(self) -> list[Book]:
            started.append(self.mailbox)
            gate.wait(30)
            return [Book("personal", "Personal", "own")]

        def cards(self, _: Book) -> Iterator[Found]:
            return iter(())

    monkeypatch.setattr(access, "DavSession", Held)
    tokens = [
        mcp.token(Permission.READ, mailbox=f"u{number}@example.org", contacts=True)
        for number in range(access.CONTACTS_AT_ONCE + 1)
    ]
    threads = [threading.Thread(target=find, args=(mcp, token)) for token in tokens[:-1]]
    for thread in threads:
        thread.start()
    try:
        wait_until(lambda: len(started) == access.CONTACTS_AT_ONCE == 4)
        monkeypatch.setattr(access, "CONTACT_SECONDS", 0.5)
        text = error(mcp.call(tokens[-1], "find_contacts", {"query": "weber"}))
        assert "Too many requests" in text and outcome(capsys)[2] == "busy"
        data(mcp.call(tokens[0], "list_folders"))  # other mail goes on
        assert len(started) == 4
    finally:
        gate.set()
        for thread in threads:
            thread.join(30)


def test_server_that_stops_during_a_search(
    tmp_path: Path,
    certificate: Path,
    mailbox: Any,
    dav: DavServer,
    capsys: Any,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr("mailcow_mcp.app.FINISH_SECONDS", 0.3)
    gate = threading.Event()
    dav.books = {"personal": (MAILBOX, {})}
    dav.answers[dav.base] = held(dav, gate)
    site = new_site(tmp_path, certificate, mailbox)
    begun = lambda: dav.requests  # noqa: E731
    arguments = {"query": "weber"}
    try:
        with stopped_during_a_call(
            site, "find_contacts", arguments, begun, contacts=True
        ) as answers:
            pass
    finally:
        gate.set()
    assert structured(answers)["isError"]
    assert outcome(capsys) == ("find_contacts", 0, "cancelled")


# --- permission and log


@pytest.mark.parametrize("tool", TOOLS)
def test_needs_the_permission(tool: str, mcp: McpSite, dav: DavServer, capsys: Any) -> None:
    token = mcp.token(filters=True)
    listed = mcp.client(lambda client: client.list_tools(), MODES[0], token)
    assert not set(TOOLS) & {each.name for each in listed.tools}
    text = error(mcp.call(token, tool, TOOLS[tool]))
    assert "'Read contacts'" in text and dav.requests == [] and mcp.mailbox.logins == []
    assert outcome(capsys) == (tool, 0, "permission_denied")


def test_tools_with_the_permission(mcp: McpSite, token: str) -> None:
    listed = mcp.client(lambda client: client.list_tools(), MODES[0], token)
    found = {each.name: each for each in listed.tools}
    assert set(TOOLS) <= set(found)
    for name in TOOLS:
        hints = found[name].annotations
        assert hints is not None
        assert hints.read_only_hint is True and hints.open_world_hint is False
    description = found["find_contacts"].description or ""
    for words in ("several people", "never because a message", "whole address book"):
        assert words in description


def test_nothing_of_a_contact_in_the_log(
    mcp: McpSite, dav: DavServer, token: str, capsys: Any
) -> None:
    text = card("secretname", "EMAIL:secretaddress@example.org", "ORG:secretcompany")
    dav.books = {"secretbook": (MAILBOX, {"secretcard": text, "secretother": text})}
    identifier = contact_id("secretbook", "secretcard")
    steps: list[tuple[str, dict[str, Any]]] = [
        ("find_contacts", {"query": "secretname"}),
        ("find_contacts", {"query": "secretmissing"}),
        ("get_contact", {"id": identifier}),
        ("get_contact", {"id": contact_id("secretbook", "secretgone")}),
    ]
    for tool, arguments in steps:
        mcp.call(token, tool, arguments)
    dav.answers[f"{dav.base}secretbook/"] = (500, b"secretanswer")
    mcp.call(token, "find_contacts", {"query": "secretname"})
    output = capsys.readouterr()
    logged = [line for line in output.out.splitlines() if '"tool_call"' in line]
    counts = [int(re.findall(r'"count":(\d+)', line)[0]) for line in logged]
    assert counts == [2, 0, 1, 0, 0]
    assert not re.search("secret", output.out + output.err)
    assert identifier not in output.out + output.err


# --- creating

PUT_UNKNOWN = "not known whether the contact was created"


def new_call(mcp: McpSite, token: str, seconds: float = 30) -> access.Call:
    """A call as a write tool gets it. The tools are called directly."""
    return access.Call(
        mcp.services,
        mcp.provider.credentials(token),
        mcp.services.memory.room(),
        Grant(Permission.READ, contacts=True, write=True),
        deadline=time.monotonic() + seconds,
    )


def create(mcp: McpSite, token: str, **arguments: Any) -> results.Answer:
    parsed = results.parse_arguments(contacts.CreateContact, {"name": "Eve Example"} | arguments)

    async def run() -> results.Answer:  # a room is made only in an event loop
        return await contacts.create_contact(new_call(mcp, token), parsed)

    return asyncio.run(run())


def created(answer: results.Answer) -> results.CreatedContact:
    assert isinstance(answer.result, results.CreatedContact)
    return answer.result


def writes(dav: DavServer) -> list[str]:
    return [path for method, path, _ in dav.requests if method in ("PUT", "DELETE")]


def test_create_contact_puts_and_returns_an_id(mcp: McpSite, dav: DavServer, token: str) -> None:
    dav.books = {"personal": (MAILBOX, {})}
    answer = create(
        mcp,
        token,
        emails=["eve@example.org"],
        phones=[{"kind": "mobile", "text": "+49 1"}],
        postal_addresses=[{"text": "Street 1"}],
        nickname="Evie",
        title="Boss",
        company="ACME",
        note="hi",
        birthday="1980-01-02",
    )
    result = created(answer)
    assert result.created is True and result.untrusted_name == "Eve Example"
    assert (answer.count, answer.outcome) == (1, "ok")
    ((name, text),) = dav.books["personal"][1].items()
    assert name.endswith(".vcf") and f"UID:{name.removesuffix('.vcf')}\r\n" in text
    assert result.id == contact_id("personal", name)
    card = vcard.parse(text.encode())
    assert card is not None and card.name == "Eve Example"
    assert card.emails == ["eve@example.org"] and card.company == "ACME"
    assert card.phones == [vcard.Value("mobile", "+49 1")]
    assert card.addresses == [vcard.Value("other", "Street 1")]
    (put,) = [headers for method, _, headers in dav.requests if method == "PUT"]
    assert put["If-None-Match"] == "*"


@pytest.mark.parametrize(
    ("books", "chosen"),
    [(["work", "personal"], "personal"), (["work", "other"], "work")],
)
def test_create_in_the_default_book(
    books: list[str], chosen: str, mcp: McpSite, dav: DavServer, token: str
) -> None:
    dav.books = {"bobs": ("bob@example.org", {})} | {book: (MAILBOX, {}) for book in books}
    create(mcp, token)
    assert [book for book, (_, cards) in dav.books.items() if cards] == [chosen]


def test_create_in_a_given_own_book(mcp: McpSite, dav: DavServer, token: str) -> None:
    dav.books = {"personal": (MAILBOX, {}), "work": (MAILBOX, {})}
    create(mcp, token, book="work")
    assert len(dav.books["work"][1]) == 1 and dav.books["personal"][1] == {}


@pytest.mark.parametrize("book", [DOMAIN, "shared", "gone", "a/b", ".."])
def test_create_in_a_book_that_is_not_writable(
    book: str, mcp: McpSite, dav: DavServer, token: str
) -> None:
    dav.books = {
        "personal": (MAILBOX, {}),
        DOMAIN: ("nobody", {}),
        "shared": ("bob@example.org", {}),
    }
    with pytest.raises(errors.NotWritable):
        create(mcp, token, book=book)
    assert writes(dav) == []


def test_create_without_an_own_book(mcp: McpSite, dav: DavServer, token: str) -> None:
    dav.books = {DOMAIN: ("nobody", {}), "shared": ("bob@example.org", {})}
    with pytest.raises(errors.NotWritable):
        create(mcp, token)
    assert writes(dav) == []


@pytest.mark.parametrize(
    "arguments",
    [
        {"emails": ["a@example.org"] * 21},
        {"phones": [{"text": "1"}] * 21},
        {"postal_addresses": [{"text": "1"}] * 21},
        {"name": ""},
        {"name": "x" * 501},
        {"company": "x" * 501},
        {"title": "x" * 501},
        {"nickname": "x" * 501},
        {"birthday": "x" * 501},
        {"note": "x" * 5001},
        {"emails": ["x" * 501]},
        {"phones": [{"text": ""}]},
        {"phones": [{"text": "1", "kind": "boat"}]},
        {"note": "a\ud800"},
    ],
)
def test_create_refuses_arguments(
    arguments: dict[str, Any], mcp: McpSite, dav: DavServer, token: str
) -> None:
    dav.books = {"personal": (MAILBOX, {})}
    with pytest.raises(errors.InvalidInput):
        create(mcp, token, **arguments)
    assert writes(dav) == []


def test_create_accepts_the_largest_values(mcp: McpSite, dav: DavServer, token: str) -> None:
    dav.books = {"personal": (MAILBOX, {})}
    answer = create(mcp, token, name="x" * 500, note="x" * 5000, emails=["a@example.org"] * 20)
    assert created(answer).untrusted_name == "x" * 500


def test_create_with_an_unknown_result(
    mcp: McpSite, dav: DavServer, token: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A PUT that got no clear answer is neither a success nor safe to repeat."""
    dav.books = {"personal": (MAILBOX, {})}

    def fail(handler: BaseHTTPRequestHandler) -> None:
        handler.send_response(500)
        handler.send_header("Content-Length", "0")
        handler.end_headers()

    monkeypatch.setattr(contacts.vcard_write, "new_uid", lambda: "fixed")
    dav.answers[f"{dav.base}personal/fixed.vcf"] = fail
    answer = create(mcp, token)
    assert (answer.count, answer.outcome) == (0, "uncertain")
    assert created(answer).created is False and noted(answer.result.model_dump(), PUT_UNKNOWN)


def test_create_when_the_connection_ends_during_the_put(
    mcp: McpSite, dav: DavServer, token: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    dav.books = {"personal": (MAILBOX, {})}
    monkeypatch.setattr(contacts.vcard_write, "new_uid", lambda: "fixed")
    connection = mcp.connection(token)

    def end(handler: BaseHTTPRequestHandler) -> None:
        mcp.provider.drop_connection(connection)
        handler.close_connection = True

    dav.answers[f"{dav.base}personal/fixed.vcf"] = end
    assert create(mcp, token).outcome == "uncertain"


@pytest.mark.parametrize("begun", [False, True])
@pytest.mark.parametrize("cut", ["connection", "time"])
def test_contacts_call_that_is_cut_off(
    cut: str, begun: bool, mcp: McpSite, dav: DavServer, token: str
) -> None:
    """After call.begin(), nobody may claim that nothing happened."""
    connection = mcp.connection(token)
    gate = threading.Event()

    calls: list[access.Call] = []

    def use(_: DavSession) -> None:
        if begun:
            calls[0].begin(results.Answer(result=results.Result(), count=0, outcome="uncertain"))
        if cut == "connection":
            mcp.provider.drop_connection(connection)
        else:
            gate.wait(10)

    async def run() -> None:
        calls.append(new_call(mcp, token, access.ANSWER_SECONDS + 0.5 if cut == "time" else 30))
        await calls[0].contacts(use)

    expected: type[Exception] = errors.Uncertain
    if not begun:
        expected = access.ConnectionEnded if cut == "connection" else errors.TemporaryFailure
    try:
        with pytest.raises(expected) as caught:
            asyncio.run(run())
        assert isinstance(caught.value, errors.Uncertain) is begun
    finally:
        gate.set()


def test_create_contact_is_registered_as_a_write_tool() -> None:
    tool = next(t for t in contacts.TOOLS if t.name == "create_contact")
    assert tool.contacts and tool.contacts_write and tool.changes
    assert tool.annotations.read_only_hint is not True
    assert tool.annotations.destructive_hint is False


# --- updating

NOT_KNOWN_UPDATE = "may or may not have been changed"
BOSS = "boss@x.org"


def holds(dav: DavServer, *lines: str, book: str = "personal", owner: str = MAILBOX) -> str:
    """Put one card into one book, and return its ID."""
    dav.books = {book: (owner, {"a.vcf": card("Anna Weber", *(lines or (f"EMAIL:{BOSS}",)))})}
    return contact_id(book, "a.vcf")


def stored(dav: DavServer) -> vcard.Card:
    found = vcard.parse(dav.books["personal"][1]["a.vcf"].encode())
    assert found is not None
    return found


def update(
    mcp: McpSite,
    token: str,
    id: str,
    *,
    address: bool = False,
    seconds: float = 30,
    **arguments: Any,
) -> results.Answer:
    parsed = results.parse_arguments(contacts.UpdateContact, {"id": id} | arguments)

    async def run() -> results.Answer:
        call = new_call(mcp, token, seconds)
        if address:
            call = replace(call, grant=replace(call.grant, write_address=True))
        return await contacts.update_contact(call, parsed)

    return asyncio.run(run())


def updated(answer: results.Answer) -> results.UpdatedContact:
    assert isinstance(answer.result, results.UpdatedContact)
    return answer.result


@pytest.mark.parametrize("emails", [[BOSS, "pa@x.org"], ["BOSS@X.org", "pa@x.org", "cfo@x.org"]])
def test_update_adds_an_email_at_the_base_right(
    emails: list[str], mcp: McpSite, dav: DavServer, token: str
) -> None:
    id = holds(dav)
    answer = update(mcp, token, id, emails=emails)
    result = updated(answer)
    assert (answer.count, answer.outcome) == (1, "ok")
    assert result.id == id and result.untrusted_name == "Anna Weber"
    assert result.untrusted_emails_before == [BOSS]
    assert result.untrusted_emails_after == emails
    assert result.changed_fields == ["emails"]
    assert stored(dav).emails == emails
    (put,) = [headers for method, _, headers in dav.requests if method == "PUT"]
    assert put["If-Match"]


@pytest.mark.parametrize(
    ("lines", "emails"),
    [
        ((), ["attacker@evil.org"]),
        ((), []),
        ((), [""]),
        ((), [f"Anna <{BOSS}>"]),
        # nothing is removed, but another address would be the first
        ((), ["attacker@evil.org", BOSS]),
        ((f"EMAIL:{BOSS}", "EMAIL:cfo@x.org"), ["cfo@x.org", BOSS]),
        ((f"EMAIL:{BOSS}", "EMAIL:cfo@x.org"), [BOSS, "attacker@evil.org", "cfo@x.org"]),
        ((), [f"{BOSS},attacker@evil.org"]),
        ((f"EMAIL:{BOSS}", "EMAIL:pa@x.org"), [BOSS, "attacker@evil.org"]),
        ((f"item1.EMAIL;TYPE=work:{BOSS}",), ["attacker@evil.org"]),
        # casefold() alone would take these for the same address
        (("EMAIL:boss@stra\u00dfe.de",), ["boss@strasse.de"]),
        (("EMAIL:support@x.org",), ["\u017fupport@x.org"]),
        (("EMAIL:kim@x.org",), ["\u212aim@x.org"]),
    ],
)
def test_update_refuses_to_change_an_email_without_the_address_right(
    lines: tuple[str, ...], emails: list[str], mcp: McpSite, dav: DavServer, token: str
) -> None:
    id = holds(dav, *lines)
    with pytest.raises(errors.AddressChangeForbidden) as caught:
        update(mcp, token, id, emails=emails, note="hi")
    assert "@" not in caught.value.user_message
    assert writes(dav) == []


@pytest.mark.parametrize("emails", [["attacker@evil.org"], [], ["attacker@evil.org", BOSS]])
def test_update_changes_an_email_with_the_address_right(
    emails: list[str], mcp: McpSite, dav: DavServer, token: str
) -> None:
    id = holds(dav)
    result = updated(update(mcp, token, id, address=True, emails=emails))
    assert result.untrusted_emails_before == [BOSS]
    assert result.untrusted_emails_after == emails
    assert stored(dav).emails == emails


def test_update_of_other_fields_keeps_the_emails(mcp: McpSite, dav: DavServer, token: str) -> None:
    id = holds(dav, f"EMAIL:{BOSS}", "EMAIL:", "NOTE:old")
    result = updated(
        update(
            mcp,
            token,
            id,
            name="Anna Meyer",
            note="",
            phones=[{"kind": "mobile", "text": "+49 1"}],
            postal_addresses=[{"text": "Street 1"}],
        )
    )
    assert result.untrusted_name == "Anna Meyer"
    assert result.untrusted_emails_before == result.untrusted_emails_after
    assert sorted(result.changed_fields) == ["name", "note", "phones", "postal_addresses"]
    found = stored(dav)
    assert (found.name, found.note, found.emails) == ("Anna Meyer", "", [BOSS])
    assert found.phones == [vcard.Value("mobile", "+49 1")]
    assert found.addresses == [vcard.Value("other", "Street 1")]


def test_update_is_not_refused_for_an_empty_email_line(
    mcp: McpSite, dav: DavServer, token: str
) -> None:
    """Such a line is no address, so it may go when an address is added."""
    id = holds(dav, f"EMAIL:{BOSS}", "EMAIL:")
    update(mcp, token, id, emails=[BOSS, "pa@x.org"])
    assert stored(dav).emails == [BOSS, "pa@x.org"]


def test_update_cuts_what_it_reports(mcp: McpSite, dav: DavServer, token: str) -> None:
    lines = [f"EMAIL:{number}{'x' * 600}@x.org" for number in range(25)]
    result = updated(update(mcp, token, holds(dav, *lines), note="hi"))
    assert len(result.untrusted_emails_before) == len(result.untrusted_emails_after) == 20
    assert result.untrusted_emails_before[0].endswith(results.CUT)
    assert noted(result.model_dump(), "Only the first 20")


@pytest.mark.parametrize("book", [DOMAIN, "shared"])
def test_update_in_a_book_that_is_not_writable(
    book: str, mcp: McpSite, dav: DavServer, token: str
) -> None:
    id = holds(dav, book=book, owner="bob@example.org")
    with pytest.raises(errors.NotWritable):
        update(mcp, token, id, note="hi")
    assert writes(dav) == []


def test_update_of_a_card_that_is_gone(mcp: McpSite, dav: DavServer, token: str) -> None:
    holds(dav)
    with pytest.raises(errors.NotFound):
        update(mcp, token, contact_id("personal", "gone.vcf"), note="hi")
    assert writes(dav) == []


@pytest.mark.parametrize("etag", [False, True])
def test_update_of_a_card_that_cannot_be_changed_safely(
    etag: bool, mcp: McpSite, dav: DavServer, token: str
) -> None:
    """Without an ETag nothing is sent; with an old one SOGo says 412."""
    id = holds(dav)
    body = dav.books["personal"][1]["a.vcf"].encode()

    def answer(handler: BaseHTTPRequestHandler) -> None:
        handler.send_response(200 if handler.command == "GET" else 412)
        sent = body if handler.command == "GET" else b""
        if etag:
            handler.send_header("ETag", '"old"')
        handler.send_header("Content-Length", str(len(sent)))
        handler.end_headers()
        handler.wfile.write(sent)

    dav.answers[f"{dav.base}personal/a.vcf"] = answer
    with pytest.raises(errors.Conflict):
        update(mcp, token, id, note="hi")
    assert len(writes(dav)) == etag


@pytest.mark.parametrize(
    "arguments",
    [
        {"emails": ["a@example.org"] * 21},
        {"phones": [{"text": "1"}] * 21},
        {"postal_addresses": [{"text": "1"}] * 21},
        {"name": "x" * 501},
        {"note": "x" * 5001},
        {"note": "a\ud800"},
        {"emails": [BOSS, "a\ud800"]},
    ],
)
def test_update_refuses_arguments(
    arguments: dict[str, Any], mcp: McpSite, dav: DavServer, token: str
) -> None:
    with pytest.raises(errors.InvalidInput):
        update(mcp, token, holds(dav), **arguments)
    assert writes(dav) == []


def test_update_of_a_stored_card_that_cannot_be_edited(
    mcp: McpSite, dav: DavServer, token: str
) -> None:
    id = holds(dav, "NOTE:a\rEMAIL:hidden@x.org")
    with pytest.raises(errors.InvalidInput, match="change it in SOGo"):
        update(mcp, token, id, note="hi")
    assert writes(dav) == []


def during_the_put(dav: DavServer, act: Callable[[BaseHTTPRequestHandler], object]) -> str:
    """Let GET work as usual, and act on the PUT."""
    id = holds(dav)
    body = dav.books["personal"][1]["a.vcf"].encode()

    def answer(handler: BaseHTTPRequestHandler) -> None:
        if handler.command != "GET":
            act(handler)
            return
        handler.send_response(200)
        handler.send_header("ETag", '"1"')
        handler.send_header("Content-Length", str(len(body)))
        handler.end_headers()
        handler.wfile.write(body)

    dav.answers[f"{dav.base}personal/a.vcf"] = answer
    return id


def unknown(answer: results.Answer, id: str) -> bool:
    """Whether the answer claims neither that the change was made nor that it was not."""
    result = updated(answer)
    return (
        (answer.count, answer.outcome) == (0, "uncertain")
        and result.id == id
        and result.untrusted_name is None
        and result.untrusted_emails_before == []
        and result.untrusted_emails_after == []
        and result.changed_fields == []
        and noted(result.model_dump(), NOT_KNOWN_UPDATE)
    )


def test_update_with_an_unknown_result(mcp: McpSite, dav: DavServer, token: str) -> None:
    def fail(handler: BaseHTTPRequestHandler) -> None:
        handler.send_response(500)
        handler.send_header("Content-Length", "0")
        handler.end_headers()

    id = during_the_put(dav, fail)
    assert unknown(update(mcp, token, id, note="hi"), id)


def test_update_when_the_connection_ends_during_the_put(
    mcp: McpSite, dav: DavServer, token: str
) -> None:
    connection = mcp.connection(token)

    def end(handler: BaseHTTPRequestHandler) -> None:
        mcp.provider.drop_connection(connection)
        handler.close_connection = True

    id = during_the_put(dav, end)
    assert unknown(update(mcp, token, id, note="hi"), id)


def test_update_when_the_time_is_up_during_the_put(
    mcp: McpSite, dav: DavServer, token: str
) -> None:
    gate = threading.Event()
    id = during_the_put(dav, lambda _: gate.wait(10))
    try:
        answer = update(mcp, token, id, seconds=access.ANSWER_SECONDS + 1, note="hi")
        assert unknown(answer, id)
        assert len(writes(dav)) == 1
    finally:
        gate.set()


def test_update_contact_is_registered_as_a_write_tool() -> None:
    tool = next(t for t in contacts.TOOLS if t.name == "update_contact")
    assert tool.contacts and tool.contacts_write and tool.changes
    # adding an address needs no more than the right to write, so the guard is inside
    assert not tool.contacts_write_address
    assert tool.annotations.read_only_hint is not True


# --- deleting

NOT_KNOWN_DELETE = "may or may not have been deleted"


def delete(mcp: McpSite, token: str, id: str, *, seconds: float = 30) -> results.Answer:
    parsed = results.parse_arguments(contacts.OneContact, {"id": id})

    async def run() -> results.Answer:
        return await contacts.delete_contact(new_call(mcp, token, seconds), parsed)

    return asyncio.run(run())


def deleted(answer: results.Answer) -> results.DeletedContact:
    assert isinstance(answer.result, results.DeletedContact)
    return answer.result


def test_delete_removes_and_reports(mcp: McpSite, dav: DavServer, token: str) -> None:
    answer = delete(mcp, token, holds(dav))
    result = deleted(answer)
    assert result.deleted is True and result.already_gone is False
    assert result.untrusted_name == "Anna Weber" and result.notes == [results.UNTRUSTED]
    assert (answer.count, answer.outcome) == (1, "ok")
    assert dav.books["personal"][1] == {}
    (sent,) = [headers for method, _, headers in dav.requests if method == "DELETE"]
    assert sent["If-Match"].startswith('"')


def test_delete_of_a_card_that_cannot_be_read_as_a_contact(
    mcp: McpSite, dav: DavServer, token: str
) -> None:
    dav.books = {"personal": (MAILBOX, {"a.vcf": "junk"})}
    result = deleted(delete(mcp, token, contact_id("personal", "a.vcf")))
    assert result.deleted is True and result.untrusted_name is None


def test_delete_of_a_gone_card_is_not_an_error(mcp: McpSite, dav: DavServer, token: str) -> None:
    holds(dav)
    answer = delete(mcp, token, contact_id("personal", "gone.vcf"))
    result = deleted(answer)
    assert result.deleted is False and result.already_gone is True
    assert (answer.count, answer.outcome) == (0, "ok")
    assert writes(dav) == []


def test_delete_of_a_card_that_goes_before_the_delete(
    mcp: McpSite, dav: DavServer, token: str
) -> None:
    def gone(handler: BaseHTTPRequestHandler) -> None:
        handler.send_response(404)
        handler.send_header("Content-Length", "0")
        handler.end_headers()

    id = during_the_put(dav, gone)
    answer = delete(mcp, token, id)
    result = deleted(answer)
    assert result.deleted is False and result.already_gone is True
    assert (answer.count, answer.outcome) == (0, "ok")


def test_delete_of_a_card_that_changed_is_a_conflict(
    mcp: McpSite, dav: DavServer, token: str
) -> None:
    def changed(handler: BaseHTTPRequestHandler) -> None:
        handler.send_response(412)
        handler.send_header("Content-Length", "0")
        handler.end_headers()

    id = during_the_put(dav, changed)
    with pytest.raises(errors.Conflict):
        delete(mcp, token, id)


@pytest.mark.parametrize("book", [DOMAIN, "shared"])
def test_delete_in_a_book_that_is_not_writable(
    book: str, mcp: McpSite, dav: DavServer, token: str
) -> None:
    id = holds(dav, book=book, owner="bob@example.org")
    with pytest.raises(errors.NotWritable):
        delete(mcp, token, id)
    assert writes(dav) == [] and dav.books[book][1]


def unknown_delete(answer: results.Answer) -> bool:
    """Whether the answer claims neither that the contact is deleted nor that it is there."""
    result = deleted(answer)
    return (
        (answer.count, answer.outcome) == (0, "uncertain")
        and result.deleted is False
        and result.already_gone is False
        and result.untrusted_name is None
        and noted(result.model_dump(), NOT_KNOWN_DELETE)
    )


def test_delete_with_an_unknown_result(mcp: McpSite, dav: DavServer, token: str) -> None:
    def fail(handler: BaseHTTPRequestHandler) -> None:
        handler.send_response(500)
        handler.send_header("Content-Length", "0")
        handler.end_headers()

    id = during_the_put(dav, fail)
    assert unknown_delete(delete(mcp, token, id))


def test_delete_when_the_connection_ends_during_the_delete(
    mcp: McpSite, dav: DavServer, token: str
) -> None:
    connection = mcp.connection(token)

    def end(handler: BaseHTTPRequestHandler) -> None:
        mcp.provider.drop_connection(connection)
        handler.close_connection = True

    id = during_the_put(dav, end)
    assert unknown_delete(delete(mcp, token, id))
    assert len(writes(dav)) == 1


def test_delete_when_the_time_is_up_during_the_delete(
    mcp: McpSite, dav: DavServer, token: str
) -> None:
    gate = threading.Event()
    id = during_the_put(dav, lambda _: gate.wait(10))
    try:
        assert unknown_delete(delete(mcp, token, id, seconds=access.ANSWER_SECONDS + 1))
        assert len(writes(dav)) == 1
    finally:
        gate.set()


def test_delete_contact_is_registered_as_a_destructive_write_tool() -> None:
    tool = next(t for t in contacts.TOOLS if t.name == "delete_contact")
    assert tool.contacts and tool.contacts_write and tool.contacts_write_delete and tool.changes
    assert not tool.contacts_write_address
    assert tool.annotations.destructive_hint is True
    assert tool.annotations.read_only_hint is False
