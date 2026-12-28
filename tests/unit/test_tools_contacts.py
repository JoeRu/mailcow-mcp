"""The tools for contacts, over HTTP with the SDK's client, and a CardDAV server behind them."""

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

from mailcow_mcp.config import Permission
from mailcow_mcp.dav import client, vcard
from mailcow_mcp.dav.client import Book, Found
from mailcow_mcp.mail import errors, ids
from mailcow_mcp.tools import access, contacts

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
