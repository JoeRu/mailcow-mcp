"""Organising many mails with the real add-on and the test mailcow (mail organisation spec 9).
Start with tests/integration/run.sh. Run once with stack.sh fts on and once with fts off.

The tests for the labels need SOGo (stack.sh sogo on).
"""

import asyncio
import secrets
import tempfile
import threading
import time
from collections.abc import Callable, Iterator
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import books
import pytest
from helpers import ALICE, BOB, MakeFolder, append, simple, wait_for
from mcp_site import data, error, running
from mcp_types import CallToolResult
from test_server import Server

from mailcow_mcp.config import Settings
from mailcow_mcp.mail import compose, ids, smtp
from mailcow_mcp.mail.compose import Outgoing
from mailcow_mcp.mail.imap import _LABEL_KEYWORDS, BLOCK, ImapSession, ItemResult, SearchQuery

pytestmark = [pytest.mark.mailcow, pytest.mark.usefixtures("postfix_after_reload")]

type Tool = Callable[[str, dict[str, Any]], CallToolResult]
type State = dict[str, frozenset[bytes]]


@contextmanager
def addon(mailbox: str, password: str, *levels: str) -> Iterator[Tool]:
    """A new add-on, signed in with these rights. So each test has its own hourly quota."""
    with tempfile.TemporaryDirectory() as directory, ThreadPoolExecutor(2) as readers:
        server = Server(Path(directory))
        with running(server.env) as process:
            assert process.stdout and process.stderr
            # The server waits if a pipe is full.
            readers.submit(process.stdout.read)
            readers.submit(process.stderr.read)
            try:
                token = server.sign_in(mailbox, password, *levels)
                yield lambda name, arguments: server.call(token, name, arguments)
            finally:
                process.kill()


def token() -> str:
    return f"mcptest{secrets.token_hex(4)}"


def seed(session: ImapSession, folder: str, word: str, count: int = 1000, few: int = 200) -> None:
    """Put count messages into a folder, the first of them called "few". Every tenth is read."""
    now = datetime.now(UTC)
    messages = []
    for i in range(count):
        kind = "few" if i < few else "many"
        raw = simple(
            f"{word} {kind} {i}",
            f"{word} {word}{kind}",
            Message_ID=f"<{word}-{i}@example.org>",
        )
        flags = [rb"\Seen"] if i % 10 == 0 else []
        messages.append({"msg": raw, "flags": flags, "date": now - timedelta(seconds=i)})
    for start in range(0, count, 500):
        session._imap.start(120)
        session._client.multiappend(folder, messages[start : start + 500])


def message_id(row: dict[bytes, Any]) -> str:
    """The Message-ID of a fetched row, by which the tests tell the messages apart."""
    header = row[b"BODY[HEADER.FIELDS (MESSAGE-ID)]"]
    assert b":" in header, "a message was seeded without a Message-ID"
    return str(header.split(b":", 1)[1].strip().decode())


def state(session: ImapSession, folder: str, word: str) -> State:
    """Return flags by Message-ID of the messages with the word in the subject."""
    session._imap.start(120)
    session._client.select_folder(folder, readonly=True)
    found = session._client.search(["SUBJECT", word])
    result: State = {}
    if found:
        session._imap.start(120)
        header = "BODY.PEEK[HEADER.FIELDS (MESSAGE-ID)]"
        for row in session._client.fetch(found, ["FLAGS", header]).values():
            mid = message_id(row)
            assert mid not in result, "a message is there twice"
            result[mid] = frozenset(row[b"FLAGS"]) - {rb"\Recent"}
    return result


def purge(session: ImapSession, folder: str, word: str) -> None:
    session._imap.start(120)
    session._client.select_folder(folder)
    if found := session._client.search(["SUBJECT", word]):
        session._client.add_flags(found, [rb"\Deleted"], silent=True)
        session._client.uid_expunge(found)


def select(tool: Tool, filters: dict[str, Any], expected: int) -> str:
    selected = data(tool("select_messages", filters))
    assert selected["count"] == expected
    return str(selected["name"])


def timed(tool: Tool, name: str, arguments: dict[str, Any]) -> dict[str, Any]:
    started = time.monotonic()
    result = data(tool(name, arguments))
    print(f"\n[measured] {name} of {arguments['expected']}: {time.monotonic() - started:.2f} s")
    return result


def numbers(result: dict[str, Any]) -> tuple[int, int, int]:
    return result["changed"], result["not_changed"], result["unknown"]


def filters_for(how: str, folder: str, word: str, count: int) -> dict[str, Any]:
    """Select count messages of seed(), by header or with a search of the text."""
    if how == "headers":
        return {"folder": folder, "subject": word if count == 1000 else f"{word} few"}
    since = (datetime.now(UTC).date() - timedelta(days=2)).isoformat()
    return {"folder": folder, "body": word if count == 1000 else f"{word}few", "since": since}


# --- Many messages at once


@pytest.mark.parametrize("how", ["headers", "text"])
@pytest.mark.parametrize("count", [200, 1000])
def test_move_and_undo(
    count: int,
    how: str,
    session: ImapSession,
    make_folder: MakeFolder,
    credentials: dict[str, str],
) -> None:
    word = token()
    source, target = make_folder(f"{word}-from"), make_folder(f"{word}-to")
    seed(session, source, word)
    before = state(session, source, word)
    with addon(ALICE, credentials["ALICE_NARROW"], "organise") as tool:
        name = select(tool, filters_for(how, source, word, count), count)
        move = {"selection": name, "source": source, "expected": count, "folder": target}
        moved = timed(tool, "move_messages", move)
        assert numbers(moved) == (count, 0, 0) and moved["undo_count"] == count
        there = state(session, target, word)
        left = state(session, source, word)
        assert len(there) == count and not there.keys() & left.keys()
        assert there | left == before  # the flags, too
        again = data(tool("move_messages", move))  # nothing is done twice
        assert numbers(again) == (0, count, 0) and state(session, target, word) == there
        back = {
            "selection": moved["undo"],
            "source": moved["untrusted_undo_folder"],
            "expected": count,
            "folder": source,
        }
        assert numbers(timed(tool, "move_messages", back)) == (count, 0, 0)
    assert state(session, source, word) == before and state(session, target, word) == {}


@pytest.mark.parametrize("how", ["headers", "text"])
@pytest.mark.parametrize("count", [200, 1000])
def test_mark_and_undo(
    count: int,
    how: str,
    session: ImapSession,
    folder: str,
    credentials: dict[str, str],
) -> None:
    word = token()
    seed(session, folder, word)
    before = state(session, folder, word)
    with addon(ALICE, credentials["ALICE_NARROW"], "organise") as tool:
        name = select(tool, filters_for(how, folder, word, count), count)
        mark = {"selection": name, "folder": folder, "expected": count, "read": True}
        marked = timed(tool, "set_flags", mark)
        assert numbers(marked) == (count, 0, 0)
        # Those that were read already are not in undo.
        assert marked["undo_count"] == count - count // 10
        after = state(session, folder, word)
        # The selected ones, and every tenth of the others, which was read before.
        assert sum(rb"\Seen" in flags for flags in after.values()) == count + (1000 - count) // 10
        back = {
            "selection": marked["undo"],
            "folder": marked["untrusted_undo_folder"],
            "expected": marked["undo_count"],
            "read": False,
        }
        assert numbers(timed(tool, "set_flags", back))[0] == marked["undo_count"]
    assert state(session, folder, word) == before


def test_junk(session: ImapSession, folder: str, credentials: dict[str, str]) -> None:
    word = token()
    seed(session, folder, word, count=101, few=100)
    before = state(session, folder, word)
    try:
        with addon(ALICE, credentials["ALICE_NARROW"], "organise") as tool:
            every = {"folder": folder, "subject": word}
            name = select(tool, every, 101)
            move = {"selection": name, "source": folder, "expected": 101, "folder": "Junk"}
            assert "too_many_for_junk" in error(tool("move_messages", move))
            assert state(session, folder, word) == before
            name = select(tool, every | {"subject": f"{word} few"}, 100)
            move = {"selection": name, "source": folder, "expected": 100, "folder": "Junk"}
            moved = timed(tool, "move_messages", move)
            assert numbers(moved) == (100, 0, 0) and len(state(session, "Junk", word)) == 100
            back = {"selection": moved["undo"], "source": "Junk", "expected": 100}
            back["folder"] = folder
            assert numbers(timed(tool, "move_messages", back)) == (100, 0, 0)
        assert state(session, folder, word).keys() == before.keys()
    finally:
        purge(session, "Junk", word)


def deliver(settings: Settings, password: str, word: str, numbers_: range) -> None:
    """Send mail from bob to alice, so that Dovecot delivers it while something else happens."""
    for number in numbers_:
        out = Outgoing(sender=BOB, to=(ALICE,), subject=f"{word} new {number}", text="new")
        message = compose.build(out, None, datetime.now(UTC), settings)
        asyncio.run(smtp.send(settings, BOB, password, message, [ALICE]))


def test_delivery_during_a_move(
    session: ImapSession,
    settings: Settings,
    make_folder: MakeFolder,
    credentials: dict[str, str],
) -> None:
    word, password = token(), credentials["BOB_NARROW"]
    target = make_folder(f"{word}-to")
    try:
        seed(session, "INBOX", word)
        seeded = state(session, "INBOX", word)
        with addon(ALICE, credentials["ALICE_NARROW"], "organise") as tool:
            name = select(tool, {"folder": "INBOX", "subject": word}, 1000)
            deliver(settings, password, word, range(5))  # after the selection was made
            thread = threading.Thread(target=deliver, args=(settings, password, word, range(5, 15)))
            thread.start()
            move = {"selection": name, "source": "INBOX", "expected": 1000, "folder": target}
            moved = timed(tool, "move_messages", move)
            thread.join()
        assert numbers(moved) == (1000, 0, 0) and moved["undo_count"] == 1000
        for _ in range(60):
            if len(state(session, "INBOX", word)) >= 15:
                break
            time.sleep(1)
        arrived = state(session, "INBOX", word)
        there = state(session, target, word)
        assert len(arrived) == 15 and not arrived.keys() & seeded.keys()
        assert there.keys() == seeded.keys()
    finally:
        purge(session, "INBOX", word)


def by_uid(session: ImapSession, folder: str) -> dict[int, str]:
    session._imap.start(120)
    session._client.select_folder(folder, readonly=True)
    header = "BODY.PEEK[HEADER.FIELDS (MESSAGE-ID)]"
    rows = session._client.fetch(session._client.search(["ALL"]), [header])
    return {uid: message_id(row) for uid, row in rows.items()}


@pytest.mark.parametrize("delay", [None, 0.01], ids=["between-blocks", "inside-a-block"])
def test_a_connection_that_breaks(
    delay: float | None,
    session: ImapSession,
    settings: Settings,
    password: str,
    make_folder: MakeFolder,
) -> None:
    """The connection ends after the first block, or shortly after it, during the second one.
    What is reported as done is in the target, what was not begun is in the source, and going on
    with that repeats nothing. In the add-on itself, rest and look_up build on this."""
    word = token()
    source, target = make_folder(f"{word}-from"), make_folder(f"{word}-to")
    seed(session, source, word)
    names = by_uid(session, source)
    first = ImapSession.login(settings, ALICE, password)
    mids = first.select(SearchQuery(folder=source, subject=word), limit=1000).mids

    def cut(results: list[ItemResult]) -> None:
        if len(results) != BLOCK:
            return
        if delay is None:
            first.interrupt()
        else:
            threading.Timer(delay, first.interrupt).start()

    results = first.move(mids, target, progress=cut)
    time.sleep(2)  # Dovecot finishes a move that has begun
    first.close()
    done = {names[r.id.uid] for r in results if r.success}
    untouched = [r.id for r in results if r.untouched]
    unknown = {names[r.id.uid] for r in results if r.success is None and not r.untouched}
    print(f"\n[measured] {len(done)} done, {len(untouched)} not begun, {len(unknown)} unknown")
    # A new login: on a test server, the connection of the fixture was broken by now.
    session = ImapSession.login(settings, ALICE, password)
    there, left = set(state(session, target, word)), set(state(session, source, word))
    assert not there & left and there | left == set(names.values())
    assert done <= there and {names[mid.uid] for mid in untouched} <= left
    assert there - done <= unknown
    if delay is None:
        assert len(done) == BLOCK and len(untouched) == 1000 - BLOCK
    if untouched:
        other = ImapSession.login(settings, ALICE, password)
        rest = other.move(untouched, target, progress=lambda _: None)
        other.close()
        assert all(r.success for r in rest)
        assert set(state(session, target, word)) == there | {names[m.uid] for m in untouched}


# --- Shared folders


def message_ids(tool: Tool, folder: str, word: str) -> list[str]:
    found = data(tool("search_messages", {"folder": folder, "subject": word}))["messages"]
    return [each["id"] for each in found]


def test_moving_into_a_shared_folder(
    session: ImapSession,
    bob: ImapSession,
    make_folder: MakeFolder,
    credentials: dict[str, str],
) -> None:
    word = token()
    shared, own = make_folder(f"{word}-shared"), f"{word}-own"
    session._imap.start(30)
    session._client.setacl(shared, BOB, "lrwstipekxa")
    name = f"Shared/{ALICE}/{shared}"
    bob._imap.start(60)
    bob._client.create_folder(own)
    try:
        seeded = [simple(f"{word} {i}", Message_ID=f"<{word}-{i}@example.org>") for i in range(3)]
        append(bob, own, *seeded)
        password = credentials["BOB_NARROW"]
        with addon(BOB, password, "organise") as tool:
            move = {"ids": message_ids(tool, own, word)[:2], "folder": name}
            assert "belongs to another person" in error(tool("move_messages", move))
            assert len(state(bob, own, word)) == 3 and state(session, shared, word) == {}
        with addon(BOB, password, "organise", "shared") as tool:
            selection = select(tool, {"folder": own, "subject": word}, 3)
            many = {"selection": selection, "source": own, "expected": 3, "folder": name}
            assert "only by ids" in error(tool("move_messages", many))
            move = {"ids": message_ids(tool, own, word)[:2], "folder": name}
            moved = data(tool("move_messages", move))
            assert [each["status"] for each in moved["results"]] == ["done", "done"]
            assert moved["untrusted_shared_folder"] == name
            assert any("Others may now be able to read" in note for note in moved["notes"])
            assert len(state(session, shared, word)) == 2 and len(state(bob, own, word)) == 1
    finally:
        bob._imap.start(60)
        if bob._imap.state == "SELECTED":
            bob._client.unselect_folder()
        bob._client.delete_folder(own)


def test_own_folder_that_others_read(
    session: ImapSession, make_folder: MakeFolder, credentials: dict[str, str]
) -> None:
    """Spec 4.1, gap 2: private mail moved into a folder of the user's own that others can read
    needs the shared right, too. The add-on does not ask who can read a folder yet: accepted
    for 0.6."""
    word = token()
    private, shared = make_folder(f"{word}-private"), make_folder(f"{word}-shared")
    session._imap.start(30)
    session._client.setacl(shared, BOB, "lr")
    append(session, private, simple(f"{word} private", Message_ID=f"<{word}@example.org>"))
    with addon(ALICE, credentials["ALICE_NARROW"], "organise") as tool:
        result = tool("move_messages", {"ids": message_ids(tool, private, word), "folder": shared})
    if not result.is_error and state(session, shared, word):
        pytest.xfail(
            "accepted 0.6 limitation: moving into one's own shared folder is not gated "
            "- spec 4.1 gap 2"
        )
    assert "shared" in error(result)
    assert len(state(session, private, word)) == 1


# --- Labels, as SOGo sees them


def values(found: object) -> Iterator[str]:
    """All texts anywhere in an answer of SOGo."""
    if isinstance(found, str):
        yield found
    elif isinstance(found, dict | list):
        for item in found.values() if isinstance(found, dict) else found:
            yield from values(item)


def sogo_labels(password: str) -> dict[str, list[str]]:
    """The names and colours of SOGo's labels by keyword."""
    defaults = books.webmail(ALICE, password, "Preferences/jsonDefaults")
    return dict(defaults["SOGoMailLabelsColors"])


@pytest.mark.sogo
def test_sogo_knows_the_same_keywords(credentials: dict[str, str]) -> None:
    theirs = sogo_labels(credentials["ALICE_DAV"])
    print(f"\n[measured] SOGo's labels: {theirs}")
    for name, keyword in _LABEL_KEYWORDS.items():
        assert theirs[keyword][0].lower() == name


@pytest.mark.sogo
def test_a_label_is_read_by_sogo(
    session: ImapSession, settings: Settings, credentials: dict[str, str]
) -> None:
    # Two tokens: wait_for looks only at the first word of a subject.
    word, plain, password = token(), token(), credentials["ALICE_DAV"]

    def seen_by_sogo(uid: int) -> set[str]:
        # The view of one message has no flags; the headers of the list have them.
        target = "Mail/0/folderINBOX/headers"
        headers = books.webmail_post(ALICE, password, target, {"uids": [uid]})
        print(f"\n[measured] the headers in SOGo: {headers}")
        return {value.lower() for value in values(headers)}

    try:
        append(session, "INBOX", simple(f"{word} label"))
        append(session, "INBOX", simple(f"{plain} label"))
        mid = wait_for(session, f"{word} label").id
        unlabelled = wait_for(session, f"{plain} label").id
        with addon(ALICE, credentials["ALICE_NARROW"], "organise") as tool:
            label = {"ids": [ids.encode(mid)], "add": list(_LABEL_KEYWORDS)}
            [done] = data(tool("set_labels", label))["results"]
            assert done["status"] == "done"
        keywords = {keyword.lower() for keyword in _LABEL_KEYWORDS.values()}
        assert keywords <= seen_by_sogo(mid.uid)
        assert not keywords & seen_by_sogo(unlabelled.uid)
    finally:
        purge(session, "INBOX", word)
        purge(session, "INBOX", plain)


@pytest.mark.sogo
def test_a_renamed_label_is_not_seen(
    session: ImapSession, folder: str, credentials: dict[str, str]
) -> None:
    password = credentials["ALICE_DAV"]
    theirs = sogo_labels(password)
    renamed = theirs | {"$label1": ["Urgent", theirs["$label1"][1]]}
    books.later(lambda: books.save_preferences(ALICE, password, {"SOGoMailLabelsColors": theirs}))
    try:
        books.save_preferences(ALICE, password, {"SOGoMailLabelsColors": renamed})
        assert sogo_labels(password)["$label1"][0] == "Urgent"
        word = token()
        append(session, folder, simple(f"{word} label"))
        with addon(ALICE, credentials["ALICE_NARROW"], "organise") as tool:
            [mid] = message_ids(tool, folder, word)
            data(tool("set_labels", {"ids": [mid], "add": ["important"]}))
            found = data(tool("search_messages", {"folder": folder, "subject": word}))
            assert found["messages"][0]["labels"] == ["important"]
            listed = data(tool("list_labels", {"folder": folder}))
            assert any("renamed" in note for note in listed["notes"])
            assert "Urgent" not in str(found) + str(listed)
    finally:
        books.restore()
