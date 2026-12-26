"""Sending, over HTTP with the SDK's client."""

import asyncio
import re
import threading
import time
from collections.abc import Callable, Iterator
from email import message_from_bytes, policy
from pathlib import Path
from typing import Any

import pytest
from mcp_site import (
    MID,
    MODES,
    McpSite,
    attachment,
    data,
    error,
    make_settings,
    message,
    stopped_during_a_call,
    structured,
    wait_until,
)
from oauth_server import MAILBOX, PASSWORD, events

from mailcow_mcp.mail import compose, errors, ids, smtp
from mailcow_mcp.mail.imap import AttachmentInfo, Original
from mailcow_mcp.mail.smtp import SendResult
from mailcow_mcp.memory import MIB, Room
from mailcow_mcp.tools import access, send

ID = ids.encode(MID)
NEW = {"to": ["bob@x.example"], "subject": "Hi", "text": "Grüße"}


class Smtp:
    def __init__(self) -> None:
        self.sent: list[tuple[str, str, bytes, tuple[str, ...]]] = []
        self.result: SendResult | Exception = SendResult.SENT
        self.gate: threading.Event | None = None
        self.on_send: Callable[[], None] = lambda: None

    async def send(
        self, settings: Any, mailbox: str, password: str, raw: bytes, recipients: Any
    ) -> SendResult:
        self.sent.append((mailbox, password, raw, tuple(recipients)))
        self.on_send()
        if self.gate:
            await asyncio.to_thread(self.gate.wait, 10)
        if isinstance(self.result, Exception):
            raise self.result
        return self.result


@pytest.fixture
def server(monkeypatch: pytest.MonkeyPatch) -> Iterator[Smtp]:
    server = Smtp()
    monkeypatch.setattr(smtp, "send", server.send)
    yield server


@pytest.fixture
def token(mcp: McpSite) -> str:
    return mcp.token()


def last(capsys: pytest.CaptureFixture[str]) -> tuple[Any, ...]:
    event = [event for event in events(capsys) if event["event"] == "tool_call"][-1]
    return event["count"], event["outcome"]


def test_log_has_the_size_and_the_number_of_recipients(
    mcp: McpSite, server: Smtp, token: str, capsys: Any
) -> None:
    data(mcp.call(token, "send_message", NEW | {"cc": ["c@x.example"], "bcc": ["d@x.example"]}))
    mcp.call(token, "send_message", NEW | {"to": []})
    sent, refused = [event for event in events(capsys) if event["event"] == "tool_call"]
    assert (sent["size"], sent["recipient_count"]) == (len(server.sent[0][2]), 3)
    assert refused["size"] == 0 and "recipient_count" not in refused


@pytest.mark.parametrize("mode", MODES)
def test_new_message(mode: str, mcp: McpSite, server: Smtp, token: str, capsys: Any) -> None:
    arguments = NEW | {"cc": ["c@x.example"], "bcc": ["d@x.example"], "sender_name": "Jörg"}
    result = data(mcp.call(token, "send_message", arguments, mode))
    assert result["status"] == "sent" and result["recipients"] == 3 and result["copy_saved"]
    ((mailbox, password, raw, recipients),) = server.sent
    assert (mailbox, password) == (MAILBOX, PASSWORD)
    assert recipients == ("bob@x.example", "c@x.example", "d@x.example")
    sent = message_from_bytes(raw, policy=policy.default)
    assert sent["from"].addresses[0].addr_spec == MAILBOX and b"d@x.example" not in raw
    assert mcp.mailbox.called("append") == [(("sent", raw), {})]
    assert last(capsys) == (1, "ok")


def test_alias_as_sender(mcp: McpSite, server: Smtp, token: str) -> None:
    data(mcp.call(token, "send_message", NEW | {"sender": "alias@example.org"}))
    assert b"From: <alias@example.org>" in server.sent[0][2]


def test_reply(mcp: McpSite, server: Smtp, token: str) -> None:
    arguments = {"to": ["joerg@sender.example"], "text": "Yes", "reply_to_id": ID}
    data(mcp.call(token, "send_message", arguments))
    assert mcp.mailbox.called("original") == [((MID,), {"attachments": False})]
    assert b"In-Reply-To: <1@sender.example>" in server.sent[0][2]


FILE = AttachmentInfo("2", "a.bin", "application/octet-stream", 4)


@pytest.mark.parametrize("include", [True, False, None])
def test_forward(include: bool | None, mcp: McpSite, server: Smtp, token: str) -> None:
    budget = mcp.services.memory.budget
    held = []
    mcp.mailbox.needs["original"] = 100 * MIB if include is not False else 0

    def original(_: Any, mid: Any, attachments: bool) -> Original:
        held.append(budget.large)
        files = (attachment(b"\x00\x01", "application/octet-stream"),) if attachments else ()
        return Original(message(attachments=(FILE,)), files)

    mcp.mailbox.answers["original"] = original
    mcp.mailbox.answers["append"] = lambda *_: held.append(budget.large)
    server.on_send = lambda: held.append(budget.large)
    arguments: dict[str, Any] = {"to": ["bob@x.example"], "text": "FYI", "forward_id": ID}
    if include is not None:
        arguments["include_attachments"] = include
    result = data(mcp.call(token, "send_message", arguments))
    sent = message_from_bytes(server.sent[0][2], policy=policy.default)
    files = [part.get_filename() for part in sent.iter_attachments()]
    if include is False:
        assert files == [] and result["attachments"] == 0
        assert any("1 attachment" in note for note in result["notes"])
        assert held == [0] * 3
    else:
        assert files == ["a.bin"] and result["attachments"] == 1
        assert held == [100 * MIB] * 3  # reserved from fetching to saving the copy
    wait_until(lambda: budget.small == budget.large == 0)


def test_forward_that_is_too_large(mcp: McpSite, server: Smtp, token: str, capsys: Any) -> None:
    mcp.mailbox.answers["original"] = errors.TooLarge("Larger than 25 MB. It was not sent.")
    arguments = {"to": ["bob@x.example"], "text": "FYI", "forward_id": ID}
    text = error(mcp.call(token, "send_message", arguments))
    assert text == "Larger than 25 MB. It was not sent." and server.sent == []
    assert last(capsys) == (0, "too_large")


@pytest.mark.parametrize(
    "failure", [errors.TemporaryFailure(), errors.CredentialsRejected(), RuntimeError("x"), None]
)
def test_memory_is_given_back_after_every_end(
    failure: Any, mcp: McpSite, server: Smtp, token: str
) -> None:
    mcp.mailbox.needs["original"] = 100 * MIB
    server.result = failure or SendResult.UNCERTAIN
    mcp.call(token, "send_message", {"to": ["b@x.example"], "text": "x", "forward_id": ID})
    budget = mcp.services.memory.budget
    wait_until(lambda: budget.small == budget.large == 0)
    assert mcp.services.memory.heavy.queues == {}


@pytest.mark.parametrize(
    ("arguments", "word"),
    [
        ({"text": "x", "to": []}, "'to'"),
        ({"text": "x", "subject": "x", "to": ["not an address"]}, "address"),
        ({"text": "x", "subject": "a\nb", "to": ["b@x.example"]}, "line break"),
        ({"text": "x", "subject": "x", "to": ["b@x.example"], "sender": "x"}, "address"),
        ({"text": "x", "to": ["b@x.example"]}, "subject"),
        ({"text": "x", "to": ["b@x.example"], "forward_id": ID, "reply_to_id": ID}, "not both"),
        ({"text": "x", "to": ["b@x.example"], "subject": "x", "include_attachments": True}, "for"),
        ({"text": "x", "subject": "x", "to": [f"b{i}@x.example" for i in range(21)]}, "20"),
    ],
)
def test_wrong_messages_do_not_count(
    arguments: Any, word: str, mcp: McpSite, server: Smtp, token: str, capsys: Any
) -> None:
    assert word in error(mcp.call(token, "send_message", arguments))
    assert server.sent == [] and last(capsys) == (0, "invalid_input")
    for _ in range(20):
        mcp.services.limits.take_send(MAILBOX)


def test_hourly_limit(mcp: McpSite, server: Smtp, token: str, capsys: Any) -> None:
    for _ in range(19):
        mcp.services.limits.take_send(MAILBOX)
    server.result = errors.TemporaryFailure()  # not sent, but it counts
    error(mcp.call(token, "send_message", NEW))
    text = error(mcp.call(token, "send_message", NEW))
    assert "20 messages" in text and "60 minutes" in text and "not sent" in text
    assert len(server.sent) == 1 and last(capsys) == (0, "send_limit")


@pytest.mark.parametrize(
    ("failure", "outcome"),
    [
        (errors.RecipientRefused(), "recipient_refused"),
        (errors.SenderRefused(), "sender_refused"),
        (errors.RateLimited(), "rate_limited"),
        (errors.TooLarge("large"), "too_large"),
        (errors.TemporaryFailure(), "temporary"),  # also: the gate reaches no mail server
    ],
)
def test_refused_by_the_server(
    failure: Any, outcome: str, mcp: McpSite, server: Smtp, token: str, capsys: Any
) -> None:
    server.result = failure
    text = error(mcp.call(token, "send_message", NEW))
    assert text.startswith(failure.user_message) and text.count("not sent") == 1
    assert last(capsys) == (0, outcome) and mcp.mailbox.called("append") == []


def test_password_rejected(mcp: McpSite, server: Smtp, token: str) -> None:
    server.result = errors.CredentialsRejected()
    text = error(mcp.call(token, "send_message", NEW))
    assert "sign in again" in text.lower() and "not sent" in text
    assert not mcp.alive(token)


def test_uncertain(mcp: McpSite, server: Smtp, token: str, capsys: Any) -> None:
    server.result = SendResult.UNCERTAIN
    result = data(mcp.call(token, "send_message", NEW))
    assert result["status"] == "uncertain" and result["copy_saved"] is False
    assert any("Do not send it again" in note for note in result["notes"])
    assert mcp.mailbox.called("append") == [] and last(capsys) == (1, "uncertain")


def test_unexpected_error_while_sending(mcp: McpSite, server: Smtp, token: str) -> None:
    server.result = RuntimeError("secret")
    text = error(mcp.call(token, "send_message", NEW))
    assert "not known" in text and "secret" not in text


@pytest.mark.parametrize(
    "failure",
    [
        "No copy was saved to the Sent folder.",
        errors.TemporaryFailure(),
        RuntimeError("secret"),
    ],
)
def test_copy_that_fails(failure: Any, mcp: McpSite, server: Smtp, token: str, capsys: Any) -> None:
    mcp.mailbox.answers["append"] = failure
    result = data(mcp.call(token, "send_message", NEW))
    assert result["status"] == "sent" and result["copy_saved"] is False
    assert any("copy" in note for note in result["notes"]) and "secret" not in str(result)
    assert last(capsys) == (1, "sent_copy_failed") and mcp.alive(token)


@pytest.mark.parametrize("failure", ["broken", "error"])
def test_copy_that_may_have_been_saved(
    failure: str, mcp: McpSite, server: Smtp, token: str, capsys: Any
) -> None:
    def append(session: Any, *_: Any) -> str:
        if failure == "error":
            raise RuntimeError("secret")
        session.broken = True  # as after a lost connection
        return "It is not known whether a copy was saved to the Sent folder."

    mcp.mailbox.answers["append"] = append
    result = data(mcp.call(token, "send_message", NEW))
    assert result["status"] == "sent" and result["copy_saved"] is False
    (note,) = result["notes"]
    assert "not known whether a copy was saved" in note and "Do not resend" in note
    assert last(capsys) == (1, "sent_copy_failed")


@pytest.mark.parametrize("rejected", [True, False])
@pytest.mark.parametrize("mode", MODES)
def test_login_for_the_copy_fails(
    mode: str, rejected: bool, mcp: McpSite, server: Smtp, token: str, capsys: Any
) -> None:
    def fail() -> None:
        raise errors.CredentialsRejected if rejected else errors.TemporaryFailure

    mcp.mailbox.on_login = fail
    # This client lists the tools only after the call. If the connection had ended, it would
    # lose the result.
    result = data(mcp.call(token, "send_message", NEW, mode))
    assert result["status"] == "sent" and result["copy_saved"] is False
    assert any("password" in note for note in result["notes"]) == rejected
    assert last(capsys) == (1, "sent_copy_failed") and mcp.alive(token)
    if rejected:  # the next call ends the connection
        assert "sign in again" in error(mcp.call(token, "list_folders"))
        assert not mcp.alive(token)


@pytest.mark.parametrize("reads", [3, access.MAX_CALLS])
def test_copy_does_not_wait_for_other_calls(
    reads: int, mcp: McpSite, server: Smtp, token: str
) -> None:
    gate = threading.Event()
    mcp.mailbox.answers["folders"] = lambda session: gate.wait(30) and []
    threads = [
        threading.Thread(target=mcp.call, args=(token, "list_folders"), daemon=True)
        for _ in range(reads)
    ]
    for thread in threads:
        thread.start()
    running = mcp.services.mailboxes.running
    wait_until(lambda: sum(running.values()) == reads and len(mcp.mailbox.sessions) == 3)
    started = time.monotonic()
    result = data(mcp.call(token, "send_message", NEW))
    assert result["copy_saved"] and time.monotonic() - started < 5
    assert mcp.mailbox.sessions[3].closed  # it is not kept
    gate.set()
    for thread in threads:
        thread.join(30)


def test_call_after_a_rejected_copy_sends_nothing(
    mcp: McpSite, server: Smtp, token: str, capsys: Any
) -> None:
    def fail() -> None:
        raise errors.CredentialsRejected

    mcp.mailbox.on_login = fail
    result = data(mcp.call(token, "send_message", NEW))
    assert result["status"] == "sent" and mcp.alive(token)
    mcp.mailbox.on_login = lambda: None  # so only the memory can end the connection
    logins = len(mcp.mailbox.logins)
    text = error(mcp.call(token, "send_message", NEW))
    assert "sign in again" in text and "not sent" in text
    assert len(server.sent) == 1 and len(mcp.mailbox.logins) == logins
    assert not mcp.alive(token) and mcp.services.mailboxes.rejected == set()
    logged = events(capsys)
    (ended,) = [event for event in logged if event["event"] == "connection_ended"]
    assert ended["reason"] == "credentials_rejected"
    assert logged[-1]["outcome"] == "signed_out"


def test_rejected_copy_of_an_ended_connection_is_forgotten(
    mcp: McpSite, server: Smtp, token: str
) -> None:
    connection = mcp.connection(token)

    def fail() -> None:
        mcp.provider.drop_connection(connection)
        raise errors.CredentialsRejected

    mcp.mailbox.on_login = fail
    answer = mcp.post_call(token, "send_message", NEW).json()["result"]["structuredContent"]
    assert answer["status"] == "sent" and mcp.services.mailboxes.rejected == set()


def test_one_connection_cannot_use_all_threads_for_copies(
    mcp: McpSite, server: Smtp, token: str
) -> None:
    gate = threading.Event()
    busy, most = 0, 0
    lock = threading.Lock()
    slow = mcp.connection(token)

    def append(session: Any, folder: str, raw: bytes) -> None:
        nonlocal busy, most
        if b"Subject: slow" not in raw:
            return
        with lock:
            busy += 1
            most = max(most, busy)
        gate.wait(30)
        with lock:
            busy -= 1

    mcp.mailbox.answers["append"] = append
    mcp.services.copies._wait = 0.2  # waiting there would fail
    answers: list[Any] = []
    message = NEW | {"subject": "slow"}
    count = access.COPY_THREADS + 2
    threads = [
        threading.Thread(
            target=lambda: answers.append(mcp.post_call(token, "send_message", message)),
            daemon=True,
        )
        for _ in range(count)
    ]
    for thread in threads:
        thread.start()
    wait_until(lambda: len(server.sent) == count and busy == 2)
    started = time.monotonic()
    assert data(mcp.call(mcp.token(), "send_message", NEW))["copy_saved"]
    assert time.monotonic() - started < 5
    copying = mcp.services.mailboxes.copying
    wait_until(lambda: slow in copying and copying[slow].users == count)
    gate.set()
    for thread in threads:
        thread.join(30)
    assert most == access.COPIES_PER_CONNECTION == 2
    results = [answer.json()["result"]["structuredContent"] for answer in answers]
    assert [result["copy_saved"] for result in results] == [True] * count
    wait_until(lambda: mcp.services.mailboxes.copying == {})


def test_session_for_the_copy_closes_with_the_connection(
    mcp: McpSite, server: Smtp, token: str
) -> None:
    connection = mcp.connection(token)
    interrupted = []

    def append(session: Any, *_: Any) -> None:
        mcp.provider.drop_connection(connection)
        interrupted.append(session.interrupted.is_set())
        raise errors.TemporaryFailure

    mcp.mailbox.answers["append"] = append
    answer = mcp.post_call(token, "send_message", NEW).json()["result"]["structuredContent"]
    assert answer["status"] == "sent" and answer["copy_saved"] is False
    assert interrupted == [True]


def test_ended_connection_does_not_send(
    mcp: McpSite, server: Smtp, token: str, monkeypatch: pytest.MonkeyPatch, capsys: Any
) -> None:
    connection, build = mcp.connection(token), compose.build

    def then_end(*args: Any) -> bytes:
        mcp.provider.drop_connection(connection)
        return build(*args)

    monkeypatch.setattr(compose, "build", then_end)
    text = error(mcp.call(token, "send_message", NEW))
    assert "sign in again" in text and "not sent" in text
    assert server.sent == [] and last(capsys) == (0, "signed_out")
    for _ in range(20):  # no place in the hourly limit was used
        mcp.services.limits.take_send(MAILBOX)


def test_sending_goes_on_after_the_client_left(
    mcp: McpSite, server: Smtp, token: str, capsys: Any
) -> None:
    server.gate = threading.Event()

    async def leave() -> None:
        async with mcp.http() as http:
            body = {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {"name": "send_message", "arguments": NEW},
            }
            headers = {"Accept": "application/json", "Authorization": f"Bearer {token}"}
            request = asyncio.create_task(http.post("/mcp", json=body, headers=headers))
            while not server.sent:
                await asyncio.sleep(0.01)
            request.cancel()
            await asyncio.gather(request, return_exceptions=True)
            await asyncio.sleep(0.2)

    asyncio.run(leave())
    assert mcp.mailbox.called("append") == []
    server.gate.set()
    wait_until(lambda: not mcp.services.unfinished.tasks)
    assert len(mcp.mailbox.called("append")) == len(server.sent) == 1
    assert last(capsys) == (1, "ok")


def test_shutdown_waits_for_a_message(
    tmp_path: Path, mailbox: Any, server: Smtp, capsys: Any
) -> None:
    server.gate = threading.Event()
    site = McpSite(make_settings(tmp_path), mailbox)
    with site.serve():
        token = site.token()

        async def leave() -> None:
            async with site.http() as http:
                body = {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "tools/call",
                    "params": {"name": "send_message", "arguments": NEW},
                }
                headers = {"Accept": "application/json", "Authorization": f"Bearer {token}"}
                request = asyncio.create_task(http.post("/mcp", json=body, headers=headers))
                while not server.sent:
                    await asyncio.sleep(0.01)
                request.cancel()
                await asyncio.gather(request, return_exceptions=True)

        asyncio.run(leave())
        threading.Timer(0.5, server.gate.set).start()
    assert len(mailbox.called("append")) == 1 and last(capsys) == (1, "ok")
    assert all(session.closed for session in mailbox.sessions)


def test_client_gets_the_result_of_a_send_during_the_shutdown(
    tmp_path: Path, mailbox: Any, server: Smtp, capsys: Any
) -> None:
    server.gate = threading.Event()
    site = McpSite(make_settings(tmp_path), mailbox)
    with stopped_during_a_call(site, "send_message", NEW, lambda: server.sent) as answers:
        wait_until(lambda: site.services.stopping.begun)
        server.gate.set()
    result = structured(answers)["structuredContent"]
    assert result["status"] == "sent" and result["copy_saved"]
    assert last(capsys) == (1, "ok")


@pytest.mark.parametrize("hurry", [False, True])
def test_time_runs_out_during_a_send(
    hurry: bool,
    tmp_path: Path,
    mailbox: Any,
    server: Smtp,
    capsys: Any,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr("mailcow_mcp.app.FINISH_SECONDS", 100 if hurry else 0.3)
    server.gate = threading.Event()
    site = McpSite(make_settings(tmp_path), mailbox)
    with stopped_during_a_call(site, "send_message", NEW, lambda: server.sent) as answers:
        wait_until(lambda: site.services.stopping.begun)
        if hurry:  # a second signal
            site.services.stopping.hurry()
        wait_until(lambda: answers)
        server.gate.set()
    result = structured(answers)["structuredContent"]
    assert result["status"] == "uncertain" and result["copy_saved"] is False
    assert any("Do not send it again" in note for note in result["notes"])
    assert last(capsys) == (1, "uncertain")


def test_time_runs_out_during_the_copy(
    tmp_path: Path, mailbox: Any, server: Smtp, capsys: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("mailcow_mcp.app.FINISH_SECONDS", 0.3)

    def append(session: Any, *_: Any) -> None:
        assert session.interrupted.wait(10)
        raise errors.TemporaryFailure

    mailbox.answers["append"] = append
    site = McpSite(make_settings(tmp_path), mailbox)
    begun = lambda: mailbox.called("append")  # noqa: E731
    with stopped_during_a_call(site, "send_message", NEW, begun) as answers:
        pass
    result = structured(answers)["structuredContent"]
    assert result["status"] == "sent" and result["copy_saved"] is False
    (note,) = result["notes"]
    assert "not known whether a copy was saved" in note and "Do not resend" in note
    assert last(capsys) == (1, "sent_copy_failed")


def fill_the_queue(mcp: McpSite, token: str, answers: list[Any]) -> threading.Event:
    """Send as many messages as may save their copies at once. The copies wait for the event."""
    gate = threading.Event()

    def append(session: Any, *_: Any) -> None:
        while not gate.is_set():
            if session.interrupted.wait(0.01):
                raise errors.TemporaryFailure

    mcp.mailbox.answers["append"] = append
    for _ in range(access.COPIES_PER_CONNECTION):
        threading.Thread(
            target=lambda: answers.append(mcp.post_call(token, "send_message", NEW)), daemon=True
        ).start()
    wait_until(lambda: len(mcp.mailbox.called("append")) == access.COPIES_PER_CONNECTION)
    return gate


def test_time_runs_out_before_the_copy(
    tmp_path: Path, mailbox: Any, server: Smtp, capsys: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("mailcow_mcp.app.FINISH_SECONDS", 0.3)
    site = McpSite(make_settings(tmp_path), mailbox)
    first: list[Any] = []
    with site.serve():
        token = site.token()
        gate = fill_the_queue(site, token, first)
        last_one: list[Any] = []
        thread = threading.Thread(
            target=lambda: last_one.append(site.post_call(token, "send_message", NEW))
        )
        thread.start()
        wait_until(
            lambda: [queue.users for queue in site.services.mailboxes.copying.values()] == [3]
        )
        site.server.should_exit = True
        thread.join(30)
        gate.set()
    (note,) = structured(last_one)["structuredContent"]["notes"]
    assert "no copy could be saved" in note
    assert len(server.sent) == 3 and len(mailbox.called("append")) == 2
    wait_until(lambda: len(first) == 2)
    for answer in first:
        (note,) = structured([answer])["structuredContent"]["notes"]
        assert "not known whether a copy was saved" in note


def test_waiting_for_the_copy_has_a_limit(
    mcp: McpSite, server: Smtp, token: str, capsys: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(send, "COPY_SECONDS", 1.5)
    first: list[Any] = []
    gate = fill_the_queue(mcp, token, first)
    monkeypatch.setattr(send, "COPY_SECONDS", 0.3)
    started = time.monotonic()
    result = data(mcp.call(token, "send_message", NEW))  # never leaves the queue
    assert time.monotonic() - started < 1.2
    assert result["status"] == "sent" and result["copy_saved"] is False
    (note,) = result["notes"]
    assert "no copy could be saved" in note and "Do not resend" in note
    assert last(capsys) == (1, "sent_copy_failed")
    wait_until(lambda: len(first) == 2)
    for answer in first:  # these had begun
        result = structured([answer])["structuredContent"]
        (note,) = result["notes"]
        assert result["status"] == "sent" and "not known whether a copy was saved" in note
        assert "restarted" not in note
    # The one that was given up does not save its copy later.
    wait_until(lambda: mcp.services.mailboxes.copying == {})
    gate.set()
    assert len(mcp.mailbox.called("append")) == 2 and mcp.alive(token)


def test_sending_has_a_limit(
    mcp: McpSite, server: Smtp, token: str, capsys: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(send, "SEND_SECONDS", 0.5)
    server.gate = threading.Event()
    started = time.monotonic()
    result = data(mcp.call(token, "send_message", NEW))
    assert time.monotonic() - started < 5
    server.gate.set()
    assert result["status"] == "uncertain" and last(capsys) == (1, "uncertain")


def test_preparing_has_a_limit(
    mcp: McpSite, server: Smtp, token: str, capsys: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(send, "SEND_SECONDS", 0.5)
    mcp.mailbox.answers["original"] = lambda session, *_, **__: session.interrupted.wait(10)
    arguments = {"to": ["bob@x.example"], "text": "x", "reply_to_id": ID}
    text = error(mcp.call(token, "send_message", arguments))
    assert "too long" in text and text.count("not sent") == 1
    assert server.sent == [] and last(capsys) == (0, "temporary") and mcp.alive(token)


def test_waiting_for_memory_counts_as_well(
    mcp: McpSite, server: Smtp, token: str, capsys: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """nginx ends the request 330 s after it has arrived."""
    enough = Room.enough

    async def late(self: Room, *arguments: Any) -> None:
        self.arrived -= send.SEND_SECONDS  # as if it took so long
        await enough(self, *arguments)

    monkeypatch.setattr(Room, "enough", late)
    assert "too long" in error(mcp.call(token, "send_message", NEW))
    assert server.sent == [] and last(capsys) == (0, "temporary")


def test_limits_fit_into_the_one_of_nginx() -> None:
    conf = Path(__file__).parents[2] / "deploy/data/conf/nginx/site.mailcow-mcp.custom"
    (limit,) = re.findall(r"proxy_read_timeout (3\d\d)s;", conf.read_text())
    assert send.COPY_SECONDS <= 60 and int(limit) > send.SEND_SECONDS + smtp.QUIT_TIMEOUT + 20


def test_time_runs_out_before_smtp(
    tmp_path: Path, mailbox: Any, server: Smtp, capsys: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("mailcow_mcp.app.FINISH_SECONDS", 0.3)

    def original(session: Any, *_: Any, **__: Any) -> None:
        assert session.interrupted.wait(10)
        raise errors.TemporaryFailure

    mailbox.answers["original"] = original
    site = McpSite(make_settings(tmp_path), mailbox)
    arguments = {"to": ["bob@x.example"], "text": "x", "reply_to_id": ID}
    begun = lambda: mailbox.called("original")  # noqa: E731
    with stopped_during_a_call(site, "send_message", arguments, begun) as answers:
        pass
    result = structured(answers)
    assert result["isError"] and "not sent" in result["content"][0]["text"]
    assert server.sent == [] and last(capsys) == (0, "cancelled")
