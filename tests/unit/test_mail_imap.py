"""ImapSession against a scripted TLS server on localhost."""

import base64
import gc
import re
import select
import socket
import ssl
import threading
import traceback
import tracemalloc
from collections.abc import Callable, Iterator
from dataclasses import replace
from datetime import UTC, date, datetime, timedelta
from pathlib import Path

import pytest

from mailcow_mcp.config import ConfigError, Settings
from mailcow_mcp.mail import imap, parse, tls
from mailcow_mcp.mail.errors import (
    CertificateInvalid,
    CredentialsRejected,
    InvalidInput,
    MailError,
    NotFound,
    OverQuota,
    SharedFolder,
    StaleId,
    TemporaryFailure,
    TooLarge,
    Uncertain,
)
from mailcow_mcp.mail.ids import MessageId
from mailcow_mcp.mail.imap import ImapSession, NeedsRoom, SearchQuery
from mailcow_mcp.memory import MIB, ORDINARY

HOSTNAME = "mail.example.org"
MAILBOX = "user@example.org"
PASSWORD = 'pässword "\\{5}'
CAPABILITIES = (
    b"IMAP4rev1 LITERAL+ ID SORT THREAD=REFERENCES LIST-EXTENDED LIST-STATUS SPECIAL-USE NAMESPACE"
)
NAMESPACE = b'* NAMESPACE (("" "/")) (("Shared/" "/")) NIL\r\n'
MID = MessageId("INBOX", 77, 5)

Handler = Callable[[bytes], bytes]


class Clock:
    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


class Server:
    """Answers each command with the handler whose pattern matches it."""

    def __init__(self, context: ssl.SSLContext) -> None:
        self.context = context
        self.greeting = b"* OK [CAPABILITY " + CAPABILITIES + b"] ready\r\n"
        self.login = b"OK [CAPABILITY " + CAPABILITIES + b"] Logged in"
        self.before_login: Callable[[], None] = lambda: None
        self.commands: list[bytes] = []
        self.hung_up = threading.Event()  # the client closed the connection
        self.handlers: list[tuple[bytes, Handler | bytes]] = [
            (rb"CAPABILITY", b"* CAPABILITY " + CAPABILITIES + b"\r\n"),
            (rb"NAMESPACE", NAMESPACE),
            (rb"ID ", b"* ID NIL\r\n"),
            (rb"EXAMINE ", b"* 3 EXISTS\r\n* OK [UIDVALIDITY 77] valid\r\n"),
        ]
        self.listener = socket.create_server(("127.0.0.1", 0))
        self.port = self.listener.getsockname()[1]
        self.thread = threading.Thread(target=self._accept, daemon=True)
        self.thread.start()

    def on(self, pattern: bytes, answer: Handler | bytes) -> None:
        """Untagged answer; one that starts with NO, BAD or BYE replaces the final OK."""
        self.handlers.insert(0, (pattern, answer))

    def _accept(self) -> None:
        while True:
            try:
                raw, _ = self.listener.accept()
            except OSError:
                return
            raw.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            try:
                with self.context.wrap_socket(raw, server_side=True) as sock:
                    self._serve(sock)
            except OSError:
                pass
            self.hung_up.set()

    def _serve(self, sock: ssl.SSLSocket) -> None:
        file = sock.makefile("rb")
        sock.sendall(self.greeting)
        while line := file.readline():
            while literal := re.search(rb"\{(\d+)\+?\}\r\n$", line):
                line = line[: literal.start()] + b"<" + file.read(int(literal[1])) + b">"
                line += file.readline()
            tag, _, command = line.rstrip(b"\r\n").partition(b" ")
            self.commands.append(command)
            if command.startswith(b"AUTHENTICATE"):
                sock.sendall(b"+ \r\n")
                self.commands.append(base64.b64decode(file.readline()))
                self.before_login()
                sock.sendall(self.login if self.login[:1] == b"*" else tag + b" " + self.login)
                sock.sendall(b"\r\n")
                if self.login[:1] == b"*":
                    return
                continue
            if command == b"LOGOUT":
                return
            answer: Handler | bytes = b"BAD unexpected"
            for pattern, candidate in self.handlers:
                if re.match(pattern, command, re.DOTALL):
                    answer = candidate
                    break
            data = answer if isinstance(answer, bytes) else answer(command)
            if data == b"close":
                return
            if data.startswith(b"* OK Searched"):  # progress, but no result yet
                sock.sendall(data)
                continue
            if data.startswith((b"NO", b"BAD")):
                sock.sendall(tag + b" " + data + b"\r\n")
            else:
                sock.sendall(data + tag + b" OK done\r\n")


@pytest.fixture
def server(certificate: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Server]:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(certificate)
    server = Server(context)
    monkeypatch.setattr(imap, "IMAP_PORT", server.port)
    yield server
    server.listener.close()


@pytest.fixture
def settings(certificate: Path) -> Settings:
    settings = Settings.from_env({"MAILCOW_HOSTNAME": HOSTNAME, "MCP_IMAP_HOST": "127.0.0.1"})
    return replace(
        settings, tls_ca_file=certificate, attachment_max_bytes=1000, forward_max_bytes=100_000
    )


@pytest.fixture
def clock() -> Clock:
    return Clock()


@pytest.fixture
def session(server: Server, settings: Settings, clock: Clock) -> Iterator[ImapSession]:
    session = ImapSession.login(settings, MAILBOX, PASSWORD, clock=clock)
    server.commands.clear()
    yield session
    session.close()


def literal(data: bytes) -> bytes:
    return b"{%d}\r\n%s" % (len(data), data)


def row(uid: int, *items: bytes) -> bytes:
    return b"* %d FETCH (UID %d %s)\r\n" % (uid, uid, b" ".join(items))


def summary_row(uid: int, seconds: int = 0, header: bytes = b"Subject: s\r\n\r\n") -> bytes:
    return row(
        uid,
        b"FLAGS (\\Seen)",
        b'INTERNALDATE "23-Dec-2026 10:00:%02d +0100"' % seconds,
        b"RFC822.SIZE 100",
        b"BODY[HEADER.FIELDS (FROM)]<0> " + literal(header),
    )


# --- sign-in


def test_login_sends_password_and_no_address(server: Server, settings: Settings) -> None:
    ImapSession.login(settings, MAILBOX, PASSWORD).close()
    assert f"\0{MAILBOX}\0{PASSWORD}".encode() in server.commands
    assert not any(command.startswith(b"ID") for command in server.commands)


@pytest.mark.parametrize(
    ("given", "sent"),
    [
        ("203.0.113.7", "203.0.113.7"),
        ("2001:DB8::1", "2001:db8::1"),
        ("::ffff:203.0.113.7", "203.0.113.7"),
    ],
)
def test_client_address_is_sent_before_login(
    server: Server, settings: Settings, given: str, sent: str
) -> None:
    ImapSession.login(settings, MAILBOX, PASSWORD, client_ip=given).close()
    expected = f'ID ("x-originating-ip" "{sent}" "x-originating-port" "0")'.encode()
    names = [command.split(b" ")[0] for command in server.commands]
    assert expected in server.commands
    assert names.index(b"ID") < names.index(b"AUTHENTICATE")


@pytest.mark.parametrize("ip", ["", "x", "1.2.3.4\r\nA", 'fe80::1%a" "b', "1.2.3.4/8"])
def test_bad_client_address_is_refused(server: Server, settings: Settings, ip: str) -> None:
    with pytest.raises(InvalidInput):
        ImapSession.login(settings, MAILBOX, PASSWORD, client_ip=ip)
    assert server.commands == []


@pytest.mark.parametrize(
    ("answer", "error"),
    [
        (b"NO [AUTHENTICATIONFAILED] Authentication failed.", CredentialsRejected),
        (b"NO [UNAVAILABLE] Temporary authentication failure. [x:2026]", TemporaryFailure),
        (b"NO Authentication failed.", TemporaryFailure),
        (b"NO [ALERT] [AUTHENTICATIONFAILED] x", TemporaryFailure),
        (b"BAD [AUTHENTICATIONFAILED] x", TemporaryFailure),
        (b"* BYE [AUTHENTICATIONFAILED] x", TemporaryFailure),
        (b"* BYE Disconnected", TemporaryFailure),
    ],
)
def test_login_failures(
    server: Server, settings: Settings, answer: bytes, error: type[MailError]
) -> None:
    server.login = answer
    with pytest.raises(MailError) as caught:
        ImapSession.login(settings, MAILBOX, PASSWORD)
    assert type(caught.value) is error


def test_errors_carry_no_secrets(server: Server, settings: Settings) -> None:
    server.login = b"NO [AUTHENTICATIONFAILED] server-text"
    with pytest.raises(CredentialsRejected) as caught:
        ImapSession.login(settings, MAILBOX, PASSWORD)
    error = caught.value
    assert error.__context__ is None and error.__cause__ is None
    text = "".join(traceback.format_exception(error)) + repr(error)
    assert "server-text" not in text and PASSWORD not in text and MAILBOX not in text


@pytest.mark.parametrize("stage", ["greeting", "tls", "id", "login"])
def test_failed_login_closes_the_connection_at_once(
    server: Server, settings: Settings, stage: str
) -> None:
    if stage == "greeting":
        server.greeting = b"* NO go away\r\n"
    elif stage == "tls":
        settings = replace(settings, tls_ca_file=None)
    elif stage == "id":
        server.on(b"ID ", b"NO no")
    else:
        server.login = b"NO [AUTHENTICATIONFAILED] x"
    gc.collect()
    gc.disable()  # a reference cycle must not keep the descriptor
    try:
        with pytest.raises(MailError):
            ImapSession.login(settings, MAILBOX, PASSWORD, client_ip="203.0.113.7")
        assert server.hung_up.wait(2)
    finally:
        gc.enable()


@pytest.mark.parametrize(
    ("client_ip", "seconds", "error"),
    [
        ("203.0.113.7", 29, CredentialsRejected),
        ("203.0.113.7", 31, TemporaryFailure),
        (None, 9, CredentialsRejected),
        (None, 11, TemporaryFailure),
    ],
)
def test_sign_in_waits_longer_than_a_tool_call(
    server: Server,
    settings: Settings,
    clock: Clock,
    client_ip: str | None,
    seconds: int,
    error: type[MailError],
) -> None:
    # Dovecot answers repeated wrong passwords after 11 to 19 s.
    def slow() -> None:
        clock.now += seconds

    server.before_login = slow
    server.login = b"NO [AUTHENTICATIONFAILED] x"
    with pytest.raises(MailError) as caught:
        ImapSession.login(settings, MAILBOX, PASSWORD, client_ip, clock=clock)
    assert type(caught.value) is error


@pytest.mark.parametrize(("seconds", "error"), [(24, CredentialsRejected), (26, TemporaryFailure)])
def test_login_with_a_time_limit_of_its_own(
    server: Server, settings: Settings, clock: Clock, seconds: int, error: type[MailError]
) -> None:
    def slow() -> None:
        clock.now += seconds

    server.before_login = slow
    server.login = b"NO [AUTHENTICATIONFAILED] x"
    with pytest.raises(MailError) as caught:
        ImapSession.login(settings, MAILBOX, PASSWORD, clock=clock, timeout=25)
    assert type(caught.value) is error


def test_handshake_gets_only_the_time_that_is_left(
    server: Server, settings: Settings, clock: Clock, monkeypatch: pytest.MonkeyPatch
) -> None:
    connect, make_context = tls.connect, tls.make_context
    timeouts = []

    def slow_connect(host: str, port: int, timeout: float) -> socket.socket:
        sock = connect(host, port, timeout)
        clock.now += 9
        return sock

    class Context:
        def __init__(self, ca_file: Path | None) -> None:
            self.context = make_context(ca_file)

        def wrap_socket(self, sock: socket.socket, **kwargs: str) -> ssl.SSLSocket:
            timeouts.append(sock.gettimeout())
            return self.context.wrap_socket(sock, server_hostname=kwargs["server_hostname"])

    monkeypatch.setattr(tls, "connect", slow_connect)
    monkeypatch.setattr(tls, "make_context", Context)
    ImapSession.login(settings, MAILBOX, PASSWORD, clock=clock).close()
    assert timeouts == [1.0]


def test_password_with_nul_is_refused_before_connecting(server: Server, settings: Settings) -> None:
    with pytest.raises(InvalidInput):
        ImapSession.login(settings, MAILBOX, "a\0b")
    assert server.commands == []


def test_certificate_for_another_name_is_refused(server: Server, settings: Settings) -> None:
    with pytest.raises(CertificateInvalid, match="certificate"):
        ImapSession.login(replace(settings, mail_hostname="other.example.org"), MAILBOX, PASSWORD)
    assert server.commands == []


def test_unknown_ca_is_refused(server: Server, settings: Settings) -> None:
    with pytest.raises(CertificateInvalid, match="certificate"):
        ImapSession.login(replace(settings, tls_ca_file=None), MAILBOX, PASSWORD)
    assert server.commands == []


def test_refused_connection_is_temporary(
    settings: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    with socket.create_server(("127.0.0.1", 0)) as unused:
        monkeypatch.setattr(imap, "IMAP_PORT", unused.getsockname()[1])
    with pytest.raises(TemporaryFailure):
        ImapSession.login(settings, MAILBOX, PASSWORD)


@pytest.mark.parametrize("waiting", [False, True])
def test_late_answer_is_a_timeout(waiting: bool) -> None:
    """Whether the time ran out before the client began to wait for the answer or after."""
    left = [1.0, 0.0] if waiting else [0.0]

    def remaining() -> float:
        if not left[0]:
            raise TimeoutError
        return left.pop(0)

    ours, theirs = socket.socketpair()
    with ours, theirs:
        theirs.sendall(b"late")
        with pytest.raises(TimeoutError):
            imap._DeadlineReader(ours, remaining).readinto(bytearray(10))


def test_slow_login_is_temporary(server: Server, settings: Settings, clock: Clock) -> None:
    def slow() -> None:
        clock.now += 11

    server.before_login = slow
    with pytest.raises(TemporaryFailure):
        ImapSession.login(settings, MAILBOX, PASSWORD, clock=clock)


def test_context_requires_verification_and_modern_tls() -> None:
    context = tls.make_context(None)
    assert context.verify_mode == ssl.CERT_REQUIRED
    assert context.check_hostname
    assert context.minimum_version == ssl.TLSVersion.TLSv1_2


def test_extra_ca_is_added(certificate: Path) -> None:
    before = len(tls.make_context(None).get_ca_certs())
    assert len(tls.make_context(certificate).get_ca_certs()) == before + 1


@pytest.mark.parametrize("content", [None, b"", b"not a certificate"])
def test_bad_ca_file_names_the_variable(tmp_path: Path, content: bytes | None) -> None:
    path = tmp_path / "ca.pem"
    if content is not None:
        path.write_bytes(content)
    with pytest.raises(ConfigError, match="MCP_TLS_CA_FILE"):
        tls.make_context(path)


def test_connects_over_ipv4_only(monkeypatch: pytest.MonkeyPatch) -> None:
    families = []

    def getaddrinfo(host: str, port: int, family: int = 0, *_: object) -> list[object]:
        families.append(family)
        return []

    monkeypatch.setattr(socket, "getaddrinfo", getaddrinfo)
    with pytest.raises(TemporaryFailure):
        tls.connect("dovecot", 993, 1)
    assert families == [socket.AF_INET]


# --- failures of commands


def test_timeout_is_an_error_even_if_the_server_keeps_talking(
    server: Server, session: ImapSession, clock: Clock
) -> None:
    def slow(_: bytes) -> bytes:
        clock.now += 31
        return b"* OK Searched 5% of the mailbox\r\n"

    server.on(b"UID SORT", slow)
    with pytest.raises(TemporaryFailure):
        session.search(SearchQuery(), None, 10)
    assert session.broken
    with pytest.raises(TemporaryFailure):
        session.folders()


def test_interrupt_ends_a_running_call(server: Server, session: ImapSession) -> None:
    def interrupt(_: bytes) -> bytes:
        session.interrupt()
        return b"* OK Searched 5%\r\n"

    server.on(b"UID SORT", interrupt)
    with pytest.raises(TemporaryFailure):
        session.search(SearchQuery(), None, 10)
    assert session.broken


def test_session_notices_that_the_server_hung_up(server: Server, session: ImapSession) -> None:
    session._examine("INBOX")
    assert session.is_alive()
    server.on(b"NOOP", b"close")
    session._imap.start(5)
    session._imap.send(b"x NOOP\r\n")
    select.select([session._imap.sock], [], [], 5)
    assert not session.is_alive()


def test_body_search_has_more_time(server: Server, session: ImapSession, clock: Clock) -> None:
    def slow(_: bytes) -> bytes:
        clock.now += 59
        return b"* SORT\r\n"

    server.on(b"UID SORT", slow)
    today = datetime.now(UTC).date()
    assert session.search(SearchQuery(body="x", since=today), None, 10).messages == ()


@pytest.mark.parametrize(
    ("answer", "error", "broken"),
    [
        (b"close", TemporaryFailure, True),
        (b"", TemporaryFailure, True),  # OK without a result is not "nothing found"
        (b"BAD x", TemporaryFailure, True),
        (b"NO [SERVERBUG] Internal error", TemporaryFailure, False),
        (b"NO no reason", MailError, False),
        (b"* BYE x\r\n", TemporaryFailure, True),
        (b"* SORT 1 x\r\n", TemporaryFailure, True),
        (b"garbage\r\n", TemporaryFailure, True),
    ],
)
def test_failed_search_is_never_an_empty_result(
    server: Server, session: ImapSession, answer: bytes, error: type[MailError], broken: bool
) -> None:
    server.on(b"UID SORT", answer)
    with pytest.raises(MailError) as caught:
        session.search(SearchQuery(subject="private"), None, 10)
    assert type(caught.value) is error
    assert caught.value.__context__ is None
    assert session.broken is broken


@pytest.mark.parametrize(
    "answer",
    [
        b"NO Mailbox doesn't exist: private (0.002 secs).",  # Dovecot
        b"NO [NONEXISTENT] private",
        b"NO [CANNOT] Invalid mailbox name: private",
    ],
)
def test_missing_folder(server: Server, session: ImapSession, answer: bytes) -> None:
    server.on(b"EXAMINE", answer)
    with pytest.raises(NotFound) as caught:
        session.search(SearchQuery(folder="private"), None, 10)
    assert "private" not in str(caught.value)
    assert not session.broken


PART = b'("a" "b" NIL NIL NIL "7bit" 1 NIL NIL NIL NIL)'


@pytest.mark.parametrize(
    "structure",
    [
        b"(" + PART * 30_000 + b' "mixed")',
        b"(" + PART[:-1].replace(b'"a"', b"{100000}\r\n" + b"a" * 100_000) * 11 + b")",
    ],
    ids=["line", "literals"],
)
def test_total_size_of_a_structure_is_limited(
    server: Server, session: ImapSession, structure: bytes
) -> None:
    assert len(structure) > 1024 * 1024
    serve_message(server, structure, {})
    with pytest.raises(TooLarge, match="message"):
        session.message(MID)
    assert session.broken  # the rest of the answer was not read


def test_size_limit_starts_again_with_each_command(server: Server, session: ImapSession) -> None:
    text = b"x" * 900_000
    serve_message(server, TEXT % len(text), {b"1": text})
    for _ in range(3):
        assert session.message(MID).summary.subject == ""


def test_large_folder_is_not_cut(server: Server, session: ImapSession) -> None:
    uids = b" ".join(b"%d" % uid for uid in range(4_000_000, 3_700_000, -1))
    large_folder(server, 300_000, 4_000_001)
    server.on(b"UID SORT", b"* SORT " + uids + b"\r\n")
    assert session.search(SearchQuery(), None, 1).total == 300_000


def large_folder(server: Server, count: int, uid_next: int) -> None:
    server.on(
        b"EXAMINE",
        b"* %d EXISTS\r\n* OK [UIDVALIDITY 77] valid\r\n* OK [UIDNEXT %d] next\r\n"
        % (count, uid_next),
    )
    server.on(b"UID FETCH", lambda c: b"".join(map(summary_row, numbers(c.split(b" ")[2]))))


def test_list_in_several_lines(server: Server, session: ImapSession) -> None:
    server.on(b"UID SORT", b"* SORT 1 2\r\n* SORT 3 4\r\n")
    server.on(b"UID FETCH", lambda c: b"".join(map(summary_row, numbers(c.split(b" ")[2]))))
    page = session.search(SearchQuery(), None, 50)
    assert [message.id.uid for message in page.messages] == [1, 2, 3, 4]


def numbers(uids: bytes) -> list[int]:
    return [int(uid) for uid in uids.split(b",")]


def test_memory_for_a_large_folder(server: Server, session: ImapSession) -> None:
    """The call says how much it needs before it asks the server for the list."""
    count, last = 300_000, 4_000_000
    large_folder(server, count, last + 1)
    uids = b" ".join(b"%d" % uid for uid in range(last - count + 1, last + 1))
    server.on(b"UID SORT", b"* SORT " + uids + b"\r\n")
    with pytest.raises(NeedsRoom) as caught:
        session.search(SearchQuery(), None, 1, room=ORDINARY)
    assert not any(b"SORT" in sent for sent in server.commands)

    def call() -> None:
        session.search(SearchQuery(), None, 1, room=caught.value.size)

    # The scripted server is in the same process, but had its answer before.
    assert peak_of(call) < caught.value.size < 24 * MIB


def peak_of(call: Callable[[], object]) -> int:
    call()  # so that everything is loaded that is needed only once
    tracemalloc.start()
    try:
        call()
        return tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()


def test_ordinary_folders_need_no_more_memory(server: Server, session: ImapSession) -> None:
    large_folder(server, 8_000, 1_000_000)
    server.on(b"UID SORT", b"* SORT 5\r\n")
    assert session.search(SearchQuery(), None, 1, room=ORDINARY).total == 1


def test_folder_with_too_many_messages(server: Server, session: ImapSession) -> None:
    """The error says so. The list is neither empty nor cut."""
    large_folder(server, 5_000_000, 9_000_000)
    too_many = b" ".join([b"1234567"] * (imap.MAX_UID_LIST_BYTES // 8 + 20_000))
    server.on(b"UID SORT", b"* SORT " + too_many + b"\r\n")
    with pytest.raises(TooLarge, match="too many messages.*filter"):
        session.search(SearchQuery(), None, 1)
    assert session.broken


def test_page_of_messages_with_full_headers(server: Server, session: ImapSession) -> None:
    header = b"Subject: " + b"x" * (16 * 1024 - 9)
    server.on(b"UID SORT", b"* SORT" + b"".join(b" %d" % i for i in range(1, 51)) + b"\r\n")
    server.on(b"UID FETCH", b"".join(summary_row(i, 0, header) for i in range(1, 51)))
    page = session.search(SearchQuery(), None, 50)
    assert len(page.messages) == 50
    assert all(message.partial for message in page.messages)


def test_one_deadline_for_the_whole_operation(
    server: Server, session: ImapSession, clock: Clock, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(imap, "_CHUNK", 400)
    serve_attachment(server, "7bit", b"x" * 900)
    fetch = server.handlers[0][1]
    assert callable(fetch)

    def slow(command: bytes) -> bytes:
        clock.now += 16
        return fetch(command)

    server.on(b"UID FETCH", slow)
    with pytest.raises(TemporaryFailure):
        session.attachment(MID, "2")


@pytest.mark.parametrize("hangs", [False, True])
def test_forwarding_has_a_deadline_for_every_piece(
    hangs: bool,
    server: Server,
    session: ImapSession,
    clock: Clock,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """100 MB can take more than 30 seconds. The server only has to go on answering."""
    monkeypatch.setattr(imap, "_CHUNK", 400)
    serve_attachment(server, "7bit", b"x" * 1900)
    fetch = server.handlers[0][1]
    assert callable(fetch)

    def slow(command: bytes) -> bytes:
        if hangs and b"<800." in command:
            clock.now += 31
            return b"* OK Searched 5%\r\n"
        if b"BODY.PEEK[2]" in command:
            clock.now += 16
        return fetch(command)

    server.on(b"UID FETCH", slow)
    if hangs:
        with pytest.raises(TemporaryFailure):
            session.original(MID, attachments=True)
        assert session.broken
    else:
        (attachment,) = session.original(MID, attachments=True).attachments
        assert attachment.data == b"x" * 1900


# --- folders


def test_folders(server: Server, session: ImapSession) -> None:
    server.on(
        b"LIST",
        b'* LIST (\\Subscribed \\Trash) "/" Trash\r\n'
        b"* STATUS Trash (MESSAGES 4 UNSEEN 1)\r\n"
        b'* LIST (\\Trash) "/" Papierkorb\r\n'
        b"* STATUS Papierkorb (MESSAGES 0 UNSEEN 0)\r\n"
        b'* LIST () "/" Sent\r\n'
        b'* LIST (\\Noselect) "/" "a b"\r\n'
        b'* LIST () "/" "Entw&APw-rfe/Gr&APYA3w-e &- mehr"\r\n'
        b'* LIST () "/" 123\r\n'
        b'* LIST () "/" bad&name\r\n'
        b'* LIST () "/" {3}\r\nx"y\r\n'
        b'* LIST () "/" inbox\r\n',
    )
    folders = {folder.name: folder for folder in session.folders()}
    assert folders["Trash"] == imap.Folder("Trash", "trash", 4, 1, subscribed=True)
    assert folders["Papierkorb"] == imap.Folder("Papierkorb", "trash", 0, 0)
    assert folders["Sent"].role == "sent"  # by name, because no folder has the flag
    assert folders["a b"] == imap.Folder("a b", None, None, None, selectable=False)
    # mailcow keeps no subscription for it, but mail programs always show it.
    assert folders["inbox"].role == "inbox" and folders["inbox"].subscribed
    assert {"Entwürfe/Größe & mehr", "123", 'x"y'} <= folders.keys()


def test_folder_name_is_quoted(server: Server, session: ImapSession) -> None:
    server.on(b"UID SORT", b"* SORT\r\n")
    session.search(SearchQuery(folder='Größe & "x\\'), None, 10)
    assert server.commands[0] == b'EXAMINE "Gr&APYA3w-e &- \\"x\\\\"'


@pytest.mark.parametrize("name", ["", "a\r\nb", "a\0b", "\ud800"])
def test_bad_folder_name_is_refused(server: Server, session: ImapSession, name: str) -> None:
    with pytest.raises(InvalidInput):
        session.search(SearchQuery(folder=name), None, 10)
    assert server.commands == []


# --- search


def test_search_criteria(server: Server, session: ImapSession) -> None:
    server.on(b"UID SORT", b"* SORT\r\n")
    query = SearchQuery(
        sender='a" OR ALL',
        recipient="bob",
        subject="Größe",
        since=date(2026, 1, 4),
        before=date(2026, 2, 3),
        unread=True,
        flagged=False,
        body="ALL",
    )
    page = session.search(query, None, 10)
    assert page == imap.SearchPage((), None, 0)
    assert server.commands[1].decode() == (
        "UID SORT (REVERSE ARRIVAL) UTF-8 SINCE 04-Jan-2026 BEFORE 03-Feb-2026 UNSEEN UNFLAGGED"
        ' FROM <a" OR ALL> OR TO <bob> OR CC <bob> BCC <bob> SUBJECT <Größe> BODY <ALL>'
    )


@pytest.mark.parametrize("bad", ["a\rb", "a\nb", "a\0b", "\ud800", "x" * 1001])
@pytest.mark.parametrize("name", ["sender", "recipient", "subject", "body"])
def test_bad_search_terms_are_refused(
    server: Server, session: ImapSession, name: str, bad: str
) -> None:
    query = SearchQuery(**{name: bad, "since": date(2026, 12, 1), "before": date(2026, 12, 2)})  # type: ignore[arg-type]
    with pytest.raises(InvalidInput):
        session.search(query, None, 10)
    assert server.commands == []


def test_body_search_needs_a_date_range(server: Server, session: ImapSession) -> None:
    server.on(b"UID SORT", b"* SORT\r\n")
    start = date(2025, 1, 1)
    today = datetime.now(UTC).date()
    for since, before in [
        (None, None),
        (None, start),
        (start, start + timedelta(days=367)),
        (today - timedelta(days=366), None),
    ]:
        with pytest.raises(InvalidInput):
            session.search(SearchQuery(body="x", since=since, before=before), None, 10)
    assert server.commands == []
    session.search(SearchQuery(body="x", since=start, before=start + timedelta(days=366)), None, 10)
    session.search(SearchQuery(body="x", since=today - timedelta(days=365)), None, 10)


@pytest.mark.parametrize("value", ["", " ", "\t"])
@pytest.mark.parametrize("name", ["sender", "recipient", "subject", "body"])
def test_empty_search_terms_are_refused(
    server: Server, session: ImapSession, name: str, value: str
) -> None:
    since = datetime.now(UTC).date()
    with pytest.raises(InvalidInput):
        session.search(SearchQuery(**{name: value, "since": since}), None, 10)  # type: ignore[arg-type]
    assert server.commands == []


def test_impossible_requests_are_refused(server: Server, session: ImapSession) -> None:
    for limit in (0, -1, 51):
        with pytest.raises(InvalidInput):
            session.search(SearchQuery(), None, limit)
    with pytest.raises(InvalidInput):
        session.search(SearchQuery(since=date(2026, 1, 2), before=date(2026, 1, 2)), None, 10)
    for cursor in ("", "x", "A" * 40, "A" * 10_000_000):
        with pytest.raises(InvalidInput):
            session.search(SearchQuery(), cursor, 10)
    assert server.commands == []


class Mailbox:
    """Answers SORT and FETCH for messages given as uid -> seconds of arrival."""

    def __init__(self, server: Server, messages: dict[int, int]) -> None:
        self.messages = messages
        self.fetches = 0
        server.on(b"UID SORT", self.sort)
        server.on(b"UID FETCH", self.fetch)

    def sort(self, _: bytes) -> bytes:
        order = sorted(self.messages, key=lambda uid: (-self.messages[uid], uid))
        return b"* SORT" + b"".join(b" %d" % uid for uid in order) + b"\r\n"

    def fetch(self, command: bytes) -> bytes:
        self.fetches += 1
        uids = [int(uid) for uid in command.split(b" ")[2].split(b",")]
        return b"".join(
            summary_row(uid, self.messages[uid]) for uid in uids if uid in self.messages
        )


def walk(session: ImapSession, limit: int, between: Callable[[], None] = lambda: None) -> list[int]:
    seen, cursor = [], None
    while True:
        page = session.search(SearchQuery(), cursor, limit)
        seen += [message.id.uid for message in page.messages]
        cursor = page.next_cursor
        if cursor is None:
            return seen
        between()


def test_pages_have_no_gaps_or_duplicates(server: Server, session: ImapSession) -> None:
    mailbox = Mailbox(server, {uid: uid // 7 for uid in range(1, 101)})
    seen = walk(session, 9)
    assert seen == sorted(mailbox.messages, key=lambda uid: (-(uid // 7), uid))


def test_pages_stay_correct_while_the_mailbox_changes(server: Server, session: ImapSession) -> None:
    mailbox = Mailbox(server, {uid: uid // 7 for uid in range(1, 101)})
    original = set(mailbox.messages)
    removed: set[int] = set()

    def change() -> None:
        # New mail arrives; the last message shown and its neighbours disappear.
        mailbox.messages[200 + len(mailbox.messages)] = 59
        last = shown[-1]
        for uid in (last - 1, last, last + 1):
            if mailbox.messages.pop(uid, None) is not None and uid not in shown:
                removed.add(uid)

    shown: list[int] = []
    cursor = None
    while True:
        page = session.search(SearchQuery(), cursor, 9)
        shown += [message.id.uid for message in page.messages]
        cursor = page.next_cursor
        if cursor is None:
            break
        change()
    assert len(shown) == len(set(shown))
    assert set(shown) == original - removed


def test_messages_deleted_during_the_search_are_skipped(
    server: Server, session: ImapSession
) -> None:
    mailbox = Mailbox(server, {uid: uid for uid in range(1, 31)})
    sort = mailbox.sort(b"")
    server.on(b"UID SORT", sort)
    for uid in range(11, 31):
        del mailbox.messages[uid]
    assert walk(session, 5) == list(range(10, 0, -1))


def test_cursor_belongs_to_folder_state_and_query(server: Server, session: ImapSession) -> None:
    Mailbox(server, {uid: uid for uid in range(1, 10)})
    cursor = session.search(SearchQuery(), None, 3).next_cursor
    with pytest.raises(InvalidInput):
        session.search(SearchQuery(unread=True), cursor, 3)
    server.on(b"EXAMINE", b"* 3 EXISTS\r\n* OK [UIDVALIDITY 78] valid\r\n")
    with pytest.raises(StaleId):
        session.search(SearchQuery(), cursor, 3)


class Selectable:
    """Messages given as uid -> (header, unread), arrived on day `uid` of December.

    SORT returns all of them whatever was asked for, as full-text search over-matches.
    """

    def __init__(self, server: Server, messages: dict[int, tuple[bytes, bool]]) -> None:
        self.messages = messages
        server.on(b"UID SORT", self.sort)
        server.on(b"UID FETCH", self.fetch)

    def sort(self, _: bytes) -> bytes:
        order = sorted(self.messages, reverse=True)
        return b"* SORT" + b"".join(b" %d" % uid for uid in order) + b"\r\n"

    def fetch(self, command: bytes) -> bytes:
        limit = int(re.findall(rb"<0\.(\d+)>", command)[0])  # the server cuts headers there
        return b"".join(
            row(
                uid,
                b"FLAGS (%s)" % (b"" if self.messages[uid][1] else b"\\SEEN"),
                b'INTERNALDATE "%02d-Dec-2026 10:00:00 +0100"' % uid,
                b"RFC822.SIZE 100",
                b"BODY[HEADER.FIELDS (FROM)]<0> " + literal(self.messages[uid][0][:limit]),
            )
            for uid in numbers(command.split(b" ")[2])
        )


def mail(sender: str, subject: str = "s", to: str = "me@x.org", extra: str = "") -> bytes:
    return f"From: {sender}\r\nTo: {to}\r\nSubject: {subject}\r\n{extra}\r\n".encode()


def test_select_computes_the_statistics(server: Server, session: ImapSession) -> None:
    messages = {uid: (mail("Ann <ann@x.org>"), uid % 3 == 0) for uid in range(1, 13)}
    messages[2] = (mail("BOB@x.org"), False)
    messages[3] = (mail("Bob <bob@x.org>"), True)
    Selectable(server, messages)
    result = session.select(SearchQuery(), limit=1000)
    assert result.mids == tuple(MessageId("INBOX", 77, uid) for uid in range(12, 0, -1))
    assert result.uidvalidity == 77
    assert result.unread == 4
    assert (result.oldest, result.newest) == (date(2026, 12, 1), date(2026, 12, 12))
    assert result.senders == (("ann@x.org", 10), ("bob@x.org", 2))
    assert [m.id.uid for m in result.sample_new] == [12, 11, 10, 9, 8]
    assert [m.id.uid for m in result.sample_old] == [1, 2, 3, 4, 5]
    assert server.commands[1] == b"UID SORT (REVERSE ARRIVAL) UTF-8 ALL"


def test_select_names_at_most_ten_senders(server: Server, session: ImapSession) -> None:
    Selectable(server, {uid: (mail(f"a{uid % 12}@x.org"), False) for uid in range(1, 26)})
    result = session.select(SearchQuery(), limit=1000)
    assert len(result.senders) == 10
    assert result.senders[0] == ("a1@x.org", 3)


def test_select_fetches_in_blocks(server: Server, session: ImapSession) -> None:
    Selectable(server, {uid: (mail("a@x.org"), False) for uid in range(1, 251)})
    server.on(b"EXAMINE ", b"* 250 EXISTS\r\n* OK [UIDVALIDITY 77] valid\r\n")
    server.on(
        b"UID FETCH",
        lambda command: b"".join(summary_row(uid) for uid in numbers(command.split(b" ")[2])),
    )
    result = session.select(SearchQuery(), limit=1000)
    assert [mid.uid for mid in result.mids] == list(range(250, 0, -1))
    fetches = [command for command in server.commands if command.startswith(b"UID FETCH")]
    assert [len(numbers(command.split(b" ")[2])) for command in fetches] == [100, 100, 50]


@pytest.mark.parametrize(
    ("query", "matching"),
    [
        ({"sender": "ANN@x.org"}, [1, 4]),
        ({"sender": "Ann Müller"}, [4]),
        ({"subject": "invoice"}, [1, 2]),
        ({"subject": "GRÜSSE"}, [3]),
        ({"recipient": "carl"}, [2, 3, 4]),
        ({"sender": "ann", "subject": "invoice"}, [1]),
    ],
)
def test_select_checks_the_headers_itself(
    server: Server, session: ImapSession, query: dict[str, str], matching: list[int]
) -> None:
    Selectable(
        server,
        {
            1: (mail("ann@x.org", "Your Invoice 7"), True),
            2: (mail("bob@x.org", "=?utf-8?q?invoice?=", extra="Cc: carl@x.org\r\n"), True),
            3: (mail("eve@x.org", "=?utf-8?b?R3LDvMOfZQ==?=", to="Carl <c@y.org>"), False),
            4: (
                mail('"=?utf-8?q?Ann_M=C3=BCller?=" <ann@x.org>', "x", extra="Bcc: carl@x\r\n"),
                False,
            ),
        },
    )
    since = date(2026, 12, 1)
    result = session.select(SearchQuery(body="text", since=since, **query), limit=10)  # type: ignore[arg-type]
    assert sorted(mid.uid for mid in result.mids) == matching
    assert result.unread == len({1, 2} & set(matching))
    assert sum(count for _, count in result.senders) == len(matching)
    assert b"BCC" in server.commands[-1]


def test_select_leaves_out_messages_that_are_gone(server: Server, session: ImapSession) -> None:
    fake = Selectable(server, {uid: (mail("a@x.org"), True) for uid in range(1, 5)})
    server.on(b"UID SORT", fake.sort(b""))
    del fake.messages[2]
    server.on(
        b"UID FETCH",
        lambda command: b"".join(summary_row(uid) for uid in (1, 3, 4)),
    )
    assert [mid.uid for mid in session.select(SearchQuery(), limit=10).mids] == [4, 3, 1]


def test_select_of_nothing_is_empty(server: Server, session: ImapSession) -> None:
    server.on(b"UID SORT", b"* SORT\r\n")
    result = session.select(SearchQuery(), limit=10)
    assert result == imap.SelectionResult((), 0, date.min, date.min, (), 77, (), ())


def test_select_takes_up_to_the_limit_and_refuses_more(
    server: Server, session: ImapSession
) -> None:
    fake = Selectable(server, {uid: (mail("a@x.org"), False) for uid in range(1, 6)})
    assert len(session.select(SearchQuery(), limit=5).mids) == 5
    fake.messages[6] = (mail("a@x.org"), False)
    server.commands.clear()
    with pytest.raises(TooLarge) as caught:
        session.select(SearchQuery(), limit=5)
    assert "5" in str(caught.value)
    assert not any(command.startswith(b"UID FETCH") for command in server.commands)
    assert not session.broken


def test_select_reads_cut_headers_again(server: Server, session: ImapSession) -> None:
    to = ",\r\n ".join(f"person{n}@example.org" for n in range(900))  # more than 16 KiB
    long = f"To: {to}\r\nFrom: ann@x.org\r\nSubject: invoice\r\n\r\n".encode()
    Selectable(server, {1: (long, True), 2: (mail("ann@x.org", "invoice"), False)})
    result = session.select(SearchQuery(subject="invoice", sender="ann"), limit=10)
    assert [mid.uid for mid in result.mids] == [2, 1]
    assert result.senders == (("ann@x.org", 2),)
    assert result.sample_old[0].subject == "invoice"
    again = [command for command in server.commands if b"<0.65536>" in command]
    assert [command.split(b" ")[2] for command in again] == [b"1"]


def test_select_counts_only_exact_matches(server: Server, session: ImapSession) -> None:
    messages = {uid: (mail("bob@x.org"), False) for uid in range(1, 9)}
    messages |= {uid: (mail("ann@x.org"), False) for uid in (2, 5, 7)}
    fake = Selectable(server, messages)
    result = session.select(SearchQuery(sender="ann"), limit=3)
    assert [mid.uid for mid in result.mids] == [7, 5, 2]
    fake.messages[1] = (mail("ann@x.org"), False)
    with pytest.raises(TooLarge) as caught:
        session.select(SearchQuery(sender="ann"), limit=3)
    assert "More than 3 messages match" in str(caught.value)
    assert not session.broken


def test_select_checks_a_bounded_number_of_candidates(server: Server, session: ImapSession) -> None:
    fake = Selectable(server, {uid: (mail("bob@x.org"), False) for uid in range(1, 9)})
    assert session.select(SearchQuery(sender="ann"), limit=2).mids == ()
    fake.messages[9] = (mail("bob@x.org"), False)
    server.commands.clear()
    with pytest.raises(TooLarge) as caught:
        session.select(SearchQuery(sender="ann"), limit=2)
    assert "possible matches" in str(caught.value)
    fetched = [c for c in server.commands if c.startswith(b"UID FETCH")]
    assert sum(len(numbers(command.split(b" ")[2])) for command in fetched) == 8
    assert not session.broken


@pytest.mark.parametrize("term", ["your  invoice", "your\tinvoice"])
def test_select_ignores_how_words_are_spaced(
    server: Server, session: ImapSession, term: str
) -> None:
    Selectable(server, {1: (mail("a@x.org", "Your   invoice"), False)})
    assert len(session.select(SearchQuery(subject=term), limit=10).mids) == 1


def test_summary(server: Server, session: ImapSession) -> None:
    header = (
        b"From: =?utf-8?q?J=C3=B6rg?= <j@example.org>\r\nTo: a@example.org, b@example.org\r\n"
        b"Cc: c@example.org\r\nSubject: Hi\r\n there\r\n"
        b"Date: Wed, 23 Dec 2026 09:00:00 +0000\r\n\r\n"
    )
    server.on(b"UID SORT", b"* SORT 5\r\n")
    server.on(b"UID FETCH", summary_row(5, 7, header))
    page = session.search(SearchQuery(), None, 10)
    (message,) = page.messages
    assert page.total == 1 and page.next_cursor is None
    assert message.id == MID
    assert message.sender == imap.Address("Jörg", "j@example.org")
    assert [a.email for a in message.to + message.cc] == [f"{c}@example.org" for c in "abc"]
    assert message.subject == "Hi there"
    assert message.date == datetime(2026, 12, 23, 9, tzinfo=UTC)
    assert message.received == datetime(2026, 12, 23, 9, 0, 7, tzinfo=UTC)
    assert (message.unread, message.flagged, message.size) == (False, False, 100)
    assert not message.partial
    for text in ("Hi", "example", "J"):
        assert text not in repr(message).replace("ImapSession", "")
    assert b"BODY.PEEK[" in server.commands[-1]


@pytest.mark.parametrize(
    "header",
    [
        b"From: a@example.org\r\nFrom: b@example.org\r\n\r\n",
        b"From: a@example.org, b@example.org\r\n\r\n",
        b"From: a@x.example\rFrom: Boss <ceo@company.example>\r\n\r\n",
        b"From: <ceo@company.example> <evil@x.example>\r\n\r\n",
        b"From: Boss <ceo@company.example>: evil@x.example\r\n\r\n",
    ],
)
def test_more_than_one_sender_is_marked(
    server: Server, session: ImapSession, header: bytes
) -> None:
    serve_message(server, TEXT % 2, {b"1": b"hi"}, header)
    message = session.message(MID)
    assert message.sender_ambiguous and message.summary.sender_ambiguous
    serve_message(server, TEXT % 2, {b"1": b"hi"}, b"From: a@example.org\r\n\r\n")
    assert not session.message(MID).sender_ambiguous


def test_cut_header_makes_the_sender_ambiguous(server: Server, session: ImapSession) -> None:
    # A second From may follow the padding.
    header = b"From: a@example.org\r\nTo: "
    for limit, read in (
        (16 * 1024, lambda: session.search(SearchQuery(), None, 1).messages[0]),
        (64 * 1024, lambda: session.message(MID).summary),
    ):
        for size in (limit, limit - 1):
            server.on(b"UID SORT", b"* SORT 5\r\n")
            serve_message(server, TEXT % 2, {b"1": b"hi"}, header.ljust(size, b"x"))
            assert read().sender_ambiguous == (size == limit)


def test_bare_cr_does_not_start_a_header(server: Server, session: ImapSession) -> None:
    header = b"Subject: hi\rFrom: Boss <ceo@company.example>\r\nFrom: a@example.org\r\n\r\n"
    serve_message(server, TEXT % 2, {b"1": b"hi"}, header)
    summary = session.message(MID).summary
    assert summary.sender == imap.Address("", "a@example.org")
    assert summary.subject == "hi From: Boss <ceo@company.example>"
    assert not summary.sender_ambiguous


# --- messages

TEXT = b'("text" "plain" ("charset" "utf-8") NIL NIL "8bit" %d 1 NIL NIL NIL NIL)'


def serve_message(
    server: Server, structure: bytes, bodies: dict[bytes, bytes], header: bytes = b"\r\n"
) -> None:
    def fetch(command: bytes) -> bytes:
        match = re.search(rb"BODY\.PEEK\[([0-9.]+)\]<(\d+)\.(\d+)>", command)
        if match is None:
            return summary_row(5, 0, header).replace(
                b" FLAGS", b" BODYSTRUCTURE %s FLAGS" % structure
            )
        start, count = int(match[2]), int(match[3])
        data = bodies[match[1]][start : start + count]
        return row(5, b"BODY[%s]<%d> " % (match[1], start) + literal(data))

    server.on(b"UID FETCH 5 ", fetch)


def test_body_continues_exactly_at_the_offset(server: Server, session: ImapSession) -> None:
    text = "".join(f"{i:06}ä" for i in range(18_000))
    serve_message(server, TEXT % len(text.encode()), {b"1": text.encode()})
    offset: int | None = 0
    pieces = []
    while offset is not None:
        message = session.message(MID, offset)
        assert message.body_offset == offset
        pieces.append(message.body)
        offset = message.next_offset
    assert [len(piece) for piece in pieces] == [50_000, 50_000, 26_000]
    assert "".join(pieces) == text
    assert not message.partial
    for bad in (-1, len(text) + 1):
        with pytest.raises(InvalidInput):
            session.message(MID, bad)


def test_folded_base64_is_complete(server: Server, session: ImapSession) -> None:
    def fold(content: bytes) -> bytes:
        line = base64.b64encode(content)
        return b"\r\n ".join([line[:998], *(line[i : i + 997] for i in range(998, len(line), 997))])

    content = bytes(range(250)) * 4  # 1000 bytes, the limit
    serve_attachment(server, "base64", fold(content))
    assert session.attachment(MID, "2").data == content
    assert not session.attachment(MID, "2").damaged
    text = "0123456789" * 400
    data = fold(text.encode())
    serve_message(server, TEXT.replace(b"8bit", b"base64") % len(data), {b"1": data})
    message = session.message(MID)
    assert message.body == text and not message.partial


def test_damaged_base64_is_marked(server: Server, session: ImapSession) -> None:
    data = b"QUFB\r\nQQ==\r\nThis is a footer\r\n"
    serve_attachment(server, "base64", data)
    attachment = session.attachment(MID, "2")
    assert (attachment.data, attachment.damaged) == (b"AAAA", True)
    serve_attachment(server, "base64", b"QUFB\r\nQQ==\r\n")
    assert not session.attachment(MID, "2").damaged
    serve_message(server, TEXT.replace(b"8bit", b"base64") % len(data), {b"1": data})
    message = session.message(MID)
    assert (message.body, message.partial) == ("AAAA", True)


def test_unrelated_updates_do_not_use_up_the_size_limit(
    server: Server, session: ImapSession
) -> None:
    serve_message(server, TEXT % 2, {b"1": b"hi"})
    fetch = server.handlers[0][1]
    assert callable(fetch)
    updates = b"".join(b"* %d FETCH (FLAGS (\\Seen))\r\n" % i for i in range(1, 25_000))
    assert 512 * 1024 < len(updates) < 1024 * 1024
    server.on(rb"UID FETCH 5 \(UID BODY\.PEEK\[1\]", lambda command: updates + fetch(command))
    assert session.message(MID).body == "hi"


def test_message_only_reads(server: Server, session: ImapSession) -> None:
    serve_message(server, TEXT % 2, {b"1": b"hi"})
    session.message(MID)
    session.attachment(MID, "1")
    for command in server.commands:
        assert command.startswith((b"EXAMINE", b"UID FETCH"))
        assert not re.search(rb"BODY\[|RFC822(?!\.SIZE)", command)


def test_message_headers(server: Server, session: ImapSession) -> None:
    header = (
        b"From: a@example.org\r\nReply-To: r@example.org\r\nMessage-ID: <m@x>\r\n"
        b"In-Reply-To: <p@x>\r\nReferences: <o@x> <p@x>\r\n\r\n"
    )
    serve_message(server, TEXT % 2, {b"1": b"hi"}, header)
    message = session.message(MID)
    assert message.body == "hi"
    assert message.reply_to == (imap.Address("", "r@example.org"),)
    assert message.message_id == "<m@x>"
    assert message.in_reply_to == "<p@x>"
    assert message.references == ("<o@x>", "<p@x>")
    assert "hi" not in repr(message)


def test_blank_plain_text_falls_back_to_html(server: Server, session: ImapSession) -> None:
    html = b'("text" "html" NIL NIL NIL "7bit" 9 1 NIL NIL NIL NIL)'
    structure = b"(" + TEXT % 3 + html + b' "alternative" NIL NIL NIL)'
    serve_message(server, structure, {b"1": b" \r\n", b"2": b"<p>text</p>"})
    message = session.message(MID)
    assert (message.body, message.body_format) == ("text", "html")
    serve_message(server, structure, {b"1": b"abc", b"2": b"<p>text</p>"})
    message = session.message(MID)
    assert (message.body, message.body_format) == ("abc", "plain")


def test_no_text_part(server: Server, session: ImapSession) -> None:
    serve_message(
        server, b'("image" "png" ("name" "a.png") NIL NIL "base64" 400 NIL NIL NIL NIL)', {}
    )
    message = session.message(MID)
    assert (message.body, message.body_format, message.next_offset) == ("", None, None)
    (attachment,) = message.attachments
    assert (attachment.part, attachment.filename, attachment.content_type) == (
        *("1", "a.png", "image/png"),
    )
    assert not message.partial


def test_huge_body_is_partial(
    server: Server, session: ImapSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(imap, "MAX_BODY_BYTES", 1000)
    structure = b"(" + TEXT % 800 + TEXT % 800 + TEXT % 800 + b' "mixed" NIL NIL NIL)'
    serve_message(server, structure, {b"%d" % i: b"x" * 800 for i in (1, 2, 3)})
    message = session.message(MID)
    assert message.partial
    assert message.body.count("x") == 1000


def test_huge_header_is_partial(server: Server, session: ImapSession) -> None:
    header = b"Subject: s\r\nTo: " + b"a@example.org, " * 5000
    serve_message(server, TEXT % 2, {b"1": b"hi"}, header[: 64 * 1024])
    message = session.message(MID)
    assert message.partial and message.summary.partial
    assert len(message.summary.to) == 100
    assert message.body == "hi"


def test_message_that_is_gone_or_stale(server: Server, session: ImapSession) -> None:
    server.on(b"UID FETCH", b"")
    for call in (session.message, session.thread):
        with pytest.raises(NotFound):
            call(MID)
        with pytest.raises(StaleId):
            call(MessageId("INBOX", 76, 5))
    with pytest.raises(StaleId):
        session.attachment(MessageId("INBOX", 76, 5), "1")


# --- attachments


def serve_attachment(server: Server, encoding: str, data: bytes, size: int | None = None) -> None:
    structure = (
        b"(" + TEXT % 2 + b'("application" "x" ("name" "a/b.bin") NIL NIL "%s" %d NIL NIL NIL NIL)'
        b' "mixed" NIL NIL NIL)'
    ) % (encoding.encode(), len(data) if size is None else size)
    serve_message(server, structure, {b"1": b"hi", b"2": data})


def test_attachment(server: Server, session: ImapSession, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(imap, "_CHUNK", 100)
    content = bytes(range(250)) * 4
    serve_attachment(server, "base64", base64.encodebytes(content))
    attachment = session.attachment(MID, "2")
    assert attachment.data == content
    assert attachment.filename == "a_b.bin"
    assert attachment.content_type == "application/x"
    assert len(repr(attachment)) < 200
    assert session.attachment(MID, "1").text() == "hi"


@pytest.mark.parametrize("part", ["", "0", "3", "2.1", "1]", "HEADER", "1 ", "²", "2\r\n"])
def test_unknown_part_is_not_requested(server: Server, session: ImapSession, part: str) -> None:
    serve_attachment(server, "base64", b"QUFB")
    with pytest.raises(NotFound):
        session.attachment(MID, part)
    assert len(server.commands) == 2


def test_encoded_size_is_checked_before_fetching(server: Server, session: ImapSession) -> None:
    serve_attachment(server, "base64", b"QUFB", size=3000)
    with pytest.raises(TooLarge):
        session.attachment(MID, "2")
    assert len(server.commands) == 2
    assert not session.broken


def test_decoded_size_is_checked(server: Server, session: ImapSession) -> None:
    serve_attachment(server, "base64", base64.b64encode(b"x" * 1001))
    with pytest.raises(TooLarge):
        session.attachment(MID, "2")
    serve_attachment(server, "base64", base64.b64encode(b"x" * 1000))
    assert len(session.attachment(MID, "2").data) == 1000


def test_quoted_printable_overhead_is_no_reason_to_refuse(
    server: Server, session: ImapSession
) -> None:
    line = b"=41" * 25 + b"=\r\n"
    serve_attachment(server, "quoted-printable", line * 40)
    assert session.attachment(MID, "2").data == b"A" * 1000
    serve_attachment(server, "quoted-printable", b"=41=\r\n" * 1000)
    assert session.attachment(MID, "2").data == b"A" * 1000


# --- search in periods


class Dated:
    """A folder with messages that arrived so many days ago. Every SORT takes `cost` seconds."""

    def __init__(self, server: Server, clock: Clock, ages: dict[int, int], cost: int = 0) -> None:
        self.today = datetime.now(UTC).date()
        self.days = {uid: self.today - timedelta(days=age) for uid, age in ages.items()}
        self.clock = clock
        self.cost = cost
        self.periods: list[tuple[date | None, date | None]] = []
        server.on(b"UID SORT", self.sort)
        server.on(b"UID FETCH", self.fetch)

    def newest_first(self) -> list[tuple[int, date]]:
        return sorted(self.days.items(), key=lambda item: (-item[1].toordinal(), item[0]))

    def sort(self, command: bytes) -> bytes:
        def bound(key: bytes) -> date | None:
            found = re.search(key + rb" (\d\d-\w{3}-\d{4})", command)
            return datetime.strptime(found[1].decode(), "%d-%b-%Y").date() if found else None

        since, before = bound(b"SINCE"), bound(b"BEFORE")
        self.periods.append((since, before))
        self.clock.now += self.cost
        found_uids = [
            uid
            for uid, day in self.newest_first()
            if (since is None or day >= since) and (before is None or day < before)
        ]
        return b"* SORT" + b"".join(b" %d" % uid for uid in found_uids) + b"\r\n"

    def fetch(self, command: bytes) -> bytes:
        return b"".join(
            row(
                uid,
                b"FLAGS ()",
                b'INTERNALDATE "%s 10:00:00 +0000"' % self.days[uid].strftime("%d-%b-%Y").encode(),
                b"RFC822.SIZE 100",
                b"BODY[HEADER.FIELDS (FROM)]<0> " + literal(b"Subject: s\r\n\r\n"),
            )
            for uid in numbers(command.split(b" ")[2])
            if uid in self.days
        )


BY_SUBJECT = SearchQuery(subject="s")


def every_page(
    login: Callable[[], ImapSession], query: SearchQuery, limit: int
) -> list[imap.SearchPage]:
    """Follow the cursors, with a new session when one is lost, as the pool does."""
    session = login()
    pages = [session.search(query, None, limit)]
    while cursor := pages[-1].next_cursor:
        assert len(pages) < 200
        if session.broken:
            session.close()
            session = login()
        pages.append(session.search(query, cursor, limit))
    session.close()
    return pages


def test_small_folder_is_searched_completely(
    server: Server, session: ImapSession, clock: Clock
) -> None:
    folder = Dated(server, clock, {1: 0, 2: 40, 3: 500})
    page = session.search(BY_SUBJECT, None, 10)
    assert [message.id.uid for message in page.messages] == [1, 2, 3]
    assert (page.total, page.next_cursor, page.reached_back) == (3, None, None)
    first = folder.today - timedelta(days=29)
    assert folder.periods[:2] == [(first, None), (first - timedelta(days=60), first)]
    assert folder.periods[-1][0] is None  # everything older


def test_slow_search_returns_what_it_found(
    server: Server, session: ImapSession, clock: Clock
) -> None:
    folder = Dated(server, clock, {1: 0, 2: 40, 3: 5000}, cost=10)
    page = session.search(BY_SUBJECT, None, 10)
    assert [message.id.uid for message in page.messages] == [1, 2]
    assert page.total is None and page.next_cursor
    assert page.reached_back == folder.periods[-1][0]
    assert len(folder.periods) == 2 and not session.broken  # a third one would not fit


def test_slow_search_without_matches_is_not_final(
    server: Server, session: ImapSession, clock: Clock
) -> None:
    Dated(server, clock, {1: 5000}, cost=26)
    page = session.search(BY_SUBJECT, None, 10)
    assert page.messages == () and page.total is None
    assert page.next_cursor and page.reached_back


def test_period_that_takes_too_long_keeps_what_was_found(
    server: Server, session: ImapSession, clock: Clock
) -> None:
    folder = Dated(server, clock, {1: 0, 2: 5000})

    def slow(command: bytes) -> bytes:
        clock.now += 26 if folder.periods else 1
        return folder.sort(command)

    server.on(b"UID SORT", slow)
    page = session.search(BY_SUBJECT, None, 10)
    assert [message.id.uid for message in page.messages] == [1]
    assert page.total is None and page.next_cursor
    assert page.reached_back == folder.periods[0][0]
    assert session.broken  # the answer was not read


@pytest.mark.parametrize("answer", [b"close", b"", b"NO x"])
def test_failed_later_period_is_an_error(
    server: Server, session: ImapSession, clock: Clock, answer: bytes
) -> None:
    folder = Dated(server, clock, {1: 100})

    def fail(command: bytes) -> bytes:
        server.on(b"UID SORT", answer)
        return folder.sort(command)

    server.on(b"UID SORT", fail)
    with pytest.raises(MailError):
        session.search(BY_SUBJECT, None, 10)


@pytest.mark.parametrize("limit", [1, 2, 50])
def test_search_of_the_text_resumes_across_periods(
    server: Server, session: ImapSession, clock: Clock, limit: int
) -> None:
    ages = dict(enumerate([0, 29, 30, 31, 89, 90, 209, 210, 300], start=1))
    folder = Dated(server, clock, ages)
    query = SearchQuery(body="word", since=folder.today - timedelta(days=300))
    pages = every_page(lambda: session, query, limit)
    assert [message.id.uid for page in pages for message in page.messages] == list(ages)
    assert pages[-1].total == len(ages) and pages[-1].next_cursor is None
    assert len({since for since, _ in folder.periods}) == 4  # 30, 60, 120 days and the rest
    assert all(b"BODY <word>" in sent for sent in server.commands if b"SORT" in sent)


def test_timeout_while_a_later_period_is_fetched_gives_a_cursor(
    server: Server, settings: Settings, clock: Clock
) -> None:
    folder = Dated(server, clock, {1: 0, 2: 40})

    def slow(command: bytes) -> bytes:
        if numbers(command.split(b" ")[2]) == [2]:
            clock.now += 26
        return folder.fetch(command)

    server.on(b"UID FETCH", slow)
    session = ImapSession.login(settings, MAILBOX, PASSWORD, clock=clock)
    page = session.search(BY_SUBJECT, None, 10)
    assert [message.id.uid for message in page.messages] == [1]
    assert page.next_cursor and page.total is None
    assert page.reached_back == folder.periods[0][0]
    assert session.broken
    session.close()

    server.on(b"UID FETCH", folder.fetch)
    session = ImapSession.login(settings, MAILBOX, PASSWORD, clock=clock)
    rest = session.search(BY_SUBJECT, page.next_cursor, 10)
    assert [message.id.uid for message in rest.messages] == [2]
    assert rest.total == 2 and rest.next_cursor is None
    session.close()


@pytest.mark.parametrize("limit", [1, 2, 3, 50])
@pytest.mark.parametrize("cost", [0, 4, 9, 26])
def test_following_the_cursor_gives_every_message_once(
    server: Server, settings: Settings, clock: Clock, limit: int, cost: int
) -> None:
    ages = dict(enumerate([0, 0, 1, 29, 30, 31, 89, 90, 200, 700, 701, 702, 790], start=1))
    folder = Dated(server, clock, ages, cost=cost)
    # With a start date, as periods that take this long do not get longer.
    query = SearchQuery(subject="s", since=folder.today - timedelta(days=800))

    def login() -> ImapSession:
        return ImapSession.login(settings, MAILBOX, PASSWORD, clock=clock)

    pages = every_page(login, query, limit)
    found = [message.id.uid for page in pages for message in page.messages]
    assert found == list(ages)
    assert [page.total for page in pages if page.total is not None] == [13] * sum(
        page.total is not None for page in pages
    )
    assert pages[-1].total == 13
    for page in pages:
        assert (page.total is None) == (page.reached_back is not None)


def test_search_in_periods_keeps_to_the_dates(
    server: Server, session: ImapSession, clock: Clock
) -> None:
    folder = Dated(server, clock, {1: 5, 2: 45, 3: 200, 4: 400})
    since, before = folder.today - timedelta(days=250), folder.today - timedelta(days=10)
    page = session.search(SearchQuery(subject="s", since=since, before=before), None, 10)
    assert [message.id.uid for message in page.messages] == [2, 3]
    assert page.total == 2 and page.next_cursor is None
    assert folder.periods[0] == (before - timedelta(days=30), before)
    assert folder.periods[-1][0] == since


def test_search_without_text_is_not_split(
    server: Server, session: ImapSession, clock: Clock
) -> None:
    folder = Dated(server, clock, {1: 5000})
    assert session.search(SearchQuery(unread=True), None, 10).total == 1
    assert folder.periods == [(None, None)]


# --- threads


class Conversations:
    """A folder with messages given as uid -> headers. Answers as Dovecot does."""

    def __init__(self, server: Server, headers: dict[int, bytes]) -> None:
        self.server = server
        self.uids = sorted(headers)
        self.positions = {uid: number for number, uid in enumerate(self.uids, start=1)}
        self.headers = headers
        self.read = 0
        server.on(b"EXAMINE", b"* %d EXISTS\r\n* OK [UIDVALIDITY 77] valid\r\n" % len(self.uids))
        server.on(b"UID SEARCH", self.search)
        server.on(b"UID FETCH", self.fetch)

    def search(self, command: bytes) -> bytes:
        found = re.fullmatch(rb"UID SEARCH (\d+):(\d+|\*)", command)
        assert found, command
        last = len(self.uids) if found[2] == b"*" else int(found[2])
        uids = self.uids[int(found[1]) - 1 : last]
        return b"* SEARCH" + b"".join(b" %d" % uid for uid in uids) + b"\r\n"

    def fetch(self, command: bytes) -> bytes:
        rows = []
        limit = re.search(rb"<0\.(\d+)>", command)
        for uid in numbers(command.split(b" ")[2]):
            if uid not in self.headers:
                continue
            sequence = b"* %d FETCH" % self.positions[uid]
            if b"REFERENCES" in command:
                assert limit
                self.read += 1
                header = literal(self.headers[uid][: int(limit[1])])
                answer = row(uid, b"BODY[HEADER.FIELDS (MESSAGE-ID)]<0> " + header)
            else:
                answer = summary_row(uid)
            rows.append(re.sub(rb"^\* \d+ FETCH", sequence, answer))
        return b"".join(rows)


def linked(own: int, *references: int, reply_to: int | None = None) -> bytes:
    lines = [b"Message-ID: <%d@x>" % own]
    if references:
        lines.append(b"References:" + b"".join(b"\r\n <%d@x>" % each for each in references))
    if reply_to is not None:
        lines.append(b"In-Reply-To: <%d@x>" % reply_to)
    return b"\r\n".join(lines) + b"\r\n\r\n"


def uids_of(thread: imap.Thread) -> list[int]:
    return [message.id.uid for message in thread.messages]


def test_thread(server: Server, session: ImapSession) -> None:
    headers = {
        1: linked(1),
        2: linked(2, 100),  # 100 is not in this folder, but 5 refers to it, too
        3: linked(3, reply_to=9),
        4: b"\r\n",
        5: linked(5, 100, 101),
        6: b"Subject: no ID\r\n\r\n",
        7: linked(7, 1),
        8: linked(8, 200, reply_to=5),  # only without References (RFC 5256)
        9: linked(9, 5),
    }
    Conversations(server, headers)
    thread = session.thread(MID)
    assert uids_of(thread) == [2, 3, 5, 9]
    assert not thread.truncated and not thread.incomplete
    assert uids_of(session.thread(replace(MID, uid=6))) == [6]
    assert uids_of(session.thread(replace(MID, uid=1))) == [1, 7]


def test_long_thread_is_cut_but_contains_the_message(server: Server, session: ImapSession) -> None:
    Conversations(server, {uid: linked(uid, 1) for uid in range(1, 60)})
    thread = session.thread(MID)
    assert uids_of(thread) == [5, *range(11, 60)]
    assert thread.truncated and not thread.incomplete


@pytest.mark.parametrize(
    ("position", "first", "last"),
    [
        (1, 1, 1000),
        (300, 1, 1000),
        (501, 1, 1000),
        (1000, 500, 1499),
        (2500, 2000, 2999),
        (2501, 2001, 3000),
        (3000, 2001, 3000),
    ],
)
def test_only_the_nearest_messages_are_read(
    server: Server, session: ImapSession, position: int, first: int, last: int
) -> None:
    """The server may never have read the others, and needs a while for each."""
    uids = [number * 1000 + number % 7 for number in range(1, 3001)]  # with gaps
    folder = Conversations(server, dict.fromkeys(uids, linked(1)))
    asked: list[int] = []
    fetch = folder.fetch

    def count(command: bytes) -> bytes:
        if b"REFERENCES" in command:
            asked.extend(numbers(command.split(b" ")[2]))
        return fetch(command)

    server.on(b"UID FETCH", count)
    thread = session.thread(replace(MID, uid=uids[position - 1]))
    assert asked[:1000] == uids[first - 1 : last]
    assert sorted(asked) == uids  # then step by step all others
    assert uids[position - 1] in uids_of(thread)
    assert not thread.incomplete


def test_folder_that_is_read_completely(server: Server, session: ImapSession) -> None:
    folder = Conversations(server, {uid: linked(uid, uid - 1) for uid in range(1, 1001)})
    thread = session.thread(MID)
    assert folder.read == 1000 and len(thread.messages) == 50
    assert not thread.incomplete


def test_messages_that_vanish_meanwhile(server: Server, session: ImapSession) -> None:
    """Then the positions have changed, or a message is listed that no longer exists."""
    folder = Conversations(server, {uid: linked(uid, 5) for uid in range(1, 10)})
    server.on(b"UID SEARCH", b"* SEARCH 7 8 9 10\r\n")
    assert uids_of(session.thread(MID)) == [5, 7, 8, 9]
    del folder.headers[5]
    with pytest.raises(NotFound):
        session.thread(MID)


@pytest.mark.parametrize("position", [1, 6000, 12_000])
def test_very_large_folder_is_not_read_completely(
    server: Server, session: ImapSession, position: int
) -> None:
    folder = Conversations(server, dict.fromkeys(range(1, 12_001), linked(1)))
    thread = session.thread(replace(MID, uid=position))
    assert folder.read == 10_000
    assert thread.incomplete and thread.truncated
    assert position in uids_of(thread)


def test_thread_stops_when_the_time_is_up(
    server: Server, session: ImapSession, clock: Clock
) -> None:
    folder = Conversations(server, dict.fromkeys(range(1, 5001), linked(1)))

    def slow(command: bytes) -> bytes:
        clock.now += 0.6
        return folder.fetch(command)

    server.on(b"UID FETCH", slow)
    thread = session.thread(MID)
    assert 1000 < folder.read < 2000
    assert thread.incomplete and len(thread.messages) == 50
    assert not session.broken


def test_long_conversation_says_how_much_memory_it_needs(
    server: Server, session: ImapSession
) -> None:
    """An ordinary amount is not enough for 10,000 messages."""
    headers = {}
    for uid in range(1, 10_001):
        names = b"".join(b"<%x-%x>" % (uid, number) for number in range(10))
        headers[uid] = b"Message-ID: <%d@x>\r\nReferences: <1@x> " % uid + names + b"\r\n\r\n"
    Conversations(server, headers)
    with pytest.raises(NeedsRoom) as caught:
        session.thread(MID, room=ORDINARY)
    assert not any(b"SEARCH" in sent for sent in server.commands)
    size = caught.value.size
    assert peak_of(lambda: session.thread(MID, room=size)) < size < 40 * MIB


def test_headers_that_are_cut_are_mentioned(server: Server, session: ImapSession) -> None:
    long = linked(1, *range(1000, 3000))
    Conversations(server, {1: long, 5: linked(5, 1000)})
    thread = session.thread(MID)
    assert uids_of(thread) == [1, 5] and thread.incomplete


def test_slow_thread(server: Server, session: ImapSession, clock: Clock) -> None:
    """Dovecot keeps what it has read, so a second attempt gets further."""
    folder = Conversations(server, {uid: linked(1) for uid in range(1, 1001)})

    def slow(command: bytes) -> bytes:
        clock.now += 4
        return folder.fetch(command)

    server.on(b"UID FETCH", slow)
    with pytest.raises(TemporaryFailure, match="second attempt often works") as caught:
        session.thread(MID)
    assert caught.value.__context__ is None and session.broken


def test_memory_for_a_thread(server: Server, session: ImapSession) -> None:
    """An ordinary amount is enough, whatever the messages contain."""
    headers = {}
    for uid in range(1, 1001):
        names = b"".join(b"<%x-%x>" % (uid, number) for number in range(600))
        headers[uid] = b"Message-ID: <%d@x>\r\nReferences: <1@x> " % uid + names + b"\r\n\r\n"
    Conversations(server, headers)
    assert peak_of(lambda: session.thread(MID)) < ORDINARY


# --- organising


class Store:
    """Folders with flags for each UID. Moves messages as Dovecot does."""

    def __init__(self, server: Server) -> None:
        self.server = server
        self.folders: dict[str, dict[int, set[bytes]]] = {
            "INBOX": {uid: set() for uid in range(1, 61)},
            "Archive": {1: {b"\\Seen"}},
            "Trash": {7: set()},
        }
        self.roles = {"Trash": b"\\Trash", "Archive": b"\\Archive"}
        self.keywords: dict[str, list[bytes]] = {}  # defined in a folder, besides those in use
        self.subscribed = {"Trash"}
        self.open = ""
        self.rights: dict[str, bytes] = {}  # of the user, where not all
        self.announce(b"MOVE UIDPLUS ACL")
        server.on(b"MYRIGHTS", self.myrights)
        server.on(b"LIST", self.listing)
        server.on(b"SELECT", self.select)
        server.on(b"EXAMINE", self.select)
        server.on(b"UID FETCH", self.fetch)
        server.on(b"UID STORE", self.store)
        server.on(b"UID MOVE", self.move)

    def announce(self, capabilities: bytes) -> None:
        self.server.login = b"OK [CAPABILITY %s %s] Logged in" % (CAPABILITIES, capabilities)

    def listing(self, _: bytes) -> bytes:
        lines = []
        for name in self.folders:
            flags = [self.roles.get(name, b"")]
            flags += [b"\\Subscribed"] * (name in self.subscribed)
            lines.append(b'* LIST (%s) "/" "%s"\r\n' % (b" ".join(flags), name.encode()))
        return b"".join(lines)

    def myrights(self, command: bytes) -> bytes:
        name = command.split(b" ", 1)[1].strip(b'"').decode()
        rights = self.rights.get(name, b"lrwstipekxa")
        if rights.startswith(b"NO"):
            return rights
        return b'* MYRIGHTS "%s" %s\r\n' % (name.encode(), rights or b'""')

    def select(self, command: bytes) -> bytes:
        name = command.split(b" ", 1)[1].strip(b'"').decode()
        if name not in self.folders:
            return b"NO Mailbox doesn't exist: " + name.encode()
        self.open = name
        used = {flag for flags in self.folders[name].values() for flag in flags}
        keywords = {*self.keywords.get(name, []), *(f for f in used if f[:1] != b"\\")}
        flags = b" ".join([b"\\Answered \\Flagged \\Deleted \\Seen \\Draft", *sorted(keywords)])
        permanent = b"" if command.startswith(b"EXAMINE") else flags + b" \\*"
        return (
            b"* 3 EXISTS\r\n* FLAGS (%s)\r\n* OK [PERMANENTFLAGS (%s)] ok\r\n"
            b"* OK [UIDVALIDITY 77] valid\r\n" % (flags, permanent)
        )

    def uids(self, command: bytes) -> list[int]:
        given = [int(uid) for uid in command.split(b" ")[2].split(b",")]
        return [uid for uid in given if uid in self.folders[self.open]]

    def fetch(self, command: bytes) -> bytes:
        messages = self.folders[self.open]
        return b"".join(
            row(uid, b"FLAGS (%s)" % b" ".join(sorted(messages[uid]))) for uid in self.uids(command)
        )

    def store(self, command: bytes) -> bytes:
        action, flags = command.split(b" ", 4)[3:]
        assert action.endswith(b".SILENT")
        for uid in self.uids(command):
            current = self.folders[self.open][uid]
            names = set(flags.strip(b"()").split())
            self.folders[self.open][uid] = (
                current | names if action[:1] == b"+" else current - names
            )
        return b""

    def move(self, command: bytes) -> bytes:
        target = self.folders[command.split(b" ", 3)[3].strip(b'"').decode()]
        uids = self.uids(command)
        first = max(target, default=0) + 1
        for uid in uids:
            target[max(target, default=0) + 1] = self.folders[self.open].pop(uid)
        if not uids:
            return b""
        old = b",".join(b"%d" % uid for uid in uids)
        new = b"%d:%d" % (first, first + len(uids) - 1)
        return b"* OK [COPYUID 99 %s %s] Moved UIDs.\r\n* 1 EXPUNGE\r\n" % (old, new)


@pytest.fixture
def store(server: Server) -> Store:
    return Store(server)


@pytest.fixture
def organiser(server: Server, settings: Settings, store: Store) -> Iterator[ImapSession]:
    session = ImapSession.login(settings, MAILBOX, PASSWORD)
    server.commands.clear()
    yield session
    session.close()
    assert not any(
        re.match(rb"(UID )?(EXPUNGE|COPY|CLOSE|DELETE|CREATE|RENAME)", command)
        or b"\\deleted" in command.lower()
        for command in server.commands
    )


def ids(folder: str, *uids: int) -> list[MessageId]:
    return [MessageId(folder, 77, uid) for uid in uids]


def outcome(results: list[imap.ItemResult]) -> list[bool | None]:
    for result in results:
        assert (result.error is None) == (result.success is True)
    return [result.success for result in results]


@pytest.mark.parametrize(
    ("before", "read", "flagged", "after"),
    [
        (set(), True, None, {b"\\Seen"}),
        ({b"\\Seen", b"\\Flagged", b"$x"}, False, None, {b"\\Flagged", b"$x"}),
        ({b"\\Seen"}, False, True, {b"\\Flagged"}),
        ({b"\\Answered"}, True, True, {b"\\Seen", b"\\Flagged", b"\\Answered"}),
        ({b"\\Seen", b"\\Flagged"}, False, False, set()),
    ],
)
def test_set_flags(
    organiser: ImapSession,
    store: Store,
    before: set[bytes],
    read: bool | None,
    flagged: bool | None,
    after: set[bytes],
) -> None:
    store.folders["INBOX"][5] = before
    (result,) = organiser.set_flags([MID], read=read, flagged=flagged)
    assert result == imap.ItemResult(MID, True)
    assert store.folders["INBOX"][5] == after
    assert store.folders["INBOX"][6] == set()


def test_flags_that_were_not_changed_are_an_error(server: Server, organiser: ImapSession) -> None:
    server.on(b"UID STORE", b"")
    assert outcome(organiser.set_flags([MID], read=True, flagged=None)) == [False]
    server.on(b"UID STORE", b"NO [OVERQUOTA] server-text")
    (result,) = organiser.set_flags([MID], read=True, flagged=None)
    assert result.success is False and "full" in str(result.error)
    assert not organiser.broken


def test_organising_several_folders(organiser: ImapSession, store: Store, server: Server) -> None:
    stale = MessageId("INBOX", 76, 1)
    given = [
        *ids("INBOX", 5),
        *ids("missing", 1),
        *ids("Archive", 1),
        stale,
        *ids("INBOX", 999, 5),
        *ids("inbox", 5, 6),
    ]
    results = organiser.set_flags(given, read=True, flagged=None)
    assert [result.id for result in results] == [*given[:5], given[7]]
    assert outcome(results) == [True, False, True, False, False, True]
    assert results[3].error == StaleId().user_message
    assert results[1].error == results[4].error == NotFound().user_message
    assert sum(command.startswith(b"SELECT") for command in server.commands) == 3
    assert not store.folders["INBOX"][1]


def test_number_of_messages_is_limited(organiser: ImapSession, server: Server) -> None:
    for call in (
        lambda given: organiser.set_flags(given, read=True, flagged=None),
        lambda given: organiser.move(given, "Archive"),
        organiser.trash,
    ):
        server.commands.clear()
        for bad in ([], ids("INBOX", *range(1, 52))):
            with pytest.raises(InvalidInput):
                call(bad)
        assert not any(b"SELECT" in command for command in server.commands)
    with pytest.raises(InvalidInput):
        organiser.set_flags([MID], read=None, flagged=None)
    given = ids("INBOX", *range(1, 51))
    assert outcome(organiser.move(given * 2, "Archive")) == [True] * 50


def test_move(organiser: ImapSession, store: Store) -> None:
    results = organiser.move(ids("INBOX", 5, 3, 999), "Archive")
    assert outcome(results) == [True, True, False]
    assert [result.new_id for result in results] == [
        MessageId("Archive", 99, 3),
        MessageId("Archive", 99, 2),
        None,
    ]
    assert store.folders["Archive"].keys() == {1, 2, 3}


def test_move_from_a_folder_that_is_the_target(organiser: ImapSession, store: Store) -> None:
    results = organiser.move([*ids("Archive", 1), *ids("INBOX", 5)], "Archive")
    assert outcome(results) == [False, True]
    assert outcome(organiser.move(ids("INBOX", 6), "inbox")) == [False]
    assert 6 in store.folders["INBOX"]


@pytest.mark.parametrize("target", ["missing", "Trash", "Papierkorb", "", "a\r\nb"])
def test_impossible_move_targets(
    organiser: ImapSession, store: Store, server: Server, target: str
) -> None:
    store.folders["Papierkorb"] = {}
    store.roles["Papierkorb"] = b"\\Trash"
    with pytest.raises(NotFound if target == "missing" else InvalidInput):
        organiser.move([MID], target)
    assert all(command.startswith(b"LIST") for command in server.commands)


@pytest.mark.parametrize(
    ("namespaces", "target", "allowed"),
    [
        (NAMESPACE, "Shared/bob/Inbox", False),
        (NAMESPACE, "Shared", False),
        (NAMESPACE, "shared/bob", True),  # an own folder with a similar name
        (NAMESPACE, "Sharedx", True),
        (NAMESPACE, "a/Shared/b", True),
        (NAMESPACE, "Archive", True),
        (b'* NAMESPACE (("" "/")) (("Shared/" "/")) (("Public/" "/"))\r\n', "Public/x", False),
        (b'* NAMESPACE (("INBOX/" "/")) NIL (("" "/"))\r\n', "INBOX/x", True),
        (b'* NAMESPACE (("INBOX/" "/")) NIL (("" "/"))\r\n', "INBOX", True),
        (b'* NAMESPACE (("INBOX/" "/")) NIL (("" "/"))\r\n', "Archive", False),
        (b'* NAMESPACE (("" "/")) (("" "/")) NIL\r\n', "Archive", False),
        (b"* NAMESPACE NIL NIL NIL\r\n", "Archive", False),
        (b'* NAMESPACE (("" NIL)) (("Gr&APY-/" "/")) NIL\r\n', "Gr\u00f6/x", False),
    ],
)
def test_nothing_is_moved_to_other_people(
    organiser: ImapSession,
    store: Store,
    server: Server,
    namespaces: bytes,
    target: str,
    allowed: bool,
) -> None:
    store.folders[target if target.isascii() else "Gr&APY-/x"] = {}
    server.on(b"NAMESPACE", namespaces)
    if allowed:
        assert outcome(organiser.move([*ids("INBOX", 5), *ids("INBOX", 6)], target)) in (
            [True, True],
            [False, False],  # it is the INBOX
        )
        return
    with pytest.raises(SharedFolder, match="own folders"):
        organiser.move([MID], target)
    assert not any(b"MOVE" in command for command in server.commands)
    assert {5, 6} <= store.folders["INBOX"].keys()


@pytest.mark.parametrize("trash", [False, True])
@pytest.mark.parametrize("answer", [b"NO [UNAVAILABLE] x", b"NO x", b"BAD x", b"close"])
def test_nothing_is_moved_if_the_owner_is_unknown(
    organiser: ImapSession, server: Server, answer: bytes, trash: bool
) -> None:
    server.on(b"NAMESPACE", answer)
    with pytest.raises(MailError):
        (organiser.trash([MID]) if trash else organiser.move([MID], "Archive"))
    assert not any(b"MOVE" in command for command in server.commands)


def test_server_without_namespaces(server: Server, settings: Settings, store: Store) -> None:
    server.login = server.login.replace(b"NAMESPACE", b"")
    session = ImapSession.login(settings, MAILBOX, PASSWORD)
    with pytest.raises(MailError, match="own"):
        session.move([MID], "Archive")
    session.close()


def test_own_folders(organiser: ImapSession, store: Store, server: Server) -> None:
    """As the server lists them, without those that belong to others or hold no mail."""
    store.folders = {"INBOX": {}, "Archive": {}, "Gr&APY-/x": {}, "Shared/bob/Inbox": {}}
    server.on(b"NAMESPACE", NAMESPACE)
    assert organiser.own_folders() == {"INBOX", "Archive", "Grö/x"}
    store.roles["Archive"] = b"\\Noselect"
    assert organiser.own_folders() == {"INBOX", "Grö/x"}


def test_shared_folders_have_no_role_for_the_user(
    organiser: ImapSession, store: Store, server: Server
) -> None:
    store.folders = {"Shared/bob/Trash": {8: set()}} | store.folders | {"Drafts": {}}
    store.roles = {"Shared/bob/Trash": b"\\Trash", "Shared/bob/Drafts": b"\\Drafts"}
    store.folders["Shared/bob/Drafts"] = {}
    server.on(b"APPEND ", b"")
    assert outcome(organiser.trash(ids("INBOX", 5))) == [True]
    assert len(store.folders["Trash"]) == 2
    with pytest.raises(InvalidInput):
        organiser.move([MID], "Trash")
    organiser.append("drafts", MESSAGE)
    (command,) = [command for command in server.commands if command.startswith(b"APPEND")]
    assert command.startswith(b'APPEND "Drafts"') or command.startswith(b"APPEND Drafts")
    del store.folders["Trash"], store.folders["Drafts"]
    with pytest.raises(NotFound):
        organiser.trash([MID])
    with pytest.raises(NotFound):
        organiser.append("drafts", MESSAGE)
    assert sum(command.startswith(b"NAMESPACE") for command in server.commands) == 1


@pytest.mark.parametrize("folder", ["Shared/bob/INBOX", "Shared/bob/Trash", "Shared", "Shared/x"])
def test_nothing_is_taken_out_of_shared_folders(
    organiser: ImapSession, store: Store, server: Server, folder: str
) -> None:
    """It would be gone for all others. Not even the user's own messages of the call are moved."""
    store.folders |= {"Junk": {}, "Shared/bob/INBOX": {8: set()}, "Shared/bob/Trash": {8: set()}}
    store.roles |= {"Junk": b"\\Junk", "Shared/bob/Trash": b"\\Trash"}
    before = {name: dict(messages) for name, messages in store.folders.items()}
    for given in (ids(folder, 8), [*ids("INBOX", 5), *ids(folder, 8)]):
        for call in (
            lambda given=given: organiser.move(given, "Archive"),
            lambda given=given: organiser.move(given, "Junk"),
            lambda given=given: organiser.trash(given),
        ):
            with pytest.raises(SharedFolder, match="gone for everybody") as caught:
                call()
            assert "Nothing was changed" in caught.value.user_message
            assert "mail program" in caught.value.user_message
            assert folder not in caught.value.user_message
    assert store.folders == before and not organiser.broken
    assert not any(b"SELECT" in command or b"MOVE" in command for command in server.commands)


@pytest.mark.parametrize(
    ("folder", "target"),
    [
        ("INBOX", "Shared/bob/INBOX"),
        ("Shared/bob/INBOX", "Archive"),
        ("Shared/bob/INBOX", "Shared/bob/Old"),
    ],
)
def test_move_into_and_out_of_shared_folders_with_the_right(
    organiser: ImapSession, store: Store, folder: str, target: str
) -> None:
    store.folders |= {"Shared/bob/INBOX": {8: set()}, "Shared/bob/Old": {}}
    uid = 5 if folder == "INBOX" else 8
    given = ids(folder, uid)
    with pytest.raises(SharedFolder):
        organiser.move(given, target)
    assert uid in store.folders[folder]
    assert outcome(organiser.move(given, target, allow_shared=True)) == [True]
    assert uid not in store.folders[folder]


@pytest.mark.parametrize("target", ["Shared/bob/Trash", "Shared/bob/TRASH", "Shared/Trash"])
def test_the_shared_right_does_not_open_shared_trash_folders(
    organiser: ImapSession, store: Store, server: Server, target: str
) -> None:
    """The server need not mark another person's Trash as such. mailcow may empty it."""
    store.folders[target] = {}
    with pytest.raises(InvalidInput, match="Trash folder"):
        organiser.move([MID], target, allow_shared=True)
    assert 5 in store.folders["INBOX"] and not store.folders[target]
    assert not any(b"MOVE" in command for command in server.commands)


@pytest.mark.parametrize("target", ["Shared/bob/Archive", "Shared/bob/Trash/Old", "Old/Trash"])
def test_the_shared_trash_name_rule_refuses_nothing_else(
    organiser: ImapSession, store: Store, target: str
) -> None:
    """The last one is an own folder, where only the role and the top level name count."""
    store.folders[target] = {}
    assert outcome(organiser.move([MID], target, allow_shared=True)) == [True]


def test_a_move_into_a_shared_folder_is_marked_after_the_rights_were_checked(
    organiser: ImapSession, store: Store, server: Server
) -> None:
    store.folders["Shared/bob/Gr&APY-"] = {}
    store.rights["Shared/bob/Gr&APY-"] = b"ri"
    results = organiser.move(ids("INBOX", *range(1, 51)), "Shared/bob/Grö", allow_shared=True)
    assert outcome(results) == [True] * 50
    assert all(result.shared for result in results)
    asked = [command for command in server.commands if command.startswith(b"MYRIGHTS")]
    assert asked == [b'MYRIGHTS "Shared/bob/Gr&APY-"']


@pytest.mark.parametrize("rights", [b"", b"l", b"lr", b"li", b"lrwstekxa", b"NO [NOPERM] x"])
def test_a_shared_target_needs_the_rights_to_insert_and_read(
    organiser: ImapSession, store: Store, server: Server, rights: bytes
) -> None:
    store.folders["Shared/bob/Box"] = {}
    store.rights["Shared/bob/Box"] = rights
    with pytest.raises(SharedFolder, match="folder_right_missing") as caught:
        organiser.move([MID], "Shared/bob/Box", allow_shared=True)
    assert "Nothing was changed" in caught.value.user_message
    assert "Shared/bob" not in caught.value.user_message
    assert 5 in store.folders["INBOX"] and not organiser.broken
    assert not any(b"MOVE" in command for command in server.commands)


@pytest.mark.parametrize("answer", [b'"Shared/rig"', b'"Shared/rig" NIL', b'"Shared/rig" 7'])
def test_an_answer_without_rights_is_not_read_as_rights(
    organiser: ImapSession, store: Store, server: Server, answer: bytes
) -> None:
    """The name has an i and an r, which must not count."""
    store.folders["Shared/rig"] = {}
    server.on(b"MYRIGHTS", b"* MYRIGHTS " + answer + b"\r\n")
    with pytest.raises(SharedFolder, match="folder_right_missing"):
        organiser.move([MID], "Shared/rig", allow_shared=True)
    assert not organiser.broken
    assert not any(b"MOVE" in command for command in server.commands)


def test_at_most_50_messages_go_into_a_shared_folder(
    organiser: ImapSession, store: Store, server: Server
) -> None:
    store.folders["Shared/bob/Box"] = {}
    with pytest.raises(InvalidInput, match="At most 50"):
        organiser.move(ids("INBOX", *range(1, 52)), "Shared/bob/Box", allow_shared=True)
    assert not any(b"MOVE" in command for command in server.commands)
    assert not store.folders["Shared/bob/Box"]


def test_a_server_without_acl_cannot_tell_the_rights(
    server: Server, settings: Settings, store: Store
) -> None:
    store.folders["Shared/bob/Box"] = {}
    store.announce(b"MOVE UIDPLUS")
    session = ImapSession.login(settings, MAILBOX, PASSWORD)
    with pytest.raises(SharedFolder, match="folder_right_missing"):
        session.move([MID], "Shared/bob/Box", allow_shared=True)
    session.close()
    assert not any(command.startswith((b"MYRIGHTS", b"UID MOVE")) for command in server.commands)


def test_a_selection_never_goes_into_a_shared_folder(
    organiser: ImapSession, store: Store, server: Server
) -> None:
    store.folders["Shared/bob/Box"] = {}
    with pytest.raises(SharedFolder):
        organiser.move([MID], "Shared/bob/Box", allow_shared=True, progress=lambda _: None)
    assert not any(b"MOVE" in command for command in server.commands)


def test_the_shared_right_changes_nothing_for_own_folders(
    organiser: ImapSession, store: Store, server: Server
) -> None:
    with pytest.raises(InvalidInput, match="At most 50"):
        organiser.move(ids("INBOX", *range(1, 52)), "Archive", allow_shared=True)
    (result,) = organiser.move([MID], "Archive", allow_shared=True)
    assert result.success and not result.shared
    many = ids("INBOX", *range(6, 61))
    results = organiser.move(many, "Archive", progress=lambda _: None)
    assert outcome(results) == [True] * 55
    assert not any(result.shared for result in results)
    assert not any(command.startswith(b"MYRIGHTS") for command in server.commands)


def test_the_shared_right_does_not_open_the_trash_tool(
    organiser: ImapSession, store: Store
) -> None:
    store.folders["Shared/bob/INBOX"] = {8: set()}
    given = ids("Shared/bob/INBOX", 8)
    assert outcome(organiser.move(given, "Archive", allow_shared=True)) == [True]
    store.folders["Shared/bob/INBOX"] = {8: set()}
    with pytest.raises(SharedFolder, match="gone for everybody"):
        organiser.trash(given)


def test_marks_in_shared_folders_can_be_changed(organiser: ImapSession, store: Store) -> None:
    store.folders["Shared/bob/INBOX"] = {8: set()}
    given = ids("Shared/bob/INBOX", 8)
    assert outcome(organiser.set_flags(given, read=True, flagged=True)) == [True]
    assert store.folders["Shared/bob/INBOX"][8] == {b"\\Seen", b"\\Flagged"}


def test_move_out_of_own_folders_with_similar_names(organiser: ImapSession, store: Store) -> None:
    store.folders |= {"shared/x": {1: set()}, "Sharedx": {1: set()}, "a/Shared/x": {1: set()}}
    given = [*ids("shared/x", 1), *ids("Sharedx", 1), *ids("inbox", 5)]
    assert outcome(organiser.move(given, "Archive")) == [True] * 3
    assert outcome(organiser.trash(ids("a/Shared/x", 1))) == [True]


def test_move_out_of_trash_and_into_junk(organiser: ImapSession, store: Store) -> None:
    store.folders["Junk"] = {}
    store.roles["Junk"] = b"\\Junk"
    assert outcome(organiser.move(ids("Trash", 7), "INBOX")) == [True]
    assert outcome(organiser.move(ids("INBOX", 5), "Junk")) == [True]


def test_nothing_is_moved_without_the_move_command(
    server: Server, settings: Settings, store: Store
) -> None:
    store.announce(b"UIDPLUS")
    session = ImapSession.login(settings, MAILBOX, PASSWORD)
    server.commands.clear()
    for call in (lambda: session.move([MID], "Archive"), lambda: session.trash([MID])):
        with pytest.raises(MailError, match="cannot move"):
            call()
    assert server.commands == []
    session.close()


@pytest.mark.parametrize("uidplus", [True, False])
def test_move_without_new_ids(
    server: Server, settings: Settings, store: Store, uidplus: bool
) -> None:
    store.announce(b"MOVE UIDPLUS" if uidplus else b"MOVE")
    organiser = ImapSession.login(settings, MAILBOX, PASSWORD)

    def silent(command: bytes) -> bytes:
        store.move(command)
        return b"* 1 EXPUNGE\r\n"

    server.on(b"UID MOVE", silent)
    results = organiser.move(ids("INBOX", 5), "Archive")
    # A server with UIDPLUS names the new IDs of all that it moved.
    assert outcome(results) == [None if uidplus else True]
    assert results[0].new_id is None
    organiser.close()


@pytest.mark.parametrize(
    "copyuid", [b"99 5", b"99 5 1:2", b"x 5 1", b"99 1:4000000000 1", b"99 * 1"]
)
def test_broken_new_ids_prove_nothing(
    organiser: ImapSession, store: Store, server: Server, copyuid: bytes
) -> None:
    def move(command: bytes) -> bytes:
        store.move(command)
        return b"* OK [COPYUID %s] x\r\n" % copyuid

    server.on(b"UID MOVE", move)
    (result,) = organiser.move([MID], "Archive")
    assert result.success is None and result.new_id is None


@pytest.mark.parametrize("uidplus", [True, False])
def test_one_unreadable_answer_leaves_the_others_unknown(
    server: Server, settings: Settings, store: Store, uidplus: bool
) -> None:
    store.announce(b"MOVE UIDPLUS" if uidplus else b"MOVE")
    organiser = ImapSession.login(settings, MAILBOX, PASSWORD)

    def move(command: bytes) -> bytes:
        store.move(command)
        return b"* OK [COPYUID 99 5 1] x\r\n* OK [COPYUID 99 6:7 x] x\r\n"

    server.on(b"UID MOVE", move)
    results = organiser.move(ids("INBOX", 5, 6, 7), "Archive")
    assert outcome(results) == [True, None, None]
    organiser.close()


def test_refused_move(organiser: ImapSession, store: Store, server: Server) -> None:
    def partly(command: bytes) -> bytes:
        # 1 was moved, 3 disappeared at the same time.
        store.folders["INBOX"].pop(1, None)
        store.folders["INBOX"].pop(3, None)
        server.on(b"UID MOVE", b"NO [OVERQUOTA] server-text")
        return b"* OK [COPYUID 99 1 1] x\r\n"

    server.on(b"UID MOVE", b"NO [OVERQUOTA] server-text")
    results = organiser.move([*ids("INBOX", 5), *ids("Trash", 7)], "Archive")
    assert outcome(results) == [False, False]
    assert "full" in str(results[0].error)

    server.on(b"UID MOVE", partly)
    results = organiser.move(ids("INBOX", 1, 2, 3), "Archive")
    assert outcome(results) == [True, False, False]
    assert results[2].error == NotFound().user_message

    def vanish(command: bytes) -> bytes:
        store.folders["INBOX"].pop(10)
        return b"NO server-text"

    server.on(b"UID MOVE", vanish)
    assert outcome(organiser.move(ids("INBOX", 10, 11), "Archive")) == [None, False]


@pytest.mark.parametrize("answer", [b"close", b"BAD x", b"* BYE x\r\n"])
def test_connection_lost_while_organising(
    organiser: ImapSession, store: Store, server: Server, answer: bytes
) -> None:
    def move(command: bytes) -> bytes:
        return answer if store.open == "Trash" else store.move(command)

    server.on(b"UID MOVE", move)
    given = [
        *ids("INBOX", 5, 999),
        *ids("Trash", 7, 999),
        *ids("Drafts", 1),
        *ids("Archive", 1),
    ]
    results = organiser.move(given, "Archive")
    assert outcome(results) == [True, False, None, False, None, False]
    assert organiser.broken
    with pytest.raises(TemporaryFailure):
        organiser.move(given, "Archive")


def test_timeout_while_organising(
    server: Server, settings: Settings, store: Store, clock: Clock
) -> None:
    session = ImapSession.login(settings, MAILBOX, PASSWORD, clock=clock)

    def slow(command: bytes) -> bytes:
        clock.now += 31
        return store.store(command)

    server.on(b"UID STORE", slow)
    results = session.set_flags([MID, *ids("Archive", 1)], read=True, flagged=None)
    assert outcome(results) == [None, None]
    assert session.broken
    session.close()


def test_read_only_folder(organiser: ImapSession, server: Server) -> None:
    server.on(
        b'SELECT "?Archive', b"* 3 EXISTS\r\n* OK [UIDVALIDITY 77] v\r\n* OK [READ-ONLY] x\r\n"
    )
    given = [*ids("Archive", 1), MID]
    results = organiser.set_flags(given, read=True, flagged=None)
    assert outcome(results) == [False, True]
    assert "read-only" in str(results[0].error)


def test_trash(organiser: ImapSession, store: Store, server: Server) -> None:
    store.folders["Papierkorb"] = {4: set()}
    store.folders = dict(reversed(store.folders.items()))  # Papierkorb is listed first
    store.roles["Papierkorb"] = b"\\Trash"
    results = organiser.trash([MID, *ids("Trash", 7), *ids("Papierkorb", 4)])
    assert outcome(results) == [True, False, False]
    assert results[0].new_id == MessageId("Trash", 99, 8)
    assert "already in Trash" in str(results[1].error)
    assert store.folders["Papierkorb"].keys() == {4}


@pytest.mark.parametrize(
    ("folders", "target"),
    [
        ({"Papierkorb": b"\\Trash", "Trash": b""}, "Papierkorb"),  # the flag counts
        ({"Trash": b""}, "Trash"),
        ({"Trash": b"\\Noselect"}, None),
        ({}, None),
    ],
)
def test_choice_of_the_trash_folder(
    organiser: ImapSession,
    store: Store,
    server: Server,
    folders: dict[str, bytes],
    target: str | None,
) -> None:
    del store.folders["Trash"]
    store.folders |= {name: {} for name in folders}
    store.roles = folders
    if target is None:
        with pytest.raises(NotFound, match="no Trash folder"):
            organiser.trash([MID])
        assert all(command.startswith(b"LIST") for command in server.commands)
        return
    (result,) = organiser.trash([MID])
    assert result.new_id and result.new_id.folder == target


# --- storing drafts and sent messages

MESSAGE = "Subject: Größe\r\n\r\ntext\r\n".encode()


@pytest.mark.parametrize(
    ("role", "folder", "flags"),
    [("drafts", "Drafts", rb"\\Seen \\Draft"), ("sent", "Sent", rb"\\Seen")],
)
def test_append(
    organiser: ImapSession, store: Store, server: Server, role: str, folder: str, flags: bytes
) -> None:
    store.folders |= {"Entwurf": {}, "Gesendet": {}, folder: {}}
    store.roles |= {"Entwurf": b"\\Drafts", "Gesendet": b"\\Sent"}
    store.roles[folder] = b"\\Drafts" if role == "drafts" else b"\\Sent"
    server.on(b"APPEND", b"")
    assert organiser.append(role, MESSAGE) is None  # type: ignore[arg-type]
    pattern = rb'APPEND "?%s"? \(%s\)\s+<%s>' % (folder.encode(), flags, re.escape(MESSAGE))
    assert re.fullmatch(pattern, server.commands[-1])


@pytest.mark.parametrize(
    ("answer", "text"),
    [
        (b"NO [OVERQUOTA] server-text", "full"),
        (b"NO [TRYCREATE] server-text", "does not exist"),
        (b"NO server-text", "refused"),
        (b"close", "not known"),
    ],
)
@pytest.mark.parametrize("role", ["drafts", "sent"])
def test_append_fails(
    organiser: ImapSession, store: Store, server: Server, answer: bytes, text: str, role: str
) -> None:
    store.folders |= {"Drafts": {}, "Sent": {}}
    server.on(b"APPEND", answer)
    if role == "drafts":
        with pytest.raises(MailError, match=text) as caught:
            organiser.append("drafts", MESSAGE)
        assert "server-text" not in str(caught.value)
        assert caught.value.__context__ is None
    else:
        warning = organiser.append("sent", MESSAGE)
        assert warning and text in warning and "server-text" not in warning
        assert "Do not send the message again" in warning


def test_memory_for_storing_a_large_message(
    organiser: ImapSession, store: Store, monkeypatch: pytest.MonkeyPatch
) -> None:
    store.folders["Sent"] = {}
    message = MESSAGE + (b"x" * 76 + b"\r\n") * 150_000
    folders = organiser._folders()
    organiser._own(folders)  # asks the server only once
    monkeypatch.setattr(organiser, "_folders", lambda: folders)
    monkeypatch.setattr(organiser._imap, "send", lambda data: None)
    monkeypatch.setattr(organiser._imap, "_command_complete", lambda name, tag: ("OK", [b""]))
    tracemalloc.start()
    try:
        assert organiser.append("sent", message) is None
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert peak < 2.5 * len(message)


def test_line_ends_are_corrected_when_storing(
    organiser: ImapSession, store: Store, server: Server
) -> None:
    store.folders["Drafts"] = {}
    server.on(b"APPEND", b"")
    organiser.append("drafts", b"Subject: x\n\na\rb\r\n")
    assert server.commands[-1].endswith(b"<Subject: x\r\n\r\na\r\nb\r\n>")


def test_append_without_a_folder(organiser: ImapSession, server: Server) -> None:
    with pytest.raises(NotFound, match="no Drafts folder"):
        organiser.append("drafts", MESSAGE)
    assert "no Sent folder" in str(organiser.append("sent", MESSAGE))
    assert all(command.startswith(b"LIST") for command in server.commands)


@pytest.mark.parametrize("announced", [b"APPENDLIMIT=%d", b"APPENDLIMIT"])
def test_append_limit(server: Server, settings: Settings, store: Store, announced: bytes) -> None:
    size = len(MESSAGE)
    store.folders["Drafts"] = {}
    server.on(b"APPEND", b"")
    for limit in (size, size - 1):
        store.announce(announced % limit if b"%" in announced else announced)
        server.on(b"STATUS", b"* STATUS Drafts (APPENDLIMIT %d)\r\n" % limit)
        session = ImapSession.login(settings, MAILBOX, PASSWORD)
        server.commands.clear()
        if limit == size:
            session.append("drafts", MESSAGE)
        else:
            with pytest.raises(TooLarge):
                session.append("drafts", MESSAGE)
            assert not any(command.startswith(b"APPEND ") for command in server.commands)
        session.close()


# --- folders


class Tree(Store):
    """Also creates, renames and subscribes to folders as Dovecot does."""

    def __init__(self, server: Server) -> None:
        super().__init__(server)
        self.announce(b"MOVE UIDPLUS UNSELECT")
        self.folders |= {"Work": {1: set()}, "Work/2026": {2: set()}, "Workshop": {}}
        self.subscribed |= {"Work", "Work/2026"}
        server.on(b"CREATE", self.create)
        server.on(b"RENAME", self.rename)
        server.on(b"(UN)?SUBSCRIBE", self.subscribe)
        server.on(b"UNSELECT", self.unselect)

    @staticmethod
    def names(command: bytes) -> list[str]:
        found = re.findall(rb'"([^"]*)"|(\S+)', command)
        return [(quoted or plain).decode() for quoted, plain in found][1:]

    def create(self, command: bytes) -> bytes:
        (name,) = self.names(command)
        if name in self.folders:
            return b"NO [ALREADYEXISTS] Mailbox already exists"
        self.folders[name] = {}
        return b""

    def rename(self, command: bytes) -> bytes:
        old, new = self.names(command)
        if self.open == old or self.open.startswith(f"{old}/"):
            return b"close"  # Dovecot ends the session soon after
        self.folders = {
            new + name[len(old) :] if name == old or name.startswith(f"{old}/") else name: messages
            for name, messages in self.folders.items()
        }
        return b""

    def subscribe(self, command: bytes) -> bytes:
        (name,) = self.names(command)
        if command.startswith(b"UN"):
            self.subscribed.discard(name)
        elif name not in self.folders:
            return b"NO Mailbox doesn't exist: " + name.encode()
        else:
            self.subscribed.add(name)
        return b""

    def unselect(self, _: bytes) -> bytes:
        self.open = ""
        return b""


@pytest.fixture
def tree(server: Server) -> Tree:
    return Tree(server)


@pytest.fixture
def keeper(server: Server, settings: Settings, tree: Tree) -> Iterator[ImapSession]:
    session = ImapSession.login(settings, MAILBOX, PASSWORD)
    server.commands.clear()
    yield session
    session.close()
    assert not any(
        re.match(rb"(UID )?(EXPUNGE|CLOSE|DELETE)", command) for command in server.commands
    )


def changes(server: Server) -> list[bytes]:
    return [c for c in server.commands if re.match(rb"CREATE|RENAME|(UN)?SUBSCRIBE", c)]


def test_folders_tell_whether_they_are_subscribed(keeper: ImapSession) -> None:
    found = {folder.name: folder.subscribed for folder in keeper.folders()}
    assert (found["Work"], found["Workshop"]) == (True, False)


def test_create_folder(keeper: ImapSession, tree: Tree) -> None:
    assert keeper.create_folder("Work/2027") == imap.FolderChange("Work/2027", True)
    assert "Work/2027" in tree.folders and "Work/2027" in tree.subscribed


def test_created_folder_that_cannot_be_subscribed(
    keeper: ImapSession, tree: Tree, server: Server
) -> None:
    server.on(b"SUBSCRIBE", b"NO no")
    assert keeper.create_folder("New") == imap.FolderChange("New", False)
    server.on(b"SUBSCRIBE", b"close")
    assert keeper.create_folder("New 2") == imap.FolderChange("New 2", False)
    assert keeper.broken and "New 2" in tree.folders


@pytest.mark.parametrize("name", ["Work", "inbox", "Trash"])
def test_create_a_folder_that_exists(keeper: ImapSession, server: Server, name: str) -> None:
    with pytest.raises(InvalidInput, match="exists already"):
        keeper.create_folder(name)
    assert changes(server) == []


@pytest.mark.parametrize(
    "name",
    ["", "/a", "a/", "a//b", "..", "../a", "a/./b", "~a", "a*", "a%b", "a\r\nb", "a\tb"]
    + ["a\x85b", "Trash ", " a", "a /b", "Sent\u200b", "a\u202eb", "a\u2028b", "\ufeffa"],
)
def test_impossible_names_for_folders(keeper: ImapSession, server: Server, name: str) -> None:
    with pytest.raises(InvalidInput, match="name"):
        keeper.create_folder(name)
    with pytest.raises(InvalidInput, match="name"):
        keeper.rename_folder("Work", name)
    assert changes(server) == []


def test_rename_folder_with_subfolders_and_subscriptions(keeper: ImapSession, tree: Tree) -> None:
    assert keeper.rename_folder("Work", "Job") == imap.FolderChange("Job", True)
    assert tree.folders["Job"] == {1: set()} and tree.folders["Job/2026"] == {2: set()}
    assert not {"Work", "Work/2026"} & tree.folders.keys() and "Workshop" in tree.folders
    assert tree.subscribed == {"Trash", "Job", "Job/2026"}


def test_rename_the_folder_that_is_open(keeper: ImapSession, tree: Tree) -> None:
    keeper.set_flags(ids("Work/2026", 2), read=True, flagged=None)
    assert tree.open == "Work/2026"
    assert keeper.rename_folder("Work", "Job").complete
    assert not keeper.broken


def test_renamed_but_subscriptions_failed(keeper: ImapSession, tree: Tree, server: Server) -> None:
    server.on(b"UNSUBSCRIBE", b"NO no")
    assert keeper.rename_folder("Work", "Job") == imap.FolderChange("Job", False)
    assert "Job" in tree.subscribed and "Job/2026" in tree.subscribed


@pytest.mark.parametrize(
    ("name", "new", "error", "text"),
    [
        ("missing", "x", NotFound, "exist"),
        ("Work", "Archive", InvalidInput, "exists already"),
        ("Work", "Work", InvalidInput, "exists already"),
        ("Work", "Work/inside", InvalidInput, "itself"),
        ("Trash", "x", InvalidInput, "special"),
        ("inbox", "x", InvalidInput, "special"),
        ("Papierkorb", "x", InvalidInput, "special"),
        ("Drafts", "x", InvalidInput, "special"),  # only by its name
        ("Old", "x", InvalidInput, "special"),  # contains one
        ("Shared/bob/x", "x", SharedFolder, "own"),
        ("Work", "Shared/bob/y", SharedFolder, "own"),
        ("Shared", "x", SharedFolder, "own"),
    ],
)
def test_impossible_renames(
    keeper: ImapSession,
    tree: Tree,
    server: Server,
    name: str,
    new: str,
    error: type[MailError],
    text: str,
) -> None:
    more = ("Papierkorb", "Drafts", "Old", "Old/Sent", "Shared", "Shared/bob/x")
    tree.folders |= {folder: {} for folder in more}
    tree.roles |= {"Papierkorb": b"\\Trash", "Old/Sent": b"\\Sent"}
    with pytest.raises(error, match=text):
        keeper.rename_folder(name, new)
    if name not in ("missing",) and new == "x":
        with pytest.raises(error, match=text):
            keeper.trash_folder(name)
    assert changes(server) == []


def test_create_in_a_folder_of_another_person(keeper: ImapSession, server: Server) -> None:
    with pytest.raises(SharedFolder, match="own"):
        keeper.create_folder("Shared/bob/y")
    assert changes(server) == []


def test_trash_folder_keeps_everything(keeper: ImapSession, tree: Tree) -> None:
    assert keeper.trash_folder("Work") == imap.FolderChange("Trash/Work", True)
    assert tree.folders["Trash/Work"] == {1: set()}
    assert tree.folders["Trash/Work/2026"] == {2: set()}
    assert tree.subscribed == {"Trash", "Trash/Work", "Trash/Work/2026"}


def test_trash_folder_finds_a_free_name(keeper: ImapSession, tree: Tree) -> None:
    tree.folders |= {"Trash/2026": {}, "Trash/2026 (2)": {}}
    assert keeper.trash_folder("Work/2026").name == "Trash/2026 (3)"
    assert "Work" in tree.folders


def test_trash_folder_that_is_in_the_trash(keeper: ImapSession, tree: Tree, server: Server) -> None:
    tree.folders |= {"Trash/x": {}, "Papierkorb": {}, "Papierkorb/y": {}}
    tree.roles["Papierkorb"] = b"\\Trash"
    for name in ("Trash/x", "Papierkorb/y"):
        with pytest.raises(InvalidInput, match="already in the trash"):
            keeper.trash_folder(name)
    assert changes(server) == []


def test_trash_folder_without_a_trash(keeper: ImapSession, tree: Tree, server: Server) -> None:
    del tree.folders["Trash"]
    with pytest.raises(NotFound, match="no Trash"):
        keeper.trash_folder("Work")
    assert changes(server) == []


def test_subscribe_and_unsubscribe(keeper: ImapSession, tree: Tree) -> None:
    assert keeper.subscribe_folder("Workshop", True) == imap.FolderChange("Workshop", True)
    assert "Workshop" in tree.subscribed
    keeper.subscribe_folder("Workshop", False)
    assert "Workshop" not in tree.subscribed


def test_impossible_subscriptions(keeper: ImapSession, tree: Tree, server: Server) -> None:
    tree.folders["Shared/bob/x"] = {}
    with pytest.raises(NotFound):
        keeper.subscribe_folder("missing", True)
    for wanted in (True, False):
        with pytest.raises(SharedFolder, match="own"):
            keeper.subscribe_folder("Shared/bob/x", wanted)
    assert changes(server) == []


@pytest.mark.parametrize("answer", [b"close", b"BAD x"])
@pytest.mark.parametrize(
    ("command", "change"),
    [
        (b"CREATE", lambda session: session.create_folder("New")),
        (b"RENAME", lambda session: session.rename_folder("Work", "New")),
        (b"RENAME", lambda session: session.trash_folder("Work")),
        (b"SUBSCRIBE", lambda session: session.subscribe_folder("Work", True)),
        (b"UNSUBSCRIBE", lambda session: session.subscribe_folder("Work", False)),
    ],
)
def test_lost_connection_leaves_a_folder_change_unknown(
    keeper: ImapSession,
    server: Server,
    command: bytes,
    change: Callable[[ImapSession], object],
    answer: bytes,
) -> None:
    server.on(command, answer)
    with pytest.raises(Uncertain, match="not known") as caught:
        change(keeper)
    assert caught.value.__context__ is None and keeper.broken


def test_create_a_folder_that_only_contains_others(keeper: ImapSession, tree: Tree) -> None:
    tree.folders["Top/x"] = {}
    tree.server.on(b"LIST", b'* LIST (\\NonExistent) "/" Top\r\n* LIST () "/" "Top/x"\r\n')
    assert keeper.create_folder("Top") == imap.FolderChange("Top", True)
    with pytest.raises(InvalidInput, match="exists already"):
        keeper.rename_folder("Top/x", "Top")


def test_similar_names_are_not_subfolders(keeper: ImapSession, tree: Tree) -> None:
    tree.subscribed.add("Workshop")
    assert keeper.rename_folder("Work", "Job").complete
    assert "Workshop" in tree.subscribed and "Jobshop" not in tree.subscribed


def test_new_name_that_cannot_be_subscribed(
    keeper: ImapSession, tree: Tree, server: Server
) -> None:
    server.on(b"SUBSCRIBE", b"NO no")
    assert keeper.rename_folder("Work", "Job") == imap.FolderChange("Job", False)


def test_another_separator(keeper: ImapSession, server: Server) -> None:
    server.on(b"NAMESPACE", b'* NAMESPACE (("" ".")) NIL NIL\r\n')
    server.on(
        b"LIST",
        b'* LIST (\\Trash) "." Trash\r\n* LIST (\\Subscribed) "." a\r\n'
        b'* LIST (\\Subscribed) "." a.b\r\n',
    )
    server.on(b"RENAME|SUBSCRIBE|UNSUBSCRIBE", b"")
    assert keeper.trash_folder("a").name == "Trash.a"
    assert b"SUBSCRIBE Trash.a.b" in [command.replace(b'"', b"") for command in changes(server)]
    with pytest.raises(InvalidInput, match="name"):
        keeper.create_folder("x..y")


def test_old_subscription_can_be_removed(keeper: ImapSession, tree: Tree) -> None:
    tree.subscribed.add("gone")
    assert keeper.subscribe_folder("gone", False).complete
    assert "gone" not in tree.subscribed


@pytest.mark.parametrize("code", [b"CANNOT", b"NOPERM"])
def test_name_that_the_server_refuses(keeper: ImapSession, server: Server, code: bytes) -> None:
    server.on(b"CREATE|RENAME", b"NO [%s] x" % code)
    for change in (
        lambda: keeper.create_folder("New"),
        lambda: keeper.rename_folder("Work", "New"),
    ):
        with pytest.raises(InvalidInput, match="Nothing was changed"):
            change()
    assert not keeper.broken


def test_trash_that_is_known_only_by_its_name(keeper: ImapSession, tree: Tree) -> None:
    tree.folders |= {"Trash/x": {}, "Shared/bob/Trash": {}}
    tree.roles = {"Shared/bob/Trash": b"\\Trash"}
    with pytest.raises(InvalidInput, match="already in the trash"):
        keeper.trash_folder("Trash/x")


def test_refused_folder_change(keeper: ImapSession, server: Server) -> None:
    server.on(b"CREATE", b"NO [OVERQUOTA] x")
    with pytest.raises(OverQuota):
        keeper.create_folder("New")
    server.on(b"CREATE", b"NO [ALREADYEXISTS] x")
    with pytest.raises(InvalidInput, match="exists already"):
        keeper.create_folder("New")
    assert not keeper.broken


# --- originals for replies and forwards


def test_original(server: Server, session: ImapSession, monkeypatch: pytest.MonkeyPatch) -> None:
    pdf = b'("application" "pdf" ("name" "a.pdf") NIL NIL "7bit" 3 NIL NIL NIL NIL)'
    nested = (
        b'("message" "rfc822" NIL NIL NIL "7bit" 50 (NIL NIL NIL NIL NIL NIL NIL NIL NIL NIL) '
        b"(" + TEXT % 2 + pdf + b' "mixed" NIL NIL NIL) 5 NIL NIL NIL NIL)'
    )
    structure = b"(" + TEXT % 2 + pdf + nested + b' "mixed" NIL NIL NIL)'
    serve_message(server, structure, {b"1": b"hi", b"2": b"PDF", b"3": b"x" * 50})
    message = session.message(MID)
    assert [info.part for info in message.attachments] == ["2", "3", "3.1", "3.2"]
    assert session.original(MID, attachments=False) == imap.Original(message, ())
    original = session.original(MID, attachments=True)
    assert original.message == message
    assert [(a.part, a.data) for a in original.attachments] == [("2", b"PDF"), ("3", b"x" * 50)]
    monkeypatch.setattr(session, "_forward_max_bytes", 52)
    with pytest.raises(TooLarge):
        session.original(MID, attachments=True)


@pytest.mark.parametrize(
    "answer", [b"NO [UNAVAILABLE] x", b"NO x", b"BAD x", b"close", b"* 1 FETCH (\r\n"]
)
@pytest.mark.parametrize("command", ["STORE", "MOVE"])
def test_failed_check_after_a_change_is_unknown(
    organiser: ImapSession, store: Store, server: Server, command: str, answer: bytes
) -> None:
    def change(line: bytes) -> bytes:
        server.on(b"UID FETCH", answer)
        if command == "STORE":
            return store.store(line)
        store.move(line)
        # Only the first is confirmed.
        return b"* OK [COPYUID 99 5 2] Moved UIDs.\r\n"

    server.on(f"UID {command}".encode(), change)
    given = [*ids("INBOX", 5, 6, 999), *ids("INBOX", 7)]
    if command == "STORE":
        results = organiser.set_flags(given, read=True, flagged=None)
        assert outcome(results) == [None, None, False, None]
        assert store.folders["INBOX"][5] == {b"\\Seen"}
    else:
        results = organiser.move(given, "Archive")
        assert outcome(results) == [True, None, False, None]
        assert results[0].new_id == MessageId("Archive", 99, 2)
    assert "Check before trying again" in str(results[1].error)


def test_failed_check_after_a_refusal_is_unknown(
    organiser: ImapSession, store: Store, server: Server
) -> None:
    def refuse(_: bytes) -> bytes:
        server.on(b"UID FETCH", b"NO x")
        return b"NO [OVERQUOTA] x"

    server.on(b"UID MOVE", refuse)
    assert outcome(organiser.move([MID], "Archive")) == [None]


def test_partly_changed_flags_are_named(
    organiser: ImapSession, store: Store, server: Server
) -> None:
    def refuse_flagged(line: bytes) -> bytes:
        return b"NO x" if b"Flagged" in line else store.store(line)

    store.folders["INBOX"][5] = {b"\\Flagged"}
    server.on(b"UID STORE", refuse_flagged)
    (result,) = organiser.set_flags([MID], read=True, flagged=False)
    assert result.success is False and "Only a part" in str(result.error)


# --- limits when forwarding


def many_parts(count: int) -> bytes:
    pdf = b'("application" "pdf" ("name" "a.pdf") NIL NIL "7bit" 3 NIL NIL NIL NIL)'
    return b"(" + TEXT % 2 + pdf * count + b' "mixed" NIL NIL NIL)'


def test_parts_beyond_the_limit_are_not_dropped_silently(
    server: Server, session: ImapSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(parse, "MAX_PARTS", 3)
    for count, incomplete in ((2, False), (3, True)):
        serve_message(server, many_parts(count), {b"1": b"hi", b"2": b"PDF", b"3": b"PDF"})
        message = session.message(MID)
        assert (message.attachments_partial, message.partial) == (incomplete, incomplete)
        assert not message.body_partial
        assert session.original(MID, attachments=False).message == message
        if incomplete:
            with pytest.raises(TooLarge, match="too many parts"):
                session.original(MID, attachments=True)
        else:
            assert len(session.original(MID, attachments=True).attachments) == 2


def test_only_a_cut_text_is_marked_as_cut(server: Server, session: ImapSession) -> None:
    header = b"To: " + b"a@example.org, " * 200
    serve_message(server, TEXT % 2, {b"1": b"hi"}, header)
    message = session.message(MID)
    assert message.partial and not message.body_partial and not message.attachments_partial
    data = b"QUJDR"
    serve_message(server, TEXT.replace(b"8bit", b"base64") % len(data), {b"1": data})
    message = session.message(MID)
    assert message.partial and message.body_partial and not message.attachments_partial


def test_forwarding_has_a_limit_of_its_own(
    server: Server, session: ImapSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    content = bytes(range(250)) * 8  # 2000 bytes; the limit for reading is 1000
    serve_attachment(server, "base64", base64.encodebytes(content))
    with pytest.raises(TooLarge):
        session.attachment(MID, "2")
    (attachment,) = session.original(MID, attachments=True).attachments
    assert attachment.data == content
    monkeypatch.setattr(session, "_forward_max_bytes", 2000)  # encoded it is larger
    assert session.original(MID, attachments=True).attachments == (attachment,)
    fetched = lambda: any(b"BODY.PEEK[2]" in command for command in server.commands)  # noqa: E731
    # 1945 bytes were expected from the encoded size, so only the content shows that it is more.
    for limit, on_arrival in ((1999, True), (1900, False)):
        monkeypatch.setattr(session, "_forward_max_bytes", limit)
        server.commands.clear()
        with pytest.raises(TooLarge, match="not sent.*link"):
            session.original(MID, attachments=True)
        assert fetched() == on_arrival and not session.broken


def test_limit_for_forwarding_covers_all_files(
    server: Server, session: ImapSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    serve_message(server, many_parts(3), {b"1": b"hi", b"2": b"PDF", b"3": b"PDF", b"4": b"PDF"})
    monkeypatch.setattr(session, "_forward_max_bytes", 9)
    assert len(session.original(MID, attachments=True).attachments) == 3
    monkeypatch.setattr(session, "_forward_max_bytes", 8)
    with pytest.raises(TooLarge):
        session.original(MID, attachments=True)
    session.original(MID, attachments=False)  # the text is not concerned


@pytest.mark.parametrize("call", ["html", "file", "text file", "forward"])
def test_needed_memory_is_known_before_fetching(
    call: str, server: Server, settings: Settings
) -> None:
    """The size that the server announces decides, and the caller repeats the call."""
    big = 40 * 1024 * 1024
    session = ImapSession.login(
        replace(settings, attachment_max_bytes=big, forward_max_bytes=big), MAILBOX, PASSWORD
    )
    kind = b'"text" "csv"' if call == "text file" else b'"application" "x"'
    file = b"(" + kind + b' NIL NIL NIL "8bit" %d NIL NIL NIL NIL)' % (10 * 1024 * 1024)
    html = b'("text" "html" NIL NIL NIL "8bit" %d 1 NIL NIL NIL NIL)' % (300 * 1024)
    serve_message(server, b"(" + html + file + b' "mixed" NIL NIL NIL)', {b"1": b"", b"2": b""})

    def use(room: int | None) -> object:
        if call == "html":
            return session.message(MID, room=room)
        if call == "forward":
            return session.original(MID, attachments=True, room=room)
        return session.attachment(MID, "2", room=room)

    with pytest.raises(imap.NeedsRoom) as caught:
        use(4 * 1024 * 1024)
    assert not session.broken and not any(
        b"BODY.PEEK[1]" in c or b"BODY.PEEK[2]" in c for c in server.commands
    )
    least = {"html": 30, "file": 40, "text file": 80, "forward": 40}[call]
    assert least <= caught.value.size / 1024**2 <= least + 3
    use(caught.value.size)
    session.close()


@pytest.mark.parametrize(("encoding", "data"), [("base64", b"QUJDR"), ("x-uuencode", b"begin")])
def test_damaged_attachment_stops_forwarding(
    server: Server, session: ImapSession, encoding: str, data: bytes
) -> None:
    serve_attachment(server, encoding, data)
    assert session.attachment(MID, "2").damaged
    with pytest.raises(MailError, match="damaged"):
        session.original(MID, attachments=True)


def test_a_connection_broken_at_once_is_temporary(
    settings: Settings, monkeypatch: pytest.MonkeyPatch, broken_port: int
) -> None:
    """As through the gate if its target does not answer."""
    monkeypatch.setattr(imap, "IMAP_PORT", broken_port)
    with pytest.raises(TemporaryFailure) as caught:
        ImapSession.login(settings, MAILBOX, PASSWORD)
    assert type(caught.value) is TemporaryFailure  # not CertificateInvalid


# --- organising many at once


def many(store: Store, folder: str = "INBOX", count: int = 812) -> list[MessageId]:
    store.folders[folder] = {uid: set() for uid in range(1, count + 1)}
    return ids(folder, *range(1, count + 1))


def sent(server: Server, command: bytes) -> list[int]:
    """The number of messages of each command of this kind."""
    return [len(each.split(b" ")[2].split(b",")) for each in server.commands if command in each]


def test_many_messages_are_moved_in_blocks(
    organiser: ImapSession, store: Store, server: Server
) -> None:
    given = many(store)
    done: list[int] = []
    results = organiser.move(given, "Archive", progress=lambda items: done.append(len(items)))
    assert outcome(results) == [True] * 812
    assert [result.new_id for result in results][:2] == [
        MessageId("Archive", 99, 2),
        MessageId("Archive", 99, 3),
    ]
    assert sent(server, b"UID MOVE") == [200, 200, 200, 200, 12]
    assert done == [200, 400, 600, 800, 812]


def test_without_progress_the_limit_stays(organiser: ImapSession, store: Store) -> None:
    with pytest.raises(InvalidInput, match="At most 50"):
        organiser.move(many(store, count=51), "Archive")


def test_a_selection_is_limited_too(organiser: ImapSession, store: Store) -> None:
    with pytest.raises(InvalidInput, match="At most 1000"):
        organiser.trash(many(store, count=1001), progress=lambda _: None)


def test_each_block_has_its_own_time(
    server: Server, settings: Settings, store: Store, clock: Clock
) -> None:
    session = ImapSession.login(settings, MAILBOX, PASSWORD, clock=clock)

    def slow(command: bytes) -> bytes:
        clock.now += 20
        return store.move(command)

    server.on(b"UID MOVE", slow)
    results = session.move(many(store), "Archive", progress=lambda _: None)
    assert outcome(results) == [True] * 812
    session.close()


def test_a_break_leaves_finished_blocks_done(
    organiser: ImapSession, store: Store, server: Server, settings: Settings
) -> None:
    given = many(store)
    moves: list[bytes] = []

    def move(command: bytes) -> bytes:
        moves.append(command)
        if len(moves) == 1:
            return store.move(command)
        for uid in store.uids(command)[:150]:  # the server finishes what it has begun
            del store.folders["INBOX"][uid]
        return b"close"

    server.on(b"UID MOVE", move)
    finished: list[list[imap.ItemResult]] = []
    results = organiser.move(given, "Archive", progress=finished.append)
    assert [result.success for result in results] == [True] * 200 + [None] * 612
    assert [result.broke for result in results] == [False] * 200 + [True] * 200 + [False] * 412
    assert [result.untouched for result in results] == [False] * 400 + [True] * 412
    assert len(moves) == 2 and organiser.broken
    assert len(finished[0]) == 200

    again = ImapSession.login(settings, MAILBOX, PASSWORD)
    server.commands.clear()
    found = again.look_up([result.id for result in results if result.broke])
    again.close()
    assert sum(value is None for value in found.values()) == 150
    assert sum(value is not None for value in found.values()) == 50
    assert not any(command.startswith(b"SELECT") for command in server.commands)


def test_a_change_that_was_never_sent_is_untouched(organiser: ImapSession, server: Server) -> None:
    server.on(b"UID FETCH", b"close")
    (result,) = organiser.set_flags([MID], read=True, flagged=None)
    assert result.success is None and result.untouched and not result.broke


def test_what_differed_before_is_counted(organiser: ImapSession, store: Store) -> None:
    store.folders["INBOX"][5] = {b"\\Seen"}
    store.folders["INBOX"][7] = {b"\\Seen", b"\\Flagged"}
    results = organiser.set_flags(
        ids("INBOX", 5, 6, 7), read=True, flagged=True, progress=lambda _: None
    )
    assert outcome(results) == [True] * 3
    assert [result.differed for result in results] == [1, 2, 0]


def test_looking_up_messages(organiser: ImapSession, store: Store) -> None:
    store.folders["INBOX"][5] = {b"\\Seen", b"\\Flagged"}
    stale = MessageId("INBOX", 76, 6)
    found = organiser.look_up([MID, *ids("INBOX", 999), stale])
    assert found == {MID: frozenset({b"\\seen", b"\\flagged"}), MessageId("INBOX", 77, 999): None}


@pytest.mark.parametrize(
    ("folder", "target"), [("INBOX", "Junk"), ("Junk", "Archive"), ("Junk", None)]
)
def test_only_100_into_or_out_of_junk(
    organiser: ImapSession, store: Store, server: Server, folder: str, target: str | None
) -> None:
    store.folders["Junk"] = {}
    store.roles["Junk"] = b"\\Junk"

    def call(given: list[MessageId]) -> list[imap.ItemResult]:
        if target is None:
            return organiser.trash(given, progress=lambda _: None)
        return organiser.move(given, target, progress=lambda _: None)

    given = many(store, folder, 101)
    with pytest.raises(InvalidInput, match="too_many_for_junk"):
        call(given)
    assert not any(b"SELECT" in command or b"MOVE" in command for command in server.commands)
    assert outcome(call(given[:100])) == [True] * 100


def test_marks_in_junk_are_not_limited(organiser: ImapSession, store: Store) -> None:
    store.roles["Junk"] = b"\\Junk"
    given = many(store, "Junk", 101)
    results = organiser.set_flags(given, read=True, flagged=None, progress=lambda _: None)
    assert outcome(results) == [True] * 101


# --- labels


def test_a_label_is_set_and_read_back(organiser: ImapSession, store: Store, server: Server) -> None:
    store.folders["INBOX"] = {5: {b"\\Seen", b"$Junk"}}
    (result,) = organiser.set_labels([MID], add=["work", "To Do"], remove=[])
    assert result == imap.ItemResult(MID, True)
    assert store.folders["INBOX"][5] == {b"\\Seen", b"$Junk", b"$label2", b"$label4"}
    server.on(b"UID SORT", b"* SORT 5\r\n")
    server.on(
        b"UID FETCH",
        row(
            5,
            b"FLAGS (\\Seen $Label2 $label4 $Junk)",
            b'INTERNALDATE "23-Dec-2026 10:00:00 +0100"',
            b"RFC822.SIZE 100",
            b"BODY[HEADER.FIELDS (FROM)]<0> " + literal(b"Subject: s\r\n\r\n"),
        ),
    )
    (summary,) = organiser.search(SearchQuery(), None, 5).messages
    assert summary.labels == ("work", "to do")
    assert summary.keywords == ("$Junk",)
    assert not summary.unread


def test_a_label_is_removed(organiser: ImapSession, store: Store) -> None:
    store.folders["INBOX"][5] = {b"$label1", b"$label2"}
    (result,) = organiser.set_labels([MID], add=["later"], remove=["important"])
    assert result.success is True
    assert store.folders["INBOX"][5] == {b"$label2", b"$label5"}


def test_a_keyword_of_the_folder_can_be_set(organiser: ImapSession, store: Store) -> None:
    store.keywords["INBOX"] = [b"Project"]
    (result,) = organiser.set_labels([MID], add=["project"], remove=[])
    assert result.success is True and store.folders["INBOX"][5] == {b"Project"}


@pytest.mark.parametrize("name", ["invented", "two words", "\\Deleted", "a)b", "x\r\ny", "\u00fc"])
@pytest.mark.parametrize("how", ["add", "remove"])
def test_no_new_keyword_is_made(
    organiser: ImapSession, server: Server, name: str, how: str
) -> None:
    wanted: dict[str, list[str]] = {"add": [], "remove": []} | {how: [name]}
    with pytest.raises(InvalidInput, match="label_unknown"):
        organiser.set_labels([MID], **wanted)
    assert not any(b"STORE" in c or c.startswith(b"SELECT") for c in server.commands)


@pytest.mark.parametrize(("add", "remove"), [([], []), (["work"], ["Work"])])
def test_labels_without_a_clear_wish(
    organiser: ImapSession, server: Server, add: list[str], remove: list[str]
) -> None:
    with pytest.raises(InvalidInput):
        organiser.set_labels([MID], add=add, remove=remove)
    assert not server.commands


def test_a_full_folder_takes_no_new_label(
    organiser: ImapSession, store: Store, server: Server
) -> None:
    store.keywords["INBOX"] = [b"$label1", *(b"k%d" % n for n in range(24))]
    with pytest.raises(InvalidInput, match="label_limit"):
        organiser.set_labels([MID], add=["work", "later"], remove=[])
    store.keywords["INBOX"].append(b"k99")
    with pytest.raises(InvalidInput, match="label_limit.*26"):
        organiser.set_labels([MID], add=["work"], remove=[])
    assert not any(b"STORE" in c for c in server.commands)
    (result,) = organiser.set_labels([MID], add=["important", "k99"], remove=["work"])
    assert result.success is True


def test_labels_of_a_folder(organiser: ImapSession, store: Store, server: Server) -> None:
    store.keywords["Archive"] = [b"Project", b"$label1"]
    assert organiser.labels("Archive") == ("$label1", "Project")
    assert not any(c.startswith(b"SELECT") for c in server.commands)


def test_search_by_label(organiser: ImapSession, server: Server) -> None:
    server.on(b"UID SORT", b"* SORT\r\n")
    organiser.search(SearchQuery(label="To Do"), None, 5)
    organiser.search(SearchQuery(label="Project"), None, 5)
    sorts = [c for c in server.commands if c.startswith(b"UID SORT")]
    assert sorts[0].endswith(b"KEYWORD $label4") and sorts[1].endswith(b"KEYWORD Project")
    with pytest.raises(InvalidInput, match="label_unknown"):
        organiser.search(SearchQuery(label="a b"), None, 5)


def test_labels_of_many_messages(organiser: ImapSession, store: Store) -> None:
    given = many(store)
    store.folders["INBOX"][1] = {b"$label2"}
    results = organiser.set_labels(given, add=["work"], remove=[], progress=lambda _: None)
    assert outcome(results) == [True] * 812
    assert [result.differed for result in results][:2] == [0, 1]
    assert all(b"$label2" in flags for flags in store.folders["INBOX"].values())


def test_labels_match_looked_up_flags() -> None:
    flags = frozenset({b"$label2", b"project"})
    assert imap.labels_match(flags, ["work", "Project"], ["later"])
    assert not imap.labels_match(flags, ["later"], [])
    assert not imap.labels_match(flags, [], ["work"])
