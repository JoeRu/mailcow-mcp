"""smtp against a scripted TLS server on localhost."""

import asyncio
import base64
import logging
import re
import socket
import ssl
import threading
import traceback
import tracemalloc
from collections.abc import Iterator
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path

import pytest
from aiosmtplib import SMTPResponse

from mailcow_mcp.config import Settings
from mailcow_mcp.mail import sieve, smtp
from mailcow_mcp.mail.compose import Outgoing, build
from mailcow_mcp.mail.errors import (
    CertificateInvalid,
    CredentialsRejected,
    InvalidInput,
    MailError,
    RateLimited,
    RecipientRefused,
    SenderRefused,
    TemporaryFailure,
    TooLarge,
)
from mailcow_mcp.mail.smtp import SendResult, check_login, send

MAILBOX = "user@example.org"
PASSWORD = "pässword"
IP = "203.0.113.7"
A, B = "a@example.net", "b@example.net"


class Server:
    """Answers each command as `answers` says. An empty answer closes the connection."""

    def __init__(self, context: ssl.SSLContext) -> None:
        self.context = context
        self.answers: dict[str, bytes] = {
            "greeting": b"220 mail.example.org ESMTP",
            "EHLO": b"250-x\r\n250-SIZE 10000\r\n250-AUTH PLAIN LOGIN\r\n250 8BITMIME",
            "AUTH": b"235 2.7.0 ok",
            "MAIL": b"250 ok",
            "RCPT": b"250 ok",
            "DATA": b"354 go",
            "message": b"250 2.0.0 queued",
            "QUIT": b"221 bye",
        }
        self.connections = 0
        self.commands: list[str] = []
        self.messages: list[bytes] = []
        self.hung_up = threading.Event()
        self.listener = socket.create_server(("127.0.0.1", 0))
        threading.Thread(target=self._accept, daemon=True).start()

    def verbs(self) -> list[str]:
        return [command.split(" ")[0] for command in self.commands]

    def _accept(self) -> None:
        while True:
            try:
                raw, _ = self.listener.accept()
            except OSError:
                return
            self.connections += 1
            try:
                with self.context.wrap_socket(raw, server_side=True) as sock:
                    self._serve(sock)
            except OSError:
                pass
            self.hung_up.set()

    def _serve(self, sock: ssl.SSLSocket) -> None:
        file = sock.makefile("rb")

        def answer(key: str) -> bool:
            text = self.answers.get(key, b"500 unexpected")
            if text == b"silence":
                file.read()
                return False
            if text:
                sock.sendall(text + b"\r\n")
            return bool(text)

        if not answer("greeting"):
            return
        while line := file.readline():
            command = line.decode().rstrip("\r\n")
            self.commands.append(command)
            verb = command.split(" ")[0]
            address = re.search("<(.*?)>", command)
            key = address[1] if address and address[1] in self.answers else verb
            if not answer(key):
                return
            if verb == "DATA" and self.answers["DATA"].startswith(b"354"):
                data = bytearray()
                while (line := file.readline()) != b".\r\n":
                    if not line:
                        return
                    data += line
                self.messages.append(bytes(data))
                if not answer("message"):
                    return


@pytest.fixture
def server(certificate: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Server]:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(certificate)
    server = Server(context)
    monkeypatch.setattr(smtp, "SMTP_PORT", server.listener.getsockname()[1])
    yield server
    server.listener.close()


@pytest.fixture
def settings(certificate: Path) -> Settings:
    settings = Settings.from_env(
        {"MAILCOW_HOSTNAME": "mail.example.org", "MCP_SMTP_HOST": "127.0.0.1"}
    )
    return replace(settings, tls_ca_file=certificate)


def message(settings: Settings, text: str = "text", sender: str = MAILBOX) -> bytes:
    out = Outgoing(sender=sender, to=(A,), subject="Secret", text=text)
    return build(out, None, datetime.now(UTC), settings)


def run(
    settings: Settings, mail: bytes | None = None, recipients: tuple[str, ...] = (A, B)
) -> SendResult:
    mail = message(settings) if mail is None else mail
    return asyncio.run(send(settings, MAILBOX, PASSWORD, mail, recipients))


# --- sign-in


def test_check_login(server: Server, settings: Settings) -> None:
    asyncio.run(check_login(settings, MAILBOX, PASSWORD))
    credentials = base64.b64encode(f"\0{MAILBOX}\0{PASSWORD}".encode()).decode()
    assert server.commands == ["EHLO mail.example.org", f"AUTH PLAIN {credentials}", "QUIT"]


@pytest.mark.parametrize(
    ("answer", "error"),
    [
        (b"535 5.7.8 Error: authentication failed: (reason unavailable)", CredentialsRejected),
        (b"454 4.7.0 Temporary authentication failure", TemporaryFailure),
        (b"421 4.7.0 too many errors", TemporaryFailure),
        (b"534 5.7.9 other", TemporaryFailure),
        (b"500 5.5.2 what", TemporaryFailure),
        (b"334 ", TemporaryFailure),
        (b"250 ok", TemporaryFailure),
        (b"nonsense", TemporaryFailure),
        (b"", TemporaryFailure),
    ],
)
def test_refused_logins(
    server: Server, settings: Settings, answer: bytes, error: type[MailError]
) -> None:
    server.answers["AUTH"] = answer
    for call in (
        lambda: asyncio.run(check_login(settings, MAILBOX, PASSWORD)),
        lambda: run(settings),
    ):
        server.commands.clear()
        with pytest.raises(MailError) as caught:
            call()
        assert type(caught.value) is error
        # One attempt with one method: every failure counts for a ban.
        assert server.verbs().count("AUTH") == 1
        assert not {"MAIL", "RCPT", "DATA"} & set(server.verbs())


@pytest.mark.parametrize(
    "ehlo",
    [b"250 mail.example.org", b"250-x\r\n250 AUTH LOGIN CRAM-MD5", b"502 no", b"421 busy", b""],
)
def test_nothing_is_sent_without_signing_in(
    server: Server, settings: Settings, ehlo: bytes
) -> None:
    server.answers |= {"EHLO": ehlo, "HELO": b"250 ok"}
    with pytest.raises(TemporaryFailure):
        run(settings)
    assert set(server.verbs()) <= {"EHLO", "QUIT"}


@pytest.mark.parametrize("greeting", [b"421 busy", b"554 no", b"", b"x"])
def test_bad_greeting(server: Server, settings: Settings, greeting: bytes) -> None:
    server.answers["greeting"] = greeting
    with pytest.raises(TemporaryFailure):
        run(settings)
    assert server.commands == []


def test_certificate_is_checked_before_the_password_is_sent(
    server: Server, settings: Settings
) -> None:
    for wrong in (
        replace(settings, tls_ca_file=None),
        replace(settings, mail_hostname="other.example.org"),
    ):
        server.hung_up.clear()
        with pytest.raises(CertificateInvalid, match="certificate"):
            asyncio.run(check_login(wrong, MAILBOX, PASSWORD))
        assert server.hung_up.wait(2)
    assert server.commands == []


def test_server_without_tls_gets_nothing(
    settings: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    received = []
    with socket.create_server(("127.0.0.1", 0)) as listener:
        monkeypatch.setattr(smtp, "SMTP_PORT", listener.getsockname()[1])

        def serve() -> None:
            sock, _ = listener.accept()
            with sock:
                sock.sendall(b"220 plain\r\n")
                received.append(sock.recv(10_000))

        thread = threading.Thread(target=serve)
        thread.start()
        with pytest.raises(TemporaryFailure):
            asyncio.run(check_login(settings, MAILBOX, PASSWORD))
        thread.join(5)
    assert b"EHLO" not in received[0]


def test_unreachable_server(settings: Settings, monkeypatch: pytest.MonkeyPatch) -> None:
    with socket.create_server(("127.0.0.1", 0)) as unused:
        monkeypatch.setattr(smtp, "SMTP_PORT", unused.getsockname()[1])
    with pytest.raises(TemporaryFailure):
        run(settings)


@pytest.mark.parametrize("step", ["greeting", "EHLO", "AUTH"])
def test_login_has_a_deadline(
    server: Server, settings: Settings, monkeypatch: pytest.MonkeyPatch, step: str
) -> None:
    monkeypatch.setattr(smtp, "LOGIN_TIMEOUT", 0.3)
    server.answers[step] = b"silence"
    with pytest.raises(TemporaryFailure):
        run(settings)


def test_password_with_nul_is_refused(server: Server, settings: Settings) -> None:
    with pytest.raises(InvalidInput):
        asyncio.run(check_login(settings, MAILBOX, "a\0b"))
    assert server.connections == 0


# --- sending


def test_send(server: Server, settings: Settings) -> None:
    mail = message(settings, "a\n.\n..b\n.c")
    assert run(settings, mail) is SendResult.SENT
    size = len(mail)
    assert server.commands[2:] == [
        f"MAIL FROM:<{MAILBOX}> SIZE={size}",
        f"RCPT TO:<{A}>",
        f"RCPT TO:<{B}>",
        "DATA",
        "QUIT",
    ]
    (data,) = server.messages
    assert re.sub(rb"(?m)^\.", b"", data) == mail
    assert data.endswith(b"\r\n\r\na\r\n..\r\n...b\r\n..c\r\n")
    assert server.connections == 1


REFUSALS = [
    ("MAIL", b"451 4.3.0 later", TemporaryFailure),
    ("MAIL", b"552 5.3.4 too big", TooLarge),
    ("MAIL", b"", TemporaryFailure),
    ("MAIL", b"554 5.7.1 no", MailError),
    ("MAIL", b"501 5.5.4 what", MailError),
    ("MAIL", b"553 5.7.1 no", SenderRefused),
    ("MAIL", b"501 5.1.7 Bad sender address syntax", SenderRefused),
    ("MAIL", b"550 5.1.8 unknown domain", SenderRefused),
    ("RCPT", b"553 5.7.1 <x>: Sender address rejected: not owned by user x", SenderRefused),
    ("RCPT", b"450 4.2.0 greylisted", TemporaryFailure),
    ("RCPT", b"", TemporaryFailure),
    (A, b"550 5.1.1 unknown", RecipientRefused),
    (B, b"550 5.1.1 unknown", RecipientRefused),  # one of two
    (B, b"550 5.1.1 <ratelimit@example.net>: unknown", RecipientRefused),
    (B, b"451 4.3.0 later", TemporaryFailure),
    ("DATA", b"451 4.3.0 later", TemporaryFailure),
    ("DATA", b"554 5.5.1 no", MailError),
    ("DATA", b"", TemporaryFailure),
    ("message", b"451 4.7.1 later", TemporaryFailure),
    ("message", b'451 4.7.1 Ratelimit "mailcow" exceeded', RateLimited),
    ("message", b"552 5.3.4 too big", TooLarge),
    ("message", b"554 5.7.1 spam", MailError),
]


@pytest.mark.parametrize(("step", "answer", "error"), REFUSALS)
def test_refusals_send_nothing_and_are_not_repeated(
    server: Server, settings: Settings, step: str, answer: bytes, error: type[MailError]
) -> None:
    server.answers[step] = answer
    with pytest.raises(MailError, match="not sent") as caught:
        run(settings)
    assert type(caught.value) is error
    assert server.connections == 1
    verbs = server.verbs()
    assert verbs.count("MAIL") == 1 and verbs.count("DATA") <= 1
    if step not in ("DATA", "message"):
        assert "DATA" not in verbs and server.messages == []
    if answer:
        assert verbs[-1] == "QUIT"


@pytest.mark.parametrize("answer", [b"", b"nonsense", b"354 what", b"silence"])
def test_no_clear_answer_after_the_message_is_uncertain(
    server: Server, settings: Settings, monkeypatch: pytest.MonkeyPatch, answer: bytes
) -> None:
    monkeypatch.setattr(smtp, "DATA_TIMEOUT", 0.3)
    server.answers["message"] = answer
    assert run(settings) is SendResult.UNCERTAIN
    assert server.connections == 1
    assert len(server.messages) == 1
    assert server.verbs().count("DATA") == 1


def test_silence_before_the_message_is_an_error(
    server: Server, settings: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(smtp, "ENVELOPE_TIMEOUT", 0.3)
    server.answers["RCPT"] = b"silence"
    with pytest.raises(TemporaryFailure, match="not sent"):
        run(settings)
    assert server.connections == 1


def test_slow_sieve_logins_do_not_delay_sending(
    server: Server, settings: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Many sign-ins at once, while ManageSieve does not answer."""
    sign_ins = 100  # more than threads in either pool
    settings = replace(settings, imap_host="127.0.0.1")

    silent = socket.create_server(("127.0.0.1", 0), backlog=sign_ins)
    monkeypatch.setattr(sieve, "SIEVE_PORT", silent.getsockname()[1])

    async def main() -> None:
        waiting = [
            asyncio.create_task(sieve.login_refused(settings, MAILBOX, PASSWORD, IP, timeout=40))
            for _ in range(sign_ins)
        ]
        await asyncio.sleep(0.5)
        try:
            async with asyncio.timeout(20):
                await send(settings, MAILBOX, PASSWORD, message(settings), (A,))
            assert not any(task.done() for task in waiting)
        finally:
            silent.close()  # refuses the connections, so that all threads are free again
            results = await asyncio.gather(*waiting, return_exceptions=True)
        assert {type(result) for result in results} == {TemporaryFailure}

    asyncio.run(main())
    assert len(server.messages) == 1


@pytest.mark.parametrize("answer", [b"", b"500 what", b"silence"])
def test_failed_goodbye_does_not_matter(
    server: Server, settings: Settings, monkeypatch: pytest.MonkeyPatch, answer: bytes
) -> None:
    monkeypatch.setattr(smtp, "QUIT_TIMEOUT", 0.3)
    server.answers["QUIT"] = answer
    assert run(settings) is SendResult.SENT


def test_cancelling_closes_the_connection(server: Server, settings: Settings) -> None:
    server.answers["message"] = b"silence"

    async def cancelled() -> None:
        task = asyncio.create_task(send(settings, MAILBOX, PASSWORD, message(settings), (A,)))
        while not server.messages:
            await asyncio.sleep(0.01)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task

    asyncio.run(cancelled())
    assert server.hung_up.wait(2)
    assert server.verbs()[-1] == "DATA"


def test_size_is_checked_before_the_envelope(server: Server, settings: Settings) -> None:
    mail = message(settings)
    size = len(mail)
    ehlo = b"250-x\r\n250-AUTH PLAIN\r\n250 SIZE"
    for limit, fits in (
        (b" %d" % size, True),
        (b" %d" % (size - 1), False),
        (b" 0", True),
        (b"", True),
    ):
        server.commands.clear()
        server.answers["EHLO"] = ehlo + limit
        if fits:
            assert run(settings, mail) is SendResult.SENT
        else:
            with pytest.raises(TooLarge, match="not sent"):
                run(settings, mail)
            assert "MAIL" not in server.verbs()


def test_impossible_messages_are_refused_before_connecting(
    server: Server, settings: Settings
) -> None:
    mail = message(settings)
    line = f"From: <{MAILBOX}>\r\n".encode()
    assert line in mail
    for bad in (
        b"Bcc: b@example.net\r\n" + mail,
        mail.replace(line, b""),
        mail.replace(line, line * 2),
        mail.replace(line, b"From: a@example.org, b@example.org\r\n"),
        mail.replace(line, line + b" (\r\n"),
        mail + "Größe\r\n".encode(),
        mail + b"a\nb\r\n",
        mail + b"a\rb\r\n",
        mail + b"no line end",
        b"",
    ):
        with pytest.raises(InvalidInput):
            run(settings, bad)
    for recipients in ((), ("a@example.net\r\nDATA",), (f"<{A}>",), ("a@x@example.net",)):
        with pytest.raises(InvalidInput):
            run(settings, recipients=recipients)
    with pytest.raises(InvalidInput, match="at most"):
        run(replace(settings, max_recipients=1))
    assert server.connections == 0


def test_errors_and_logs_carry_no_details(
    server: Server, settings: Settings, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG)
    accepting = dict(server.answers)
    for step, answer, _ in [*REFUSALS, ("AUTH", b"535 server-text", None)]:
        server.answers = dict(accepting)
        server.answers[step] = answer + b" server-text" if answer else b""
        with pytest.raises(MailError) as caught:
            run(settings)
        error = caught.value
        assert error.__context__ is None and error.__cause__ is None
        text = "".join(traceback.format_exception_only(error)) + repr(error)
        for secret in ("server-text", PASSWORD, MAILBOX, A, B, "Secret"):
            assert secret not in text and secret not in caplog.text


# --- while the server is asked to take the message


def test_cancelling_before_the_message(server: Server, settings: Settings) -> None:
    server.answers["DATA"] = b"silence"

    async def cancelled() -> None:
        task = asyncio.create_task(send(settings, MAILBOX, PASSWORD, message(settings), (A,)))
        while "DATA" not in server.commands:
            await asyncio.sleep(0.01)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task

    asyncio.run(cancelled())
    assert server.hung_up.wait(2)
    assert server.messages == [] and server.connections == 1


def test_silence_after_data_means_not_sent(
    server: Server, settings: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(smtp, "ENVELOPE_TIMEOUT", 0.3)
    server.answers["DATA"] = b"silence"
    with pytest.raises(TemporaryFailure, match="not sent"):
        run(settings)
    assert server.messages == [] and server.connections == 1


# --- large messages

BIG = 11 * 1024 * 1024


@pytest.mark.parametrize("before", range(6))
def test_dots_at_the_borders_of_pieces(
    before: int, server: Server, settings: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Every line that starts with a dot gets another one, wherever the message is cut."""
    monkeypatch.setattr(smtp, "_PIECE", 5)
    mail = message(settings, "x") + b"y" * before + b"\r\n.\r\n..\r\n.a.\r\n\r\n.\r\n" * 3
    assert run(settings, mail) is SendResult.SENT
    (data,) = server.messages
    assert data == mail.replace(b"\r\n.", b"\r\n..")


def test_dots_need_no_second_copy(settings: Settings, monkeypatch: pytest.MonkeyPatch) -> None:
    class Protocol:
        size = 0

        def write(self, piece: bytes) -> None:
            self.size += len(piece)

    class Client:
        protocol = Protocol()

        async def execute_command(self, *_: bytes) -> SMTPResponse:
            return SMTPResponse(354, "go")

    mail = message(settings) + (b"." * 76 + b"\r\n") * 200_000

    def prepare_and_start() -> int:
        asyncio.run(smtp._start(Client(), mail))  # type: ignore[arg-type]
        return Client.protocol.size

    assert prepare_and_start() == len(mail) + 200_000 + len(b".\r\n")
    tracemalloc.start()
    try:
        prepare_and_start()
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert peak < len(mail) / 10


def test_large_message_arrives_unchanged(server: Server, settings: Settings) -> None:
    server.answers["EHLO"] = b"250-x\r\n250 AUTH PLAIN"
    mail = message(settings) + b".\r\n..a\r\nb.\r\n" * (BIG // 13)
    assert run(settings, mail) is SendResult.SENT
    (data,) = server.messages
    assert data.replace(b"\r\n.", b"\r\n") == mail


def test_preparing_does_not_block_the_event_loop(
    server: Server, settings: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    prepare = smtp._check
    threads = []

    def recorded(mail: bytes) -> str:
        threads.append(threading.current_thread())
        return prepare(mail)

    monkeypatch.setattr(smtp, "_check", recorded)
    assert run(settings) is SendResult.SENT
    assert len(threads) == 1 and threads[0] is not threading.main_thread()


def test_a_connection_broken_at_once_is_temporary(
    settings: Settings, monkeypatch: pytest.MonkeyPatch, broken_port: int
) -> None:
    """As through the gate if its target does not answer."""
    monkeypatch.setattr(smtp, "SMTP_PORT", broken_port)
    with pytest.raises(TemporaryFailure) as caught:
        run(settings)
    assert type(caught.value) is TemporaryFailure  # not CertificateInvalid
