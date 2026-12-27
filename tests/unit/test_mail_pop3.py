"""pop3 against a scripted POP3 server on localhost."""

import asyncio
import base64
import socket
import ssl
import threading
from collections.abc import Iterator
from contextlib import suppress
from dataclasses import replace
from io import BufferedIOBase
from pathlib import Path

import pytest
from sieve_server import SILENCE, make_settings

from mailcow_mcp.config import Settings
from mailcow_mcp.mail import pop3
from mailcow_mcp.mail.errors import CertificateInvalid, InvalidInput, TemporaryFailure

MAILBOX = "user@example.org"
PASSWORD = "pässword"
IP = "203.0.113.7"


class Server:
    """Answers each step as `answers` says. An empty answer closes the connection."""

    def __init__(self, certificate: Path) -> None:
        self.context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.context.load_cert_chain(certificate)
        self.answers = {
            "greeting": b"+OK Dovecot ready.\r\n",
            "STLS": b"+OK Begin TLS negotiation now.\r\n",
            "XCLIENT": b"+OK Updated\r\n",
            "AUTH": b"+ \r\n",
            "credentials": b"-ERR [AUTH] Authentication failed.\r\n",
        }
        self.plain: list[str] = []
        self.commands: list[str] = []
        self.hung_up = threading.Event()
        self.listener = socket.create_server(("127.0.0.1", 0))
        threading.Thread(target=self._accept, daemon=True).start()

    def _accept(self) -> None:
        while True:
            try:
                raw, _ = self.listener.accept()
            except OSError:
                return
            with suppress(OSError), raw:
                self._serve(raw)
            self.hung_up.set()

    def _answer(self, sock: socket.socket, key: str) -> bool:
        text = self.answers[key]
        if text == SILENCE:
            while sock.recv(1000):
                pass
            return False
        if text:
            sock.sendall(text)
        return bool(text)

    def _serve(self, raw: socket.socket) -> None:
        if not self._answer(raw, "greeting"):
            return
        line = b""
        while not line.endswith(b"\r\n"):
            byte = raw.recv(1)
            if not byte:
                return
            line += byte
        self.plain.append(line.decode().strip())
        if not self._answer(raw, "STLS"):
            return
        with self.context.wrap_socket(raw, server_side=True) as sock:
            stream: BufferedIOBase = sock.makefile("rb")
            key = ""
            while command := stream.readline():
                self.commands.append(command.decode().removesuffix("\r\n"))
                key = "credentials" if key == "AUTH" else self.commands[-1].split(" ")[0]
                if not self._answer(sock, key):
                    return


@pytest.fixture
def server(certificate: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Server]:
    server = Server(certificate)
    monkeypatch.setattr(pop3, "POP3_PORT", server.listener.getsockname()[1])
    yield server
    server.listener.close()


@pytest.fixture
def settings(certificate: Path) -> Settings:
    return make_settings(certificate)


def refused(settings: Settings, ip: str = IP, timeout: float = 5, password: str = PASSWORD) -> bool:
    return asyncio.run(pop3.login_refused(settings, MAILBOX, password, ip, timeout=timeout))


def credentials(password: str = PASSWORD) -> str:
    return base64.b64encode(f"\0{MAILBOX}\0{password}".encode()).decode()


def test_commands_of_a_login(server: Server, settings: Settings) -> None:
    assert refused(settings)
    assert server.plain == ["STLS"]
    assert server.commands == [f"XCLIENT ADDR={IP}", "AUTH PLAIN", credentials()]


def test_long_passwords_go_on_a_line_of_their_own(server: Server, settings: Settings) -> None:
    """A command line may have only 255 octets (RFC 5034)."""
    assert refused(settings, password="x" * 500)
    assert server.commands[1:] == ["AUTH PLAIN", credentials("x" * 500)]


@pytest.mark.parametrize(
    ("answer", "result"),
    [
        (b"+OK Logged in.\r\n", False),
        (b"+OK\r\n", False),
        (b"-ERR [AUTH] Authentication failed.\r\n", True),
        (b"-ERR [AUTH]\r\n", True),
        (b"-ERR [auth] no\r\n", True),
    ],
)
def test_clear_answers(server: Server, settings: Settings, answer: bytes, result: bool) -> None:
    server.answers["credentials"] = answer
    assert refused(settings) is result


@pytest.mark.parametrize(
    "answer",
    [
        b"-ERR [SYS/TEMP] Temporary authentication failure.\r\n",
        b"-ERR [SYS/PERM] broken\r\n",
        b"-ERR [IN-USE] Mailbox is locked.\r\n",
        b"-ERR [LOGIN-DELAY] wait\r\n",
        b"-ERR Authentication failed.\r\n",
        b"-ERR\r\n",
        b"-ERR no [AUTH]\r\n",
        b"-ERR [AUTH/x] no\r\n",
        b"-ERR [AUTH]x\r\n",
        b"-ERR [AUTH] a\rb\r\n",
        b"-ERR [AUTH] cut off",
        b"-ERR [AUTH] " + b"x" * 100_000 + b"\r\n",
        b"+OKAY\r\n",
        b"+ \r\n",
        b"* BYE\r\n",
        b"\r\n",
        b"",
        SILENCE,
    ],
)
def test_everything_else_is_temporary(server: Server, settings: Settings, answer: bytes) -> None:
    server.answers["credentials"] = answer
    with pytest.raises(TemporaryFailure):
        refused(settings, timeout=1)


@pytest.mark.parametrize(
    "answer",
    [
        b"-ERR [AUTH] no\r\n",
        b"-ERR Unsupported authentication mechanism.\r\n",
        b"+OK\r\n",
        b"+ Zm9v\r\n",
        b"+ \r\n-ERR [AUTH] no\r\n",
        b"",
        SILENCE,
    ],
)
def test_credentials_wait_for_the_continuation(
    server: Server, settings: Settings, answer: bytes
) -> None:
    server.answers["AUTH"] = answer
    with pytest.raises(TemporaryFailure):
        refused(settings, timeout=1)
    assert server.commands == [f"XCLIENT ADDR={IP}", "AUTH PLAIN"]


@pytest.mark.parametrize("answer", [b"+OK\r\n", b"-ERR Unknown command\r\n", b"what\r\n"])
def test_any_line_answers_xclient(server: Server, settings: Settings, answer: bytes) -> None:
    server.answers["XCLIENT"] = answer
    assert refused(settings)


@pytest.mark.parametrize("answer", [b"", SILENCE, b"+OK", b"+OK\r\n+ \r\n"])
def test_no_single_answer_to_xclient(server: Server, settings: Settings, answer: bytes) -> None:
    server.answers["XCLIENT"] = answer
    with pytest.raises(TemporaryFailure):
        refused(settings, timeout=1)
    assert len(server.commands) == 1


@pytest.mark.parametrize("step", ["greeting", "STLS"])
@pytest.mark.parametrize("answer", [b"", b"-ERR no\r\n", b"-ERR [AUTH] no\r\n", b"what\r\n"])
def test_nothing_is_sent_unless_tls_was_started(
    server: Server, settings: Settings, step: str, answer: bytes
) -> None:
    server.answers[step] = answer
    with pytest.raises(TemporaryFailure):
        refused(settings)
    assert server.commands == []


@pytest.mark.parametrize("step", ["greeting", "STLS"])
def test_data_before_the_tls_handshake_is_an_error(
    server: Server, settings: Settings, step: str
) -> None:
    server.answers[step] += b"+OK injected\r\n"
    with pytest.raises(TemporaryFailure):
        refused(settings)
    assert server.commands == []


def test_certificate_is_checked_before_anything_is_sent(server: Server, settings: Settings) -> None:
    for wrong in (
        replace(settings, tls_ca_file=None),
        replace(settings, mail_hostname="other.example.org"),
    ):
        server.hung_up.clear()
        with pytest.raises(CertificateInvalid, match="certificate"):
            refused(wrong)
        assert server.hung_up.wait(2)
    assert server.commands == []


def test_address_is_sent_in_normal_form(server: Server, settings: Settings) -> None:
    refused(settings, "::ffff:203.0.113.7")
    assert server.commands[0] == f"XCLIENT ADDR={IP}"


@pytest.mark.parametrize("ip", ["", "x", "1.2.3.4 PORT=1", "1.2.3.4\r\nNOOP"])
def test_invalid_address_is_refused(server: Server, settings: Settings, ip: str) -> None:
    with pytest.raises(InvalidInput):
        refused(settings, ip)
    assert server.plain == []


def test_password_with_nul_is_refused(server: Server, settings: Settings) -> None:
    with pytest.raises(InvalidInput):
        refused(settings, password="a\0b")
    assert server.plain == []


def test_unreachable_server(settings: Settings, monkeypatch: pytest.MonkeyPatch) -> None:
    with socket.create_server(("127.0.0.1", 0)) as unused:
        monkeypatch.setattr(pop3, "POP3_PORT", unused.getsockname()[1])
    with pytest.raises(TemporaryFailure):
        refused(settings)


def test_errors_carry_no_server_text_or_credentials(server: Server, settings: Settings) -> None:
    server.answers["credentials"] = b"secret text\r\n"
    with pytest.raises(TemporaryFailure) as caught:
        refused(settings)
    assert caught.value.__context__ is None and caught.value.__cause__ is None
    assert "secret" not in str(caught.value)


@pytest.mark.parametrize("timeout", [0, -1])
def test_no_time_left_is_temporary(server: Server, settings: Settings, timeout: float) -> None:
    """A sign-in without filters gives POP3 only what the other checks left."""
    with pytest.raises(TemporaryFailure):
        refused(settings, timeout=timeout)
    assert server.commands == []


def test_a_connection_broken_at_once_is_temporary(
    settings: Settings, monkeypatch: pytest.MonkeyPatch, broken_port: int
) -> None:
    """As through the gate if its target does not answer."""
    monkeypatch.setattr(pop3, "POP3_PORT", broken_port)
    with pytest.raises(TemporaryFailure) as caught:
        refused(settings)
    assert type(caught.value) is TemporaryFailure  # not CertificateInvalid
