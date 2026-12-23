"""sieve against a scripted ManageSieve server on localhost."""

import asyncio
import base64
import socket
import ssl
import threading
import time
from collections.abc import Iterator
from contextlib import suppress
from dataclasses import replace
from pathlib import Path

import pytest

from mailcow_mcp.config import Settings
from mailcow_mcp.mail import sieve
from mailcow_mcp.mail.errors import CertificateInvalid, InvalidInput, TemporaryFailure
from mailcow_mcp.mail.sieve import login_refused, probe_forwarding

MAILBOX = "user@example.org"
PASSWORD = "pässword"
IP = "203.0.113.7"
CAPABILITIES = b'"IMPLEMENTATION" "Dovecot"\r\n"SIEVE" "fileinto"\r\n'
SILENCE = b"silence"


class Server:
    """Answers each command as `answers` says. An empty answer closes the connection."""

    def __init__(self, certificate: Path) -> None:
        self.context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.context.load_cert_chain(certificate)
        self.answers: dict[str, bytes] = {
            "greeting": CAPABILITIES + b'"STARTTLS"\r\nOK "ready"\r\n',
            "STARTTLS": b'OK "Begin TLS"\r\n',
            "TLS": CAPABILITIES + b'"SASL" "PLAIN LOGIN"\r\nOK "TLS ready"\r\n',
            "XCLIENT": b'OK "Updated"\r\n',
            "AUTHENTICATE": b'NO "Authentication failed."\r\n',
            "LOGOUT": b"OK\r\n",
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
        if not self._answer(raw, "STARTTLS"):
            return
        with self.context.wrap_socket(raw, server_side=True) as sock:
            if not self._answer(sock, "TLS"):
                return
            for command in sock.makefile("rb"):
                self.commands.append(command.decode().strip())
                if not self._answer(sock, self.commands[-1].split(" ")[0]):
                    return


@pytest.fixture
def server(certificate: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Server]:
    server = Server(certificate)
    monkeypatch.setattr(sieve, "SIEVE_PORT", server.listener.getsockname()[1])
    yield server
    server.listener.close()


@pytest.fixture
def settings(certificate: Path) -> Settings:
    settings = Settings.from_env(
        {"MAILCOW_HOSTNAME": "mail.example.org", "MCP_IMAP_HOST": "127.0.0.1"}
    )
    return replace(settings, tls_ca_file=certificate)


def refused(settings: Settings, ip: str = IP, timeout: float = 5) -> bool:
    return asyncio.run(login_refused(settings, MAILBOX, PASSWORD, ip, timeout=timeout))


def probe(settings: Settings, timeout: float = 5) -> bool:
    return asyncio.run(probe_forwarding(settings, timeout=timeout))


def test_commands_of_a_login(server: Server, settings: Settings) -> None:
    assert refused(settings)
    assert server.plain == ["STARTTLS"]
    credentials = base64.b64encode(f"\0{MAILBOX}\0{PASSWORD}".encode()).decode()
    assert server.commands[:2] == [
        f"XCLIENT ADDR={IP}",
        f'AUTHENTICATE "PLAIN" "{credentials}"',
    ]


@pytest.mark.parametrize(
    ("answer", "result"),
    [
        (b'OK "Logged in."\r\n', False),
        (b"OK\r\n", False),
        (b"ok\r\n", False),
        (b'NO "Authentication failed."\r\n', True),
        (b"NO\r\n", True),
        (b"NO {5}\r\nwrong\r\n", True),
        (b"NO {5+}\r\na\r\nNO\r\n", True),
        (b'NO (AUTH-TOO-WEAK) "no"\r\n', True),
        (b'NO "TRYLATER"\r\n', True),  # only text for people
    ],
)
def test_clear_answers(server: Server, settings: Settings, answer: bytes, result: bool) -> None:
    server.answers["AUTHENTICATE"] = answer
    assert refused(settings) is result


@pytest.mark.parametrize(
    "answer",
    [
        b'NO (TRYLATER) "Temporary authentication failure. [x:2026-12-23]"\r\n',
        b"NO (TRYLATER)\r\n",
        b"no (trylater) {3}\r\nabc\r\n",
        b'NO (TRYLATER "x") "y"\r\n',
        b'BYE "Too many"\r\n',
        b"BYE\r\n",
        b"",
        b"NO",  # cut off
        b"NO {5}\r\nab",
        b"NO {99999999}\r\n",
        b"NO {\r\n",
        b"NO (TRYLATER\r\n",
        b"NO(TRYLATER)\r\n",
        b"NO what\r\n",
        b"NOT\r\n",
        b"NO \xff\r\n",
        b"\r\n",
        b'""\r\n',  # a challenge
        b'"x"\r\nNO "Authentication failed."\r\n',
        b"5.7.8 wrong\r\n",
        b"NO " + b"x" * 100_000 + b"\r\n",
    ],
)
def test_everything_else_is_temporary(server: Server, settings: Settings, answer: bytes) -> None:
    server.answers["AUTHENTICATE"] = answer
    with pytest.raises(TemporaryFailure):
        refused(settings)


@pytest.mark.parametrize("step", ["greeting", "STARTTLS", "TLS"])
@pytest.mark.parametrize(
    "answer", [b"", b'NO "no"\r\n', b"BYE\r\n", b"NO (TRYLATER)\r\n", b"what\r\n"]
)
def test_nothing_is_sent_unless_every_step_worked(
    server: Server, settings: Settings, step: str, answer: bytes
) -> None:
    server.answers[step] = answer
    for call in (refused, probe):
        with pytest.raises(TemporaryFailure):
            call(settings)
    assert server.commands == []


@pytest.mark.parametrize("sasl", [b"", b'"SASL" ""\r\n', b'"SASL" "LOGIN XPLAIN"\r\n'])
def test_password_is_not_sent_if_plain_is_not_offered(
    server: Server, settings: Settings, sasl: bytes
) -> None:
    """The server would answer NO, which says nothing about the password."""
    server.answers["TLS"] = CAPABILITIES + sasl + b"OK\r\n"
    with pytest.raises(TemporaryFailure):
        refused(settings)
    assert not any("AUTHENTICATE" in command for command in server.commands)


@pytest.mark.parametrize("extra", [b"x", b'OK "injected"\r\n', b'"SASL" "PLAIN"\r\nOK\r\n'])
def test_data_before_the_tls_handshake_is_an_error(
    server: Server, settings: Settings, extra: bytes
) -> None:
    server.answers["STARTTLS"] += extra
    for call in (refused, probe):
        with pytest.raises(TemporaryFailure):
            call(settings)
    assert server.commands == []


def test_data_after_the_greeting_is_an_error(server: Server, settings: Settings) -> None:
    server.answers["greeting"] += b"OK\r\n"
    with pytest.raises(TemporaryFailure):
        refused(settings)
    assert server.commands == []


def test_certificate_is_checked_before_anything_is_sent(server: Server, settings: Settings) -> None:
    for wrong in (
        replace(settings, tls_ca_file=None),
        replace(settings, mail_hostname="other.example.org"),
    ):
        for call in (refused, probe):
            server.hung_up.clear()
            with pytest.raises(CertificateInvalid, match="certificate"):
                call(wrong)
            assert server.hung_up.wait(2)
    assert server.commands == []


def test_untrusted_address_does_not_stop_the_login(server: Server, settings: Settings) -> None:
    server.answers["XCLIENT"] = b'NO "You are not from trusted IP"\r\n'
    assert refused(settings)
    assert not probe(settings)


@pytest.mark.parametrize("answer", [b"", b"NO (TRYLATER)\r\n", b"BYE\r\n", b"what\r\n"])
def test_odd_answers_to_xclient(server: Server, settings: Settings, answer: bytes) -> None:
    server.answers["XCLIENT"] = answer
    for call in (refused, probe):
        with pytest.raises(TemporaryFailure):
            call(settings)
    assert not any("AUTHENTICATE" in command for command in server.commands)


def test_probe_does_not_sign_in(server: Server, settings: Settings) -> None:
    assert probe(settings) is True
    assert server.plain == ["STARTTLS"]
    assert server.commands[0].startswith("XCLIENT ADDR=192.0.2.")
    assert not any("AUTHENTICATE" in command for command in server.commands)


@pytest.mark.parametrize(
    ("given", "sent"),
    [
        ("2001:DB8:0::7", "2001:db8::7"),
        ("::ffff:203.0.113.7", "203.0.113.7"),
    ],
)
def test_address_is_sent_in_normal_form(
    server: Server, settings: Settings, given: str, sent: str
) -> None:
    refused(settings, given)
    assert server.commands[0] == f"XCLIENT ADDR={sent}"


@pytest.mark.parametrize("ip", ["", "x", "1.2.3.4 PORT=1", "1.2.3.4\r\nNOOP", "fe80::1%a b"])
def test_invalid_address_is_refused(server: Server, settings: Settings, ip: str) -> None:
    with pytest.raises(InvalidInput):
        refused(settings, ip)
    assert server.plain == []


def test_password_with_nul_is_refused(server: Server, settings: Settings) -> None:
    with pytest.raises(InvalidInput):
        asyncio.run(login_refused(settings, MAILBOX, "a\0b", IP))
    assert server.plain == []


@pytest.mark.parametrize("step", ["greeting", "STARTTLS", "TLS", "XCLIENT", "AUTHENTICATE"])
def test_deadline_covers_every_step(server: Server, settings: Settings, step: str) -> None:
    server.answers[step] = SILENCE
    with pytest.raises(TemporaryFailure):
        refused(settings, timeout=0.3)


def test_unreachable_server(settings: Settings, monkeypatch: pytest.MonkeyPatch) -> None:
    with socket.create_server(("127.0.0.1", 0)) as unused:
        monkeypatch.setattr(sieve, "SIEVE_PORT", unused.getsockname()[1])
    with pytest.raises(TemporaryFailure):
        refused(settings)


def test_errors_carry_no_server_text_or_credentials(server: Server, settings: Settings) -> None:
    server.answers["AUTHENTICATE"] = b"secret text\r\n"
    with pytest.raises(TemporaryFailure) as caught:
        refused(settings)
    assert caught.value.__context__ is None and caught.value.__cause__ is None
    assert "secret" not in str(caught.value)


@pytest.mark.parametrize("piece", [b"{0}\r\n", b"{1+}\r\nx", b"{16000}\r\n" + b"x" * 16_000])
def test_a_line_of_many_literals_is_cut_off(
    server: Server, settings: Settings, piece: bytes
) -> None:
    server.answers["AUTHENTICATE"] = b"NO " + piece * (3_000_000 // len(piece))
    started = time.monotonic()
    with pytest.raises(TemporaryFailure):
        refused(settings, timeout=20)
    assert time.monotonic() - started < 2


def test_searching_a_line_does_not_start_over(monkeypatch: pytest.MonkeyPatch) -> None:
    """Otherwise a server that sends single bytes makes us search them again and again."""
    connection = object.__new__(sieve._Connection)
    data = iter([b"x"] * 16_000 + [b"\r", b"\n"])
    searched = 0

    class Buffer(bytes):
        def find(self, needle: bytes, start: int = 0) -> int:  # type: ignore[override]
            nonlocal searched
            searched += len(self) - start
            return bytes(self).find(needle, start)

    def receive() -> None:
        connection._buffer = Buffer(connection._buffer + next(data))

    monkeypatch.setattr(connection, "_receive", receive)
    connection._buffer = Buffer()
    assert len(connection._read_line()) == 16_002
    assert searched < 100_000
