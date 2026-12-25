"""A scripted ManageSieve server on localhost, for the tests of mail/sieve.py."""

import re
import socket
import ssl
import threading
from contextlib import suppress
from dataclasses import replace
from io import BufferedIOBase
from pathlib import Path

from mailcow_mcp.config import Settings

CAPABILITIES = b'"IMPLEMENTATION" "Dovecot"\r\n"SIEVE" "fileinto"\r\n'
SILENCE = b"silence"


def _read_command(stream: BufferedIOBase) -> bytes:
    """Return a command, together with the literals in it."""
    command = line = stream.readline()
    while literal := re.search(rb"\{([0-9]+)\+\}\r\n\Z", line):
        data = stream.read(int(literal[1]))
        line = stream.readline()
        command += data + line
    return command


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
        self.close_after = ""  # hang up after the answer to this command
        self.close_within = 0  # hang up after so many bytes of the command after the sign-in
        self.after: dict[str, bytes] = {}  # sent right after the answer, on its own
        self.said_more = threading.Event()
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
        # so that what is said on its own also arrives at once
        raw.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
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
            stream = sock.makefile("rb")
            while command := _read_command(stream):
                self.commands.append(command.decode().removesuffix("\r\n"))
                key = self.commands[-1].split(" ")[0]
                answered = self._answer(sock, key)
                if answered and key in self.after:
                    sock.sendall(self.after[key])
                    self.said_more.set()
                if self.close_within:
                    stream.read(self.close_within)
                    return
                if not answered or key == self.close_after:
                    return


def make_settings(certificate: Path) -> Settings:
    settings = Settings.from_env(
        {"MAILCOW_HOSTNAME": "mail.example.org", "MCP_IMAP_HOST": "127.0.0.1"}
    )
    return replace(settings, tls_ca_file=certificate)
