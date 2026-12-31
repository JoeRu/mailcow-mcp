"""A CardDAV server on localhost, and answers written as SOGo writes them."""

import base64
import hashlib
import socket
import ssl
import threading
from collections.abc import Callable
from dataclasses import replace
from email.message import Message
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import quote, unquote
from xml.sax.saxutils import escape

from mailcow_mcp.config import Settings

MAILBOX = "user@example.org"
PASSWORD = "pässword"

Answer = tuple[int, bytes] | Callable[[BaseHTTPRequestHandler], object]


def card(name: str = "Anna Weber", *lines: str) -> str:
    lines = lines or ("EMAIL;TYPE=work:a.weber@example.org",)
    return "\r\n".join(["BEGIN:VCARD", "VERSION:3.0", f"FN:{name}", *lines, "END:VCARD"])


def response(path: str, status: str = "200 OK", **values: str) -> str:
    """owner is XML, everything else is text."""
    names = {"name": "D:displayname", "owner": "D:owner", "card": "a:address-data"}
    properties = "".join(
        f"<{names[key]}>{value if key == 'owner' else escape(value)}</{names[key]}>"
        for key, value in values.items()
    )
    return (
        f"<D:response><D:href>{escape(path)}</D:href><D:propstat><D:status>HTTP/1.1 {status}"
        f"</D:status><D:prop>{properties}</D:prop></D:propstat></D:response>"
    )


def multistatus(*responses: str) -> bytes:
    return (
        '<?xml version="1.0" encoding="utf-8"?>\n<D:multistatus xmlns:D="DAV:" '
        'xmlns:a="urn:ietf:params:xml:ns:carddav">' + "".join(responses) + "</D:multistatus>"
    ).encode()


def _step(name: str) -> str:
    return quote(name, safe="-._~@")


def etag(text: str) -> str:
    return f'"{hashlib.sha256(text.encode()).hexdigest()}"'


def session_settings(server: "DavServer") -> Settings:
    settings = Settings.from_env({"MAILCOW_HOSTNAME": "mail.example.org"})
    return replace(settings, gate="127.0.0.1", tls_ca_file=server.certificate)


class DavServer(ThreadingHTTPServer):
    """The address books of one mailbox. `answers` replaces the answer for a path."""

    daemon_threads = True

    def __init__(self, certificate: Path, mailbox: str = MAILBOX) -> None:
        super().__init__(("127.0.0.1", 0), _Handler)
        self.certificate = certificate
        self.context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.context.load_cert_chain(certificate)
        self.mailbox = mailbox
        self.password = PASSWORD
        self.base = f"/SOGo/dav/{_step(mailbox)}/Contacts/"
        # name of a book: its owner, and its cards by name
        self.books: dict[str, tuple[str, dict[str, str]]] = {}
        self.answers: dict[str, Answer] = {}
        self.requests: list[tuple[str, str, Message]] = []
        self.bodies: list[bytes] = []  # of each request
        self.connections = 0
        threading.Thread(target=self.serve_forever, args=(0.01,), daemon=True).start()

    def get_request(self) -> tuple[socket.socket, object]:
        accepted, address = super().get_request()
        self.connections += 1
        # The handshake happens in the thread of the connection, with its first read.
        return (
            self.context.wrap_socket(accepted, server_side=True, do_handshake_on_connect=False),
            address,
        )

    def handle_error(self, request: object, client_address: object) -> None:
        pass  # clients that hang up are part of the tests

    def close(self) -> None:
        self.shutdown()
        self.server_close()

    def write(self, method: str, path: str, headers: Message, body: bytes) -> int:
        """PUT or DELETE a card, under the conditions of If-Match and If-None-Match."""
        book, _, name = path.removeprefix(self.base).partition("/")
        if not path.startswith(self.base) or unquote(book) not in self.books or not name:
            return 404
        cards, name = self.books[unquote(book)][1], unquote(name)
        old = cards.get(name)
        if method == "DELETE" and old is None:
            return 404
        if headers["If-None-Match"] == "*" and old is not None:
            return 412
        if (match := headers["If-Match"]) is not None and (old is None or match != etag(old)):
            return 412
        if method == "DELETE":
            del cards[name]
            return 204
        cards[name] = body.decode()
        return 201 if old is None else 204

    def answer(self, method: str, path: str, depth: str) -> tuple[int, bytes]:
        collection = response(path, name="Contacts")
        if not path.startswith(self.base):
            return 404, b""
        book, slash, name = path[len(self.base) :].partition("/")
        if not book:
            found = [
                response(
                    f"{self.base}{_step(each)}/",
                    name=each,
                    owner=f"<D:href>/SOGo/dav/{_step(owner)}/</D:href>",
                )
                for each, (owner, _) in self.books.items()
            ]
            return 207, multistatus(collection, *(found if depth == "1" else []))
        if unquote(book) not in self.books or not slash:
            return 404, b""
        cards = self.books[unquote(book)][1]
        if method == "PROPFIND" and not name:
            found = [response(f"{path}{_step(each)}", card=text) for each, text in cards.items()]
            return 207, multistatus(collection, *found)
        if method == "GET" and unquote(name) in cards:
            return 200, cards[unquote(name)].encode()
        return 404, b""


class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    disable_nagle_algorithm = True
    server: DavServer

    def log_message(self, format: str, *args: object) -> None:
        pass

    def do_GET(self) -> None:
        sent = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        self.server.requests.append((self.command, self.path, self.headers))
        self.server.bodies.append(sent)
        login = f"{self.server.mailbox}:{self.server.password}".encode()
        if self.headers.get("Authorization") != f"Basic {base64.b64encode(login).decode()}":
            status, body = 401, b""
        elif callable(answer := self.server.answers.get(self.path)):
            answer(self)
            return
        elif answer:
            status, body = answer
        elif self.command in ("PUT", "DELETE"):
            status, body = self.server.write(self.command, self.path, self.headers, sent), b""
        else:
            depth = self.headers.get("Depth", "")
            status, body = self.server.answer(self.command, self.path, depth)
        self.send_response(status)
        self.send_header("Content-Length", str(len(body)))
        if self.command == "GET" and status == 200:
            self.send_header("ETag", etag(body.decode()))
        if self.command == "PUT" and status in (201, 204):
            self.send_header("ETag", etag(sent.decode()))
        self.end_headers()
        self.wfile.write(body)

    do_PROPFIND = do_REPORT = do_PUT = do_DELETE = do_GET
