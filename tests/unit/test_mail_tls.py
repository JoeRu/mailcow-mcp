"""A broken TLS connection must not disturb another one of the same thread.

OpenSSL keeps errors in a queue of the thread, and Python can leave it filled after a write that
failed, or a read that was cut. The next read that has to wait, on any connection, then reports
that old error. In the add-on a thread serves one user after another, and parked sessions are
reused.
"""

import socket
import ssl
import threading
from collections.abc import Callable, Iterator
from pathlib import Path

import pytest

from mailcow_mcp.mail.tls import make_context

Pair = tuple[ssl.SSLSocket, ssl.SSLSocket]


@pytest.fixture
def connect(certificate: Path) -> Iterator[Callable[[], Pair]]:
    """Open a connection that has been used both ways. Return both of its ends."""
    server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server.load_cert_chain(certificate)
    client = make_context(certificate)
    opened: list[socket.socket] = []
    with socket.create_server(("127.0.0.1", 0)) as listener:

        def open_pair() -> Pair:
            peers: list[ssl.SSLSocket] = []

            def accept() -> None:
                raw, _ = listener.accept()
                raw.settimeout(10)
                peers.append(server.wrap_socket(raw, server_side=True))

            thread = threading.Thread(target=accept)
            thread.start()
            raw = socket.create_connection(listener.getsockname(), timeout=10)
            ours = client.wrap_socket(raw, server_hostname="mail.example.org")
            thread.join()
            [peer] = peers
            opened.extend([ours, peer])
            peer.sendall(b"greeting")
            assert ours.recv(100) == b"greeting"
            return ours, peer

        yield open_pair
    for each in opened:
        each.close()


@pytest.mark.parametrize("send", ["send", "sendall"])
def test_failed_write_leaves_other_connections_alone(
    send: str, connect: Callable[[], Pair]
) -> None:
    parked, peer = connect()
    cut, _ = connect()
    socket.socket.shutdown(cut, socket.SHUT_RDWR)
    with pytest.raises(OSError):
        getattr(cut, send)(b"LOGOUT\r\n")
    answer = threading.Timer(0.2, peer.sendall, [b"answer"])  # so that the read has to wait
    answer.start()
    try:
        assert parked.recv(100) == b"answer"
    finally:
        answer.join()


def test_read_cut_by_another_thread_leaves_other_connections_alone(
    connect: Callable[[], Pair],
) -> None:
    """How a running call is interrupted. OpenSSL then tries to write an alert, and fails."""
    parked, peer = connect()
    cut, _ = connect()
    interrupt = threading.Timer(0.2, socket.socket.shutdown, [cut, socket.SHUT_RDWR])
    interrupt.start()
    with pytest.raises(OSError):
        cut.recv_into(bytearray(100))
    interrupt.join()
    answer = threading.Timer(0.2, peer.sendall, [b"answer"])
    answer.start()
    try:
        assert parked.recv(100) == b"answer"
    finally:
        answer.join()
