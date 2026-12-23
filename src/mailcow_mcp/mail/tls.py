"""TLS and TCP connections to mailcow."""

import socket
import ssl
import time
from pathlib import Path

from mailcow_mcp.config import ConfigError
from mailcow_mcp.mail.errors import TemporaryFailure

CERTIFICATE_TEXT = (
    "The mail server's certificate could not be verified. The administrator needs to fix this."
)


def make_context(ca_file: Path | None) -> ssl.SSLContext:
    """Return a verifying client context. ca_file is added to the system's CAs."""
    context = ssl.create_default_context()
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    if ca_file is not None:
        try:
            context.load_verify_locations(cafile=ca_file)
        except (OSError, ValueError):  # SSLError is an OSError
            raise ConfigError("MCP_TLS_CA_FILE is not a readable PEM certificate file") from None
    return context


def connect(host: str, port: int, timeout: float) -> socket.socket:
    """Connect over IPv4: Dovecot trusts only our IPv4 address (spec 3.5).

    The timeout covers all addresses together and stays set on the socket. It does not
    limit the name lookup, for which Python has no timeout: the resolver's own applies
    (by default 5 s and two attempts per name server).
    """
    deadline = time.monotonic() + timeout
    try:
        found = socket.getaddrinfo(host, port, socket.AF_INET, socket.SOCK_STREAM)
    except (OSError, UnicodeError):
        found = []
    for family, kind, protocol, _, address in found:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        sock = socket.socket(family, kind, protocol)
        try:
            sock.settimeout(remaining)
            # imapclient writes a command in pieces, which would wait for delayed ACKs.
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            sock.connect(address)
        except OSError:
            sock.close()
        except BaseException:
            sock.close()
            raise
        else:
            return sock
    raise TemporaryFailure
