"""Mailbox and client addresses in the one form in which they are used and logged."""

import re
from ipaddress import IPv4Address, IPv6Address, ip_address

from starlette.requests import Request

from mailcow_mcp.config import is_hostname
from mailcow_mcp.mail.parse import ascii_domain

_MAX_MAILBOX = 254
# RFC 5322 without quotes. "*" would name a Dovecot master user; "%" and "!" once meant
# routes to other servers.
_ATOM = r"[a-z0-9#$&'+/=?^_`{|}~-]+"
_LOCAL_PART = re.compile(rf"{_ATOM}(?:\.{_ATOM})*")


def canonical_mailbox(text: str) -> str | None:
    """Return a mailbox address in its canonical spelling, or None if it is not valid.

    Only the result may be used for logins, encryption, limits and the log.
    """
    text = text.strip(" ")
    if len(text) > _MAX_MAILBOX:
        return None
    local, _, domain = text.rpartition("@")
    # Checked before lower(), which turns some other letters into ASCII ones.
    if not local.isascii() or not _LOCAL_PART.fullmatch(local.lower()):
        return None
    converted = ascii_domain(domain)
    if converted is None or not is_hostname(converted.lower()):
        return None
    mailbox = f"{local}@{converted}".lower()
    return mailbox if len(mailbox) <= _MAX_MAILBOX else None


def _address(text: str) -> IPv4Address | IPv6Address | None:
    try:
        address = ip_address(text)
    except ValueError:
        return None
    if isinstance(address, IPv6Address):
        if address.scope_id is not None:  # free text
            return None
        return address.ipv4_mapped or address
    return address


def client_ip(request: Request) -> str | None:
    """Return the user's address as nginx reports it, or None without a valid one.

    Only a peer with a private address can be nginx.
    """
    peer = _address(request.client.host) if request.client else None
    reported = request.headers.getlist("x-real-ip")
    if peer is None or not peer.is_private or len(reported) != 1:
        return None
    address = _address(reported[0])
    return str(address) if address else None
