"""OAuth clients: their names, redirect URIs and dynamic registration (spec 4.4)."""

import json
import re
import secrets
import unicodedata
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any, Self

from mailcow_mcp.oauth.errors import Rejected

_MAX_NAME = 100
_MAX_URI = 2048
_MAX_REDIRECT_URIS = 20

# Characters that a URI may contain after the host (RFC 3986), without "#".
URI_CHARS = r"[A-Za-z0-9\-._~:/?\[\]@!$&'()*+,;=%]"

# The host cannot contain "@" or "\", which browsers and servers read differently.
_REDIRECT_URI = re.compile(
    r"(?P<origin>(?P<scheme>https?)://(?P<host>[A-Za-z0-9.-]+|\[[0-9A-Fa-f:.]+\]))"
    rf"(?::(?P<port>[1-9][0-9]{{0,4}}))?(?P<rest>(?:[/?]{URI_CHARS}*)?)"
)
_LOOPBACK = ("127.0.0.1", "[::1]", "localhost")

# Displayed as nothing or as a space, although their category is letter, mark or symbol.
_INVISIBLE = re.compile(
    "[\u034f\u115f\u1160\u17b4\u17b5\u180b-\u180f\u2800\u3164\ufe00-\ufe0f\uffa0\U000e0100-\U000e01ef]"
)


def _match_redirect_uri(uri: str) -> re.Match[str] | None:
    match = _REDIRECT_URI.fullmatch(uri) if len(uri) <= _MAX_URI else None
    if not match or int(match["port"] or 443) > 65535:
        return None
    if match["scheme"] == "http" and match["host"] not in _LOOPBACK:
        return None
    return match


def is_redirect_uri(uri: str) -> bool:
    """Whether uri may be registered: https, or http on loopback."""
    return _match_redirect_uri(uri) is not None


def redirect_host(uri: str) -> str:
    """Return the host of a valid redirect URI, in brackets if it is an IPv6 address."""
    match = _match_redirect_uri(uri)
    if not match:
        raise ValueError("not a valid redirect URI")
    return match["host"]


def redirect_origin(uri: str) -> str:
    """Return scheme, host and port of a valid redirect URI."""
    match = _match_redirect_uri(uri)
    if not match:
        raise ValueError("not a valid redirect URI")
    port = f":{match['port']}" if match["port"] else ""
    return match["origin"].lower() + port


def is_loopback(uri: str) -> bool:
    """Whether a valid redirect URI leads to the user's own computer."""
    return redirect_host(uri) in _LOOPBACK


def _without_loopback_port(uri: str) -> str | None:
    """Return uri without its port if it is http on loopback, otherwise None."""
    match = _match_redirect_uri(uri)
    return match["origin"] + match["rest"] if match and match["scheme"] == "http" else None


def clean_name(name: object) -> str | None:
    """Return a client's name for display on one line, or None if nothing is left."""
    if not isinstance(name, str):
        return None
    visible = "".join(
        char
        for char in " ".join(name.split())
        if not unicodedata.category(char).startswith("C") and not _INVISIBLE.match(char)
    )
    return " ".join(visible.split())[:_MAX_NAME].rstrip() or None


@dataclass(frozen=True, slots=True)
class Client:
    id: str
    name: str | None
    redirect_uris: tuple[str, ...]

    def to_json(self) -> str:
        """Return what is stored under the client's ID."""
        return json.dumps({"name": self.name, "redirect_uris": self.redirect_uris})

    @classmethod
    def from_json(cls, client_id: str, data: str) -> Self:
        values = json.loads(data)
        return cls(client_id, values["name"], tuple(values["redirect_uris"]))

    def redirect_uri(self, requested: str | None) -> str:
        """Return the URI to redirect to. Raises Rejected unless it is registered.

        URIs are compared exactly, except that the port of http on loopback may differ
        (RFC 8252 section 7.3).
        """
        if requested is None:
            if len(self.redirect_uris) == 1:
                return self.redirect_uris[0]
        elif requested in self.redirect_uris:
            return requested
        else:
            loopback = _without_loopback_port(requested)
            if loopback and loopback in map(_without_loopback_port, self.redirect_uris):
                return requested
        raise Rejected("redirect_uri_refused")


def parse_json_object(body: bytes) -> dict[str, Any] | None:
    """Return the JSON object in body, or None if it is something else."""
    try:
        value = json.loads(body.decode())
    except (ValueError, RecursionError):
        return None
    return value if isinstance(value, dict) else None


def uses_codes(metadata: Mapping[str, Any]) -> bool:
    """Whether the client uses authorization codes, which is the default (RFC 7591)."""
    grants = metadata.get("grant_types") or ["authorization_code"]
    responses = metadata.get("response_types") or ["code"]
    return (
        isinstance(grants, list)
        and "authorization_code" in grants
        and isinstance(responses, list)
        and "code" in responses
    )


def parse_registration(body: bytes) -> Client:
    """Return a new client from a registration request (RFC 7591). Raises Rejected."""
    metadata = parse_json_object(body)
    if metadata is None or not uses_codes(metadata):
        raise Rejected("registration_invalid")
    uris = metadata.get("redirect_uris")
    if (
        not isinstance(uris, list)
        or not 1 <= len(uris) <= _MAX_REDIRECT_URIS
        or not all(isinstance(uri, str) and is_redirect_uri(uri) for uri in uris)
    ):
        raise Rejected("registration_redirect_uri_refused")
    return Client(secrets.token_urlsafe(24), clean_name(metadata.get("client_name")), tuple(uris))
