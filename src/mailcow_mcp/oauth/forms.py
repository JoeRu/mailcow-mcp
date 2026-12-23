"""Reading form and query parameters, with limits."""

import re
from urllib.parse import parse_qsl

from starlette.requests import Request

from mailcow_mcp.oauth.errors import Rejected

_MAX_REQUEST = 16 * 1024
_MAX_PARAMETERS = 50


async def read_body(request: Request) -> bytes:
    """Return the body. Raises Rejected if it is too large."""
    body = bytearray()
    async for chunk in request.stream():
        body += chunk
        if len(body) > _MAX_REQUEST:
            raise Rejected("request_too_large")
    return bytes(body)


class Parameters:
    """Form or query parameters. Empty ones count as omitted (RFC 6749 section 3.1)."""

    def __init__(self, encoded: bytes) -> None:
        """Raises Rejected if the parameters cannot be decoded."""
        if len(encoded) > _MAX_REQUEST:
            raise Rejected("request_too_large")
        try:
            pairs = parse_qsl(
                encoded.decode("ascii"), errors="strict", max_num_fields=_MAX_PARAMETERS
            )
        except ValueError:
            raise Rejected("request_malformed") from None
        self._values: dict[str, list[str]] = {}
        for name, value in pairs:
            self._values.setdefault(name, []).append(value)

    def get(self, name: str) -> str | None:
        """Return a parameter. Raises Rejected if it is repeated."""
        values = self._values.get(name, [])
        if len(values) > 1:
            raise Rejected("request_malformed")
        return values[0] if values else None

    def get_all(self, name: str) -> list[str]:
        """Return all values of a parameter that may be repeated."""
        return list(self._values.get(name, []))

    def require(self, name: str) -> str:
        value = self.get(name)
        if value is None:
            raise Rejected("request_malformed")
        return value

    def check_unique(self) -> None:
        """Raises Rejected if any parameter is repeated, except resource (RFC 8707)."""
        for name in self._values:
            if name != "resource":
                self.get(name)

    def check_resource(self, own: str) -> None:
        """Raises Rejected if a resource other than own is asked for."""
        for resource in self._values.get("resource", []):
            # Scheme and host may be written in capitals; everything else is compared exactly.
            origin = re.match(r"[^/]*//[^/]*", resource)
            if not origin or origin[0].lower() + resource[origin.end() :] != own:
                raise Rejected("resource_unknown")


async def read_form(request: Request) -> Parameters:
    """Return the fields of a form. Raises Rejected."""
    content_type = request.headers.get("content-type", "").partition(";")[0].strip().lower()
    body = await read_body(request)
    if content_type != "application/x-www-form-urlencoded":
        raise Rejected("request_malformed")
    return Parameters(body)
