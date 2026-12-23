"""HTTP endpoints of the authorization server.

They replace the SDK's handlers, which for example treat a missing PKCE method as S256,
ignore `resource` in token requests, refuse unknown scopes, send no `iss` and compare
normalised redirect URIs. The SDK also redirects errors to any registered URI at once, which
would make this server an open redirector (RFC 9700 section 4.11.2).
"""

import re
from collections.abc import Awaitable, Callable, Mapping
from html import escape
from ipaddress import ip_address
from urllib.parse import parse_qsl

from starlette.middleware.cors import CORSMiddleware
from starlette.requests import Request
from starlette.responses import HTMLResponse, JSONResponse, RedirectResponse, Response
from starlette.routing import Route, request_response

from mailcow_mcp.config import Settings
from mailcow_mcp.logging import log_event
from mailcow_mcp.oauth.browser import set_signin_cookie
from mailcow_mcp.oauth.clients import is_loopback, parse_registration, redirect_host
from mailcow_mcp.oauth.errors import Rejected
from mailcow_mcp.oauth.metadata import server_metadata
from mailcow_mcp.oauth.provider import Provider

_MAX_REQUEST = 16 * 1024
_MAX_PARAMETERS = 50

_NO_STORE = {"Cache-Control": "no-store", "Pragma": "no-cache"}
_REDIRECT_HEADERS = {"Cache-Control": "no-store", "Referrer-Policy": "no-referrer"}
_PAGE_HEADERS = {
    "Cache-Control": "no-store",
    "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'; base-uri 'none'",
    "Referrer-Policy": "no-referrer",
    "X-Content-Type-Options": "nosniff",
}
_PAGE = """<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8"><title>Sign-in not possible</title></head>
<body><h1>Sign-in not possible</h1>
<p>The application sent a request that this server cannot accept. Close this page and try
to connect again from the application.</p>
<p>{description}.</p>
{link}</body>
</html>
"""
_LINK = """<p>The application receives answers at <strong>{host}</strong>.
<a href="{url}" rel="noreferrer">Return to the application</a></p>
"""
_STATUS = {"invalid_client": 401, "server_error": 503}

_CODE_CHALLENGE = re.compile(r"[A-Za-z0-9_-]{43}")  # a SHA-256 hash in base64url
_CODE_VERIFIER = re.compile(r"[A-Za-z0-9._~-]{43,128}")


def client_ip(request: Request) -> str | None:
    """Return the client's address as nginx reports it, or None without a valid one."""
    try:
        return str(ip_address(request.headers.get("x-real-ip", "")))
    except ValueError:
        return None


def _log(request: Request, error: Rejected) -> None:
    log_event("oauth_rejected", ip=client_ip(request), reason=error.reason)


async def _body(request: Request) -> bytes:
    body = bytearray()
    async for chunk in request.stream():
        body += chunk
        if len(body) > _MAX_REQUEST:
            raise Rejected("request_too_large")
    return bytes(body)


class _Parameters:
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


async def _form(request: Request) -> _Parameters:
    content_type = request.headers.get("content-type", "").partition(";")[0].strip().lower()
    body = await _body(request)
    if content_type != "application/x-www-form-urlencoded":
        raise Rejected("request_malformed")
    return _Parameters(body)


def _public_client_id(request: Request, form: _Parameters) -> str:
    """Return the client ID. Raises Rejected if the client tries to authenticate itself."""
    if (
        request.headers.get("authorization", "").lower().startswith("basic ")
        or form.get("client_secret")
        or form.get("client_assertion")
    ):
        raise Rejected("client_authentication_refused")
    client_id = form.get("client_id")
    if client_id is None:
        raise Rejected("client_unknown")
    return client_id


def _json_error(request: Request, error: Rejected) -> Response:
    headers = dict(_NO_STORE)
    status = _STATUS.get(error.error, 400)
    if error.reason == "request_too_large":
        status = 413
    if status == 401 and request.headers.get("authorization", "").lower().startswith("basic "):
        headers["WWW-Authenticate"] = 'Basic realm="mcp"'  # RFC 6749 section 5.2
    content = {"error": error.error, "error_description": error.description}
    return JSONResponse(content, status, headers)


def _page_error(error: Rejected, host: str = "", url: str = "") -> Response:
    """Return the error page, with a link to url on host if there is one."""
    link = _LINK.format(host=escape(host), url=escape(url)) if url else ""
    status = {"request_too_large": 413, "storage_unavailable": 503}.get(error.reason, 400)
    return HTMLResponse(
        _PAGE.format(description=escape(error.description), link=link), status, _PAGE_HEADERS
    )


def _cross_origin(handle: Callable[[Request], Awaitable[Response]], method: str) -> CORSMiddleware:
    """Let clients that run in a browser call an endpoint. It uses no cookies."""

    allowed = f"{method}, OPTIONS"

    async def endpoint(request: Request) -> Response:
        if request.method == "OPTIONS":  # CORSMiddleware answers only preflight requests
            return Response(status_code=204, headers={"Allow": allowed})
        try:
            return await handle(request)
        except Rejected as error:
            _log(request, error)
            return _json_error(request, error)

    return CORSMiddleware(
        request_response(endpoint),
        allow_origins=["*"],
        allow_methods=[method],
        allow_headers=["MCP-Protocol-Version"],
    )


def oauth_routes(provider: Provider, settings: Settings) -> list[Route]:
    """Return the routes of the authorization server, without the sign-in page."""
    own = settings.public_url
    document = server_metadata(settings)

    async def metadata(request: Request) -> Response:
        return JSONResponse(document, headers={"Cache-Control": "public, max-age=3600"})

    async def authorize(request: Request) -> Response:
        # Until client and redirect URI are known to be valid, errors are shown to the user.
        try:
            if request.method == "POST":
                params = await _form(request)
            else:
                params = _Parameters(request.scope["query_string"])
            client_id = params.get("client_id")
            requested_uri = params.get("redirect_uri")
            if client_id is None:
                raise Rejected("client_unknown")
            client = await provider.client(client_id)
            redirect_uri = client.redirect_uri(requested_uri)
        except Rejected as error:
            _log(request, error)
            return _page_error(error)

        state = None
        try:
            state = params.get("state")
            params.check_unique()
            if params.require("response_type") != "code":
                raise Rejected("response_type_unsupported")
            # Without a method, the client would mean "plain" (RFC 7636 section 4.3).
            challenge = params.get("code_challenge") or ""
            method = params.get("code_challenge_method")
            if method != "S256" or not _CODE_CHALLENGE.fullmatch(challenge):
                raise Rejected("pkce_refused")
            params.check_resource(own)
            started = await provider.authorize(client, redirect_uri, state, challenge)
        except Rejected as error:
            _log(request, error)
            url = provider.error_url(redirect_uri, state, error.error, error.description)
            # The user has not agreed to anything yet, and anyone can register a client.
            if not is_loopback(redirect_uri):
                return _page_error(error, redirect_host(redirect_uri), url)
            return RedirectResponse(url, 302, _REDIRECT_HEADERS)
        response = RedirectResponse(started.url, 302, _REDIRECT_HEADERS)
        set_signin_cookie(response, started.pending_id, started.secret)
        return response

    async def token(request: Request) -> Response:
        form = await _form(request)
        form.check_unique()
        client_id = _public_client_id(request, form)
        grant_type = form.require("grant_type")
        form.check_resource(own)
        tokens: Mapping[str, str | int]
        if grant_type == "authorization_code":
            code, verifier = form.require("code"), form.require("code_verifier")
            if not _CODE_VERIFIER.fullmatch(verifier):
                raise Rejected("request_malformed")
            tokens = await provider.exchange_code(
                client_id, code, verifier, form.get("redirect_uri")
            )
        elif grant_type == "refresh_token":
            tokens = await provider.refresh(client_id, form.require("refresh_token"))
        else:
            raise Rejected("grant_type_unsupported")
        return JSONResponse(tokens, headers=_NO_STORE)

    async def register(request: Request) -> Response:
        client = parse_registration(await _body(request))
        issued_at = await provider.register(client)
        # The server may replace what the client asked for (RFC 7591 section 3.2.1). All
        # clients are public, so there is no secret.
        registered: dict[str, object] = {
            "client_id": client.id,
            "client_id_issued_at": issued_at,
            "redirect_uris": client.redirect_uris,
            "grant_types": ["authorization_code", "refresh_token"],
            "response_types": ["code"],
            "token_endpoint_auth_method": "none",
        }
        if client.name is not None:
            registered["client_name"] = client.name
        return JSONResponse(registered, 201, _NO_STORE)

    async def revoke(request: Request) -> Response:
        form = await _form(request)
        form.check_unique()
        client_id = _public_client_id(request, form)
        await provider.revoke(client_id, form.require("token"))
        return Response(headers=_NO_STORE)

    authorization = Route("/mcp/authorize", authorize, methods=["GET", "POST"])
    # Starlette adds HEAD to GET, but the request starts a sign-in.
    authorization.methods = {"GET", "POST"}
    routes = [
        Route(
            "/.well-known/oauth-authorization-server/mcp",
            _cross_origin(metadata, "GET"),
            methods=["GET", "OPTIONS"],
        ),
        authorization,
        Route("/mcp/token", _cross_origin(token, "POST"), methods=["POST", "OPTIONS"]),
        Route("/mcp/revoke", _cross_origin(revoke, "POST"), methods=["POST", "OPTIONS"]),
    ]
    if settings.allow_dcr:
        routes.append(
            Route("/mcp/register", _cross_origin(register, "POST"), methods=["POST", "OPTIONS"])
        )
    return routes
