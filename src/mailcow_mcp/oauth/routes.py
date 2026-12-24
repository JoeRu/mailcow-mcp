"""HTTP endpoints of the authorization server.

They replace the SDK's handlers, which for example treat a missing PKCE method as S256,
ignore `resource` in token requests, refuse unknown scopes, send no `iss` and compare
normalised redirect URIs. The SDK also redirects errors to any registered URI at once, which
would make this server an open redirector (RFC 9700 section 4.11.2).
"""

import re
from collections.abc import Awaitable, Callable, Mapping

from starlette.middleware.cors import CORSMiddleware
from starlette.requests import Request
from starlette.responses import JSONResponse, RedirectResponse, Response
from starlette.routing import Route, request_response

from mailcow_mcp.config import Settings
from mailcow_mcp.logging import log_event
from mailcow_mcp.oauth.browser import delete_surplus_cookies, set_signin_cookie
from mailcow_mcp.oauth.clients import is_loopback, parse_registration, redirect_host
from mailcow_mcp.oauth.errors import Rejected
from mailcow_mcp.oauth.forms import Parameters, read_body, read_form
from mailcow_mcp.oauth.metadata import server_metadata
from mailcow_mcp.oauth.provider import Provider
from mailcow_mcp.signin.address import client_ip
from mailcow_mcp.signin.templates import Problem, problem_page

_NO_STORE = {"Cache-Control": "no-store", "Pragma": "no-cache"}
_REDIRECT_HEADERS = {"Cache-Control": "no-store", "Referrer-Policy": "no-referrer"}
_STATUS = {"invalid_client": 401, "server_error": 503}

_MAX_STATE = 4096  # characters, because it is stored
_CODE_CHALLENGE = re.compile(r"[A-Za-z0-9_-]{43}")  # a SHA-256 hash in base64url
_CODE_VERIFIER = re.compile(r"[A-Za-z0-9._~-]{43,128}")


def _log(request: Request, error: Rejected) -> None:
    known = {} if error.connection is None else {"connection": error.connection}
    log_event("oauth_rejected", ip=client_ip(request), reason=error.reason, **known)


def _public_client_id(request: Request, form: Parameters) -> str:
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


def _page_error(request: Request, error: Rejected, host: str = "", url: str = "") -> Response:
    """Return the error page, with a link to url on host if there is one."""
    status = {
        "request_too_large": 413,
        "storage_unavailable": 503,
        "client_fetches_busy": 503,
    }.get(error.reason, 400)
    problem = Problem.UNAVAILABLE if status == 503 else Problem.REFUSED
    return problem_page(request, problem, status, detail=error.description, host=host, url=url)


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
    """Return the routes of the authorization server, without the sign-in page (signin/page.py)."""
    own = settings.public_url
    document = server_metadata(settings)

    async def metadata(request: Request) -> Response:
        return JSONResponse(document, headers={"Cache-Control": "public, max-age=3600"})

    async def authorize(request: Request) -> Response:
        # Until client and redirect URI are known to be valid, errors are shown to the user.
        try:
            if request.method == "POST":
                params = await read_form(request)
            else:
                params = Parameters(request.scope["query_string"])
            client_id = params.get("client_id")
            requested_uri = params.get("redirect_uri")
            if client_id is None:
                raise Rejected("client_unknown")
            client = await provider.client(client_id)
            redirect_uri = client.redirect_uri(requested_uri)
        except Rejected as error:
            _log(request, error)
            return _page_error(request, error)

        state = None
        try:
            state = params.get("state")
            if state is not None and len(state) > _MAX_STATE:
                state = None  # not sent back either
                raise Rejected("request_malformed")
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
                return _page_error(request, error, redirect_host(redirect_uri), url)
            return RedirectResponse(url, 302, _REDIRECT_HEADERS)
        response = RedirectResponse(started.url, 302, _REDIRECT_HEADERS)
        delete_surplus_cookies(request, response)
        set_signin_cookie(response, started.pending_id, started.secret)
        return response

    async def token(request: Request) -> Response:
        form = await read_form(request)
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
        client = parse_registration(await read_body(request))
        issued_at = await provider.register(client)
        log_event("client_registered", ip=client_ip(request), client_id=client.id)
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
        form = await read_form(request)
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
