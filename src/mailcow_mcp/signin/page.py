"""The sign-in page: who gets access, what it may do, and the app password (spec 4.2).

Anyone on the internet can open it. Nothing changes without a form from this page, sent by
the browser that started the sign-in.
"""

import re
import time
from collections.abc import Callable
from dataclasses import replace
from urllib.parse import quote

from starlette.requests import Request
from starlette.responses import Response
from starlette.routing import Route

from mailcow_mcp.config import Grant, Permission, Settings
from mailcow_mcp.logging import RequestReason, log_event
from mailcow_mcp.mail.compose import check_address
from mailcow_mcp.mail.errors import InvalidInput
from mailcow_mcp.oauth.browser import (
    csrf_token,
    csrf_valid,
    delete_signin_cookie,
    signin_secret,
)
from mailcow_mcp.oauth.errors import REASONS, Rejected
from mailcow_mcp.oauth.forms import Parameters, read_form
from mailcow_mcp.oauth.provider import InvalidCredentials, PendingView, Provider, SignInExpired
from mailcow_mcp.signin.address import canonical_mailbox, client_ip
from mailcow_mcp.signin.attempts import Attempts, Busy, Outcome, UsedUp
from mailcow_mcp.signin.method import FailureReason, SignInFailed, SignInForm, SignInMethod
from mailcow_mcp.signin.templates import Problem, SignInPage, problem_page, return_page

_PATH = "/mcp/signin"
_METHODS = ("GET", "HEAD", "POST")
# Encoded together with the address, more would not fit into one ManageSieve string.
_MAX_PASSWORD_BYTES = 500
_TICKS = {level.name.lower(): level for level in Permission}
_CRITICAL = ("forward", "delete", "shared")
_WRITES = ("write", "write_address", "write_delete")
_CALENDAR = ("calendar_write", "calendar_shared", "calendar_invite")  # below "calendar"


class _Refused(Exception):
    """A request that our page would not have sent."""

    def __init__(self, reason: RequestReason, problem: Problem, status: int) -> None:
        super().__init__(reason)
        self.reason: RequestReason = reason
        self.problem, self.status = problem, status


def _check_origin(request: Request, own: str) -> None:
    """Refuse forms that come from other sites. Raises _Refused.

    Browsers send the origin "null" from our page, because of its policy no-referrer, and
    older ones do not send Sec-Fetch-Site. Then the CSRF token decides.
    """
    origins, sites = (request.headers.getlist(name) for name in ("origin", "sec-fetch-site"))
    if origins not in ([], ["null"], [own]) or sites not in ([], ["same-origin"]):
        raise _Refused("origin_refused", Problem.FOREIGN, 403)


async def _read(request: Request) -> Parameters:
    try:
        form = await read_form(request)
        for name in ("csrf", "cancel", "mailbox", "password", "forward_to"):
            form.get(name)  # refuses repeated fields
    except Rejected as error:
        if error.reason == "request_too_large":
            raise _Refused("request_too_large", Problem.FOREIGN, 413) from None
        raise _Refused("request_malformed", Problem.FOREIGN, 400) from None
    return form


def _targets(entered: str) -> tuple[str, ...]:
    """Return the addresses, lower-case and each once. Return none if one of them is not valid.

    Each becomes part of a scope, which spaces separate, and is compared in small letters. So
    whitespace, quotes, backslashes and letters outside ASCII are refused.
    """
    found: list[str] = []
    for part in re.split(r"[,\r\n]+", entered):
        entry = part.strip(" \t")
        if not entry:
            continue
        if not entry.isascii() or any(c.isspace() or c in "'\"\\" for c in entry):
            return ()
        try:
            found.append(check_address(entry).lower())
        except InvalidInput:
            return ()
    return tuple(dict.fromkeys(found))


def _grant(form: Parameters, maximum: Grant) -> Grant:
    """Return what was ticked. The highest level includes the others; filters, contacts and
    calendars are apart from the levels. Raises _Refused.

    A critical right or a right to write contacts or calendars is dropped if the box it needs
    is not ticked or the maximum does not have it, and forwarding also without valid addresses.
    """
    permission, filters, contacts = Permission.READ, False, False
    calendar = False
    below = set[str]()
    for value in form.get_all("permission"):
        level = _TICKS.get(value)
        if value == "filters" and maximum.filters:
            filters = True
        elif value == "contacts" and maximum.contacts:
            contacts = True
        elif value == "calendar" and maximum.calendar != "no":
            calendar = True
        elif value in _CRITICAL or value in _WRITES or value in _CALENDAR:
            below.add(value)
        elif level is not None and level <= maximum.permission:
            permission = max(permission, level)
        else:
            raise _Refused("permission_refused", Problem.FOREIGN, 400)
    targets: tuple[str, ...] = ()
    if "forward" in below and filters and maximum.forward:
        targets = _targets(form.get("forward_to") or "")
    write = "write" in below and contacts and maximum.write
    writes_calendar = "calendar_write" in below and calendar and maximum.calendar == "write"
    return Grant(
        permission,
        filters,
        contacts,
        calendar="write" if writes_calendar else "read" if calendar else "no",
        calendar_shared=(
            "calendar_shared" in below and writes_calendar and maximum.calendar_shared
        ),
        calendar_invite=(
            "calendar_invite" in below
            and writes_calendar
            and permission >= Permission.SEND
            and maximum.calendar_invite
        ),
        forward=bool(targets),
        delete="delete" in below and filters and maximum.delete,
        shared="shared" in below and permission >= Permission.ORGANISE and maximum.shared,
        forward_to=targets,
        write=write,
        write_address="write_address" in below and write and maximum.write_address,
        write_delete="write_delete" in below and write and maximum.write_delete,
    )


def _password_possible(password: str) -> bool:
    return 0 < len(password.encode()) <= _MAX_PASSWORD_BYTES and "\0" not in password


def _failed(
    reason: FailureReason, ip: str | None, mailbox: str | None = None, *, used_up: bool = False
) -> Outcome:
    """Log a failed attempt and return it as the result."""
    known = {"mailbox": mailbox} if mailbox is not None else {}
    log_event("signin_failed", ip=ip, **known, reason=reason)
    return Outcome(failure=reason, used_up=used_up)


def signin_routes(
    provider: Provider,
    method: SignInMethod,
    settings: Settings,
    clock: Callable[[], float] = time.monotonic,
) -> list[Route]:
    """Return the route of the sign-in page."""
    own_origin = re.sub(r"/mcp$", "", settings.public_url)
    attempts = Attempts(clock)

    def go_back(
        request: Request,
        url: str,
        pending_id: str,
        view: PendingView,
        grant: Grant | None = None,
    ) -> Response:
        response = return_page(request, url, view.redirect_host, view.loopback, grant)
        delete_signin_cookie(response, pending_id)
        return response

    def page(pending_id: str, secret: str, view: PendingView) -> SignInPage:
        return SignInPage(
            action=f"{_PATH}?id={quote(pending_id, safe='')}",
            csrf=csrf_token(secret),
            client_name=view.client_name,
            client_id_host=view.client_id_host,
            redirect_host=view.redirect_host,
            loopback=view.loopback,
            mail_hostname=settings.mail_hostname,
            max_permission=settings.max_permission,
            allow_filters=settings.allow_filters,
            allow_contacts=settings.contacts_active,
            allow_write=settings.max_grant.write,
            allow_write_address=settings.max_grant.write_address,
            allow_write_delete=settings.max_grant.write_delete,
            allow_calendar=settings.max_grant.calendar != "no",
            allow_calendar_write=settings.max_grant.calendar == "write",
            allow_calendar_shared=settings.max_grant.calendar_shared,
            allow_calendar_invite=settings.max_grant.calendar_invite,
            allow_forward=settings.max_grant.forward,
            allow_delete=settings.max_grant.delete,
            allow_shared=settings.max_grant.shared,
        )

    async def check(
        pending_id: str, secret: str, entered: str, password: str, grant: Grant, ip: str
    ) -> Outcome:
        """Check the credentials, finish the sign-in and log exactly one event."""
        mailbox = canonical_mailbox(entered)
        if mailbox is None:
            return _failed("invalid_address", ip)
        if not _password_possible(password):
            return _failed("invalid_password", ip, mailbox)
        used_up = False
        try:
            # It may have ended since the request was looked at.
            if await provider.pending(pending_id, secret) is None:
                raise SignInExpired
            verified = await method.verify(SignInForm(mailbox, password, grant), ip)
            used_up = True
            url = await provider.finish_signin(
                pending_id, secret, verified.mailbox, verified.password, grant
            )
        except SignInFailed as error:
            return _failed(error.reason, ip, mailbox)
        except InvalidCredentials:
            return _failed("invalid_password", ip, mailbox)
        except SignInExpired:
            return _failed("signin_expired", ip, mailbox)
        except Rejected as error:
            unknown = error.reason == "client_unknown"
            reason: FailureReason = "client_unknown" if unknown else "storage_unavailable"
            return _failed(reason, ip, mailbox, used_up=used_up)
        except Exception:  # a mistake in our code; its text might contain the password
            return _failed("internal_error", ip, mailbox)
        log_event("signin_ok", ip=ip, mailbox=verified.mailbox)
        return Outcome(url=url)

    async def sign_in(
        request: Request, pending_id: str, secret: str, form: Parameters, view: PendingView
    ) -> Response:
        grant = _grant(form, settings.max_grant)
        ip = client_ip(request)
        if ip is None:
            # mailcow would count a wrong password against us, and nobody could ban the
            # one who sent it.
            _failed("client_address_unknown", None)
            return problem_page(request, Problem.SETUP, 400)
        entered, password = form.get("mailbox") or "", form.get("password") or ""
        shown = replace(
            page(pending_id, secret, view),
            permission=grant.permission,
            filters=grant.filters,
            contacts=grant.contacts,
            write=grant.write,
            write_address=grant.write_address,
            write_delete=grant.write_delete,
            calendar=grant.calendar != "no",
            calendar_write=grant.calendar == "write",
            calendar_shared=grant.calendar_shared,
            calendar_invite=grant.calendar_invite,
            forward=grant.forward,
            delete=grant.delete,
            shared=grant.shared,
            forward_to=form.get("forward_to") or "",
            mailbox=entered,
        )
        ticks = form.get_all("permission")
        wanted = "forward" in ticks and grant.filters and settings.max_grant.forward
        if wanted and not grant.forward:
            # Nothing is checked: the user would get less than what was ticked.
            return replace(shown, forward=True, reason="forward_target").response(request)
        try:
            outcome = await attempts.run(
                pending_id,
                secret,
                view,
                (entered, password, *grant.scopes),
                lambda: check(pending_id, secret, entered, password, grant, ip),
            )
        except Busy:
            busy: RequestReason = "signin_busy"
            log_event("request_rejected", ip=ip, reason=busy)
            return replace(shown, reason="busy").response(request)
        except UsedUp:
            raise _Refused("signin_expired", Problem.EXPIRED, 404) from None
        if outcome is None:  # too many checks at once
            outcome = _failed("temporary", ip, canonical_mailbox(entered))
        if outcome.url is not None:
            return go_back(request, outcome.url, pending_id, view, grant)
        reason = outcome.failure
        if reason in ("invalid_address", "invalid_password"):
            reason = "bad_credentials"
        match reason:
            case "signin_expired":
                return problem_page(request, Problem.EXPIRED, 404)
            case "client_unknown" | "storage_unavailable":
                unavailable = reason == "storage_unavailable"
                problem = Problem.UNAVAILABLE if unavailable else Problem.REFUSED
                response = problem_page(
                    request, problem, 503 if unavailable else 400, detail=REASONS[reason][1]
                )
                if outcome.used_up:
                    delete_signin_cookie(response, pending_id)
                return response
            case "internal_error" | "client_address_unknown" | None:
                return problem_page(request, Problem.UNAVAILABLE, 500)
        return replace(shown, reason=reason).response(request)

    async def handle(request: Request) -> Response:
        form = None
        if request.method not in _METHODS:
            raise _Refused("method_refused", Problem.FOREIGN, 405)
        if request.method == "POST":
            _check_origin(request, own_origin)
            form = await _read(request)
        pending_id = request.query_params.get("id", "")
        secret = signin_secret(request, pending_id)
        view = await provider.pending(pending_id, secret)
        if view is None and form is not None:
            view = attempts.view(pending_id, secret)
        if secret is None or view is None:
            if form is None:
                return problem_page(request, Problem.EXPIRED, 404)
            raise _Refused("signin_unknown", Problem.EXPIRED, 404)
        if form is None:
            return page(pending_id, secret, view).response(request)
        if not csrf_valid(secret, form.get("csrf")):
            raise _Refused("csrf_failed", Problem.FOREIGN, 403)
        if form.get("cancel") is None:
            return await sign_in(request, pending_id, secret, form, view)
        try:
            url = await provider.cancel_signin(pending_id, secret)
        except SignInExpired:  # ended by a parallel request
            raise _Refused("signin_unknown", Problem.EXPIRED, 404) from None
        return go_back(request, url, pending_id, view)

    async def endpoint(request: Request) -> Response:
        try:
            return await handle(request)
        except _Refused as error:
            log_event("request_rejected", ip=client_ip(request), reason=error.reason)
            response = problem_page(request, error.problem, error.status)
            if error.status == 405:
                response.headers["Allow"] = ", ".join(_METHODS)
            return response
        except Rejected as error:  # the store failed
            log_event("oauth_rejected", ip=client_ip(request), reason=error.reason)
            return problem_page(request, Problem.UNAVAILABLE, 503, detail=error.description)

    route = Route(_PATH, endpoint)
    route.methods = None  # all, because Starlette's own refusal has no headers and no event
    return [route]
