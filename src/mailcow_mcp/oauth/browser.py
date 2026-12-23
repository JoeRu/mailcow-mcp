"""Binding of a sign-in to the browser that started it (spec 4.2).

Whoever only knows the URL of a sign-in page, for example because they sent it to somebody
else, can neither open nor finish that sign-in.
"""

import hashlib
import hmac

from starlette.requests import Request
from starlette.responses import Response

PENDING_SECONDS = 10 * 60

_CSRF_LABEL = b"mailcow-mcp/signin-csrf"


def cookie_name(pending_id: str) -> str:
    """Return the name of a sign-in's cookie. Each sign-in in a browser has its own."""
    digest = hashlib.sha256(pending_id.encode(errors="backslashreplace")).hexdigest()
    return f"__Host-mcp-signin-{digest[:16]}"


def set_signin_cookie(response: Response, pending_id: str, secret: str) -> None:
    response.set_cookie(
        cookie_name(pending_id),
        secret,
        max_age=PENDING_SECONDS,
        path="/",
        secure=True,
        httponly=True,
        samesite="lax",
    )


def signin_secret(request: Request, pending_id: str) -> str | None:
    """Return the browser's secret for a sign-in. Only the provider can tell if it is right."""
    return request.cookies.get(cookie_name(pending_id))


def delete_signin_cookie(response: Response, pending_id: str) -> None:
    response.delete_cookie(
        cookie_name(pending_id), path="/", secure=True, httponly=True, samesite="lax"
    )


def csrf_token(secret: str) -> str:
    """Return the token for the form of the sign-in page."""
    key = secret.encode(errors="backslashreplace")
    return hmac.new(key, _CSRF_LABEL, hashlib.sha256).hexdigest()


def csrf_valid(secret: str, token: object) -> bool:
    """Whether token, a value from the form, belongs to the browser's secret."""
    return isinstance(token, str) and hmac.compare_digest(
        csrf_token(secret).encode(), token.encode(errors="backslashreplace")
    )
