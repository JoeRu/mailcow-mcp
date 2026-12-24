"""Reasons for which the authorization server refuses a request."""

from typing import Final

_GRANT = "The authorization code or refresh token is not valid; sign in again"
_CLIENT_DOCUMENT = "The client ID metadata document could not be used"

# Reason in the log: OAuth error code and description for the client. The reasons are a
# public interface (spec 6). A client learns no more than the error code from the
# description, except about its own mistakes.
REASONS: Final = {
    # Any endpoint
    "request_malformed": ("invalid_request", "A parameter is missing, repeated or malformed"),
    "request_too_large": ("invalid_request", "The request is too large"),
    "resource_unknown": ("invalid_target", "This server issues tokens only for its own resource"),
    "storage_unavailable": ("server_error", "The request could not be completed; try again later"),
    # Clients
    "client_unknown": ("invalid_client", "The client is not registered; register it again"),
    "client_authentication_refused": (
        "invalid_client",
        "Only public clients are supported, without a client secret or assertion",
    ),
    "client_url_refused": ("invalid_client", _CLIENT_DOCUMENT),
    "client_address_refused": ("invalid_client", _CLIENT_DOCUMENT),
    "client_unreachable": ("invalid_client", _CLIENT_DOCUMENT),
    "client_fetches_busy": ("temporarily_unavailable", "Too many sign-ins at once; try again"),
    "client_response_refused": ("invalid_client", _CLIENT_DOCUMENT),
    "client_document_invalid": ("invalid_client", _CLIENT_DOCUMENT),
    # Registration
    "registration_invalid": (
        "invalid_client_metadata",
        "The metadata must be a JSON object of a client that uses authorization codes",
    ),
    "registration_redirect_uri_refused": (
        "invalid_redirect_uri",
        "Redirect URIs must use https, or http on localhost, 127.0.0.1 or [::1]",
    ),
    # Authorization
    "redirect_uri_refused": ("invalid_request", "The redirect URI is not registered"),
    "response_type_unsupported": ("unsupported_response_type", "Only the type code is supported"),
    "pkce_refused": ("invalid_request", "PKCE with the method S256 is required"),
    # Tokens
    "grant_type_unsupported": ("unsupported_grant_type", "The grant type is not supported"),
    "redirect_uri_mismatch": ("invalid_grant", _GRANT),
    "verifier_mismatch": ("invalid_grant", _GRANT),
    "code_unknown": ("invalid_grant", _GRANT),
    "code_wrong_client": ("invalid_grant", _GRANT),
    "code_expired": ("invalid_grant", _GRANT),
    "code_reused": ("invalid_grant", _GRANT),
    "refresh_unknown": ("invalid_grant", _GRANT),
    "refresh_wrong_client": ("invalid_grant", _GRANT),
    "refresh_expired": ("invalid_grant", _GRANT),
    "refresh_repeated": ("invalid_grant", _GRANT),  # shortly after its use, so tolerated
    "refresh_reused": ("invalid_grant", _GRANT),
    "revocation_wrong_client": ("invalid_grant", "The token belongs to another client"),
}


class Rejected(Exception):
    """A refused request. connection is only for the log."""

    def __init__(self, reason: str, *, connection: str | None = None) -> None:
        super().__init__(reason)
        self.reason = reason
        self.connection = connection
        self.error, self.description = REASONS[reason]
