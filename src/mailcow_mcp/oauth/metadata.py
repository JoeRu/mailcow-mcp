"""What clients can discover about the authorization server (RFC 8414)."""

from mcp.server.auth.settings import AuthSettings
from pydantic import AnyHttpUrl

from mailcow_mcp.config import Settings


def server_metadata(settings: Settings) -> dict[str, object]:
    """Return the authorization server metadata."""
    url = settings.public_url
    metadata: dict[str, object] = {
        "issuer": url,
        "authorization_endpoint": f"{url}/authorize",
        "token_endpoint": f"{url}/token",
        "revocation_endpoint": f"{url}/revoke",
        # offline_access has no effect, but some clients need it to ask for refresh tokens.
        "scopes_supported": [*settings.max_permission.scopes, "offline_access"],
        "response_types_supported": ["code"],
        "response_modes_supported": ["query"],
        "grant_types_supported": ["authorization_code", "refresh_token"],
        "token_endpoint_auth_methods_supported": ["none"],
        "revocation_endpoint_auth_methods_supported": ["none"],
        "code_challenge_methods_supported": ["S256"],
        "client_id_metadata_document_supported": True,
        "authorization_response_iss_parameter_supported": True,
    }
    if settings.allow_dcr:
        metadata["registration_endpoint"] = f"{url}/register"
    return metadata


def auth_settings(settings: Settings) -> AuthSettings:
    """Return the settings with which MCPServer checks tokens and serves its own metadata."""
    url = AnyHttpUrl(settings.public_url)
    return AuthSettings(
        issuer_url=url,
        resource_server_url=url,
        scopes_supported=list(settings.max_permission.scopes),
        validate_token_resource=True,
    )
