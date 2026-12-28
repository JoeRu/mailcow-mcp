from dataclasses import replace

import pytest

from mailcow_mcp.config import Permission, Settings
from mailcow_mcp.oauth.metadata import server_metadata

URL = "https://mail.example.org/mcp"

CRITICAL = ("mail:filters:forward", "mail:filters:delete", "mail:shared")


@pytest.fixture
def settings() -> Settings:
    return Settings.from_env({"MAILCOW_HOSTNAME": "mail.example.org"})


def test_lists_exactly_what_the_server_does(settings: Settings) -> None:
    assert server_metadata(settings) == {
        "issuer": URL,
        "authorization_endpoint": f"{URL}/authorize",
        "token_endpoint": f"{URL}/token",
        "registration_endpoint": f"{URL}/register",
        "revocation_endpoint": f"{URL}/revoke",
        "scopes_supported": [
            *("mail:read", "mail:organise", "mail:send", "mail:filters"),
            *CRITICAL,
            "offline_access",
        ],
        "response_types_supported": ["code"],
        "response_modes_supported": ["query"],
        "grant_types_supported": ["authorization_code", "refresh_token"],
        "token_endpoint_auth_methods_supported": ["none"],
        "revocation_endpoint_auth_methods_supported": ["none"],
        "code_challenge_methods_supported": ["S256"],
        "client_id_metadata_document_supported": True,
        "authorization_response_iss_parameter_supported": True,
    }


def test_registration_is_listed_only_if_offered(settings: Settings) -> None:
    assert "registration_endpoint" not in server_metadata(replace(settings, allow_dcr=False))


def test_scopes_above_the_maximum_are_not_listed(settings: Settings) -> None:
    limited = replace(settings, max_permission=Permission.READ)
    assert server_metadata(limited)["scopes_supported"] == [
        "mail:read",
        "mail:filters",
        "mail:filters:forward",
        "mail:filters:delete",
        "offline_access",
    ]


def test_filters_are_not_listed_if_not_allowed(settings: Settings) -> None:
    scopes = server_metadata(replace(settings, allow_filters=False))["scopes_supported"]
    levels = ["mail:read", "mail:organise", "mail:send"]
    assert scopes == [*levels, "mail:shared", "offline_access"]


@pytest.mark.parametrize(
    ("allowed", "gate", "listed"),
    [(True, "gate", True), (True, None, False), (False, "gate", False)],
)
def test_contacts_are_listed_only_with_the_setting_and_the_gate(
    allowed: bool, gate: str | None, listed: bool, settings: Settings
) -> None:
    changed = replace(settings, allow_contacts=allowed, gate=gate)
    scopes = server_metadata(changed)["scopes_supported"]
    before = ["mail:read", "mail:organise", "mail:send", "mail:filters"]
    assert scopes == before + ["contacts:read"] * listed + [*CRITICAL, "offline_access"]
