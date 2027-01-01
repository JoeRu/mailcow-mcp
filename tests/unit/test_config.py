import dataclasses
import itertools
from pathlib import Path
from typing import Any

import pytest
from pydantic import AnyHttpUrl

from mailcow_mcp.config import ConfigError, Grant, Permission, Settings

HOST = "mail.example.org"


def load(**env: str) -> Settings:
    return Settings.from_env({"MAILCOW_HOSTNAME": HOST} | env)


def test_hostname_alone_gives_every_default() -> None:
    assert load() == Settings(
        mail_hostname=HOST,
        public_url=f"https://{HOST}/mcp",
        max_permission=Permission.SEND,
        require_app_password=True,
        allow_dcr=True,
        allow_filters=True,
        allow_contacts=False,
        allow_forward=True,
        allow_delete=True,
        allow_shared=True,
        allow_contact_write=False,
        allow_calendar="no",
        allow_calendar_shared=True,
        allow_calendar_invite=False,
        send_limit_per_hour=20,
        max_recipients=20,
        bulk_max=1000,
        attachment_max_bytes=5 * 1024 * 1024,
        forward_max_bytes=25 * 1024 * 1024,
        refresh_token_days=90,
        tls_ca_file=None,
        data_dir=Path("/data"),
        secret_dir=Path("/secret"),
        imap_host="dovecot",
        smtp_host="postfix",
        gate=None,
    )


def test_nothing_is_allowed_by_default_in_the_code() -> None:
    """Only from_env() has defaults, so nobody gets a permission by forgetting it."""
    optional = {f.name for f in dataclasses.fields(Settings) if f.default is not f.default_factory}
    assert optional == {"listen_host", "listen_port"}


def test_settings_are_immutable() -> None:
    with pytest.raises(dataclasses.FrozenInstanceError):
        load().allow_dcr = False  # type: ignore[misc]


def test_every_variable_is_read(tmp_path: Path) -> None:
    ca = tmp_path / "ca.pem"
    ca.write_text("certificate")
    settings = load(
        MCP_PUBLIC_URL="https://other.example.org:8443/mcp",
        MCP_MAX_PERMISSION="organise",
        MCP_REQUIRE_APP_PASSWORD="false",
        MCP_ALLOW_DCR="false",
        MCP_ALLOW_FILTERS="false",
        MCP_ALLOW_CONTACTS="true",
        MCP_ALLOW_FILTER_FORWARD="false",
        MCP_ALLOW_FILTER_DELETE="false",
        MCP_ALLOW_SHARED_FOLDERS="false",
        MCP_ALLOW_CONTACT_WRITE="true",
        MCP_ALLOW_CALENDAR="write",
        MCP_ALLOW_CALENDAR_SHARED="false",
        MCP_ALLOW_CALENDAR_INVITE="true",
        MCP_SEND_LIMIT_PER_HOUR="7",
        MCP_MAX_RECIPIENTS="8",
        MCP_BULK_MAX="12",
        MCP_ATTACHMENT_MAX_MB="9",
        MCP_FORWARD_MAX_MB="11",
        MCP_REFRESH_TOKEN_DAYS="10",
        MCP_TLS_CA_FILE=str(ca),
        MCP_DATA_DIR="/srv/data",
        MCP_SECRET_DIR="/srv/secret",
        MCP_IMAP_HOST="imap.internal",
        MCP_SMTP_HOST="smtp.internal",
    )
    assert settings == Settings(
        mail_hostname=HOST,
        public_url="https://other.example.org:8443/mcp",
        max_permission=Permission.ORGANISE,
        require_app_password=False,
        allow_dcr=False,
        allow_filters=False,
        allow_contacts=True,
        allow_forward=False,
        allow_delete=False,
        allow_shared=False,
        allow_contact_write=True,
        allow_calendar="write",
        allow_calendar_shared=False,
        allow_calendar_invite=True,
        send_limit_per_hour=7,
        max_recipients=8,
        bulk_max=12,
        attachment_max_bytes=9 * 1024 * 1024,
        forward_max_bytes=11 * 1024 * 1024,
        refresh_token_days=10,
        tls_ca_file=ca,
        data_dir=Path("/srv/data"),
        secret_dir=Path("/srv/secret"),
        imap_host="imap.internal",
        smtp_host="smtp.internal",
        gate=None,
    )


def test_compose_only_address_is_ignored() -> None:
    assert load(MCP_IPV4_ADDRESS="not an address") == load()


def test_empty_strings_count_as_unset() -> None:
    names = [
        "MCP_PUBLIC_URL",
        "MCP_MAX_PERMISSION",
        "MCP_REQUIRE_APP_PASSWORD",
        "MCP_ALLOW_DCR",
        "MCP_ALLOW_CONTACTS",
        "MCP_ALLOW_FILTER_FORWARD",
        "MCP_ALLOW_FILTER_DELETE",
        "MCP_ALLOW_SHARED_FOLDERS",
        "MCP_ALLOW_CONTACT_WRITE",
        "MCP_ALLOW_CALENDAR",
        "MCP_ALLOW_CALENDAR_SHARED",
        "MCP_ALLOW_CALENDAR_INVITE",
        "MCP_SEND_LIMIT_PER_HOUR",
        "MCP_MAX_RECIPIENTS",
        "MCP_BULK_MAX",
        "MCP_ATTACHMENT_MAX_MB",
        "MCP_FORWARD_MAX_MB",
        "MCP_REFRESH_TOKEN_DAYS",
        "MCP_TLS_CA_FILE",
        "MCP_DATA_DIR",
        "MCP_SECRET_DIR",
        "MCP_IMAP_HOST",
        "MCP_SMTP_HOST",
        "MCP_GATE",
    ]
    assert load(**dict.fromkeys(names, "")) == load()


@pytest.mark.parametrize("env", [{}, {"MAILCOW_HOSTNAME": ""}])
def test_missing_hostname_is_rejected(env: dict[str, str]) -> None:
    with pytest.raises(ConfigError, match="MAILCOW_HOSTNAME"):
        Settings.from_env(env)


@pytest.mark.parametrize(
    "hostname",
    [
        "https://mail.example.org",
        "mail.example.org/x",
        "mail.example.org:8443",
        "a b",
        "a@b",
        "a\n",
    ],
)
def test_hostname_that_is_not_a_name_is_rejected(hostname: str) -> None:
    with pytest.raises(ConfigError, match="MAILCOW_HOSTNAME"):
        Settings.from_env({"MAILCOW_HOSTNAME": hostname})


@pytest.mark.parametrize(
    "url",
    [
        "http://mail.example.org/mcp",
        "mail.example.org/mcp",
        "https:///mcp",
        "https://mail.example.org",
        "https://mail.example.org/",
        "https://mail.example.org/mcp/",
        "https://mail.example.org/api",
        "https://mail.example.org/x/mcp",
        "https://mail.example.org/mcp?a=1",
        "https://mail.example.org/mcp?",
        "https://mail.example.org/mcp#top",
        "https://mail.example.org/mcp#",
        "https://user@mail.example.org/mcp",
        "https://user:secret@mail.example.org/mcp",
        "https://@mail.example.org/mcp",
        "https://mail.example.org:port/mcp",
        "https://mail.example.org:70000/mcp",
        "https://mail.example .org/mcp",
        "https://mail.example.org/mcp\n",
        "https://[::1/mcp",
    ],
)
def test_bad_public_url_is_rejected(url: str) -> None:
    with pytest.raises(ConfigError, match="MCP_PUBLIC_URL"):
        load(MCP_PUBLIC_URL=url)


def test_rejection_does_not_echo_url_credentials() -> None:
    with pytest.raises(ConfigError) as error:
        load(MCP_PUBLIC_URL="https://user:hunter2@mail.example.org/mcp")
    assert "hunter2" not in str(error.value)


@pytest.mark.parametrize("value", ["write", "Send", "mail:send", "3"])
def test_unknown_permission_is_rejected(value: str) -> None:
    with pytest.raises(ConfigError, match="MCP_MAX_PERMISSION"):
        load(MCP_MAX_PERMISSION=value)


NUMBERS = [
    "MCP_SEND_LIMIT_PER_HOUR",
    "MCP_MAX_RECIPIENTS",
    "MCP_ATTACHMENT_MAX_MB",
    "MCP_FORWARD_MAX_MB",
    "MCP_REFRESH_TOKEN_DAYS",
]


@pytest.mark.parametrize("name", NUMBERS)
@pytest.mark.parametrize("value", ["many", "-1", "1.5", "1_000", "+1", " 1", "\u0661", "9" * 5000])
def test_bad_number_is_rejected(name: str, value: str) -> None:
    with pytest.raises(ConfigError, match=name):
        load(**{name: value})


@pytest.mark.parametrize(("name", "most"), [("ATTACHMENT", 20), ("FORWARD", 50)])
def test_sizes_must_fit_into_the_memory(name: str, most: int) -> None:
    settings = load(**{f"MCP_{name}_MAX_MB": str(most)})
    assert getattr(settings, f"{name.lower()}_max_bytes") == most * 1024 * 1024
    with pytest.raises(ConfigError, match=f"MCP_{name}_MAX_MB must be at most {most}"):
        load(**{f"MCP_{name}_MAX_MB": str(most + 1)})


def test_send_limit_may_be_zero() -> None:
    assert load(MCP_SEND_LIMIT_PER_HOUR="0").send_limit_per_hour == 0


def test_bulk_max() -> None:
    assert load().bulk_max == 1000
    assert load(MCP_BULK_MAX="0").bulk_max == 0
    assert load(MCP_BULK_MAX="50").bulk_max == 50
    for value in ("1001", "-1", "many"):
        with pytest.raises(ConfigError, match="MCP_BULK_MAX"):
            load(MCP_BULK_MAX=value)


@pytest.mark.parametrize("name", NUMBERS[1:])
def test_other_numbers_must_be_positive(name: str) -> None:
    with pytest.raises(ConfigError, match=name):
        load(**{name: "0"})


BOOLEANS = ["MCP_REQUIRE_APP_PASSWORD", "MCP_ALLOW_DCR", "MCP_ALLOW_FILTERS"]
BOOLEANS += ["MCP_ALLOW_CONTACTS"]
BOOLEANS += ["MCP_ALLOW_CALENDAR_SHARED", "MCP_ALLOW_CALENDAR_INVITE"]
BOOLEANS += ["MCP_ALLOW_FILTER_FORWARD", "MCP_ALLOW_FILTER_DELETE", "MCP_ALLOW_SHARED_FOLDERS"]
BOOLEANS += ["MCP_ALLOW_CONTACT_WRITE"]


@pytest.mark.parametrize("name", BOOLEANS)
@pytest.mark.parametrize(
    ("value", "expected"),
    [
        *[(v, True) for v in ("true", "TRUE", "True", "1", "yes", "YeS", "y", "Y")],
        *[(v, False) for v in ("false", "FALSE", "False", "0", "no", "No", "n", "N")],
    ],
)
def test_booleans(name: str, value: str, expected: bool) -> None:
    settings = load(**{name: value})
    # MCP_ALLOW_FILTER_FORWARD and _DELETE set allow_forward and allow_delete,
    # MCP_ALLOW_SHARED_FOLDERS sets allow_shared.
    field = name.removeprefix("MCP_").replace("FILTER_", "").removesuffix("_FOLDERS")
    assert getattr(settings, field.lower()) is expected


@pytest.mark.parametrize("name", BOOLEANS)
@pytest.mark.parametrize("value", ["maybe", "on", "2"])
def test_bad_boolean_is_rejected(name: str, value: str) -> None:
    with pytest.raises(ConfigError, match=name):
        load(**{name: value})


@pytest.mark.parametrize("kind", ["missing", "directory"])
def test_unreadable_ca_file_is_rejected(tmp_path: Path, kind: str) -> None:
    path = tmp_path / "missing.pem" if kind == "missing" else tmp_path
    with pytest.raises(ConfigError, match="MCP_TLS_CA_FILE"):
        load(MCP_TLS_CA_FILE=str(path))


@pytest.mark.parametrize(
    ("permission", "scopes"),
    [
        (Permission.READ, ("mail:read",)),
        (Permission.ORGANISE, ("mail:read", "mail:organise")),
        (Permission.SEND, ("mail:read", "mail:organise", "mail:send")),
    ],
)
def test_scopes_round_trip(permission: Permission, scopes: tuple[str, ...]) -> None:
    assert permission.scopes == scopes
    assert Permission.from_scopes(scopes) is permission
    assert Permission.from_scopes(reversed(scopes)) is permission
    assert Permission.from_scopes(iter(scopes)) is permission


@pytest.mark.parametrize(
    ("scopes", "expected"),
    [
        ([], None),
        (["mail:send"], None),
        (["mail:organise"], None),
        (["mail:organise", "mail:send"], None),
        (["offline_access"], None),
        (["mail:read", "mail:send"], Permission.READ),
        (["mail:read", "offline_access", "other"], Permission.READ),
    ],
)
def test_only_complete_levels_count(scopes: list[str], expected: Permission | None) -> None:
    assert Permission.from_scopes(scopes) is expected


def test_levels_are_ordered() -> None:
    assert Permission.READ < Permission.ORGANISE < Permission.SEND


@pytest.mark.parametrize(
    ("url", "normalised"),
    [
        ("HTTPS://Mail.Example.ORG/mcp", "https://mail.example.org/mcp"),
        ("https://mail.example.org:443/mcp", "https://mail.example.org/mcp"),
        ("Https://MAIL.example.org:8443/mcp", "https://mail.example.org:8443/mcp"),
        ("https://mail.example.org:1/mcp", "https://mail.example.org:1/mcp"),
        ("https://mail.example.org:80/mcp", "https://mail.example.org:80/mcp"),
        ("https://mail.example.org:65535/mcp", "https://mail.example.org:65535/mcp"),
        ("https://XN--BCHER-KVA.de/mcp", "https://xn--bcher-kva.de/mcp"),
        ("https://a-1.123.example/mcp", "https://a-1.123.example/mcp"),
    ],
)
def test_public_url_is_normalised(url: str, normalised: str) -> None:
    public_url = load(MCP_PUBLIC_URL=url).public_url
    assert public_url == normalised
    assert str(AnyHttpUrl(public_url)) == public_url


@pytest.mark.parametrize(
    "url",
    [
        "https://mail.example.org:/mcp",
        "https://mail.example.org:0443/mcp",
        "https://mail.example.org:0/mcp",
        "https://mail.example.org:65536/mcp",
        "https://evil.com\\.example.org/mcp",
        "https://a\\b/mcp",
        "https://<x>/mcp",
        'https://"x"/mcp',
        "https://{host}/mcp",
        "https://a|b/mcp",
        "https://%41/mcp",
        "https://mail%2eexample.org/mcp",
        "https://mail.example.org/%6dcp",
        "https://./mcp",
        "https://mail.example.org./mcp",
        "https://localhost/mcp",
        "https://192.0.2.1/mcp",
        "https://1.2.3/mcp",
        "https://example.0x1f/mcp",
        "https://[2001:db8::1]/mcp",
        "https://-x.example.org/mcp",
        "https://x-.example.org/mcp",
        "https://a..b/mcp",
        "https://a_b.example.org/mcp",
        "https://xn--a.example.org/mcp",
        "https://mail.example.org\t/mcp",
        "https://mail.example.org\x00/mcp",
        " https://mail.example.org/mcp",
        "https://mail.example.org/MCP",
    ],
)
def test_non_canonical_public_url_is_rejected(url: str) -> None:
    with pytest.raises(ConfigError, match="MCP_PUBLIC_URL") as error:
        load(MCP_PUBLIC_URL=url)
    assert url not in str(error.value)


@pytest.mark.parametrize(
    "env", [{"MCP_PUBLIC_URL": "https://bücher.de/mcp"}, {"MAILCOW_HOSTNAME": "bücher.de"}]
)
def test_non_ascii_host_is_told_to_use_punycode(env: dict[str, str]) -> None:
    (name, value) = next(iter(env.items()))
    with pytest.raises(ConfigError, match=f"{name}.*punycode") as error:
        load(**env)
    assert value not in str(error.value)


def test_hostname_is_lower_cased() -> None:
    settings = Settings.from_env({"MAILCOW_HOSTNAME": "Mail.Example.ORG"})
    assert settings.mail_hostname == HOST
    assert settings.public_url == f"https://{HOST}/mcp"


LONGEST = ".".join(["a" * 63, "b" * 63, "c" * 63, "d" * 61])  # 253 characters


@pytest.mark.parametrize("hostname", [LONGEST, "a.b", "xn--bcher-kva.de", "mx-1.example.org"])
def test_valid_hostname_is_accepted(hostname: str) -> None:
    settings = Settings.from_env({"MAILCOW_HOSTNAME": hostname})
    assert str(AnyHttpUrl(settings.public_url)) == settings.public_url


@pytest.mark.parametrize(
    "hostname",
    [
        ".",
        "..",
        "-x",
        "a..b",
        "localhost",
        "mail.example.org.",
        ".example.org",
        "-x.example.org",
        "x-.example.org",
        "a" * 64 + ".org",
        LONGEST + "d",
        "192.0.2.1",
        "1.2.3",
        "2001:db8::1",
        "a_b.example.org",
        "xn--a.example.org",
        "\u212a.example.org",  # KELVIN SIGN lower-cases to ASCII "k"
    ],
)
def test_invalid_hostname_is_rejected(hostname: str) -> None:
    with pytest.raises(ConfigError, match="MAILCOW_HOSTNAME") as error:
        Settings.from_env({"MAILCOW_HOSTNAME": hostname})
    if len(hostname) > 2:
        assert hostname not in str(error.value)


def test_every_accepted_url_is_what_pydantic_makes_of_it() -> None:
    schemes = ["https", "HTTPS"]
    labels = ["a", "A1", "1", "0x1", "xn--a", "xn--bcher-kva", "a-b", "ab--cd", "-a", "%41", ""]
    ports = ["", ":443", ":8443", ":0443", ":"]
    accepted = 0
    for scheme, first, last, port in itertools.product(schemes, labels, labels, ports):
        try:
            url = load(MCP_PUBLIC_URL=f"{scheme}://{first}.{last}{port}/mcp").public_url
        except ConfigError:
            continue
        assert str(AnyHttpUrl(url)) == url
        accepted += 1
    assert accepted > 0


@pytest.mark.parametrize("permission", list(Permission))
@pytest.mark.parametrize("filters", [False, True])
@pytest.mark.parametrize("contacts", [False, True])
def test_grant_round_trip(permission: Permission, filters: bool, contacts: bool) -> None:
    grant = Grant(permission, filters, contacts)
    assert Grant.from_scopes(reversed(grant.scopes)) == grant
    assert ("contacts:read" in grant.scopes) == contacts


def test_contacts_alone_are_no_grant() -> None:
    assert Grant.from_scopes(["contacts:read"]) is None


def test_contacts_come_after_filters() -> None:
    assert Grant(Permission.READ, True, True).scopes == (
        "mail:read",
        "mail:filters",
        "contacts:read",
    )


@pytest.mark.parametrize(
    ("allowed", "gate", "active"),
    [("true", "gate", True), ("true", "", False), ("false", "gate", False), ("", "gate", False)],
)
def test_contacts_need_the_setting_and_the_gate(allowed: str, gate: str, active: bool) -> None:
    settings = load(MCP_ALLOW_CONTACTS=allowed, MCP_GATE=gate)
    assert settings.contacts_active is active
    assert settings.max_grant == Grant(
        Permission.SEND, True, active, forward=True, delete=True, shared=True
    )


def test_filters_alone_are_no_grant() -> None:
    assert Grant.from_scopes(["mail:filters"]) is None


def test_limits_apply_separately() -> None:
    full = Grant(Permission.SEND, True)
    assert full.limited(Grant(Permission.READ, True)) == Grant(Permission.READ, True)
    assert full.limited(Grant(Permission.SEND, False)) == Grant(Permission.SEND, False)
    everything = Grant(Permission.SEND, True, True)
    assert everything.limited(everything) == everything
    assert everything.limited(full) == full


def test_filters_are_allowed_unless_switched_off() -> None:
    assert load().max_grant == Grant(Permission.SEND, True, forward=True, delete=True, shared=True)
    assert load(MCP_ALLOW_FILTERS="").allow_filters
    limited = load(MCP_ALLOW_FILTERS="false", MCP_MAX_PERMISSION="read")
    assert limited.max_grant == Grant(Permission.READ, False)


def test_mail_goes_to_the_gate() -> None:
    settings = load(MCP_GATE="mailcow-mcp-gate")
    assert (settings.gate, settings.imap_host, settings.smtp_host) == ("mailcow-mcp-gate",) * 3


def test_a_mail_host_that_is_set_wins_over_the_gate() -> None:
    settings = load(MCP_GATE="gate", MCP_IMAP_HOST="imap.internal")
    assert (settings.imap_host, settings.smtp_host) == ("imap.internal", "gate")


@pytest.mark.parametrize("value", ["a b", "Gate", "gate:993", "-x", "x.y", "gate\n", "a" * 64])
def test_bad_gate_name_is_rejected(value: str) -> None:
    with pytest.raises(ConfigError) as error:
        load(MCP_GATE=value)
    assert str(error.value) == "MCP_GATE must be the name of a container"


def test_forward_and_delete_scopes_round_trip() -> None:
    g = Grant(Permission.SEND, filters=True, forward=True, delete=True, forward_to=("a@b.example",))
    assert "mail:filters:forward" in g.scopes
    assert "forward-to:a@b.example" in g.scopes
    assert "mail:filters:delete" in g.scopes
    assert Grant.from_scopes(g.scopes) == g


def test_forward_requires_filters_and_a_target() -> None:
    target = "forward-to:a@b.example"
    without_filters = Grant.from_scopes(("mail:read", "mail:filters:forward", target))
    assert without_filters == Grant(Permission.READ)
    without_target = Grant.from_scopes(("mail:read", "mail:filters", "mail:filters:forward"))
    assert without_target == Grant(Permission.READ, True)
    stray_target = Grant.from_scopes(("mail:read", "mail:filters", target))
    assert stray_target == Grant(Permission.READ, True)
    complete = Grant.from_scopes(("mail:read", "mail:filters", "mail:filters:forward", target))
    assert complete is not None
    assert (complete.forward, complete.forward_to) == (True, ("a@b.example",))


def test_delete_requires_filters() -> None:
    assert Grant.from_scopes(("mail:read", "mail:filters:delete")) == Grant(Permission.READ)


def test_shared_requires_organise() -> None:
    assert Grant.from_scopes(("mail:read", "mail:shared")) == Grant(Permission.READ)
    granted = Grant.from_scopes(("mail:read", "mail:organise", "mail:shared"))
    assert granted == Grant(Permission.ORGANISE, shared=True)
    assert "mail:shared" in granted.scopes


def test_forward_to_is_normalised_in_order() -> None:
    addresses = ("B+x@Example.org", "a@b.example", "b+x@example.org")
    grant = Grant(Permission.READ, True, forward=True, forward_to=addresses)
    assert grant.forward_to == ("b+x@example.org", "a@b.example")
    assert grant.scopes[-2:] == ("forward-to:b+x@example.org", "forward-to:a@b.example")
    assert Grant.from_scopes(grant.scopes) == grant


def test_the_maximum_limits_the_critical_rights() -> None:
    full = Grant(
        Permission.SEND,
        True,
        forward=True,
        delete=True,
        shared=True,
        forward_to=("a@b.example",),
    )
    offered = Grant(Permission.SEND, True, forward=True, delete=True, shared=True)
    assert full.limited(offered) == full
    assert full.limited(Grant(Permission.SEND, True)) == Grant(Permission.SEND, True)


@pytest.mark.parametrize(
    ("name", "right"),
    [
        ("MCP_ALLOW_FILTER_FORWARD", "forward"),
        ("MCP_ALLOW_FILTER_DELETE", "delete"),
        ("MCP_ALLOW_SHARED_FOLDERS", "shared"),
    ],
)
def test_critical_rights_are_offered_unless_switched_off(name: str, right: str) -> None:
    attribute = f"allow_{right}"
    assert getattr(load(), attribute) is True
    assert getattr(load().max_grant, right) is True
    off = load(**{name: "false"})
    assert getattr(off, attribute) is False
    assert getattr(off.max_grant, right) is False


def test_critical_rights_need_what_they_build_on() -> None:
    no_filters = load(MCP_ALLOW_FILTERS="false").max_grant
    assert (no_filters.forward, no_filters.delete, no_filters.shared) == (False, False, True)
    assert load(MCP_MAX_PERMISSION="read").max_grant.shared is False
    assert load(MCP_MAX_PERMISSION="organise").max_grant.shared is True
    assert load().max_grant.forward_to == ()


def test_forward_addresses_stay_out_of_the_grant_repr() -> None:
    grant = Grant(Permission.READ, True, forward=True, forward_to=("secret@example.com",))
    assert "secret@example.com" not in repr(grant)
    assert grant.forward is True
    assert grant.forward_to == ("secret@example.com",)


WRITE_RIGHTS = ("write", "write_address", "write_delete")


@pytest.mark.parametrize(
    ("address", "delete"), [(False, False), (True, False), (False, True), (True, True)]
)
def test_write_scopes_round_trip(address: bool, delete: bool) -> None:
    grant = Grant(
        Permission.SEND,
        True,
        True,
        forward=True,
        delete=True,
        shared=True,
        forward_to=("a@b.example",),
        write=True,
        write_address=address,
        write_delete=delete,
    )
    assert "contacts:write" in grant.scopes
    assert ("contacts:write:address" in grant.scopes) == address
    assert ("contacts:write:delete" in grant.scopes) == delete
    assert Grant.from_scopes(reversed(grant.scopes)) == grant


def test_write_needs_contacts_and_nested_need_write() -> None:
    nested = ["contacts:write:address", "contacts:write:delete"]
    without_contacts = Grant.from_scopes(["mail:read", "contacts:write", *nested])
    assert without_contacts == Grant(Permission.READ)
    without_base = Grant.from_scopes(["mail:read", "contacts:read", *nested])
    assert without_base == Grant(Permission.READ, contacts=True)


def test_the_maximum_limits_the_write_rights() -> None:
    full = Grant(Permission.READ, contacts=True, write=True, write_address=True, write_delete=True)
    assert full.limited(full) == full
    assert full.limited(Grant(Permission.READ, contacts=True)) == Grant(
        Permission.READ, contacts=True
    )
    for right in WRITE_RIGHTS:
        less = full.limited(dataclasses.replace(full, **{right: False}))
        assert less == dataclasses.replace(full, **{right: False})


@pytest.mark.parametrize(
    ("write", "contacts", "gate", "offered"),
    [
        ("true", "true", "gate", True),
        ("", "true", "gate", False),
        ("false", "true", "gate", False),
        ("true", "false", "gate", False),
        ("true", "true", "", False),
    ],
)
def test_write_rights_need_the_flag_and_contacts(
    write: str, contacts: str, gate: str, offered: bool
) -> None:
    maximum = load(
        MCP_ALLOW_CONTACT_WRITE=write, MCP_ALLOW_CONTACTS=contacts, MCP_GATE=gate
    ).max_grant
    assert [getattr(maximum, right) for right in WRITE_RIGHTS] == [offered] * 3


@pytest.mark.parametrize("level", ["read", "write"])
@pytest.mark.parametrize("shared", [False, True])
@pytest.mark.parametrize("invite", [False, True])
def test_calendar_scopes_round_trip(level: Any, shared: bool, invite: bool) -> None:
    write = level == "write"
    grant = Grant(
        Permission.SEND,
        calendar=level,
        calendar_shared=shared and write,
        calendar_invite=invite and write,
    )
    assert Grant.from_scopes(reversed(grant.scopes)) == grant
    assert "calendar:read" in grant.scopes
    assert ("calendar:write" in grant.scopes) == write
    assert ("calendar:shared" in grant.scopes) == (shared and write)
    assert ("calendar:invite" in grant.scopes) == (invite and write)


def test_calendar_rights_need_what_is_above_them() -> None:
    criticals = ["calendar:shared", "calendar:invite"]
    send = Permission.SEND.scopes
    assert Grant.from_scopes(["calendar:read"]) is None
    assert Grant.from_scopes(send) == Grant(Permission.SEND)
    assert Grant.from_scopes([*send, *criticals]) == Grant(Permission.SEND)
    read = Grant.from_scopes([*send, "calendar:read", *criticals])
    assert read == Grant(Permission.SEND, calendar="read")
    assert Grant.from_scopes([*send, "calendar:write"]) == Grant(Permission.SEND, calendar="write")
    organise = [*Permission.ORGANISE.scopes, "calendar:write", *criticals]
    assert Grant.from_scopes(organise) == Grant(
        Permission.ORGANISE, calendar="write", calendar_shared=True
    )


def test_the_maximum_limits_the_calendar_rights() -> None:
    full = Grant(Permission.SEND, calendar="write", calendar_shared=True, calendar_invite=True)
    assert full.limited(full) == full
    assert full.limited(Grant(Permission.SEND)) == Grant(Permission.SEND)
    read = Grant(Permission.SEND, calendar="read")
    assert full.limited(read) == read
    assert read.limited(full) == read
    for right in ("calendar_shared", "calendar_invite"):
        less = dataclasses.replace(full, **{right: False})
        assert full.limited(less) == less
    lower = full.limited(dataclasses.replace(full, permission=Permission.ORGANISE))
    assert not lower.calendar_invite and lower.calendar_shared


@pytest.mark.parametrize(
    ("value", "level"), [("", "no"), ("no", "no"), ("read", "read"), ("write", "write")]
)
def test_calendar_setting(value: str, level: str) -> None:
    settings = load(MCP_ALLOW_CALENDAR=value, MCP_GATE="gate")
    assert settings.allow_calendar == level
    assert settings.calendar_active is (level != "no")
    maximum = settings.max_grant
    assert maximum.calendar == level
    assert maximum.calendar_shared is (level == "write")
    assert not maximum.calendar_invite  # no tool invites yet
    switched = load(MCP_ALLOW_CALENDAR=value, MCP_GATE="gate", MCP_ALLOW_CALENDAR_INVITE="true")
    assert switched.max_grant.calendar_invite is (level == "write")


@pytest.mark.parametrize("value", ["true", "yes", "Read", "all"])
def test_wrong_calendar_setting(value: str) -> None:
    with pytest.raises(ConfigError, match="MCP_ALLOW_CALENDAR must be no, read or write"):
        load(MCP_ALLOW_CALENDAR=value)


def test_calendar_needs_the_gate_and_the_switches_cap() -> None:
    without = load(MCP_ALLOW_CALENDAR="write")
    assert not without.calendar_active and without.max_grant.calendar == "no"
    assert not without.max_grant.calendar_shared and not without.max_grant.calendar_invite
    env = {"MCP_ALLOW_CALENDAR": "write", "MCP_GATE": "gate"}
    assert not load(**env, MCP_ALLOW_CALENDAR_SHARED="false").max_grant.calendar_shared
    assert not load(**env, MCP_ALLOW_CALENDAR_INVITE="false").max_grant.calendar_invite
    organise = load(**env, MCP_MAX_PERMISSION="organise").max_grant
    assert organise.calendar_shared and not organise.calendar_invite
