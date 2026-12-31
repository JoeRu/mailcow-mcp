"""Settings read from environment variables (spec 3.4)."""

import enum
import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal, Self

from pydantic import AnyHttpUrl

# What fits into the memory budget (memory.py)
MAX_ATTACHMENT_MB = 20
MAX_FORWARD_MB = 50


type CalendarLevel = Literal["no", "read", "write"]
_CALENDAR_LEVELS: tuple[CalendarLevel, ...] = ("no", "read", "write")  # from least to most


class ConfigError(Exception):
    """Invalid configuration. The message names the variable."""


class Permission(enum.IntEnum):
    """What a connection may do. Each level includes the previous one."""

    READ = 1
    ORGANISE = 2
    SEND = 3

    @property
    def scopes(self) -> tuple[str, ...]:
        return tuple(f"mail:{level.name.lower()}" for level in Permission if level <= self)

    @classmethod
    def from_scopes(cls, scopes: Iterable[str]) -> Self | None:
        """Return the highest level whose scopes are all present."""
        granted = set(scopes)
        return max((level for level in cls if granted.issuperset(level.scopes)), default=None)


_FILTERS_SCOPE = "mail:filters"
_CONTACTS_SCOPE = "contacts:read"
_WRITE_SCOPE = "contacts:write"
# The critical rights: what is refused unless the user allows it.
_FORWARD_SCOPE = "mail:filters:forward"
_DELETE_SCOPE = "mail:filters:delete"
_SHARED_SCOPE = "mail:shared"
_WRITE_ADDRESS_SCOPE = "contacts:write:address"
_WRITE_DELETE_SCOPE = "contacts:write:delete"
_CALENDAR_SCOPE = "calendar:read"
_CALENDAR_WRITE_SCOPE = "calendar:write"
_CALENDAR_SHARED_SCOPE = "calendar:shared"
_CALENDAR_INVITE_SCOPE = "calendar:invite"
_FORWARD_TO = "forward-to:"  # before each allowed target


@dataclass(frozen=True, slots=True)
class Grant:
    """What a connection may do."""

    permission: Permission
    filters: bool = False
    """Manage filter rules. Apart from the levels, and can be combined with each."""
    contacts: bool = False
    """Read contacts. Apart from the levels, too."""
    forward: bool = False
    """Filter rules may forward mail. Needs filters and a target."""
    delete: bool = False
    """Filter rules may discard or reject mail. Needs filters."""
    shared: bool = False
    """Mail may be moved into shared folders. Needs organise."""
    write: bool = False
    """Create and change contacts. Needs contacts."""
    write_address: bool = False
    """Addresses in an existing contact may be changed or removed. Needs write."""
    write_delete: bool = False
    """Contacts may be deleted. Needs write."""
    calendar: CalendarLevel = "no"
    """Calendars, apart from the levels, too. "write" includes "read"."""
    calendar_shared: bool = False
    """Write into calendars of others. Needs calendar "write"."""
    calendar_invite: bool = False
    """Invite people, which sends mail. Needs calendar "write" and send."""
    forward_to: tuple[str, ...] = field(default=(), repr=False)
    """The addresses to which mail may be forwarded, lower-case and each once."""

    def __post_init__(self) -> None:
        targets = tuple(dict.fromkeys(address.lower() for address in self.forward_to))
        object.__setattr__(self, "forward_to", targets)

    @property
    def scopes(self) -> tuple[str, ...]:
        filters = (_FILTERS_SCOPE,) if self.filters else ()
        contacts = (_CONTACTS_SCOPE,) if self.contacts else ()
        forward = (_FORWARD_SCOPE,) if self.forward else ()
        delete = (_DELETE_SCOPE,) if self.delete else ()
        shared = (_SHARED_SCOPE,) if self.shared else ()
        targets = tuple(_FORWARD_TO + address for address in self.forward_to)
        critical = forward + delete + shared + targets
        write = (_WRITE_SCOPE,) if self.write else ()
        address = (_WRITE_ADDRESS_SCOPE,) if self.write_address else ()
        removal = (_WRITE_DELETE_SCOPE,) if self.write_delete else ()
        writing = write + address + removal
        held = (
            (_CALENDAR_SCOPE, self.calendar != "no"),
            (_CALENDAR_WRITE_SCOPE, self.calendar == "write"),
            (_CALENDAR_SHARED_SCOPE, self.calendar_shared),
            (_CALENDAR_INVITE_SCOPE, self.calendar_invite),
        )
        calendar = tuple(scope for scope, is_held in held if is_held)
        return self.permission.scopes + filters + contacts + writing + calendar + critical

    @classmethod
    def from_scopes(cls, scopes: Iterable[str]) -> Self | None:
        """Return None without a level: filters or contacts alone are no grant.

        A right without what it needs is dropped.
        """
        given = tuple(scopes)  # in order, for the targets
        found = set(given)
        permission = Permission.from_scopes(found)
        if permission is None:
            return None
        filters = _FILTERS_SCOPE in found
        contacts = _CONTACTS_SCOPE in found
        write = contacts and _WRITE_SCOPE in found
        targets = tuple(
            scope.removeprefix(_FORWARD_TO)
            for scope in given
            if scope.startswith(_FORWARD_TO) and scope != _FORWARD_TO
        )
        forward = filters and _FORWARD_SCOPE in found and bool(targets)
        calendar: CalendarLevel = "no"
        if _CALENDAR_WRITE_SCOPE in found:
            calendar = "write"
        elif _CALENDAR_SCOPE in found:
            calendar = "read"
        writes_calendar = calendar == "write"
        return cls(
            permission,
            filters,
            contacts,
            calendar=calendar,
            calendar_shared=writes_calendar and _CALENDAR_SHARED_SCOPE in found,
            calendar_invite=(
                writes_calendar
                and permission >= Permission.SEND
                and _CALENDAR_INVITE_SCOPE in found
            ),
            forward=forward,
            delete=filters and _DELETE_SCOPE in found,
            shared=permission >= Permission.ORGANISE and _SHARED_SCOPE in found,
            forward_to=targets if forward else (),
            write=write,
            write_address=write and _WRITE_ADDRESS_SCOPE in found,
            write_delete=write and _WRITE_DELETE_SCOPE in found,
        )

    def limited(self, maximum: "Grant") -> "Grant":
        """Return what is left of this grant. The targets are the user's choice: the
        maximum only says whether forwarding is offered at all."""
        calendar = min(self.calendar, maximum.calendar, key=_CALENDAR_LEVELS.index)
        permission = min(self.permission, maximum.permission)
        writes_calendar = calendar == "write"
        return Grant(
            permission,
            self.filters and maximum.filters,
            self.contacts and maximum.contacts,
            forward=self.forward and maximum.forward,
            delete=self.delete and maximum.delete,
            shared=self.shared and maximum.shared,
            forward_to=self.forward_to if maximum.forward else (),
            write=self.write and maximum.write,
            write_address=self.write_address and maximum.write_address,
            write_delete=self.write_delete and maximum.write_delete,
            calendar=calendar,
            calendar_shared=writes_calendar and self.calendar_shared and maximum.calendar_shared,
            calendar_invite=(
                writes_calendar
                and permission >= Permission.SEND
                and self.calendar_invite
                and maximum.calendar_invite
            ),
        )


_BOOLEANS = {
    "true": True,
    "1": True,
    "yes": True,
    "y": True,
    "false": False,
    "0": False,
    "no": False,
    "n": False,
}


def _boolean(env: Mapping[str, str], name: str, default: bool) -> bool:
    value = env.get(name)
    if not value:
        return default
    try:
        return _BOOLEANS[value.lower()]
    except KeyError:
        raise ConfigError(f"{name} must be true or false") from None


def _number(
    env: Mapping[str, str], name: str, default: int, minimum: int = 1, maximum: int = 10**9
) -> int:
    value = env.get(name)
    if not value:
        return default
    # int() alone would also take signs, spaces, underscores and non-ASCII digits.
    if not re.fullmatch(r"[0-9]{1,9}", value) or int(value) < minimum:
        raise ConfigError(f"{name} must be a whole number of at least {minimum}")
    if int(value) > maximum:
        raise ConfigError(f"{name} must be at most {maximum}")
    return int(value)


def _megabytes(env: Mapping[str, str], name: str, default: int, maximum: int) -> int:
    return _number(env, name, default, maximum=maximum) * 1024 * 1024


def _calendar(env: Mapping[str, str], name: str) -> CalendarLevel:
    value = env.get(name)
    if not value:
        return "no"
    for level in _CALENDAR_LEVELS:
        if value == level:
            return level
    raise ConfigError(f"{name} must be no, read or write")


def _permission(env: Mapping[str, str], name: str) -> Permission:
    value = env.get(name)
    if not value:
        return Permission.SEND
    for level in Permission:
        if value == level.name.lower():
            return level
    raise ConfigError(f"{name} must be read, organise or send")


_LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"


def _gate(env: Mapping[str, str], name: str) -> str | None:
    value = env.get(name)
    if not value:
        return None
    if not re.fullmatch(_LABEL, value):
        raise ConfigError(f"{name} must be the name of a container")
    return value


def is_hostname(host: str) -> bool:
    """Whether host is a lower-case ASCII DNS name in canonical form."""
    labels = host.split(".")
    if len(host) > 253 or len(labels) < 2 or labels[-1].isdigit():  # all digits: IPv4
        return False
    if not all(re.fullmatch(_LABEL, label) for label in labels):
        return False
    # The MCP SDK reads the URL with AnyHttpUrl, which rejects bad punycode and
    # rewrites hexadecimal IPv4 forms.
    url = f"https://{host}/"
    try:
        return str(AnyHttpUrl(url)) == url
    except ValueError:
        return False


def _hostname(value: str) -> str:
    # Checked before lower(), which turns some non-ASCII letters into ASCII ones.
    if not value.isascii():
        raise ConfigError(
            "MAILCOW_HOSTNAME must be ASCII; write an international name in punycode (xn--)"
        )
    host = value.lower()
    if not is_hostname(host):
        raise ConfigError("MAILCOW_HOSTNAME must be a fully qualified DNS name")
    return host


def _public_url(url: str) -> str:
    """Return url in canonical form. It is compared exactly as issuer and resource."""
    # The value is not repeated in the messages: it may contain credentials.
    if not url.isascii():
        raise ConfigError(
            "MCP_PUBLIC_URL must be ASCII; write an international host name in punycode (xn--)"
        )
    error = ConfigError(
        "MCP_PUBLIC_URL must be https://<DNS name>[:port]/mcp "
        "without credentials, query or fragment"
    )
    match = re.fullmatch(r"(?i:https)://([A-Za-z0-9.-]+)(?::([1-9][0-9]{0,4}))?/mcp", url)
    if not match:
        raise error
    host, port = match[1].lower(), int(match[2] or 443)
    if port > 65535 or not is_hostname(host):
        raise error
    return f"https://{host}/mcp" if port == 443 else f"https://{host}:{port}/mcp"


def _ca_file(env: Mapping[str, str], name: str) -> Path | None:
    value = env.get(name)
    if not value:
        return None
    path = Path(value)
    try:
        path.read_bytes()
    except OSError as error:
        raise ConfigError(f"{name} cannot be read: {error.strerror}") from None
    return path


@dataclass(frozen=True, slots=True)
class Settings:
    mail_hostname: str
    public_url: str
    max_permission: Permission
    require_app_password: bool
    allow_dcr: bool
    allow_filters: bool
    allow_contacts: bool
    allow_forward: bool
    allow_delete: bool
    allow_shared: bool
    allow_contact_write: bool
    allow_calendar: CalendarLevel
    allow_calendar_shared: bool
    allow_calendar_invite: bool
    send_limit_per_hour: int
    max_recipients: int
    bulk_max: int
    """The most messages in one selection. 0 switches selections off."""
    attachment_max_bytes: int
    forward_max_bytes: int
    refresh_token_days: int
    tls_ca_file: Path | None
    data_dir: Path
    secret_dir: Path
    imap_host: str
    smtp_host: str
    gate: str | None
    """The container through which mail and the internet are reached, if there is one."""
    # Only tests change these.
    listen_host: str = "0.0.0.0"
    listen_port: int = 8080

    @property
    def contacts_active(self) -> bool:
        """Contacts need the gate: they are read only through it."""
        return self.allow_contacts and self.gate is not None

    @property
    def calendar_active(self) -> bool:
        """Calendars need the gate, as contacts do."""
        return self.allow_calendar != "no" and self.gate is not None

    @property
    def max_grant(self) -> Grant:
        """The most that users can allow."""
        write = self.allow_contact_write and self.contacts_active
        calendar: CalendarLevel = self.allow_calendar if self.calendar_active else "no"
        writes_calendar = calendar == "write"
        return Grant(
            self.max_permission,
            self.allow_filters,
            self.contacts_active,
            forward=self.allow_forward and self.allow_filters,
            delete=self.allow_delete and self.allow_filters,
            shared=self.allow_shared and self.max_permission >= Permission.ORGANISE,
            write=write,
            write_address=write,
            write_delete=write,
            calendar=calendar,
            calendar_shared=self.allow_calendar_shared and writes_calendar,
            calendar_invite=(
                self.allow_calendar_invite
                and writes_calendar
                and self.max_permission >= Permission.SEND
            ),
        )

    @classmethod
    def from_env(cls, env: Mapping[str, str]) -> Self:
        """Build settings from env. An empty value counts as unset."""
        hostname = env.get("MAILCOW_HOSTNAME")
        if not hostname:
            raise ConfigError("MAILCOW_HOSTNAME is not set")
        hostname = _hostname(hostname)
        gate = _gate(env, "MCP_GATE")
        return cls(
            mail_hostname=hostname,
            public_url=_public_url(env.get("MCP_PUBLIC_URL") or f"https://{hostname}/mcp"),
            max_permission=_permission(env, "MCP_MAX_PERMISSION"),
            require_app_password=_boolean(env, "MCP_REQUIRE_APP_PASSWORD", True),
            allow_dcr=_boolean(env, "MCP_ALLOW_DCR", True),
            allow_filters=_boolean(env, "MCP_ALLOW_FILTERS", True),
            allow_contacts=_boolean(env, "MCP_ALLOW_CONTACTS", False),
            allow_forward=_boolean(env, "MCP_ALLOW_FILTER_FORWARD", True),
            allow_delete=_boolean(env, "MCP_ALLOW_FILTER_DELETE", True),
            allow_shared=_boolean(env, "MCP_ALLOW_SHARED_FOLDERS", True),
            allow_contact_write=_boolean(env, "MCP_ALLOW_CONTACT_WRITE", False),
            allow_calendar=_calendar(env, "MCP_ALLOW_CALENDAR"),
            allow_calendar_shared=_boolean(env, "MCP_ALLOW_CALENDAR_SHARED", True),
            allow_calendar_invite=_boolean(env, "MCP_ALLOW_CALENDAR_INVITE", False),
            send_limit_per_hour=_number(env, "MCP_SEND_LIMIT_PER_HOUR", 20, minimum=0),
            max_recipients=_number(env, "MCP_MAX_RECIPIENTS", 20),
            bulk_max=_number(env, "MCP_BULK_MAX", 1000, minimum=0, maximum=1000),
            attachment_max_bytes=_megabytes(env, "MCP_ATTACHMENT_MAX_MB", 5, MAX_ATTACHMENT_MB),
            forward_max_bytes=_megabytes(env, "MCP_FORWARD_MAX_MB", 25, MAX_FORWARD_MB),
            refresh_token_days=_number(env, "MCP_REFRESH_TOKEN_DAYS", 90),
            tls_ca_file=_ca_file(env, "MCP_TLS_CA_FILE"),
            data_dir=Path(env.get("MCP_DATA_DIR") or "/data"),
            secret_dir=Path(env.get("MCP_SECRET_DIR") or "/secret"),
            imap_host=env.get("MCP_IMAP_HOST") or gate or "dovecot",
            smtp_host=env.get("MCP_SMTP_HOST") or gate or "postfix",
            gate=gate,
            listen_host=env.get("MCP_LISTEN_HOST") or "0.0.0.0",
            listen_port=_number(env, "MCP_LISTEN_PORT", 8080, maximum=65535),
        )
