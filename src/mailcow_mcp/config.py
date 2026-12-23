"""Settings read from environment variables (spec 3.4)."""

import enum
import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Self
from urllib.parse import urlsplit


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


def _number(env: Mapping[str, str], name: str, default: int, minimum: int = 1) -> int:
    value = env.get(name)
    if not value:
        return default
    # int() alone would also take signs, spaces, underscores and non-ASCII digits.
    if not re.fullmatch(r"[0-9]{1,9}", value) or int(value) < minimum:
        raise ConfigError(f"{name} must be a whole number of at least {minimum}")
    return int(value)


def _permission(env: Mapping[str, str], name: str) -> Permission:
    value = env.get(name)
    if not value:
        return Permission.SEND
    for level in Permission:
        if value == level.name.lower():
            return level
    raise ConfigError(f"{name} must be read, organise or send")


def _public_url(url: str) -> str:
    # The value is not repeated in the message: it may contain credentials.
    error = ConfigError(
        "MCP_PUBLIC_URL must be an https URL with the path /mcp "
        "and without credentials, query or fragment"
    )
    # urlsplit silently drops some control characters and empty "?" and "#".
    if not url.isprintable() or any(c in url for c in " ?#"):
        raise error
    try:
        parts = urlsplit(url)
        _ = parts.port  # raises on a port that is not a number or out of range
    except ValueError:
        raise error from None
    if parts.scheme != "https" or not parts.hostname or "@" in parts.netloc or parts.path != "/mcp":
        raise error
    return url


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
    send_limit_per_hour: int
    max_recipients: int
    attachment_max_bytes: int
    refresh_token_days: int
    tls_ca_file: Path | None
    data_dir: Path
    secret_dir: Path
    imap_host: str
    smtp_host: str

    @classmethod
    def from_env(cls, env: Mapping[str, str]) -> Self:
        """Build settings from env. An empty value counts as unset."""
        hostname = env.get("MAILCOW_HOSTNAME")
        if not hostname:
            raise ConfigError("MAILCOW_HOSTNAME is not set")
        if not re.fullmatch(r"[A-Za-z0-9.-]+", hostname):
            raise ConfigError("MAILCOW_HOSTNAME must be a plain host name")
        return cls(
            mail_hostname=hostname,
            public_url=_public_url(env.get("MCP_PUBLIC_URL") or f"https://{hostname}/mcp"),
            max_permission=_permission(env, "MCP_MAX_PERMISSION"),
            require_app_password=_boolean(env, "MCP_REQUIRE_APP_PASSWORD", True),
            allow_dcr=_boolean(env, "MCP_ALLOW_DCR", True),
            send_limit_per_hour=_number(env, "MCP_SEND_LIMIT_PER_HOUR", 20, minimum=0),
            max_recipients=_number(env, "MCP_MAX_RECIPIENTS", 20),
            attachment_max_bytes=_number(env, "MCP_ATTACHMENT_MAX_MB", 5) * 1024 * 1024,
            refresh_token_days=_number(env, "MCP_REFRESH_TOKEN_DAYS", 90),
            tls_ca_file=_ca_file(env, "MCP_TLS_CA_FILE"),
            data_dir=Path(env.get("MCP_DATA_DIR") or "/data"),
            secret_dir=Path(env.get("MCP_SECRET_DIR") or "/secret"),
            imap_host=env.get("MCP_IMAP_HOST") or "dovecot",
            smtp_host=env.get("MCP_SMTP_HOST") or "postfix",
        )
