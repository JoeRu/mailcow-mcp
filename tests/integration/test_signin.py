"""Checks of the app password with the test mailcow. Start with tests/integration/run.sh.

The tests for forwarded addresses need MCPTEST_FORWARDING=1, the others run without it.
"""

import asyncio
import os
import secrets
import time
from contextlib import suppress
from dataclasses import replace

import pytest
from helpers import ALICE, DOMAIN, Password, api, app_passwords, dovecot_log

from mailcow_mcp.config import Grant, Permission, Settings
from mailcow_mcp.mail.errors import TemporaryFailure
from mailcow_mcp.mail.sieve import login_refused, probe_forwarding
from mailcow_mcp.mail.smtp import check_login
from mailcow_mcp.signin.forwarding import Forwarding
from mailcow_mcp.signin.method import AppPasswordMethod, SignInFailed, SignInForm

pytestmark = pytest.mark.mailcow

BOB = f"bob@{DOMAIN}"
FORWARDING = os.environ.get("MCPTEST_FORWARDING") == "1"
with_setting = pytest.mark.skipif(not FORWARDING, reason="needs MCPTEST_FORWARDING=1")
without_setting = pytest.mark.skipif(FORWARDING, reason="needs a run without the setting")


@pytest.fixture(scope="module", autouse=True)
def postfix_after_reload(settings: Settings, credentials: dict[str, str]) -> None:
    """Reloading Dovecot cuts Postfix's connection to it, which the next login notices."""
    if FORWARDING:
        with suppress(TemporaryFailure):
            asyncio.run(check_login(settings, ALICE, credentials["ALICE_NARROW"]))


@pytest.fixture
def ip() -> str:
    """A documentation address. Dovecot delays logins of an address with failures."""
    return f"203.0.113.{secrets.randbelow(254) + 1}"


def sign_in(
    settings: Settings,
    mailbox: str,
    password: str,
    permission: Permission,
    ip: str,
    filters: bool = False,
) -> str:
    """Return "ok" or the reason of the refusal."""
    form = SignInForm(mailbox, Password(password), Grant(permission, filters))
    started = time.monotonic()
    try:
        verified = asyncio.run(AppPasswordMethod(settings).verify(form, ip))
    except SignInFailed as error:
        return error.reason
    finally:
        assert time.monotonic() - started < 52
    assert verified.mailbox == mailbox and verified.password == password
    return "ok"


@pytest.mark.parametrize(
    ("mailbox", "name", "permission", "result"),
    [
        (ALICE, "ALICE_NARROW", Permission.READ, "ok"),
        (ALICE, "ALICE_NARROW", Permission.SEND, "ok"),
        (ALICE, "ALICE_IMAPONLY", Permission.ORGANISE, "ok"),
        (ALICE, "ALICE_IMAPONLY", Permission.SEND, "smtp_not_allowed"),
        (ALICE, "ALICE_BROAD", Permission.SEND, "main_password"),
        (ALICE, "ALICE_MAIN", Permission.READ, "main_password"),
        (BOB, "BOB_NARROW", Permission.SEND, "ok"),
        (BOB, "BOB_MAIN", Permission.READ, "ok"),  # known gap: bob has no ManageSieve
    ],
)
def test_passwords(
    mailbox: str,
    name: str,
    permission: Permission,
    result: str,
    settings: Settings,
    credentials: dict[str, str],
    ip: str,
) -> None:
    assert sign_in(settings, mailbox, credentials[name], permission, ip) == result


@pytest.mark.parametrize(
    ("mailbox", "name", "without", "ticked"),
    [
        (ALICE, "ALICE_NARROW", "ok", "sieve_not_allowed"),
        (ALICE, "ALICE_SIEVE", "sieve_not_ticked", "ok"),
        (ALICE, "ALICE_BROAD", "main_password", "main_password"),
        (ALICE, "ALICE_MAIN", "main_password", "main_password"),
        (BOB, "BOB_NARROW", "ok", "sieve_not_allowed"),
        (BOB, "BOB_MAIN", "ok", "sieve_not_allowed"),  # bob has no ManageSieve
    ],
)
@pytest.mark.parametrize("permission", [Permission.READ, Permission.SEND])
def test_passwords_for_filters(
    permission: Permission,
    mailbox: str,
    name: str,
    without: str,
    ticked: str,
    settings: Settings,
    credentials: dict[str, str],
    ip: str,
) -> None:
    password = credentials[name]
    assert sign_in(settings, mailbox, password, permission, ip) == without
    assert sign_in(settings, mailbox, password, permission, ip, filters=True) == ticked


@pytest.mark.parametrize(
    ("name", "ticked"),
    [("ALICE_NARROW", "sieve_not_allowed"), ("ALICE_SIEVE", "ok"), ("ALICE_MAIN", "ok")],
)
def test_passwords_for_filters_if_main_passwords_are_allowed(
    name: str, ticked: str, settings: Settings, credentials: dict[str, str], ip: str
) -> None:
    settings = replace(settings, require_app_password=False)
    password = credentials[name]
    assert sign_in(settings, ALICE, password, Permission.READ, ip) == "ok"
    assert sign_in(settings, ALICE, password, Permission.READ, ip, filters=True) == ticked


def test_longest_app_password(settings: Settings, ip: str) -> None:
    """500 bytes, which no line of POP3 or ManageSieve may cut."""
    longest, name = Password(secrets.token_hex(249) + "aA"), f"mcptest-{secrets.token_hex(4)}"
    new = {"username": ALICE, "app_name": name, "active": 1}
    new |= {"app_passwd": longest, "app_passwd2": longest}
    protocols = ["imap_access", "smtp_access", "sieve_access"]
    api(settings, "add/app-passwd", new | {"protocols": protocols})
    try:
        assert sign_in(settings, ALICE, longest, Permission.SEND, ip, filters=True) == "ok"
        assert sign_in(settings, ALICE, longest, Permission.SEND, ip) == "sieve_not_ticked"
    finally:
        api(settings, "delete/app-passwd", [app_passwords(settings, ALICE)[name]])


@pytest.mark.parametrize("filters", [False, True])
@pytest.mark.parametrize("mailbox", [ALICE, f"nobody@{DOMAIN}"])
def test_wrong_password_and_unknown_mailbox(
    mailbox: str, filters: bool, settings: Settings, ip: str
) -> None:
    wrong = secrets.token_hex(12)
    found = sign_in(settings, mailbox, wrong, Permission.SEND, ip, filters=filters)
    assert found == "bad_credentials"


@without_setting
def test_forwarding_without_the_setting(
    settings: Settings, capsys: pytest.CaptureFixture[str]
) -> None:
    assert asyncio.run(probe_forwarding(settings)) is False
    state = Forwarding(settings)
    asyncio.run(state.refresh())
    assert not state.accepted
    assert '"event":"forwarding_inactive","reason":"not_trusted"' in capsys.readouterr().out


@with_setting
def test_forwarding_with_the_setting(
    settings: Settings, capsys: pytest.CaptureFixture[str]
) -> None:
    assert asyncio.run(probe_forwarding(settings)) is True
    state = Forwarding(settings)
    asyncio.run(state.refresh())
    assert state.accepted
    assert capsys.readouterr().out == ""


def wait_for_log(settings: Settings, service: str, address: str) -> str:
    for _ in range(20):
        for line in dovecot_log(settings):
            if line.startswith(f"{service}-login:") and f"rip={address}," in line:
                return line
        time.sleep(0.5)
    pytest.fail(f"no {service} login from {address} in mailcow's log")


@with_setting
@pytest.mark.parametrize("prefix", ["198.51.100.", "2001:db8::"])
def test_mailcow_logs_the_forwarded_address(prefix: str, settings: Settings, password: str) -> None:
    address = f"{prefix}{secrets.randbelow(200) + 20}"
    assert sign_in(settings, ALICE, password, Permission.READ, address) == "ok"
    assert "Login: user=" in wait_for_log(settings, "imap", address)
    assert "auth failed" in wait_for_log(settings, "managesieve", address)


@with_setting
def test_mailcow_logs_the_address_of_the_pop3_check(
    settings: Settings, credentials: dict[str, str]
) -> None:
    address = f"198.51.100.{secrets.randbelow(200) + 20}"
    password = credentials["ALICE_SIEVE"]
    assert sign_in(settings, ALICE, password, Permission.READ, address, filters=True) == "ok"
    line = wait_for_log(settings, "pop3", address)
    assert "auth failed, 1 attempts" in line and "method=PLAIN" in line
    assert "Login: user=" in wait_for_log(settings, "managesieve", address)


@with_setting
def test_longest_password_is_really_checked(settings: Settings) -> None:
    """A server that refuses the length would hide a main password."""
    address = f"192.0.2.{secrets.randbelow(200) + 20}"
    longest = Password(secrets.token_hex(250))
    mailbox = f"{'a' * 200}@{DOMAIN}"
    assert asyncio.run(login_refused(settings, mailbox, longest, address))
    line = wait_for_log(settings, "managesieve", address)
    assert "auth failed, 1 attempts" in line and "method=PLAIN" in line
